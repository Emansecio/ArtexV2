package bountyscope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultBaseURL      = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data"
	DefaultSyncInterval = 8 * time.Hour
	DefaultHTTPTimeout  = 30 * time.Second
	DefaultMaxFileBytes = 64 << 20 // 64 MiB per dump

	etagMetaFile = "etags.json"
)

// DefaultSources returns the default arkadiyt/bounty-targets-data URLs for active upstream platforms.
func DefaultSources() map[string]string {
	out := make(map[string]string, len(PlatformFiles))
	for plat, file := range PlatformFiles {
		// hackenproof_data.json was removed upstream (HTTP 404); local dumps still load via LoadDir.
		if plat == PlatformHackenProof {
			continue
		}
		out[plat] = DefaultBaseURL + "/" + file
	}
	return out
}

// SyncConfig configures background ETag-based synchronization into Dir.
type SyncConfig struct {
	Dir          string
	Interval     time.Duration
	HTTPTimeout  time.Duration
	MaxFileBytes int64
	Client       *http.Client
	Sources      map[string]string
}

// SyncReport summarizes one SyncOnce pass.
type SyncReport struct {
	Updated     []string
	NotModified []string
	Errors      map[string]error
}

type etagState struct {
	ETags     map[string]string    `json:"etags"`
	CheckedAt map[string]time.Time `json:"checked_at,omitempty"`
}

// Syncer maintains local cached dumps and keeps an Index refreshed in the background.
type Syncer struct {
	idx          *Index
	dir          string
	interval     time.Duration
	maxFileBytes int64
	client       *http.Client
	sources      map[string]string

	lifeMu     sync.Mutex
	started    bool
	closed     bool
	ctx        context.Context
	cancel     context.CancelFunc
	stopParent func() bool
	wg         sync.WaitGroup
	syncMu     sync.Mutex
}

// NewSyncer constructs a Syncer bound to idx.
func NewSyncer(idx *Index, cfg SyncConfig) *Syncer {
	if idx == nil {
		idx = NewIndex()
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = DefaultSyncInterval
	}
	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}
	maxBytes := cfg.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	sources := make(map[string]string)
	if len(cfg.Sources) > 0 {
		for k, v := range cfg.Sources {
			sources[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	} else {
		sources = DefaultSources()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Syncer{
		idx:          idx,
		dir:          strings.TrimSpace(cfg.Dir),
		interval:     interval,
		maxFileBytes: maxBytes,
		client:       client,
		sources:      sources,
		ctx:          ctx,
		cancel:       cancel,
	}
}

// Start loads any cached JSON files from disk immediately (non-blocking) and launches
// the periodic background sync goroutine. Safe to call multiple times or concurrently with Close.
func (s *Syncer) Start(parent context.Context) {
	if s == nil {
		return
	}
	s.lifeMu.Lock()
	if s.started || s.closed {
		s.lifeMu.Unlock()
		return
	}
	s.started = true
	if parent != nil {
		s.stopParent = context.AfterFunc(parent, s.cancel)
	}
	ctx := s.ctx
	s.wg.Add(1)
	s.lifeMu.Unlock()

	if s.dir != "" {
		_ = s.idx.LoadDir(s.dir)
	}
	go func() {
		defer s.wg.Done()
		if s.needsInitialSync() {
			_ = s.SyncOnce(ctx)
		}
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = s.SyncOnce(ctx)
			}
		}
	}()
}

// Close stops background syncing and waits for any in-flight pass to exit.
func (s *Syncer) Close() {
	if s == nil {
		return
	}
	s.lifeMu.Lock()
	if !s.closed {
		s.closed = true
		if s.stopParent != nil {
			s.stopParent()
			s.stopParent = nil
		}
		if s.cancel != nil {
			s.cancel()
		}
	}
	s.lifeMu.Unlock()
	s.wg.Wait()
}

func (s *Syncer) needsInitialSync() bool {
	if s.dir == "" {
		return false
	}
	meta := s.readETagState()
	now := time.Now().UTC()
	for plat := range s.sources {
		fname, ok := PlatformFiles[plat]
		if !ok {
			continue
		}
		lastCheck := meta.CheckedAt[plat]
		info, err := os.Stat(filepath.Join(s.dir, fname))
		if err != nil || info.Size() == 0 {
			// Respect recent checked_at (e.g., upstream 404) so an absent optional feed does not bust the 8h TTL.
			if !lastCheck.IsZero() && now.Sub(lastCheck) < s.interval {
				continue
			}
			return true
		}
		if lastCheck.IsZero() {
			lastCheck = info.ModTime().UTC()
		}
		if now.Sub(lastCheck) >= s.interval {
			return true
		}
	}
	return false
}

// SyncOnce fetches updates for all configured platforms using ETag/If-None-Match.
// Network/offline failures are collected in SyncReport.Errors without corrupting cached data.
func (s *Syncer) SyncOnce(ctx context.Context) SyncReport {
	rep := SyncReport{Errors: make(map[string]error)}
	if s == nil || s.dir == "" {
		return rep
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		rep.Errors["dir"] = err
		return rep
	}

	meta := s.readETagState()
	metaChanged := false

	platforms := make([]string, 0, len(s.sources))
	for plat := range s.sources {
		platforms = append(platforms, plat)
	}
	sort.Strings(platforms)

	for _, plat := range platforms {
		if ctx.Err() != nil {
			rep.Errors[plat] = ctx.Err()
			break
		}
		rawURL := s.sources[plat]
		fname, ok := PlatformFiles[plat]
		if !ok || rawURL == "" {
			continue
		}
		targetPath := filepath.Join(s.dir, fname)

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			rep.Errors[plat] = err
			continue
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "ArtexV2-BountyScope/1.0")
		if etag := strings.TrimSpace(meta.ETags[plat]); etag != "" {
			if _, statErr := os.Stat(targetPath); statErr == nil {
				req.Header.Set("If-None-Match", etag)
			}
		}

		resp, err := s.client.Do(req)
		if err != nil {
			rep.Errors[plat] = err
			continue
		}
		if resp.StatusCode == http.StatusNotModified {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			rep.NotModified = append(rep.NotModified, plat)
			meta.CheckedAt[plat] = time.Now().UTC()
			metaChanged = true
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				meta.CheckedAt[plat] = time.Now().UTC()
				metaChanged = true
			}
			rep.Errors[plat] = fmt.Errorf("http %d", resp.StatusCode)
			continue
		}

		body, readErr := readBounded(resp.Body, s.maxFileBytes)
		etag := strings.TrimSpace(resp.Header.Get("ETag"))
		_ = resp.Body.Close()
		if readErr != nil {
			rep.Errors[plat] = readErr
			continue
		}

		// Validate JSON before touching disk or swapping index.
		if err := s.idx.LoadJSON(plat, body); err != nil {
			rep.Errors[plat] = err
			continue
		}
		if err := writeFileAtomic(targetPath, body, 0o644); err != nil {
			rep.Errors[plat] = err
			continue
		}
		if etag != "" {
			meta.ETags[plat] = etag
		}
		meta.CheckedAt[plat] = time.Now().UTC()
		metaChanged = true
		rep.Updated = append(rep.Updated, plat)
	}

	if metaChanged {
		_ = s.writeETagState(meta)
	}
	return rep
}

func (s *Syncer) readETagState() etagState {
	st := etagState{
		ETags:     make(map[string]string),
		CheckedAt: make(map[string]time.Time),
	}
	if s.dir == "" {
		return st
	}
	data, err := os.ReadFile(filepath.Join(s.dir, etagMetaFile))
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	if st.ETags == nil {
		st.ETags = make(map[string]string)
	}
	if st.CheckedAt == nil {
		st.CheckedAt = make(map[string]time.Time)
	}
	return st
}

func (s *Syncer) writeETagState(st etagState) error {
	if s.dir == "" {
		return nil
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.dir, etagMetaFile), b, 0o644)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("response exceeds max file size")
	}
	return data, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".bountyscope-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
