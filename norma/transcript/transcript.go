// Package transcript persists a conversation to an append-only JSONL log on
// disk and reconstructs it for resume. The main session is written to
// <dir>/<sessionID>.jsonl; each
// subagent is written to its own sidechain file under
// <dir>/<sessionID>/subagents/agent-<agentID>.jsonl, so subagent tokens are
// counted and stored separately (aggregate them offline if needed).
//
// The log is the full-fidelity history: every user/assistant/tool message is
// recorded as it is born. When compaction inserts a boundary, the post-boundary
// working set — the boundary marker, the summary, and the kept recent tail — is
// ALSO persisted as messages, so a cold-start resume restores the COMPACTED view
// (via llm.MessagesForAPI, which slices from the last boundary) instead of
// replaying raw history and re-summarizing. The kept tail
// is re-recorded after the boundary (it also exists earlier as births); only the
// post-boundary copy reaches the model. Lightweight working-set edits that do not
// add a boundary (MicroCompact tool-result clearing) stay ephemeral and
// are not persisted. A separate Type=="boundary" record is written for
// observability and is skipped during reconstruction.
package transcript

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// Record is one line of a JSONL transcript.
type Record struct {
	UUID        string            `json:"uuid"`
	ParentUUID  string            `json:"parent_uuid,omitempty"`
	SessionID   string            `json:"session_id"`
	AgentID     string            `json:"agent_id,omitempty"`
	IsSidechain bool              `json:"is_sidechain,omitempty"`
	Timestamp   string            `json:"timestamp"`
	Type        string            `json:"type"` // "message" | "boundary"
	Message     *llm.Message      `json:"message,omitempty"`
	Usage       *llm.Usage        `json:"usage,omitempty"`    // assistant turns only
	Boundary    *llm.BoundaryMeta `json:"boundary,omitempty"` // Type=="boundary"
}

// Codec provides transparent compression and decompression for closed transcript files.
type Codec interface {
	Ext() string
	NewReader(io.Reader) (io.ReadCloser, error)
	NewWriter(io.Writer) (io.WriteCloser, error)
}

type txWriteReq struct {
	path      string
	data      []byte
	flushCh   chan error
	flushPath string // non-empty: flush and report error only for this path; empty: flush all
	closeAll  bool
	op        func(handles map[string]*openTranscript) error
}

type openTranscript struct {
	f        *os.File
	w        *bufio.Writer
	lastUsed time.Time
	dirty    bool
}

// Store is a directory of session transcripts. Appends are batched through an
// async buffered writer keeping open file handles per session path, flushed on
// Load, boundary markers, Flush, Close, or periodic ticks.
type Store struct {
	dir string

	codecMu sync.RWMutex
	codec   Codec

	stateMu sync.Mutex
	started bool
	closed  bool
	sendWG  sync.WaitGroup
	reqCh   chan txWriteReq
	stopCh  chan struct{}
	drainCh chan struct{}
	doneCh  chan struct{}

	errMu      sync.Mutex
	errsByPath map[string]error
}

// SetCodec configures an optional compression codec used for CompactPath,
// CompactIdle, transparent Load fallback, and decompression on resume.
func (s *Store) SetCodec(c Codec) {
	s.codecMu.Lock()
	s.codec = c
	s.codecMu.Unlock()
}

func (s *Store) getCodec() Codec {
	s.codecMu.RLock()
	c := s.codec
	s.codecMu.RUnlock()
	return c
}

// NewStore returns a Store rooted at dir (created lazily on first write).
func NewStore(dir string) *Store {
	return &Store{
		dir:        dir,
		reqCh:      make(chan txWriteReq, 256),
		stopCh:     make(chan struct{}),
		drainCh:    make(chan struct{}),
		doneCh:     make(chan struct{}),
		errsByPath: make(map[string]error),
	}
}

func (s *Store) enterSend() bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.closed {
		return false
	}
	if !s.started {
		s.started = true
		go s.runWriter()
	}
	s.sendWG.Add(1)
	return true
}

func (s *Store) recordErr(path string, err error) {
	if err == nil {
		return
	}
	s.errMu.Lock()
	if s.errsByPath == nil {
		s.errsByPath = make(map[string]error)
	}
	if _, exists := s.errsByPath[path]; !exists {
		s.errsByPath[path] = err
	}
	s.errMu.Unlock()
}

func (s *Store) popPathErr(path string) error {
	s.errMu.Lock()
	err := s.errsByPath[path]
	delete(s.errsByPath, path)
	s.errMu.Unlock()
	return err
}

func (s *Store) popAnyErr() error {
	s.errMu.Lock()
	var first error
	for path, err := range s.errsByPath {
		if first == nil {
			first = err
		}
		delete(s.errsByPath, path)
	}
	s.errMu.Unlock()
	return first
}

func (s *Store) runWriter() {
	defer close(s.doneCh)
	handles := map[string]*openTranscript{}

	flushHandle := func(h *openTranscript) error {
		if h == nil || !h.dirty {
			return nil
		}
		if err := h.w.Flush(); err != nil {
			return err
		}
		h.dirty = false
		return nil
	}

	flushAll := func() error {
		var firstErr error
		for path, h := range handles {
			if err := flushHandle(h); err != nil {
				s.recordErr(path, err)
				if firstErr == nil {
					firstErr = err
				}
			}
		}
		return firstErr
	}

	closeAll := func() error {
		err := flushAll()
		for path, h := range handles {
			if cerr := h.f.Close(); cerr != nil {
				s.recordErr(path, cerr)
				if err == nil {
					err = cerr
				}
			}
			delete(handles, path)
		}
		return err
	}

	writePath := func(path string, data []byte) error {
		h := handles[path]
		if h == nil {
			if err := s.decompressIfNeeded(path); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			h = &openTranscript{
				f: f,
				w: bufio.NewWriterSize(f, 32*1024),
			}
			handles[path] = h
		}
		if _, err := h.w.Write(data); err != nil {
			_ = h.f.Close()
			delete(handles, path)
			return err
		}
		h.dirty = true
		h.lastUsed = time.Now()
		return nil
	}

	var (
		flushTimer *time.Timer
		flushC     <-chan time.Time
		idleTimer  *time.Timer
		idleC      <-chan time.Time
	)
	stopFlush := func() {
		if flushTimer != nil {
			if !flushTimer.Stop() {
				select {
				case <-flushTimer.C:
				default:
				}
			}
			flushC = nil
		}
	}
	armFlush := func() {
		if flushC != nil {
			return
		}
		if flushTimer == nil {
			flushTimer = time.NewTimer(100 * time.Millisecond)
		} else {
			flushTimer.Reset(100 * time.Millisecond)
		}
		flushC = flushTimer.C
	}
	stopIdle := func() {
		if idleTimer != nil {
			if !idleTimer.Stop() {
				select {
				case <-idleTimer.C:
				default:
				}
			}
			idleC = nil
		}
	}
	armIdle := func() {
		if idleC != nil {
			return
		}
		if idleTimer == nil {
			idleTimer = time.NewTimer(5 * time.Second)
		} else {
			idleTimer.Reset(5 * time.Second)
		}
		idleC = idleTimer.C
	}
	defer func() {
		stopFlush()
		stopIdle()
	}()

	handleReq := func(req txWriteReq) bool {
		if len(req.data) > 0 {
			if err := writePath(req.path, req.data); err != nil {
				s.recordErr(req.path, err)
			} else {
				armFlush()
				armIdle()
			}
		}
		if req.flushCh != nil {
			var err error
			if req.op != nil {
				err = req.op(handles)
			} else if req.closeAll {
				err = closeAll()
				stopFlush()
				stopIdle()
				if prev := s.popAnyErr(); err == nil && prev != nil {
					err = prev
				}
			} else if req.flushPath != "" {
				if h := handles[req.flushPath]; h != nil {
					err = flushHandle(h)
				}
				if prev := s.popPathErr(req.flushPath); err == nil && prev != nil {
					err = prev
				}
			} else {
				err = flushAll()
				stopFlush()
				if prev := s.popAnyErr(); err == nil && prev != nil {
					err = prev
				}
			}
			req.flushCh <- err
			return req.closeAll
		}
		return false
	}

	for {
		select {
		case req := <-s.reqCh:
			if handleReq(req) {
				return
			}
		case <-flushC:
			flushC = nil
			_ = flushAll()
		case now := <-idleC:
			idleC = nil
			for path, h := range handles {
				if now.Sub(h.lastUsed) >= 15*time.Second {
					if err := flushHandle(h); err != nil {
						s.recordErr(path, err)
					}
					if err := h.f.Close(); err != nil {
						s.recordErr(path, err)
					}
					delete(handles, path)
				}
			}
			if len(handles) > 0 {
				armIdle()
			}
		case <-s.drainCh:
			// All in-flight senders have completed; drain queued requests before shutting down.
			for {
				select {
				case req := <-s.reqCh:
					_ = handleReq(req)
				default:
					_ = closeAll()
					return
				}
			}
		}
	}
}

// MainPath is the JSONL file for a top-level session.
func (s *Store) MainPath(sessionID string) string {
	return filepath.Join(s.dir, sessionID+".jsonl")
}

// AgentPath is the sidechain JSONL file for a subagent of a session.
func (s *Store) AgentPath(sessionID, agentID string) string {
	return filepath.Join(s.dir, sessionID, "subagents", "agent-"+agentID+".jsonl")
}

// Append writes records to path as JSONL, creating parent directories. It is
// safe for concurrent use within the process.
func (s *Store) Append(path string, recs ...Record) error {
	if len(recs) == 0 {
		return nil
	}
	var buf bytes.Buffer
	buf.Grow(len(recs) * 256)
	for _, r := range recs {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if !s.enterSend() {
		return errors.New("transcript: store closed")
	}
	defer s.sendWG.Done()
	if err := s.popPathErr(path); err != nil {
		return err
	}
	select {
	case s.reqCh <- txWriteReq{path: path, data: buf.Bytes()}:
		return nil
	case <-s.stopCh:
		return errors.New("transcript: store closed")
	}
}

func (s *Store) flushPath(path string) error {
	popErr := func() error {
		if path == "" {
			return s.popAnyErr()
		}
		return s.popPathErr(path)
	}
	s.stateMu.Lock()
	if !s.started {
		s.stateMu.Unlock()
		return popErr()
	}
	if s.closed {
		s.stateMu.Unlock()
		<-s.doneCh
		return popErr()
	}
	s.sendWG.Add(1)
	s.stateMu.Unlock()

	ch := make(chan error, 1)
	sent := false
	select {
	case s.reqCh <- txWriteReq{flushCh: ch, flushPath: path}:
		sent = true
	case <-s.stopCh:
	}
	s.sendWG.Done()
	if !sent {
		<-s.doneCh
		return popErr()
	}
	select {
	case err := <-ch:
		return err
	case <-s.doneCh:
		return popErr()
	}
}

// Flush waits until all queued transcript appends are flushed to OS files.
func (s *Store) Flush() error {
	return s.flushPath("")
}

// Close flushes pending writes, closes all open file handles, and stops the writer goroutine.
func (s *Store) Close() error {
	s.stateMu.Lock()
	wasClosed := s.closed
	s.closed = true
	started := s.started
	if !wasClosed {
		close(s.stopCh)
	}
	s.stateMu.Unlock()
	if !wasClosed {
		s.sendWG.Wait()
		close(s.drainCh)
	}
	if started {
		<-s.doneCh
	}
	return s.popAnyErr()
}

// Load reads all records from a transcript file. When path is missing and a
// Codec is configured, Load transparently falls back to path + codec.Ext().
// A missing file yields no records and no error (a fresh session).
func (s *Store) Load(path string) ([]Record, error) {
	if err := s.flushPath(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	var rc io.ReadCloser
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		c := s.getCodec()
		if c == nil || c.Ext() == "" {
			return nil, nil
		}
		cf, cerr := os.Open(path + c.Ext())
		if cerr != nil {
			if errors.Is(cerr, os.ErrNotExist) {
				return nil, nil
			}
			return nil, cerr
		}
		f = cf
		rc, cerr = c.NewReader(f)
		if cerr != nil {
			_ = f.Close()
			return nil, cerr
		}
	}
	defer f.Close()
	var r io.Reader = f
	if rc != nil {
		r = rc
	}
	var recs []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024*1024) // tolerate large tool results
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			if rc != nil {
				_ = rc.Close()
			}
			return nil, fmt.Errorf("transcript: corrupt line: %w", err)
		}
		recs = append(recs, rec)
	}
	if err := sc.Err(); err != nil {
		if rc != nil {
			_ = rc.Close()
		}
		return nil, err
	}
	if rc != nil {
		if err := rc.Close(); err != nil {
			return nil, err
		}
	}
	return recs, nil
}

// runWriterOp runs fn inside the writer goroutine when running, or falls back
// to running fn(nil) synchronously when the writer goroutine is not active.
func (s *Store) runWriterOp(fn func(handles map[string]*openTranscript) error) error {
	s.stateMu.Lock()
	if !s.started {
		// Hold stateMu across the short unstarted op so Append cannot start runWriter concurrently.
		defer s.stateMu.Unlock()
		return fn(nil)
	}
	if s.closed {
		s.stateMu.Unlock()
		<-s.doneCh
		return fn(nil)
	}
	s.sendWG.Add(1)
	s.stateMu.Unlock()

	ch := make(chan error, 1)
	sent := false
	select {
	case s.reqCh <- txWriteReq{flushCh: ch, op: fn}:
		sent = true
	case <-s.stopCh:
	}
	s.sendWG.Done()
	if !sent {
		<-s.doneCh
		return fn(nil)
	}
	select {
	case err := <-ch:
		return err
	case <-s.doneCh:
		return fn(nil)
	}
}

func closeTranscriptHandle(handles map[string]*openTranscript, path string) error {
	h := handles[path]
	if h == nil {
		return nil
	}
	var flushErr error
	if h.dirty {
		flushErr = h.w.Flush()
		if flushErr == nil {
			h.dirty = false
		}
	}
	closeErr := h.f.Close()
	delete(handles, path)
	return errors.Join(flushErr, closeErr)
}

// ClosePath flushes and closes any open writer handle for path.
func (s *Store) ClosePath(path string) error {
	clean := filepath.Clean(path)
	return s.runWriterOp(func(handles map[string]*openTranscript) error {
		if handles == nil {
			return nil
		}
		return closeTranscriptHandle(handles, clean)
	})
}

func (s *Store) openHandlePaths() (map[string]struct{}, error) {
	var open map[string]struct{}
	err := s.runWriterOp(func(handles map[string]*openTranscript) error {
		if len(handles) == 0 {
			return nil
		}
		open = make(map[string]struct{}, len(handles))
		for p := range handles {
			open[filepath.Clean(p)] = struct{}{}
		}
		return nil
	})
	return open, err
}

func (s *Store) decompressIfNeeded(path string) error {
	c := s.getCodec()
	if c == nil || c.Ext() == "" {
		return nil
	}
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	zstPath := path + c.Ext()
	f, err := os.Open(zstPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	rc, err := c.NewReader(f)
	if err != nil {
		_ = f.Close()
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		_ = rc.Close()
		_ = f.Close()
		return err
	}
	tmpPath := path + ".dec.tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		_ = rc.Close()
		_ = f.Close()
		return err
	}
	_, copyErr := io.Copy(tmp, rc)
	rcErr := rc.Close()
	_ = f.Close()
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(copyErr, rcErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Remove(zstPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) preparePathForAppend(path string) error {
	clean := filepath.Clean(path)
	return s.runWriterOp(func(handles map[string]*openTranscript) error {
		if handles != nil && handles[clean] != nil {
			return nil
		}
		return s.decompressIfNeeded(clean)
	})
}

// CompactPath compresses the closed JSONL transcript at path using the store's
// configured Codec, returning the bytes saved. If no Codec is configured, path
// does not exist, or path is empty/already compressed, CompactPath returns (0, nil).
func (s *Store) CompactPath(path string) (int64, error) {
	_, saved, err := s.compactPath(path, false)
	return saved, err
}

func (s *Store) compactPath(path string, skipIfOpen bool) (bool, int64, error) {
	c := s.getCodec()
	if c == nil || c.Ext() == "" {
		return false, 0, nil
	}
	clean := filepath.Clean(path)
	ext := c.Ext()
	if strings.HasSuffix(clean, ext) {
		return false, 0, nil
	}
	if skipIfOpen {
		open, err := s.openHandlePaths()
		if err != nil {
			return false, 0, err
		}
		if _, isOpen := open[clean]; isOpen {
			return false, 0, nil
		}
	} else {
		if err := s.ClosePath(clean); err != nil {
			return false, 0, err
		}
	}
	st1, err := os.Stat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, 0, nil
		}
		return false, 0, err
	}
	if st1.IsDir() || st1.Size() == 0 {
		return false, 0, nil
	}

	dstPath := clean + ext
	tmpPath := dstPath + ".tmp"
	src, err := os.Open(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, 0, nil
		}
		return false, 0, err
	}
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		_ = src.Close()
		return false, 0, err
	}
	zw, err := c.NewWriter(tmp)
	if err != nil {
		_ = tmp.Close()
		_ = src.Close()
		_ = os.Remove(tmpPath)
		return false, 0, err
	}
	_, copyErr := io.Copy(zw, src)
	zwCloseErr := zw.Close()
	syncErr := tmp.Sync()
	tmpCloseErr := tmp.Close()
	_ = src.Close()
	if err := errors.Join(copyErr, zwCloseErr, syncErr, tmpCloseErr); err != nil {
		_ = os.Remove(tmpPath)
		return false, 0, err
	}
	stTmp, err := os.Stat(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return false, 0, err
	}
	dstSize := stTmp.Size()

	committed := false
	err = s.runWriterOp(func(handles map[string]*openTranscript) error {
		if handles != nil && handles[clean] != nil {
			if skipIfOpen {
				return nil
			}
			if cerr := closeTranscriptHandle(handles, clean); cerr != nil {
				return cerr
			}
		}
		st2, err := os.Stat(clean)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if st2.Size() != st1.Size() || !st2.ModTime().Equal(st1.ModTime()) {
			return nil
		}
		if err := os.Rename(tmpPath, dstPath); err != nil {
			return err
		}
		if err := os.Remove(clean); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		committed = true
		return nil
	})
	if err != nil || !committed {
		_ = os.Remove(tmpPath)
		return false, 0, err
	}
	return true, st1.Size() - dstSize, nil
}

// CompactIdle walks the store directory and compresses closed .jsonl transcripts
// older than minAge, skipping open writer handles and any paths (or ancestor
// directories) present in activePaths.
func (s *Store) CompactIdle(activePaths map[string]struct{}, minAge time.Duration) (int, int64, error) {
	c := s.getCodec()
	if c == nil || c.Ext() == "" || s.dir == "" {
		return 0, 0, nil
	}
	activeClean := make(map[string]struct{}, len(activePaths))
	for p := range activePaths {
		activeClean[filepath.Clean(p)] = struct{}{}
	}
	openHandles, err := s.openHandlePaths()
	if err != nil {
		return 0, 0, err
	}
	now := time.Now()
	var (
		files      int
		savedBytes int64
		errs       []error
	)
	walkErr := filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		cp := filepath.Clean(p)
		if d.IsDir() {
			if _, active := activeClean[cp]; active {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".jsonl") {
			return nil
		}
		if _, active := activeClean[cp]; active {
			return nil
		}
		if _, open := openHandles[cp]; open {
			return nil
		}
		if minAge > 0 {
			info, err := d.Info()
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, err)
				}
				return nil
			}
			if now.Sub(info.ModTime()) < minAge {
				return nil
			}
		}
		compacted, saved, cerr := s.compactPath(cp, true)
		if cerr != nil {
			errs = append(errs, cerr)
			return nil
		}
		if compacted {
			files++
			savedBytes += saved
		}
		return nil
	})
	if walkErr != nil {
		errs = append(errs, walkErr)
	}
	return files, savedBytes, errors.Join(errs...)
}

// Messages reconstructs the raw conversation and cumulative usage from records.
// Boundary records are skipped — the working set is rebuilt by compaction on the
// next turn, not replayed from disk.
func Messages(recs []Record) ([]llm.Message, llm.Usage) {
	var msgs []llm.Message
	var total llm.Usage
	for _, r := range recs {
		if r.Type == "boundary" || r.Message == nil {
			continue
		}
		msgs = append(msgs, *r.Message)
		if r.Usage != nil {
			total.Add(*r.Usage)
		}
	}
	return msgs, total
}

// LastUUID returns the UUID of the last record, for continuing the parent chain.
func LastUUID(recs []Record) string {
	if len(recs) == 0 {
		return ""
	}
	return recs[len(recs)-1].UUID
}

// Writer binds a Store, a file path, and a session/agent identity, assigning a
// UUID and parent link to each record. It satisfies harness.Recorder. Append
// errors are retained (see Err) rather than panicking, so a failing disk
// degrades to in-memory operation instead of crashing the agent loop.
type Writer struct {
	store       *Store
	path        string
	sessionID   string
	agentID     string
	isSidechain bool

	mu   sync.Mutex
	last string
	now  func() time.Time
	err  error
}

// NewWriter returns a Writer for a fresh or resumed transcript file. agentID == ""
// writes the main session file; a non-empty agentID writes a subagent sidechain.
// If only a compressed transcript exists on disk, it is atomically decompressed
// before subsequent appends.
func (s *Store) NewWriter(sessionID, agentID string) *Writer {
	w := &Writer{store: s, sessionID: sessionID, agentID: agentID, now: time.Now}
	if agentID == "" {
		w.path = s.MainPath(sessionID)
	} else {
		w.path = s.AgentPath(sessionID, agentID)
		w.isSidechain = true
	}
	if err := s.preparePathForAppend(w.path); err != nil {
		w.err = err
		s.recordErr(w.path, err)
	}
	return w
}

// ResumeWriter returns a Writer that continues an existing main-session file,
// chaining new records after lastUUID.
func (s *Store) ResumeWriter(sessionID, lastUUID string) *Writer {
	w := s.NewWriter(sessionID, "")
	w.last = lastUUID
	return w
}

// Err returns the first append error encountered, if any.
func (w *Writer) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func (w *Writer) write(r Record) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r.SessionID = w.sessionID
	r.AgentID = w.agentID
	r.IsSidechain = w.isSidechain
	r.UUID = newID()
	r.ParentUUID = w.last
	r.Timestamp = w.now().UTC().Format(time.RFC3339Nano)
	if err := w.store.Append(w.path, r); err != nil {
		if w.err == nil {
			w.err = err
		}
		return
	}
	w.last = r.UUID
}

// RecordMessage persists a conversation message. usage is attributed to this
// turn (zero for non-assistant messages).
func (w *Writer) RecordMessage(m llm.Message, usage llm.Usage) {
	rec := Record{Type: "message", Message: &m}
	if usage != (llm.Usage{}) {
		u := usage
		rec.Usage = &u
	}
	w.write(rec)
}

// Flush waits for queued records written through this Writer to be flushed.
func (w *Writer) Flush() error {
	if w == nil || w.store == nil {
		return nil
	}
	err := w.store.flushPath(w.path)
	if err != nil {
		w.mu.Lock()
		if w.err == nil {
			w.err = err
		}
		w.mu.Unlock()
	}
	return err
}

// RecordBoundary persists a compaction boundary for observability.
func (w *Writer) RecordBoundary(meta llm.BoundaryMeta) {
	m := meta
	w.write(Record{Type: "boundary", Boundary: &m})
	_ = w.Flush()
}

// newID returns a random 128-bit hex identifier.
func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand should never fail; fall back to a time-based id to stay unique-ish.
		return hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(b[:])
}

// NewSessionID returns a fresh session identifier.
func NewSessionID() string { return newID() }

// NewAgentID returns a fresh subagent identifier.
func NewAgentID() string { return newID() }
