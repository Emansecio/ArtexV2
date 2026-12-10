package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	oobEnvServer = "ARTEX_OOB_SERVER"
	oobEnvToken  = "ARTEX_OOB_TOKEN"

	oobMaxPollHits        = 50
	trafficOOBDescription = "Out-of-band (OAST/Interactsh DNS/HTTP/SMTP) callback manager with automatic local HTTP fallback. Use action='mint' to generate a correlated FQDN/URL before injecting blind SSRF/XXE/XSS/RCE payloads, action='poll' to retrieve and consume captured callbacks (late callbacks also surface in graph_overview), and action='status' to inspect backend/poller health. Planner may only call 'poll' or 'status'."
)

var oobBackoffSchedule = []time.Duration{
	2 * time.Second,
	5 * time.Second,
	15 * time.Second,
	30 * time.Second,
}

// OOBTaskStatus summarizes a task's active OOB backend and correlation state.
type OOBTaskStatus struct {
	TaskID          string `json:"task_id"`
	Active          bool   `json:"active"`
	Backend         string `json:"backend"` // interactsh | local_http | inactive
	Correlations    int    `json:"correlations"`
	UnconsumedCount int    `json:"unconsumed_count"`
}

type taskOOBRunner struct {
	taskID int64
	cancel context.CancelFunc
	done   chan struct{}

	metaMu      sync.RWMutex
	backend     traffic.OOBBackend
	backendName string
	stopped     bool

	pollMu sync.Mutex // serializes background poll with on-demand poll
}

func (r *taskOOBRunner) getBackendName() string {
	r.metaMu.RLock()
	defer r.metaMu.RUnlock()
	return r.backendName
}

func (r *taskOOBRunner) getBackend() (traffic.OOBBackend, string, bool) {
	r.metaMu.RLock()
	defer r.metaMu.RUnlock()
	return r.backend, r.backendName, r.stopped
}

func (r *taskOOBRunner) stopAndTakeBackend() traffic.OOBBackend {
	r.metaMu.Lock()
	r.stopped = true
	b := r.backend
	r.backend = nil
	r.metaMu.Unlock()
	return b
}

// OOBManager coordinates one lazy-started OOB backend + poller goroutine per active task.
// It satisfies traffic.OOBProvider.
type OOBManager struct {
	pg         *db.DB
	newBackend func(ctx context.Context) (traffic.OOBBackend, string, error)
	backoffs   []time.Duration

	closedFlag     atomic.Bool
	mu             sync.Mutex
	runners        map[int64]*taskOOBRunner
	closed         bool
	onHit          func(taskID int64, saved int)
	onInteractions map[string]func(taskID int64, hits []db.OOBInteraction)
}

// RegisterInteractionHook registers a named callback invoked (outside locks)
// whenever the poller persists new OOB interactions for a task. Re-registering
// the same name replaces the previous hook cleanly.
func (m *OOBManager) RegisterInteractionHook(name string, fn func(taskID int64, hits []db.OOBInteraction)) {
	if m == nil || strings.TrimSpace(name) == "" {
		return
	}
	m.mu.Lock()
	if m.onInteractions == nil {
		m.onInteractions = map[string]func(taskID int64, hits []db.OOBInteraction){}
	}
	if fn == nil {
		delete(m.onInteractions, name)
	} else {
		m.onInteractions[name] = fn
	}
	m.mu.Unlock()
}

func (m *OOBManager) snapshotInteractionHooks() []func(taskID int64, hits []db.OOBInteraction) {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	out := make([]func(taskID int64, hits []db.OOBInteraction), 0, len(m.onInteractions))
	for _, fn := range m.onInteractions {
		if fn != nil {
			out = append(out, fn)
		}
	}
	m.mu.Unlock()
	return out
}

// SetOnHit registers an optional callback invoked (outside locks) whenever the
// poller persists one or more new OOB interactions for a task.
func (m *OOBManager) SetOnHit(fn func(taskID int64, saved int)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onHit = fn
	m.mu.Unlock()
}

func (m *OOBManager) getOnHit() func(taskID int64, saved int) {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	fn := m.onHit
	m.mu.Unlock()
	return fn
}

func newOOBManager(pg *db.DB) *OOBManager {
	m := &OOBManager{
		pg:       pg,
		backoffs: oobBackoffSchedule,
		runners:  make(map[int64]*taskOOBRunner),
	}
	m.newBackend = m.defaultBackendFactory
	return m
}

func (m *OOBManager) defaultBackendFactory(ctx context.Context) (traffic.OOBBackend, string, error) {
	serverURL := strings.TrimSpace(os.Getenv(oobEnvServer))
	token := strings.TrimSpace(os.Getenv(oobEnvToken))
	client, err := traffic.NewInteractshClient(serverURL, token)
	if err == nil {
		// Verify registration via a quick Mint probe or let Mint fall back;
		// actually check reachability only on Mint so startup never blocks.
		return client, "interactsh", nil
	}
	log.Printf("[oob] interactsh init failed (%v); falling back to local HTTP listener", err)
	local, lerr := newLocalOOBBackend()
	if lerr != nil {
		return nil, "", lerr
	}
	return local, "local_http", nil
}

func (m *OOBManager) ensureRunner(ctx context.Context, taskID int64) (*taskOOBRunner, error) {
	r, _, err := m.ensureRunnerTracked(ctx, taskID)
	return r, err
}

func (m *OOBManager) ensureRunnerTracked(ctx context.Context, taskID int64) (*taskOOBRunner, bool, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, false, errors.New("oob manager closed")
	}
	if r, ok := m.runners[taskID]; ok {
		m.mu.Unlock()
		return r, false, nil
	}
	m.mu.Unlock()

	backend, name, err := m.newBackend(ctx)
	if err != nil {
		return nil, false, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = backend.Close()
		return nil, false, errors.New("oob manager closed")
	}
	if existing, ok := m.runners[taskID]; ok {
		m.mu.Unlock()
		_ = backend.Close()
		return existing, false, nil
	}
	rCtx, cancel := context.WithCancel(context.Background())
	r := &taskOOBRunner{
		taskID:      taskID,
		backend:     backend,
		backendName: name,
		cancel:      cancel,
		done:        make(chan struct{}),
	}
	m.runners[taskID] = r
	m.mu.Unlock()

	go m.pollLoop(rCtx, r)
	return r, true, nil
}

func (m *OOBManager) isClosed() bool {
	return m.closedFlag.Load()
}

func (m *OOBManager) switchToLocalFallback(r *taskOOBRunner) (traffic.OOBBackend, error) {
	if m.isClosed() {
		return nil, errors.New("oob manager closed")
	}
	b, name, stopped := r.getBackend()
	if stopped {
		return nil, errors.New("oob runner stopped")
	}
	if name == "local_http" && b != nil {
		return b, nil
	}

	local, err := newLocalOOBBackend()
	if err != nil {
		return nil, err
	}
	if m.isClosed() {
		_ = local.Close()
		return nil, errors.New("oob manager closed")
	}
	r.metaMu.Lock()
	if r.stopped || m.isClosed() {
		r.metaMu.Unlock()
		_ = local.Close()
		return nil, errors.New("oob runner stopped")
	}
	if r.backendName == "local_http" && r.backend != nil {
		existing := r.backend
		r.metaMu.Unlock()
		_ = local.Close()
		return existing, nil
	}
	old := r.backend
	r.backend = local
	r.backendName = "local_http"
	r.metaMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return local, nil
}

func (m *OOBManager) pollLoop(ctx context.Context, r *taskOOBRunner) {
	defer close(r.done)
	schedule := m.backoffs
	if len(schedule) == 0 {
		schedule = oobBackoffSchedule
	}
	errStreak := 0
	for {
		delay := schedule[min(errStreak, len(schedule)-1)]
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := m.pollRunnerOnce(pCtx, r)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			errStreak++
		} else {
			errStreak = 0
		}
	}
}

func (m *OOBManager) pollRunnerOnce(ctx context.Context, r *taskOOBRunner) (int, error) {
	saved, savedHits, err := m.pollRunnerOnceLocked(ctx, r)
	if saved > 0 {
		if fn := m.getOnHit(); fn != nil {
			fn(r.taskID, saved)
		}
		if len(savedHits) > 0 {
			for _, hook := range m.snapshotInteractionHooks() {
				hook(r.taskID, savedHits)
			}
		}
	}
	return saved, err
}

func (m *OOBManager) pollRunnerOnceLocked(ctx context.Context, r *taskOOBRunner) (int, []db.OOBInteraction, error) {
	backend, _, stopped := r.getBackend()
	if stopped || backend == nil {
		return 0, nil, nil
	}
	r.pollMu.Lock()
	defer r.pollMu.Unlock()
	backend, _, stopped = r.getBackend()
	if stopped || backend == nil {
		return 0, nil, nil
	}
	hits, err := backend.Poll(ctx)
	if err != nil || len(hits) == 0 {
		return 0, nil, err
	}
	saved := 0
	var savedHits []db.OOBInteraction
	for _, h := range hits {
		if m.pg == nil {
			continue
		}
		rec := db.OOBInteraction{
			TaskID:     r.taskID,
			CorrID:     h.CorrID,
			Protocol:   h.Protocol,
			RemoteAddr: h.RemoteAddr,
			RawRequest: h.RawRequest,
			Summary:    h.Summary,
			ReceivedAt: h.ReceivedAt,
		}
		if savedRec, rerr := m.pg.RecordOOBInteraction(rec); rerr != nil {
			log.Printf("[oob] task %d record interaction %s failed: %v", r.taskID, h.CorrID, rerr)
		} else {
			saved++
			savedHits = append(savedHits, savedRec)
		}
	}
	return saved, savedHits, nil
}

// Mint generates a correlated OOB payload for taskID, falling back to a local
// HTTP listener if Interactsh is unreachable, and persists the correlation in Postgres.
func (m *OOBManager) Mint(ctx context.Context, taskID, intentID int64, tag, originTrafficID, param, vulnClass string) (corrID, fqdn string, err error) {
	corrID, fqdn, _, err = m.MintWithBackend(ctx, taskID, intentID, tag, originTrafficID, param, vulnClass)
	return corrID, fqdn, err
}

// MintWithBackend behaves like Mint and also reports the backend type ("interactsh" or "local_http").
func (m *OOBManager) MintWithBackend(ctx context.Context, taskID, intentID int64, tag, originTrafficID, param, vulnClass string) (corrID, fqdn, backendName string, err error) {
	return m.mintWithOptions(ctx, taskID, intentID, tag, originTrafficID, param, vulnClass, true)
}

// MintInteractshOnly mints an Interactsh callback correlation without falling back to a local HTTP listener.
func (m *OOBManager) MintInteractshOnly(ctx context.Context, taskID, intentID int64, tag, originTrafficID, param, vulnClass string) (corrID, fqdn string, err error) {
	corrID, fqdn, name, err := m.mintWithOptions(ctx, taskID, intentID, tag, originTrafficID, param, vulnClass, false)
	if err != nil {
		return "", "", err
	}
	if name != "interactsh" {
		return "", "", fmt.Errorf("interactsh backend required (got %s)", name)
	}
	return corrID, fqdn, nil
}

func (m *OOBManager) mintWithOptions(ctx context.Context, taskID, intentID int64, tag, originTrafficID, param, vulnClass string, allowFallback bool) (corrID, fqdn, backendName string, err error) {
	if m == nil || m.pg == nil {
		return "", "", "", errors.New("oob manager unavailable")
	}
	if taskID <= 0 {
		return "", "", "", errors.New("task_id must be positive")
	}
	r, created, err := m.ensureRunnerTracked(ctx, taskID)
	if err != nil {
		return "", "", "", err
	}
	cleanupCreated := func() {
		if created {
			m.StopTask(taskID)
		}
	}

	backend, name, stopped := r.getBackend()
	if stopped || backend == nil {
		cleanupCreated()
		return "", "", "", errors.New("oob backend closed")
	}
	if !allowFallback && name != "interactsh" {
		cleanupCreated()
		return "", "", "", fmt.Errorf("interactsh backend unavailable (using %s)", name)
	}

	mintCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	corrID, fqdn, err = backend.Mint(mintCtx, tag)
	cancel()
	if err != nil && name == "interactsh" && allowFallback {
		log.Printf("[oob] task %d interactsh mint failed (%v); switching to local HTTP fallback", taskID, err)
		local, lerr := m.switchToLocalFallback(r)
		if lerr != nil {
			cleanupCreated()
			return "", "", "", fmt.Errorf("interactsh mint failed (%v) and local fallback failed: %w", err, lerr)
		}
		name = "local_http"
		corrID, fqdn, err = local.Mint(ctx, tag)
	}
	if err != nil {
		cleanupCreated()
		return "", "", "", err
	}

	if _, err := m.pg.CreateOOBCorrelation(db.OOBCorrelation{
		TaskID:          taskID,
		IntentID:        intentID,
		CorrID:          corrID,
		FQDN:            fqdn,
		OriginTrafficID: originTrafficID,
		Param:           param,
		VulnClass:       vulnClass,
		Tag:             tag,
	}); err != nil {
		cleanupCreated()
		return "", "", "", err
	}
	return corrID, fqdn, name, nil
}

// Poll implements traffic.OOBProvider. It triggers an immediate best-effort poll on
// the active task backend, fetches matching interactions from Postgres, and marks
// returned interactions consumed when onlyUnconsumed is true.
func (m *OOBManager) Poll(ctx context.Context, taskID int64, corrID string, onlyUnconsumed bool) ([]traffic.OOBInteraction, error) {
	rows, err := m.PollDB(ctx, taskID, corrID, onlyUnconsumed, oobMaxPollHits)
	if err != nil {
		return nil, err
	}
	return oobRowsToTraffic(rows), nil
}

// PollCorrIDs polls interactions belonging only to the given corrIDs and, when
// onlyUnconsumed is true, marks only those matching rows consumed so concurrent
// workers or oracles on the same task never lose their callbacks.
func (m *OOBManager) PollCorrIDs(ctx context.Context, taskID int64, corrIDs []string, onlyUnconsumed bool) ([]traffic.OOBInteraction, error) {
	rows, err := m.PollDBCorrIDs(ctx, taskID, corrIDs, onlyUnconsumed)
	if err != nil {
		return nil, err
	}
	return oobRowsToTraffic(rows), nil
}

func oobRowsToTraffic(rows []db.OOBInteraction) []traffic.OOBInteraction {
	out := make([]traffic.OOBInteraction, 0, len(rows))
	for _, r := range rows {
		out = append(out, traffic.OOBInteraction{
			CorrID:          r.CorrID,
			Protocol:        r.Protocol,
			RemoteAddr:      r.RemoteAddr,
			OriginTrafficID: r.OriginTrafficID,
			Param:           r.Param,
			VulnClass:       r.VulnClass,
			Summary:         r.Summary,
			ReceivedAt:      r.ReceivedAt.UTC().Format(time.RFC3339),
		})
	}
	return out
}

// PollDBCorrIDs triggers an immediate poll on any active runner, returns DB
// interactions matching corrIDs, and marks only those matching rows consumed
// when onlyUnconsumed is true.
func (m *OOBManager) PollDBCorrIDs(ctx context.Context, taskID int64, corrIDs []string, onlyUnconsumed bool) ([]db.OOBInteraction, error) {
	if m == nil || m.pg == nil {
		return nil, errors.New("oob manager unavailable")
	}
	if taskID <= 0 {
		return nil, nil
	}
	corrSet := make(map[string]bool, len(corrIDs))
	clean := make([]string, 0, len(corrIDs))
	for _, cid := range corrIDs {
		cid = strings.TrimSpace(cid)
		if cid != "" && !corrSet[cid] {
			corrSet[cid] = true
			clean = append(clean, cid)
		}
	}
	if len(clean) == 0 {
		return nil, nil
	}
	if len(clean) == 1 {
		return m.PollDB(ctx, taskID, clean[0], onlyUnconsumed, oobMaxPollHits)
	}
	m.mu.Lock()
	r := m.runners[taskID]
	m.mu.Unlock()
	if r != nil {
		pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, _ = m.pollRunnerOnce(pCtx, r)
		cancel()
	}
	rows, err := m.pg.ListOOBInteractions(taskID, "", onlyUnconsumed, 200)
	if err != nil {
		return nil, err
	}
	var matched []db.OOBInteraction
	if len(rows) < 200 {
		for _, row := range rows {
			if corrSet[row.CorrID] {
				matched = append(matched, row)
			}
		}
	} else {
		seenID := make(map[int64]bool)
		for _, cid := range clean {
			cRows, cErr := m.pg.ListOOBInteractions(taskID, cid, onlyUnconsumed, oobMaxPollHits)
			if cErr != nil {
				return nil, cErr
			}
			for _, row := range cRows {
				if !seenID[row.ID] {
					seenID[row.ID] = true
					matched = append(matched, row)
				}
			}
		}
	}
	if onlyUnconsumed && len(matched) > 0 {
		ids := make([]int64, 0, len(matched))
		for _, row := range matched {
			ids = append(ids, row.ID)
		}
		_, _ = m.pg.MarkOOBInteractionsConsumed(taskID, ids)
	}
	return matched, nil
}

// PollDB triggers an immediate poll on any active runner and returns DB interactions.
func (m *OOBManager) PollDB(ctx context.Context, taskID int64, corrID string, onlyUnconsumed bool, limit int) ([]db.OOBInteraction, error) {
	if m == nil || m.pg == nil {
		return nil, errors.New("oob manager unavailable")
	}
	if taskID <= 0 {
		return nil, nil
	}
	m.mu.Lock()
	r := m.runners[taskID]
	m.mu.Unlock()
	if r != nil {
		pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, _ = m.pollRunnerOnce(pCtx, r)
		cancel()
	}
	rows, err := m.pg.ListOOBInteractions(taskID, corrID, onlyUnconsumed, limit)
	if err != nil {
		return nil, err
	}
	if onlyUnconsumed && len(rows) > 0 {
		ids := make([]int64, 0, len(rows))
		for _, row := range rows {
			ids = append(ids, row.ID)
		}
		_, _ = m.pg.MarkOOBInteractionsConsumed(taskID, ids)
	}
	return rows, nil
}

// Status returns runtime and persisted OOB summary for a task.
func (m *OOBManager) Status(taskID int64) OOBTaskStatus {
	st := OOBTaskStatus{
		TaskID:  strconv.FormatInt(taskID, 10),
		Backend: "inactive",
	}
	if m == nil || taskID <= 0 {
		return st
	}
	m.mu.Lock()
	r := m.runners[taskID]
	m.mu.Unlock()
	if r != nil {
		st.Active = true
		st.Backend = r.getBackendName()
	}
	if m.pg != nil {
		if corrs, err := m.pg.ListOOBCorrelations(taskID, 500); err == nil {
			st.Correlations = len(corrs)
		}
		if cnt, err := m.pg.CountUnconsumedOOBInteractions(taskID); err == nil {
			st.UnconsumedCount = cnt
		}
	}
	return st
}

// StopTask stops the task's background OOB poller and closes its backend.
func (m *OOBManager) StopTask(taskID int64) {
	if m == nil || taskID <= 0 {
		return
	}
	m.mu.Lock()
	r := m.runners[taskID]
	delete(m.runners, taskID)
	m.mu.Unlock()
	if r == nil {
		return
	}
	r.cancel()
	<-r.done
	r.pollMu.Lock()
	b := r.stopAndTakeBackend()
	r.pollMu.Unlock()
	if b != nil {
		_ = b.Close()
	}
}

// Close stops all active task OOB pollers.
func (m *OOBManager) Close() {
	if m == nil {
		return
	}
	m.closedFlag.Store(true)
	m.mu.Lock()
	m.closed = true
	runners := make([]*taskOOBRunner, 0, len(m.runners))
	for id, r := range m.runners {
		runners = append(runners, r)
		delete(m.runners, id)
	}
	m.mu.Unlock()
	for _, r := range runners {
		r.cancel()
		<-r.done
		r.pollMu.Lock()
		b := r.stopAndTakeBackend()
		r.pollMu.Unlock()
		if b != nil {
			_ = b.Close()
		}
	}
}

// localOOBBackend is a loopback HTTP fallback OOBBackend used when Interactsh is unreachable.
type localOOBBackend struct {
	ln   net.Listener
	srv  *http.Server
	addr string

	mu    sync.Mutex
	corrs map[string]struct{}
	queue []traffic.RawOOBInteraction
}

func newLocalOOBBackend() (*localOOBBackend, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind local OOB listener: %w", err)
	}
	b := &localOOBBackend{
		ln:    ln,
		addr:  ln.Addr().String(),
		corrs: make(map[string]struct{}),
	}
	b.srv = &http.Server{
		ReadHeaderTimeout: 2 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(io.LimitReader(r.Body, oobCallbackBodyCap))
			b.recordHTTP(r, body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
	}
	go func() { _ = b.srv.Serve(ln) }()
	return b, nil
}

func (b *localOOBBackend) recordHTTP(r *http.Request, body []byte) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	corrID, _, _ := strings.Cut(path, "/")
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.corrs[corrID]; !ok {
		// Also search URI/body for any registered corrID.
		corrID = ""
		uri := r.URL.RequestURI()
		bodyStr := string(body)
		for id := range b.corrs {
			if strings.Contains(uri, id) || strings.Contains(bodyStr, id) {
				corrID = id
				break
			}
		}
	}
	if corrID == "" {
		return
	}
	var raw strings.Builder
	fmt.Fprintf(&raw, "%s %s %s\r\nHost: %s\r\n", r.Method, r.URL.RequestURI(), r.Proto, r.Host)
	for k, vals := range r.Header {
		for _, v := range vals {
			fmt.Fprintf(&raw, "%s: %s\r\n", k, v)
		}
	}
	raw.WriteString("\r\n")
	raw.Write(body)
	b.queue = append(b.queue, traffic.RawOOBInteraction{
		CorrID:     corrID,
		Protocol:   "http",
		RemoteAddr: r.RemoteAddr,
		RawRequest: raw.String(),
		Summary:    fmt.Sprintf("HTTP %s %s from %s", r.Method, r.URL.RequestURI(), r.RemoteAddr),
		ReceivedAt: time.Now().UTC(),
	})
}

func (b *localOOBBackend) Mint(_ context.Context, _ string) (string, string, error) {
	var raw [10]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	corrID := hex.EncodeToString(raw[:])
	b.mu.Lock()
	b.corrs[corrID] = struct{}{}
	b.mu.Unlock()
	return corrID, fmt.Sprintf("%s/%s", b.addr, corrID), nil
}

func (b *localOOBBackend) Poll(_ context.Context) ([]traffic.RawOOBInteraction, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.queue) == 0 {
		return nil, nil
	}
	out := b.queue
	b.queue = nil
	return out, nil
}

func (b *localOOBBackend) Close() error {
	shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = b.srv.Shutdown(shutCtx)
	return b.ln.Close()
}

type toolCallerAgentKeyCtxKey struct{}

func withToolCallerAgentKey(ctx context.Context, agentKey string) context.Context {
	return context.WithValue(ctx, toolCallerAgentKeyCtxKey{}, agentKey)
}

func toolCallerAgentKey(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(toolCallerAgentKeyCtxKey{}).(string)
	return v
}

func (s *Server) toolTrafficOOB() actool.CoreTool {
	return wrTool("traffic_oob", trafficOOBDescription,
		objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []any{"mint", "poll", "status"},
				"description": "OOB operation ('mint' generates a correlated callback FQDN/URL; 'poll' fetches hits; 'status' reports backend state)",
			},
			"tag":               strParam("Short label for minted payload (e.g. 'ssrf-webhook', 'blind-xxe')"),
			"origin_traffic_id": strParam("Exchange ID where payload will be injected"),
			"param":             strParam("Target parameter or header name"),
			"vuln_class":        strParam("Vulnerability class (e.g. 'ssrf', 'xxe', 'blind_xss', 'rce', 'sqli_oob')"),
			"corr_id":           strParam("Optional correlation ID filter on poll"),
			"only_unconsumed":   boolParam("Return only unconsumed interactions on poll and mark them consumed (default true)"),
			"task_id":           strParam("Optional fallback task ID when invoked outside a task worker"),
		}, "action"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if s == nil || s.m == nil || s.m.OOB() == nil {
				return actool.Errorf("OOB manager unavailable"), nil
			}
			var in struct {
				Action          string          `json:"action"`
				Tag             string          `json:"tag"`
				OriginTrafficID string          `json:"origin_traffic_id"`
				Param           string          `json:"param"`
				VulnClass       string          `json:"vuln_class"`
				CorrID          string          `json:"corr_id"`
				OnlyUnconsumed  *bool           `json:"only_unconsumed"`
				TaskID          json.RawMessage `json:"task_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid traffic_oob input: %v", err)), nil
			}
			taskID := resolveToolTaskID(ctx, in.TaskID)
			if taskID <= 0 {
				return actool.Errorf("task_id is required for traffic_oob"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			action := strings.ToLower(strings.TrimSpace(in.Action))
			switch action {
			case "mint":
				caller := toolCallerAgentKey(ctx)
				if caller == "planner" {
					return actool.Errorf("planner may only call traffic_oob with action='poll' or 'status' (mint is reserved for active workers)"), nil
				}
				if caller == "worker" && isPassiveOrNonActiveIntentMode(ri.IntentMode) {
					return actool.Errorf(fmt.Sprintf("traffic_oob action='mint' is disabled in intent mode %q", ri.IntentMode)), nil
				}
				corrID, fqdn, backendName, err := s.m.OOB().MintWithBackend(ctx, taskID, ri.IntentID, in.Tag, in.OriginTrafficID, in.Param, in.VulnClass)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				httpURL := "http://" + fqdn
				dnsHost := fqdn
				if backendName == "local_http" {
					dnsHost = ""
				}
				return jsonResult(map[string]any{
					"corr_id":  corrID,
					"fqdn":     fqdn,
					"http_url": httpURL,
					"dns_host": dnsHost,
					"backend":  backendName,
				})
			case "poll":
				onlyUnconsumed := true
				if in.OnlyUnconsumed != nil {
					onlyUnconsumed = *in.OnlyUnconsumed
				}
				hits, err := s.m.OOB().Poll(ctx, taskID, in.CorrID, onlyUnconsumed)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if hits == nil {
					hits = []traffic.OOBInteraction{}
				}
				return jsonResult(map[string]any{
					"new_hits": hits,
					"count":    len(hits),
				})
			case "status":
				return jsonResult(s.m.OOB().Status(taskID))
			default:
				return actool.Errorf(fmt.Sprintf("unsupported action %q", in.Action)), nil
			}
		})
}
