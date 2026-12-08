package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/sync/singleflight"
)

const (
	mcpToolsCacheTTL        = 5 * time.Minute
	defaultMCPIdleTTL       = 10 * time.Minute
	mcpReapMaxInterval      = 2 * time.Minute
	defaultMCPCallTimeout   = 120 * time.Second
	mcpCircuitOpenThreshold = 2
	mcpCircuitBaseBackoff   = 15 * time.Second
	mcpCircuitMaxBackoff    = 5 * time.Minute
	mcpLatencyWindowSize    = 64
	defaultMaxTaskBrowsers  = 4
)

type mcpPoolKey struct {
	serverID int64
	scope    string
}

func maxTaskBrowsers() int {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_MAX_TASK_BROWSERS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return defaultMaxTaskBrowsers
}

func parseTaskScopeID(scope string) int64 {
	if idStr, ok := strings.CutPrefix(scope, "task:"); ok {
		if id, err := strconv.ParseInt(idStr, 10, 64); err == nil && id > 0 {
			return id
		}
	}
	return 0
}

type mcpServerRuntime struct {
	State               string     `json:"state"`
	CircuitState        string     `json:"circuit_state"`
	RetryAfterMS        int64      `json:"retry_after_ms"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	InFlight            int64      `json:"in_flight"`
	TotalCalls          int64      `json:"total_calls"`
	ErrorCount          int64      `json:"error_count"`
	TimeoutCount        int64      `json:"timeout_count"`
	Reconnects          int64      `json:"reconnects"`
	P50MS               int64      `json:"p50_ms"`
	P95MS               int64      `json:"p95_ms"`
	LastLatencyMS       int64      `json:"last_latency_ms"`
	LastError           string     `json:"last_error,omitempty"`
	LastErrorAt         *time.Time `json:"last_error_at,omitempty"`
	Protocol            string     `json:"protocol,omitempty"`
	Instructions        string     `json:"instructions,omitempty"`
}
type mcpServerStats struct {
	consecutiveFailures, latIdx, latCount            int
	openUntil                                        time.Time
	totalCalls, errorCount, timeoutCount, reconnects int64
	lastLatencyMS                                    int64
	lastError, protocol, instructions                string
	lastErrorAt                                      *time.Time
	latencies                                        [mcpLatencyWindowSize]int64
}

func (st *mcpServerStats) addLatency(ms int64) {
	ms = max(ms, 0)
	st.lastLatencyMS, st.latencies[st.latIdx] = ms, ms
	st.latIdx = (st.latIdx + 1) % mcpLatencyWindowSize
	st.latCount = min(st.latCount+1, mcpLatencyWindowSize)
}
func (st *mcpServerStats) percentiles() (int64, int64) {
	if st.latCount == 0 {
		return 0, 0
	}
	vals := append(make([]int64, 0, st.latCount), st.latencies[:st.latCount]...)
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	return vals[(len(vals)-1)*50/100], vals[(len(vals)-1)*95/100]
}

type MCPTestResult struct {
	OK           bool              `json:"ok"`
	LatencyMS    int64             `json:"latency_ms"`
	Protocol     string            `json:"protocol,omitempty"`
	Instructions string            `json:"instructions,omitempty"`
	ToolCount    int               `json:"tool_count"`
	Tools        []db.MCPTool      `json:"tools,omitempty"`
	Error        string            `json:"error,omitempty"`
	Runtime      *mcpServerRuntime `json:"runtime,omitempty"`
}
type MCPCallResult struct {
	Output     string `json:"output"`
	IsError    bool   `json:"is_error"`
	DurationMS int64  `json:"duration_ms"`
}
type pooledMCPEntry struct {
	id, lastUsed, inFlight              int64
	scope                               string
	fingerprint, instructions, protocol string
	client                              mcpClient
	tools                               []actool.CoreTool
	toolsAt                             time.Time
	mu                                  sync.Mutex
	closed, closeOnDrain                bool
	closeOnce                           sync.Once
}

func (e *pooledMCPEntry) touch() { e.setLastUsedForTest(time.Now().UnixNano()) }
func (e *pooledMCPEntry) setLastUsedForTest(ts int64) {
	if e != nil {
		e.mu.Lock()
		e.lastUsed = ts
		e.mu.Unlock()
	}
}
func (e *pooledMCPEntry) isClosed() bool {
	if e == nil {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closed
}
func (e *pooledMCPEntry) markClosed() {
	if e != nil {
		e.mu.Lock()
		e.closed = true
		e.mu.Unlock()
	}
}
func (e *pooledMCPEntry) isFresh(fp string) bool {
	return e != nil && !e.isClosed() && e.fingerprint == fp && time.Since(e.toolsAt) < mcpToolsCacheTTL
}
func (e *pooledMCPEntry) beginCall() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return false
	}
	e.inFlight++
	e.lastUsed = time.Now().UnixNano()
	return true
}
func (e *pooledMCPEntry) endCall() { e.endCallTouch(true) }
func (e *pooledMCPEntry) endCallTouch(updateLastUsed bool) {
	if e == nil {
		return
	}
	shouldClose := false
	e.mu.Lock()
	e.inFlight = max(e.inFlight-1, 0)
	if updateLastUsed && !e.closed {
		e.lastUsed = time.Now().UnixNano()
	}
	if e.closeOnDrain && e.inFlight == 0 {
		e.closeOnDrain, shouldClose = false, true
	}
	e.mu.Unlock()
	if shouldClose {
		go func() { _ = e.closeClient() }()
	}
}
func (e *pooledMCPEntry) retire() {
	if e == nil {
		return
	}
	alive := e.clientAlive()
	e.mu.Lock()
	e.closed = true
	closeNow := e.inFlight == 0 || !alive
	e.closeOnDrain = !closeNow
	e.mu.Unlock()
	if closeNow {
		go func() { _ = e.closeClient() }()
	}
}
func (e *pooledMCPEntry) inFlightCount() int64 {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.inFlight
}
func (e *pooledMCPEntry) clientAlive() bool {
	if e == nil {
		return false
	}
	ac, ok := e.client.(interface{ Alive() bool })
	return !ok || ac.Alive()
}
func (e *pooledMCPEntry) tryEvict(cond func() bool) bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.inFlight > 0 || (cond != nil && !cond()) {
		return false
	}
	e.closed = true
	return true
}
func (e *pooledMCPEntry) tryEvictDead() bool { return e.tryEvict(nil) }
func (e *pooledMCPEntry) tryEvictIdle(cutoff int64) bool {
	return e.tryEvict(func() bool { return e.lastUsed != 0 && e.lastUsed < cutoff })
}
func (e *pooledMCPEntry) closeClient() error {
	if e == nil {
		return nil
	}
	e.markClosed()
	var err error
	e.closeOnce.Do(func() {
		if e.client != nil {
			err = e.client.Close()
		}
	})
	return err
}

func mcpIdleTTL() time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_MCP_IDLE_TTL_MIN"))); err == nil {
		return time.Duration(max(n, 0)) * time.Minute
	}
	return defaultMCPIdleTTL
}

type mcpPool struct {
	ctx                  context.Context
	mu                   sync.Mutex
	entries              map[int64]*pooledMCPEntry
	scopedEntries        map[mcpPoolKey]*pooledMCPEntry
	gen                  map[mcpPoolKey]uint64
	syncedToolSig        map[int64]string
	stats                map[int64]*mcpServerStats
	circuitBaseBackoff   time.Duration
	closed               bool
	sf                   singleflight.Group
	connectFn            func(context.Context, *db.MCPServer, ExecPrivilege) (mcpClient, error)
	lookupFn             func(id int64) (*db.MCPServer, bool)
	browserConfigFn      func(base *db.MCPServer, taskID int64) *db.MCPServer
	onToolsSynced        func(serverID int64, tools []db.MCPTool)
	onInstructionsSynced func(serverID int64, instructions string)
}

func newMCPPool(ctx context.Context) *mcpPool {
	if ctx == nil {
		ctx = context.Background()
	}
	p := &mcpPool{
		ctx: ctx, entries: map[int64]*pooledMCPEntry{}, scopedEntries: map[mcpPoolKey]*pooledMCPEntry{},
		gen: map[mcpPoolKey]uint64{}, syncedToolSig: map[int64]string{}, stats: map[int64]*mcpServerStats{},
		circuitBaseBackoff: mcpCircuitBaseBackoff, connectFn: connectMCP,
	}
	if ttl := mcpIdleTTL(); ttl > 0 {
		go p.reapLoop(min(ttl, mcpReapMaxInterval), ttl)
	}
	return p
}

func (p *mcpPool) entryLocked(k mcpPoolKey) *pooledMCPEntry {
	if k.scope == "" {
		return p.entries[k.serverID]
	}
	return p.scopedEntries[k]
}

func (p *mcpPool) setEntryLocked(k mcpPoolKey, ent *pooledMCPEntry) {
	if k.scope == "" {
		if p.entries == nil {
			p.entries = map[int64]*pooledMCPEntry{}
		}
		p.entries[k.serverID] = ent
		return
	}
	if p.scopedEntries == nil {
		p.scopedEntries = map[mcpPoolKey]*pooledMCPEntry{}
	}
	p.scopedEntries[k] = ent
}

func (p *mcpPool) deleteEntryLocked(k mcpPoolKey) {
	if k.scope == "" {
		delete(p.entries, k.serverID)
		return
	}
	delete(p.scopedEntries, k)
}
func (p *mcpPool) statsLocked(id int64) *mcpServerStats {
	if p.stats == nil {
		p.stats = map[int64]*mcpServerStats{}
	}
	if st := p.stats[id]; st != nil {
		return st
	}
	st := &mcpServerStats{}
	p.stats[id] = st
	return st
}
func (p *mcpPool) circuitBackoff(failures int) time.Duration {
	base := p.circuitBaseBackoff
	if base <= 0 {
		base = mcpCircuitBaseBackoff
	}
	return min(base<<min(max(failures-mcpCircuitOpenThreshold, 0), 6), mcpCircuitMaxBackoff)
}
func (p *mcpPool) tripCircuitLocked(st *mcpServerStats, now time.Time) {
	if st.consecutiveFailures++; st.consecutiveFailures >= mcpCircuitOpenThreshold {
		st.openUntil = now.Add(p.circuitBackoff(st.consecutiveFailures))
	}
}
func (p *mcpPool) checkCircuitLocked(id int64, name string) error {
	st := p.stats[id]
	if st == nil || st.consecutiveFailures < mcpCircuitOpenThreshold {
		return nil
	}
	if rem := time.Until(st.openUntil); rem > 0 {
		secs, reason := max(int(rem.Seconds()), 1), st.lastError
		if len(reason) > 120 {
			reason = reason[:120] + "..."
		}
		if reason != "" {
			return fmt.Errorf("mcp server %q circuit open (retry in %ds): %s", name, secs, reason)
		}
		return fmt.Errorf("mcp server %q circuit open (retry in %ds)", name, secs)
	}
	return nil
}
func (p *mcpPool) recordConnectSuccess(id int64, protocol, instructions string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	st := p.statsLocked(id)
	st.consecutiveFailures, st.openUntil = 0, time.Time{}
	if protocol != "" {
		st.protocol = protocol
	}
	if instructions != "" {
		st.instructions = instructions
	}
	p.mu.Unlock()
}
func (p *mcpPool) recordConnectFailure(id int64, err error) {
	if p == nil || err == nil {
		return
	}
	now := time.Now()
	p.mu.Lock()
	st := p.statsLocked(id)
	st.lastError, st.lastErrorAt = err.Error(), &now
	p.tripCircuitLocked(st, now)
	p.mu.Unlock()
}
func (p *mcpPool) recordCallOutcome(id int64, latencyMS int64, isErr, isTimeout, isTransport, reconnected bool, errMsg string) {
	if p == nil {
		return
	}
	now := time.Now()
	p.mu.Lock()
	st := p.statsLocked(id)
	st.totalCalls++
	st.addLatency(latencyMS)
	if reconnected {
		st.reconnects++
	}
	if isTimeout {
		st.timeoutCount++
	}
	if isErr {
		st.errorCount++
		if errMsg != "" {
			st.lastError, st.lastErrorAt = errMsg, &now
		}
		if isTransport {
			p.tripCircuitLocked(st, now)
		}
	} else {
		st.consecutiveFailures, st.openUntil = 0, time.Time{}
	}
	p.mu.Unlock()
}
func (p *mcpPool) ResetCircuit(id int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if st := p.stats[id]; st != nil {
		st.consecutiveFailures, st.openUntil, st.lastError, st.lastErrorAt = 0, time.Time{}, "", nil
	}
	p.mu.Unlock()
}

func (p *mcpPool) RuntimeSnapshot(id int64) *mcpServerRuntime {
	snap := &mcpServerRuntime{State: "idle", CircuitState: "closed"}
	if p == nil {
		return snap
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if ent := p.entries[id]; ent != nil && !ent.isClosed() && ent.clientAlive() {
		snap.State, snap.InFlight, snap.Protocol, snap.Instructions = "connected", ent.inFlightCount(), ent.protocol, ent.instructions
	}
	for k, ent := range p.scopedEntries {
		if k.serverID == id && ent != nil && !ent.isClosed() && ent.clientAlive() {
			snap.State = "connected"
			snap.InFlight += ent.inFlightCount()
			if snap.Protocol == "" {
				snap.Protocol = ent.protocol
			}
			if snap.Instructions == "" {
				snap.Instructions = ent.instructions
			}
		}
	}
	if st := p.stats[id]; st != nil {
		snap.ConsecutiveFailures, snap.TotalCalls, snap.ErrorCount = st.consecutiveFailures, st.totalCalls, st.errorCount
		snap.TimeoutCount, snap.Reconnects, snap.LastLatencyMS, snap.LastError = st.timeoutCount, st.reconnects, st.lastLatencyMS, st.lastError
		snap.P50MS, snap.P95MS = st.percentiles()
		if st.lastErrorAt != nil {
			t := *st.lastErrorAt
			snap.LastErrorAt = &t
		}
		if snap.Protocol == "" {
			snap.Protocol = st.protocol
		}
		if snap.Instructions == "" {
			snap.Instructions = st.instructions
		}
		if st.consecutiveFailures >= mcpCircuitOpenThreshold {
			if rem := time.Until(st.openUntil); rem > 0 {
				snap.CircuitState, snap.RetryAfterMS, snap.State = "open", rem.Milliseconds(), "circuit_open"
			} else {
				snap.CircuitState = "half_open"
				if snap.State != "connected" {
					snap.State = "half_open"
				}
			}
		} else if snap.State != "connected" && st.consecutiveFailures > 0 {
			snap.State = "error"
		}
	}
	return snap
}

func (p *mcpPool) reapLoop(interval, ttl time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			p.reapIdle(ttl)
		}
	}
}
func (p *mcpPool) reapIdle(ttl time.Duration) {
	cutoff := time.Now().Add(-ttl).UnixNano()
	var stale []*pooledMCPEntry
	p.mu.Lock()
	for id, ent := range p.entries {
		if ent == nil {
			delete(p.entries, id)
		} else if ent.tryEvictIdle(cutoff) || (!ent.clientAlive() && ent.tryEvictDead()) {
			stale = append(stale, ent)
			delete(p.entries, id)
		}
	}
	for k, ent := range p.scopedEntries {
		if ent == nil {
			delete(p.scopedEntries, k)
		} else if ent.tryEvictIdle(cutoff) || (!ent.clientAlive() && ent.tryEvictDead()) {
			stale = append(stale, ent)
			delete(p.scopedEntries, k)
		}
	}
	p.mu.Unlock()
	for _, ent := range stale {
		_ = ent.closeClient()
	}
}

func cloneMCPServer(m *db.MCPServer) *db.MCPServer {
	if m == nil {
		return nil
	}
	cp := *m
	if len(m.Args) > 0 {
		cp.Args = append(json.RawMessage(nil), m.Args...)
	}
	if len(m.Env) > 0 {
		cp.Env = append(json.RawMessage(nil), m.Env...)
	}
	return &cp
}
func mcpFingerprint(m *db.MCPServer, priv ExecPrivilege) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s|%s|%v|%d|%v|%d|%d",
		m.ID, m.Name, m.Transport, m.Command, m.Args, m.URL, m.Env, m.Insecure, m.TimeoutSeconds,
		priv.Enabled, priv.UID, priv.GID)
	return hex.EncodeToString(h.Sum(nil))
}
func (p *mcpPool) checkGenLocked(k mcpPoolKey, startGen uint64) error {
	if p.closed {
		return fmt.Errorf("mcp pool closed")
	}
	if p.gen[k] != startGen {
		return fmt.Errorf("mcp server invalidated during connect")
	}
	return nil
}
func (p *mcpPool) evictDeadLocked(k mcpPoolKey) (*pooledMCPEntry, *pooledMCPEntry) {
	if ent := p.entryLocked(k); ent != nil && !ent.isClosed() && !ent.clientAlive() {
		ent.markClosed()
		p.deleteEntryLocked(k)
		return nil, ent
	}
	return p.entryLocked(k), nil
}

func (p *mcpPool) evictTaskBrowserLRULocked(keep mcpPoolKey) []*pooledMCPEntry {
	limit := maxTaskBrowsers()
	type scopedItem struct {
		key      mcpPoolKey
		ent      *pooledMCPEntry
		lastUsed int64
		inFlight int64
	}
	var active []scopedItem
	for k, ent := range p.scopedEntries {
		if strings.HasPrefix(k.scope, "task:") && ent != nil && !ent.isClosed() {
			ent.mu.Lock()
			lu, inf := ent.lastUsed, ent.inFlight
			ent.mu.Unlock()
			active = append(active, scopedItem{key: k, ent: ent, lastUsed: lu, inFlight: inf})
		}
	}
	if len(active) <= limit {
		return nil
	}
	sort.Slice(active, func(i, j int) bool {
		if (active[i].inFlight == 0) != (active[j].inFlight == 0) {
			return active[i].inFlight == 0
		}
		return active[i].lastUsed < active[j].lastUsed
	})
	var evicted []*pooledMCPEntry
	remaining := len(active)
	for _, it := range active {
		if remaining <= limit {
			break
		}
		if it.key == keep {
			continue
		}
		if p.gen == nil {
			p.gen = map[mcpPoolKey]uint64{}
		}
		p.gen[it.key]++
		delete(p.scopedEntries, it.key)
		evicted = append(evicted, it.ent)
		remaining--
	}
	return evicted
}

func (p *mcpPool) Acquire(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) ([]actool.CoreTool, error) {
	return p.AcquireScoped(ctx, m, priv, "")
}

func (p *mcpPool) AcquireScoped(ctx context.Context, m *db.MCPServer, priv ExecPrivilege, scope string) ([]actool.CoreTool, error) {
	if p == nil {
		cl, err := connectMCP(ctx, m, priv)
		if err != nil {
			return nil, fmt.Errorf("connect: %w", err)
		}
		ts, err := cl.Tools(ctx)
		if err != nil {
			_ = cl.Close()
			return nil, fmt.Errorf("tools/list: %w", err)
		}
		return ts, nil
	}
	srvCopy := cloneMCPServer(m)
	ent, tools, err := p.acquireEntryScoped(ctx, srvCopy, priv, scope)
	if err != nil {
		return nil, err
	}
	return wrapPooledToolsScoped(p, srvCopy, priv, ent, tools, scope), nil
}

func (p *mcpPool) tryReuseOrRefresh(m *db.MCPServer, fp string, key mcpPoolKey, startGen uint64) (*pooledMCPEntry, []actool.CoreTool, error) {
	p.mu.Lock()
	if err := p.checkGenLocked(key, startGen); err != nil {
		p.mu.Unlock()
		return nil, nil, err
	}
	cur, dead := p.evictDeadLocked(key)
	if dead != nil {
		defer func() { go func() { _ = dead.closeClient() }() }()
	}
	if cur == nil || cur.isClosed() || cur.fingerprint != fp {
		p.mu.Unlock()
		return nil, nil, nil
	}
	if time.Since(cur.toolsAt) < mcpToolsCacheTTL {
		cur.touch()
		tools := cur.tools
		p.mu.Unlock()
		return cur, tools, nil
	}
	if !cur.beginCall() {
		err := p.checkGenLocked(key, startGen)
		p.mu.Unlock()
		return nil, nil, err
	}
	p.mu.Unlock()
	tctx, cancel := context.WithTimeout(p.ctx, 30*time.Second)
	ts, terr := cur.client.Tools(tctx)
	cancel()
	if terr != nil {
		cur.endCallTouch(false)
		p.evictIfMatchScoped(key, cur)
		p.mu.Lock()
		err := p.checkGenLocked(key, startGen)
		p.mu.Unlock()
		return nil, nil, err
	}
	p.mu.Lock()
	cur.endCall()
	if !p.closed && p.gen[key] == startGen && p.entryLocked(key) == cur && !cur.isClosed() {
		cur.tools, cur.toolsAt = ts, time.Now()
		p.mu.Unlock()
		p.syncToolsAsync(m, ts)
		return cur, ts, nil
	}
	err := p.checkGenLocked(key, startGen)
	p.mu.Unlock()
	return nil, nil, err
}

func (p *mcpPool) acquireEntry(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (*pooledMCPEntry, []actool.CoreTool, error) {
	return p.acquireEntryScoped(ctx, m, priv, "")
}

func (p *mcpPool) acquireEntryScoped(ctx context.Context, m *db.MCPServer, priv ExecPrivilege, scope string) (*pooledMCPEntry, []actool.CoreTool, error) {
	fp := mcpFingerprint(m, priv)
	key := mcpPoolKey{serverID: m.ID, scope: scope}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, fmt.Errorf("mcp pool closed")
	}
	ent, deadFast := p.evictDeadLocked(key)
	if ent.isFresh(fp) {
		ent.touch()
		tools := ent.tools
		p.mu.Unlock()
		return ent, tools, nil
	}
	if cerr := p.checkCircuitLocked(m.ID, m.Name); cerr != nil {
		p.mu.Unlock()
		return nil, nil, cerr
	}
	startGen := p.gen[key]
	p.mu.Unlock()
	if deadFast != nil {
		go func() { _ = deadFast.closeClient() }()
	}

	type acquiredMCP struct {
		ent   *pooledMCPEntry
		tools []actool.CoreTool
	}
	ch := p.sf.DoChan(fmt.Sprintf("%d:%s:%d:%s", m.ID, scope, startGen, fp), func() (any, error) {
		if ent, ts, err := p.tryReuseOrRefresh(m, fp, key, startGen); err != nil {
			return nil, err
		} else if ent != nil {
			return acquiredMCP{ent: ent, tools: ts}, nil
		}
		dialCtx, cancel := context.WithTimeout(p.ctx, 45*time.Second)
		defer cancel()
		dial := p.connectFn
		if dial == nil {
			dial = connectMCP
		}
		cl, cerr := dial(dialCtx, m, priv)
		if cerr != nil {
			p.recordConnectFailure(m.ID, cerr)
			return nil, fmt.Errorf("connect: %w", cerr)
		}
		ts, terr := cl.Tools(dialCtx)
		if terr != nil {
			_ = cl.Close()
			p.recordConnectFailure(m.ID, terr)
			return nil, fmt.Errorf("tools/list: %w", terr)
		}
		var ins, proto string
		if ip, ok := cl.(interface{ Instructions() string }); ok {
			ins = ip.Instructions()
		}
		if pp, ok := cl.(interface{ ProtocolVersion() string }); ok {
			proto = pp.ProtocolVersion()
		}
		p.recordConnectSuccess(m.ID, proto, ins)
		p.syncToolsAsync(m, ts)
		if ins != "" && p.onInstructionsSynced != nil && m.ID > 0 && ins != m.Instructions {
			go p.onInstructionsSynced(m.ID, ins)
		}
		next := &pooledMCPEntry{
			id: m.ID, scope: scope, fingerprint: fp, client: cl, tools: ts,
			toolsAt: time.Now(), instructions: ins, protocol: proto,
		}
		next.touch()
		p.mu.Lock()
		if err := p.checkGenLocked(key, startGen); err != nil {
			p.mu.Unlock()
			_ = cl.Close()
			return nil, err
		}
		old := p.entryLocked(key)
		p.setEntryLocked(key, next)
		var lruEvicted []*pooledMCPEntry
		if scope != "" && (m.Name == browserMCPName || strings.HasPrefix(scope, "task:")) {
			lruEvicted = p.evictTaskBrowserLRULocked(key)
		}
		p.mu.Unlock()
		if old != nil {
			old.retire()
		}
		for _, ev := range lruEvicted {
			ev.retire()
		}
		return acquiredMCP{ent: next, tools: ts}, nil
	})
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case sfRes := <-ch:
		if sfRes.Err != nil {
			return nil, nil, sfRes.Err
		}
		res := sfRes.Val.(acquiredMCP)
		return res.ent, res.tools, nil
	}
}

func (p *mcpPool) Instructions(id int64) string {
	return p.InstructionsScoped(id, "")
}

func (p *mcpPool) InstructionsScoped(id int64, scope string) string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	ent := p.entryLocked(mcpPoolKey{serverID: id, scope: scope})
	p.mu.Unlock()
	if ent == nil {
		return ""
	}
	return ent.instructions
}
func (p *mcpPool) evictIfMatch(id int64, ent *pooledMCPEntry) {
	p.evictIfMatchScoped(mcpPoolKey{serverID: id}, ent)
}
func (p *mcpPool) evictIfMatchScoped(key mcpPoolKey, ent *pooledMCPEntry) {
	ent.markClosed()
	if p == nil {
		return
	}
	p.mu.Lock()
	cur := p.entryLocked(key)
	if cur != ent {
		p.mu.Unlock()
		return
	}
	p.deleteEntryLocked(key)
	p.mu.Unlock()
	cur.retire()
}
func (p *mcpPool) Invalidate(id int64) {
	if p == nil {
		return
	}
	var toClose []*pooledMCPEntry
	p.mu.Lock()
	if p.gen == nil {
		p.gen = map[mcpPoolKey]uint64{}
	}
	p.gen[mcpPoolKey{serverID: id}]++
	if cur := p.entries[id]; cur != nil {
		toClose = append(toClose, cur)
	}
	delete(p.entries, id)
	for k, cur := range p.scopedEntries {
		if k.serverID == id {
			p.gen[k]++
			if cur != nil {
				toClose = append(toClose, cur)
			}
			delete(p.scopedEntries, k)
		}
	}
	delete(p.syncedToolSig, id)
	p.mu.Unlock()
	for _, cur := range toClose {
		cur.markClosed()
		go func(c *pooledMCPEntry) { _ = c.closeClient() }(cur)
	}
}

func (p *mcpPool) InvalidateScope(scope string) {
	if p == nil || strings.TrimSpace(scope) == "" {
		return
	}
	var toClose []*pooledMCPEntry
	p.mu.Lock()
	if p.gen == nil {
		p.gen = map[mcpPoolKey]uint64{}
	}
	for k, cur := range p.scopedEntries {
		if k.scope == scope {
			p.gen[k]++
			if cur != nil {
				toClose = append(toClose, cur)
			}
			delete(p.scopedEntries, k)
		}
	}
	p.mu.Unlock()
	for _, cur := range toClose {
		cur.markClosed()
		go func(c *pooledMCPEntry) { _ = c.closeClient() }(cur)
	}
}

func mcpToolNamesSig(names []string) string {
	cp := append([]string(nil), names...)
	sort.Strings(cp)
	return strings.Join(cp, "\x00")
}
func extractDBMCPTools(ts []actool.CoreTool) []db.MCPTool {
	dbTools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		var schemaRaw, annRaw json.RawMessage
		if s := t.InputSchema(); len(s) > 0 {
			schemaRaw, _ = json.Marshal(s)
		}
		ann := map[string]bool{}
		if t.IsReadOnly(nil) {
			ann["readOnlyHint"] = true
		}
		if id, ok := t.(interface{ IsIdempotent() bool }); ok && id.IsIdempotent() {
			ann["idempotentHint"] = true
		}
		if ds, ok := t.(interface{ IsDestructive() bool }); ok && ds.IsDestructive() {
			ann["destructiveHint"] = true
		}
		if len(ann) > 0 {
			annRaw, _ = json.Marshal(ann)
		}
		dbTools = append(dbTools, db.MCPTool{Name: t.Name(), Description: t.Description(), InputSchema: schemaRaw, Annotations: annRaw})
	}
	return dbTools
}
func (p *mcpPool) syncToolsAsync(m *db.MCPServer, ts []actool.CoreTool) {
	if p == nil || p.onToolsSynced == nil || m == nil || m.ID <= 0 {
		return
	}
	names := make([]string, len(ts))
	for i, t := range ts {
		names[i] = t.Name()
	}
	dbTools, newSig := extractDBMCPTools(ts), mcpToolNamesSig(names)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	if p.syncedToolSig == nil {
		p.syncedToolSig = map[int64]string{}
	}
	prevSig, seen := p.syncedToolSig[m.ID]
	if !seen {
		prevSig = mcpToolNamesSig(m.Tools)
	}
	p.syncedToolSig[m.ID] = newSig
	cb := p.onToolsSynced
	p.mu.Unlock()
	if prevSig != newSig {
		go cb(m.ID, dbTools)
	}
}
func (p *mcpPool) CloseAll() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	all := make([]*pooledMCPEntry, 0, len(p.entries)+len(p.scopedEntries))
	for id, ent := range p.entries {
		ent.markClosed()
		all = append(all, ent)
		delete(p.entries, id)
	}
	for k, ent := range p.scopedEntries {
		ent.markClosed()
		all = append(all, ent)
		delete(p.scopedEntries, k)
	}
	p.mu.Unlock()
	for _, ent := range all {
		if ent != nil {
			if err := ent.closeClient(); err != nil {
				log.Printf("[mcp-pool] close id=%d: %v", ent.id, err)
			}
		}
	}
}

type pooledMCPTool struct {
	actool.CoreTool
	pool   *mcpPool
	server *db.MCPServer
	priv   ExecPrivilege
	id     int64
	scope  string
	taskID int64
	ent    *pooledMCPEntry
}

var mcpTransportNeedles = []string{
	"mcp: connection closed", "broken pipe", "connection refused", "connection reset",
	"use of closed network connection", "file already closed", "mcp sse stream:",
	"mcp http 404", "mcp http 502", "mcp http 503", "mcp http 504", "mcp sse http 404",
	"context deadline exceeded", "i/o timeout", "server closed", "process already finished", "unexpected eof",
}

func isMCPTransportError(res actool.Result) bool {
	if !res.IsError {
		return false
	}
	for _, b := range res.Content {
		low := strings.ToLower(strings.TrimSpace(b.Text))
		if !strings.HasPrefix(low, "error:") {
			continue
		}
		if strings.HasSuffix(low, ": eof") || strings.HasSuffix(low, " eof") {
			return true
		}
		for _, needle := range mcpTransportNeedles {
			if strings.Contains(low, needle) {
				return true
			}
		}
	}
	return false
}
func isSafePreExecMCPError(res actool.Result) bool {
	if !res.IsError {
		return false
	}
	for _, b := range res.Content {
		low := strings.ToLower(strings.TrimSpace(b.Text))
		if strings.HasPrefix(low, "error:") && (strings.Contains(low, "mcp http 404: session expired") || strings.Contains(low, "mcp sse http 404")) {
			return true
		}
	}
	return false
}
func findToolByName(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, c := range tools {
		if c.Name() == name {
			return c
		}
	}
	return nil
}

func (t pooledMCPTool) activeServerConfig() (*db.MCPServer, error) {
	if t.pool != nil && t.pool.lookupFn != nil {
		if fresh, ok := t.pool.lookupFn(t.id); ok && fresh != nil && fresh.Enabled {
			cloned := cloneMCPServer(fresh)
			taskID := t.taskID
			if taskID <= 0 {
				taskID = parseTaskScopeID(t.scope)
			}
			if taskID > 0 && t.pool.browserConfigFn != nil && cloned.Name == browserMCPName {
				cloned = t.pool.browserConfigFn(cloned, taskID)
			}
			return cloned, nil
		}
		name := ""
		if t.server != nil {
			name = t.server.Name
		}
		return nil, fmt.Errorf("mcp server %q is disabled or removed", name)
	}
	return t.server, nil
}
func (t pooledMCPTool) resolveAndBegin(ctx context.Context, forceReacquire bool) (*pooledMCPEntry, actool.CoreTool, *db.MCPServer, error) {
	key := mcpPoolKey{serverID: t.id, scope: t.scope}
	if !forceReacquire && t.ent != nil {
		if !t.ent.clientAlive() {
			t.pool.evictIfMatchScoped(key, t.ent)
		} else if t.ent.beginCall() {
			return t.ent, t.CoreTool, t.server, nil
		}
	}
	if t.pool == nil || t.server == nil {
		t.ent.beginCall()
		return t.ent, t.CoreTool, t.server, nil
	}
	srv, err := t.activeServerConfig()
	if err != nil {
		return nil, nil, nil, err
	}
	for range 2 {
		ent, tools, aerr := t.pool.acquireEntryScoped(ctx, srv, t.priv, t.scope)
		if aerr != nil {
			return nil, nil, nil, aerr
		}
		live := findToolByName(tools, t.Name())
		if live == nil {
			return nil, nil, nil, fmt.Errorf("mcp tool %s not advertised after reconnect", t.Name())
		}
		if !ent.clientAlive() {
			t.pool.evictIfMatchScoped(key, ent)
			continue
		}
		if ent.beginCall() {
			return ent, live, srv, nil
		}
	}
	return nil, nil, nil, fmt.Errorf("mcp entry closed during reconnect")
}
func (t pooledMCPTool) IsIdempotent() bool {
	id, ok := t.CoreTool.(interface{ IsIdempotent() bool })
	return ok && id.IsIdempotent()
}
func (t pooledMCPTool) IsDestructive() bool {
	ds, ok := t.CoreTool.(interface{ IsDestructive() bool })
	return ok && ds.IsDestructive()
}
func mcpResultText(res actool.Result) string {
	var parts []string
	for _, b := range res.Content {
		if txt := strings.TrimSpace(b.Text); txt != "" {
			parts = append(parts, txt)
		}
	}
	return strings.Join(parts, "\n")
}
func isMCPTimeoutResult(callErr error, callCtx context.Context, res actool.Result) bool {
	if errors.Is(callErr, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) {
		return true
	}
	if !res.IsError {
		return false
	}
	low := strings.ToLower(mcpResultText(res))
	return strings.Contains(low, "context deadline exceeded") || strings.Contains(low, "i/o timeout")
}

func (t pooledMCPTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	readOnly, idempotent, start, reconnected := t.IsReadOnly(input), t.IsIdempotent(), time.Now(), false
	record := func(isErr, isTimeout, isTransport bool, msg string) {
		t.pool.recordCallOutcome(t.id, time.Since(start).Milliseconds(), isErr, isTimeout, isTransport, reconnected, msg)
	}
	for attempt := 0; attempt < 2; attempt++ {
		reconnected = attempt > 0
		ent, live, srv, err := t.resolveAndBegin(ctx, reconnected)
		if err != nil {
			record(true, false, false, err.Error())
			return actool.Errorf("Error: mcp reconnect failed: " + err.Error()), nil
		}
		callTimeout := defaultMCPCallTimeout
		if srv != nil && srv.TimeoutSeconds > 0 {
			callTimeout = time.Duration(srv.TimeoutSeconds) * time.Second
		}
		callCtx, cancel := context.WithTimeout(ctx, callTimeout)
		res, callErr := live.Call(callCtx, input, tc)
		isTimeout := isMCPTimeoutResult(callErr, callCtx, res)
		cancel()
		isTransport := callErr != nil || isMCPTransportError(res)
		ent.endCallTouch(!isTransport)
		canRetry := attempt == 0 && ctx.Err() == nil && t.pool != nil && t.server != nil
		if callErr != nil {
			t.pool.evictIfMatchScoped(mcpPoolKey{serverID: t.id, scope: t.scope}, ent)
			if canRetry && (readOnly || idempotent) {
				continue
			}
			record(true, isTimeout, true, callErr.Error())
			return res, callErr
		}
		if isTransport {
			t.pool.evictIfMatchScoped(mcpPoolKey{serverID: t.id, scope: t.scope}, ent)
			if canRetry && (readOnly || idempotent || isSafePreExecMCPError(res)) {
				continue
			}
		}
		errMsg := ""
		if res.IsError {
			errMsg = mcpResultText(res)
		}
		record(res.IsError, isTimeout, isTransport, errMsg)
		return res, nil
	}
	record(true, false, true, "mcp call failed after reconnect")
	return actool.Errorf("Error: mcp call failed after reconnect"), nil
}

func (p *mcpPool) TestServer(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) MCPTestResult {
	start := time.Now()
	if p == nil || m == nil {
		return MCPTestResult{OK: false, Error: "mcp server not configured"}
	}
	srvCopy := cloneMCPServer(m)
	p.ResetCircuit(srvCopy.ID)
	fail := func(msg string) MCPTestResult {
		return MCPTestResult{OK: false, LatencyMS: time.Since(start).Milliseconds(), Error: msg, Runtime: p.RuntimeSnapshot(srvCopy.ID)}
	}
	ent, tools, err := p.acquireEntry(ctx, srvCopy, priv)
	if err != nil {
		return fail(err.Error())
	}
	if ent != nil && ent.client != nil {
		if pinger, ok := ent.client.(interface{ Ping(context.Context) error }); ok && ent.beginCall() {
			pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			perr := pinger.Ping(pingCtx)
			cancel()
			ent.endCallTouch(perr == nil)
			if perr != nil {
				if low := strings.ToLower(perr.Error()); !strings.Contains(low, "method not found") && !strings.Contains(low, "-32601") {
					p.evictIfMatch(srvCopy.ID, ent)
					p.recordConnectFailure(srvCopy.ID, perr)
					return fail("ping: " + perr.Error())
				}
			}
		}
	}
	dbTools := extractDBMCPTools(tools)
	var proto, ins string
	if ent != nil {
		proto, ins = ent.protocol, ent.instructions
	}
	return MCPTestResult{
		OK: true, LatencyMS: time.Since(start).Milliseconds(), Protocol: proto, Instructions: ins,
		ToolCount: len(dbTools), Tools: dbTools, Runtime: p.RuntimeSnapshot(srvCopy.ID),
	}
}

func (p *mcpPool) CallTool(ctx context.Context, m *db.MCPServer, priv ExecPrivilege, toolName string, rawArgs json.RawMessage) (MCPCallResult, error) {
	if p == nil || m == nil {
		return MCPCallResult{}, fmt.Errorf("mcp server not configured")
	}
	srvCopy := cloneMCPServer(m)
	p.ResetCircuit(srvCopy.ID)
	tools, err := p.Acquire(ctx, srvCopy, priv)
	if err != nil {
		return MCPCallResult{}, err
	}
	want := strings.TrimSpace(toolName)
	var target actool.CoreTool
	for _, c := range tools {
		if c.Name() == want || strings.HasSuffix(c.Name(), "__"+want) {
			target = c
			break
		}
	}
	if target == nil {
		return MCPCallResult{}, fmt.Errorf("tool %q not found on server %q", want, srvCopy.Name)
	}
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	if !json.Valid(rawArgs) {
		return MCPCallResult{}, fmt.Errorf("arguments must be valid JSON")
	}
	if verr := actool.ValidateInput(target.InputSchema(), rawArgs); verr != nil {
		return MCPCallResult{Output: verr.Error(), IsError: true}, nil
	}
	start := time.Now()
	res, cerr := target.Call(ctx, rawArgs, &actool.ToolContext{})
	dur := time.Since(start).Milliseconds()
	if cerr != nil {
		return MCPCallResult{Output: cerr.Error(), IsError: true, DurationMS: dur}, nil
	}
	return MCPCallResult{Output: mcpResultText(res), IsError: res.IsError, DurationMS: dur}, nil
}

func (p *mcpPool) PrewarmEnabled(ctx context.Context, servers []*db.MCPServer, priv ExecPrivilege) {
	if p == nil || len(servers) == 0 {
		return
	}
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for _, srv := range servers {
		if srv == nil || !srv.Enabled || srv.Name == browserMCPName {
			continue
		}
		if ctx != nil && ctx.Err() != nil {
			break
		}
		s := cloneMCPServer(srv)
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			if _, err := p.Acquire(wctx, s, priv); err != nil {
				log.Printf("[mcp] prewarm %s skipped: %v", s.Name, err)
			} else {
				log.Printf("[mcp] prewarmed %s", s.Name)
			}
		}()
	}
	wg.Wait()
}
func wrapPooledTools(p *mcpPool, server *db.MCPServer, priv ExecPrivilege, ent *pooledMCPEntry, tools []actool.CoreTool) []actool.CoreTool {
	return wrapPooledToolsScoped(p, server, priv, ent, tools, "")
}

func wrapPooledToolsScoped(p *mcpPool, server *db.MCPServer, priv ExecPrivilege, ent *pooledMCPEntry, tools []actool.CoreTool, scope string) []actool.CoreTool {
	taskID := parseTaskScopeID(scope)
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		out[i] = pooledMCPTool{CoreTool: t, pool: p, server: server, priv: priv, id: server.ID, scope: scope, taskID: taskID, ent: ent}
	}
	return out
}

type cachedSkillsEntry struct {
	reg       *skill.Registry
	dirMtime  int64
	fetchedAt time.Time
}

var skillsCache struct {
	mu sync.Mutex
	m  map[string]cachedSkillsEntry
}

func invalidateSkillsCache() {
	skillsCache.mu.Lock()
	clear(skillsCache.m)
	skillsCache.mu.Unlock()
}

func loadSkillsCached(dir string) (*skill.Registry, error) {
	if dir == "" {
		return nil, nil
	}
	var mtime int64
	if st, err := os.Stat(dir); err == nil {
		mtime = st.ModTime().UnixNano()
		if entries, rerr := os.ReadDir(dir); rerr == nil {
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, e := range entries {
				if info, ierr := e.Info(); ierr == nil {
					mtime ^= info.ModTime().UnixNano()
				} else if sst, serr := os.Stat(filepath.Join(dir, e.Name())); serr == nil {
					mtime ^= sst.ModTime().UnixNano()
				}
			}
		}
	}
	skillsCache.mu.Lock()
	if ent, ok := skillsCache.m[dir]; ok && ent.dirMtime == mtime && time.Since(ent.fetchedAt) < 5*time.Second {
		skillsCache.mu.Unlock()
		return ent.reg, nil
	}
	skillsCache.mu.Unlock()
	reg, err := loadSkillsConfined(dir)
	if err != nil {
		return nil, err
	}
	skillsCache.mu.Lock()
	if skillsCache.m == nil {
		skillsCache.m = map[string]cachedSkillsEntry{}
	}
	skillsCache.m[dir] = cachedSkillsEntry{reg: reg, dirMtime: mtime, fetchedAt: time.Now()}
	skillsCache.mu.Unlock()
	return reg, nil
}
