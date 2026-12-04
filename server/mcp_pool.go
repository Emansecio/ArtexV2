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
)

// mcpServerRuntime is the live runtime telemetry & circuit-breaker snapshot
// returned by GET /api/mcp, POST /api/mcp/{id}/test, and /reset-circuit.
type mcpServerRuntime struct {
	State               string     `json:"state"` // connected | idle | circuit_open | half_open | error
	CircuitState        string     `json:"circuit_state"` // closed | open | half_open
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

// mcpServerStats tracks per-server runtime metrics and circuit breaker state
// under mcpPool.mu.
type mcpServerStats struct {
	consecutiveFailures int
	openUntil           time.Time
	totalCalls          int64
	errorCount          int64
	timeoutCount        int64
	reconnects          int64
	lastLatencyMS       int64
	lastError           string
	lastErrorAt         *time.Time
	protocol            string
	instructions        string
	latencies           [mcpLatencyWindowSize]int64
	latIdx              int
	latCount            int
}

func (st *mcpServerStats) addLatency(ms int64) {
	if ms < 0 {
		ms = 0
	}
	st.lastLatencyMS = ms
	st.latencies[st.latIdx] = ms
	st.latIdx = (st.latIdx + 1) % mcpLatencyWindowSize
	if st.latCount < mcpLatencyWindowSize {
		st.latCount++
	}
}

func (st *mcpServerStats) percentiles() (p50, p95 int64) {
	if st.latCount == 0 {
		return 0, 0
	}
	vals := make([]int64, st.latCount)
	copy(vals, st.latencies[:st.latCount])
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	p50Idx := (len(vals) - 1) * 50 / 100
	p95Idx := (len(vals) - 1) * 95 / 100
	return vals[p50Idx], vals[p95Idx]
}

// MCPTestResult is returned by mcpPool.TestServer for POST /api/mcp/{id}/test.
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

// MCPCallResult is returned by mcpPool.CallTool for POST /api/mcp/{id}/call.
type MCPCallResult struct {
	Output     string `json:"output"`
	IsError    bool   `json:"is_error"`
	DurationMS int64  `json:"duration_ms"`
}

type pooledMCPEntry struct {
	id           int64
	fingerprint  string
	client       mcpClient
	tools        []actool.CoreTool
	toolsAt      time.Time
	instructions string
	protocol     string

	mu           sync.Mutex
	lastUsed     int64
	inFlight     int64
	closed       bool
	closeOnDrain bool

	closeOnce sync.Once
}

func (e *pooledMCPEntry) touch() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.lastUsed = time.Now().UnixNano()
	e.mu.Unlock()
}

func (e *pooledMCPEntry) setLastUsedForTest(ts int64) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.lastUsed = ts
	e.mu.Unlock()
}

func (e *pooledMCPEntry) isClosed() bool {
	if e == nil {
		return true
	}
	e.mu.Lock()
	c := e.closed
	e.mu.Unlock()
	return c
}

func (e *pooledMCPEntry) markClosed() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
}

// beginCall atomically checks that the entry is still open and increments
// inFlight, eliminating any race window with reapIdle.
func (e *pooledMCPEntry) beginCall() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return false
	}
	e.inFlight++
	e.lastUsed = time.Now().UnixNano()
	e.mu.Unlock()
	return true
}

func (e *pooledMCPEntry) endCall() {
	e.endCallTouch(true)
}

func (e *pooledMCPEntry) endCallTouch(updateLastUsed bool) {
	if e == nil {
		return
	}
	shouldClose := false
	e.mu.Lock()
	if e.inFlight > 0 {
		e.inFlight--
	}
	if updateLastUsed && !e.closed {
		e.lastUsed = time.Now().UnixNano()
	}
	if e.closeOnDrain && e.inFlight == 0 {
		e.closeOnDrain = false
		shouldClose = true
	}
	e.mu.Unlock()
	if shouldClose {
		go func(ent *pooledMCPEntry) { _ = ent.closeClient() }(e)
	}
}

// retire marks the entry closed and closes its client once all in-flight calls
// have drained (or immediately if idle or already dead).
func (e *pooledMCPEntry) retire() {
	if e == nil {
		return
	}
	alive := e.clientAlive()
	closeNow := false
	e.mu.Lock()
	e.closed = true
	if e.inFlight == 0 || !alive {
		e.closeOnDrain = false
		closeNow = true
	} else {
		e.closeOnDrain = true
	}
	e.mu.Unlock()
	if closeNow {
		go func(ent *pooledMCPEntry) { _ = ent.closeClient() }(e)
	}
}

func (e *pooledMCPEntry) inFlightCount() int64 {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	n := e.inFlight
	e.mu.Unlock()
	return n
}

func (e *pooledMCPEntry) clientAlive() bool {
	if e == nil {
		return false
	}
	if e.client == nil {
		return true
	}
	if ac, ok := e.client.(interface{ Alive() bool }); ok {
		return ac.Alive()
	}
	return true
}

// tryEvictDead atomically marks a dead entry closed if it has no in-flight calls.
func (e *pooledMCPEntry) tryEvictDead() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	if e.closed || e.inFlight > 0 {
		e.mu.Unlock()
		return false
	}
	e.closed = true
	e.mu.Unlock()
	return true
}

// tryEvictIdle atomically marks the entry closed if it has no in-flight calls
// and has been idle since before cutoff.
func (e *pooledMCPEntry) tryEvictIdle(cutoff int64) bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	if e.closed || e.inFlight > 0 || e.lastUsed == 0 || e.lastUsed >= cutoff {
		e.mu.Unlock()
		return false
	}
	e.closed = true
	e.mu.Unlock()
	return true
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
	raw := strings.TrimSpace(os.Getenv("ARTEX_MCP_IDLE_TTL_MIN"))
	if raw == "" {
		return defaultMCPIdleTTL
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return defaultMCPIdleTTL
	}
	if n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Minute
}

// mcpPool keeps connected MCP clients (stdio subprocesses and HTTP/SSE clients)
// warm across agent runs so planner rounds, workers, and chat turns do not pay
// process-spawn + initialize + tools/list + teardown on every single turn.
type mcpPool struct {
	ctx                  context.Context
	mu                   sync.Mutex
	entries              map[int64]*pooledMCPEntry
	gen                  map[int64]uint64
	syncedToolSig        map[int64]string
	stats                map[int64]*mcpServerStats
	circuitBaseBackoff   time.Duration
	closed               bool
	sf                   singleflight.Group
	connectFn            func(context.Context, *db.MCPServer, ExecPrivilege) (mcpClient, error)
	lookupFn             func(id int64) (*db.MCPServer, bool)
	onToolsSynced        func(serverID int64, tools []db.MCPTool)
	onInstructionsSynced func(serverID int64, instructions string)
}

func newMCPPool(ctx context.Context) *mcpPool {
	if ctx == nil {
		ctx = context.Background()
	}
	p := &mcpPool{
		ctx:                ctx,
		entries:            map[int64]*pooledMCPEntry{},
		gen:                map[int64]uint64{},
		syncedToolSig:      map[int64]string{},
		stats:              map[int64]*mcpServerStats{},
		circuitBaseBackoff: mcpCircuitBaseBackoff,
		connectFn:          connectMCP,
	}
	if ttl := mcpIdleTTL(); ttl > 0 {
		interval := ttl
		if interval > mcpReapMaxInterval {
			interval = mcpReapMaxInterval
		}
		go p.reapLoop(interval, ttl)
	}
	return p
}

func (p *mcpPool) statsLocked(id int64) *mcpServerStats {
	if p.stats == nil {
		p.stats = map[int64]*mcpServerStats{}
	}
	st, ok := p.stats[id]
	if !ok {
		st = &mcpServerStats{}
		p.stats[id] = st
	}
	return st
}

func (p *mcpPool) circuitBackoff(failures int) time.Duration {
	base := p.circuitBaseBackoff
	if base <= 0 {
		base = mcpCircuitBaseBackoff
	}
	shift := failures - mcpCircuitOpenThreshold
	if shift < 0 {
		shift = 0
	}
	if shift > 6 {
		shift = 6
	}
	d := base << shift
	if d > mcpCircuitMaxBackoff {
		d = mcpCircuitMaxBackoff
	}
	return d
}

func (p *mcpPool) checkCircuitLocked(id int64, name string) error {
	st := p.stats[id]
	if st == nil || st.consecutiveFailures < mcpCircuitOpenThreshold {
		return nil
	}
	rem := time.Until(st.openUntil)
	if rem > 0 {
		secs := int(rem.Seconds())
		if secs < 1 {
			secs = 1
		}
		reason := st.lastError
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
	st.consecutiveFailures = 0
	st.openUntil = time.Time{}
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
	st.consecutiveFailures++
	st.lastError = err.Error()
	st.lastErrorAt = &now
	if st.consecutiveFailures >= mcpCircuitOpenThreshold {
		st.openUntil = now.Add(p.circuitBackoff(st.consecutiveFailures))
	}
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
			st.lastError = errMsg
			st.lastErrorAt = &now
		}
		if isTransport {
			st.consecutiveFailures++
			if st.consecutiveFailures >= mcpCircuitOpenThreshold {
				st.openUntil = now.Add(p.circuitBackoff(st.consecutiveFailures))
			}
		}
	} else {
		st.consecutiveFailures = 0
		st.openUntil = time.Time{}
	}
	p.mu.Unlock()
}

// ResetCircuit clears an open circuit breaker for one server so the next
// acquire, test, or agent run connects immediately.
func (p *mcpPool) ResetCircuit(id int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if st := p.stats[id]; st != nil {
		st.consecutiveFailures = 0
		st.openUntil = time.Time{}
		st.lastError = ""
		st.lastErrorAt = nil
	}
	p.mu.Unlock()
}

// RuntimeSnapshot returns the live runtime state, circuit status, and latency
// metrics for one MCP server.
func (p *mcpPool) RuntimeSnapshot(id int64) *mcpServerRuntime {
	snap := &mcpServerRuntime{
		State:        "idle",
		CircuitState: "closed",
	}
	if p == nil {
		return snap
	}
	p.mu.Lock()
	ent := p.entries[id]
	st := p.stats[id]
	if ent != nil && !ent.isClosed() && ent.clientAlive() {
		snap.State = "connected"
		snap.InFlight = ent.inFlightCount()
		snap.Protocol = ent.protocol
		snap.Instructions = ent.instructions
	}
	if st != nil {
		snap.ConsecutiveFailures = st.consecutiveFailures
		snap.TotalCalls = st.totalCalls
		snap.ErrorCount = st.errorCount
		snap.TimeoutCount = st.timeoutCount
		snap.Reconnects = st.reconnects
		snap.LastLatencyMS = st.lastLatencyMS
		snap.P50MS, snap.P95MS = st.percentiles()
		snap.LastError = st.lastError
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
				snap.CircuitState = "open"
				snap.RetryAfterMS = rem.Milliseconds()
				snap.State = "circuit_open"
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
	p.mu.Unlock()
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
			continue
		}
		if ent.tryEvictIdle(cutoff) || (!ent.clientAlive() && ent.tryEvictDead()) {
			stale = append(stale, ent)
			delete(p.entries, id)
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

// Acquire returns wrapped CoreTools for an enabled MCP server, reusing the warm
// client and cached tools/list whenever the server configuration matches.
func (p *mcpPool) Acquire(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) ([]actool.CoreTool, error) {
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
		// Without a pool, close would leak if not managed; caller shouldn't hit nil here.
		return ts, nil
	}
	srvCopy := cloneMCPServer(m)
	ent, tools, err := p.acquireEntry(ctx, srvCopy, priv)
	if err != nil {
		return nil, err
	}
	return wrapPooledTools(p, srvCopy, priv, ent, tools), nil
}

func (p *mcpPool) acquireEntry(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (*pooledMCPEntry, []actool.CoreTool, error) {
	fp := mcpFingerprint(m, priv)

	var deadFast *pooledMCPEntry
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, fmt.Errorf("mcp pool closed")
	}
	ent := p.entries[m.ID]
	if ent != nil && !ent.isClosed() && !ent.clientAlive() {
		ent.markClosed()
		delete(p.entries, m.ID)
		deadFast = ent
		ent = nil
	}
	if ent != nil && !ent.isClosed() && ent.fingerprint == fp && time.Since(ent.toolsAt) < mcpToolsCacheTTL {
		ent.touch()
		tools := ent.tools
		p.mu.Unlock()
		return ent, tools, nil
	}
	if cerr := p.checkCircuitLocked(m.ID, m.Name); cerr != nil {
		p.mu.Unlock()
		return nil, nil, cerr
	}
	startGen := p.gen[m.ID]
	p.mu.Unlock()
	if deadFast != nil {
		go func(e *pooledMCPEntry) { _ = e.closeClient() }(deadFast)
	}

	type acquiredMCP struct {
		ent   *pooledMCPEntry
		tools []actool.CoreTool
	}
	key := fmt.Sprintf("%d:%d:%s", m.ID, startGen, fp)
	ch := p.sf.DoChan(key, func() (any, error) {
		var deadSF *pooledMCPEntry
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, fmt.Errorf("mcp pool closed")
		}
		if p.gen[m.ID] != startGen {
			p.mu.Unlock()
			return nil, fmt.Errorf("mcp server invalidated during connect")
		}
		cur := p.entries[m.ID]
		if cur != nil && !cur.isClosed() && !cur.clientAlive() {
			cur.markClosed()
			delete(p.entries, m.ID)
			deadSF = cur
			cur = nil
		}
		if cur != nil && !cur.isClosed() && cur.fingerprint == fp {
			if time.Since(cur.toolsAt) < mcpToolsCacheTTL {
				cur.touch()
				res := acquiredMCP{ent: cur, tools: cur.tools}
				p.mu.Unlock()
				return res, nil
			}
			// Same client, refresh tools list only. Hold inFlight across the
			// Tools() RPC so reapIdle cannot evict and close cur mid-refresh.
			if cur.beginCall() {
				p.mu.Unlock()
				tctx, cancel := context.WithTimeout(p.ctx, 30*time.Second)
				ts, terr := cur.client.Tools(tctx)
				cancel()
				if terr == nil {
					p.mu.Lock()
					cur.endCall()
					if !p.closed && p.gen[m.ID] == startGen && p.entries[m.ID] == cur && !cur.isClosed() {
						cur.tools = ts
						cur.toolsAt = time.Now()
						p.mu.Unlock()
						p.syncToolsAsync(m, ts)
						return acquiredMCP{ent: cur, tools: ts}, nil
					}
					if p.closed {
						p.mu.Unlock()
						return nil, fmt.Errorf("mcp pool closed")
					}
					if p.gen[m.ID] != startGen {
						p.mu.Unlock()
						return nil, fmt.Errorf("mcp server invalidated during connect")
					}
					p.mu.Unlock()
				} else {
					cur.endCallTouch(false)
					// Broken connection: evict and reconnect below unless invalidated/closed.
					p.evictIfMatch(m.ID, cur)
					p.mu.Lock()
					if p.closed {
						p.mu.Unlock()
						return nil, fmt.Errorf("mcp pool closed")
					}
					if p.gen[m.ID] != startGen {
						p.mu.Unlock()
						return nil, fmt.Errorf("mcp server invalidated during connect")
					}
					p.mu.Unlock()
				}
			} else {
				if p.closed {
					p.mu.Unlock()
					return nil, fmt.Errorf("mcp pool closed")
				}
				if p.gen[m.ID] != startGen {
					p.mu.Unlock()
					return nil, fmt.Errorf("mcp server invalidated during connect")
				}
				p.mu.Unlock()
			}
		} else {
			p.mu.Unlock()
		}
		if deadSF != nil {
			go func(e *pooledMCPEntry) { _ = e.closeClient() }(deadSF)
		}

		// Dial using pool-lifetime context so cancelling one agent run does not
		// terminate shared MCP connections or stdio subprocesses.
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
			id:           m.ID,
			fingerprint:  fp,
			client:       cl,
			tools:        ts,
			toolsAt:      time.Now(),
			instructions: ins,
			protocol:     proto,
		}
		next.touch()
		p.mu.Lock()
		if p.closed || p.gen[m.ID] != startGen {
			wasClosed := p.closed
			p.mu.Unlock()
			_ = cl.Close()
			if wasClosed {
				return nil, fmt.Errorf("mcp pool closed")
			}
			return nil, fmt.Errorf("mcp server invalidated during connect")
		}
		old := p.entries[m.ID]
		p.entries[m.ID] = next
		p.mu.Unlock()
		if old != nil {
			old.retire()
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
	if p == nil {
		return ""
	}
	p.mu.Lock()
	ent := p.entries[id]
	p.mu.Unlock()
	if ent == nil {
		return ""
	}
	return ent.instructions
}

func (p *mcpPool) evictIfMatch(id int64, ent *pooledMCPEntry) {
	if p == nil {
		if ent != nil {
			ent.markClosed()
		}
		return
	}
	if ent != nil {
		ent.markClosed()
	}
	p.mu.Lock()
	cur := p.entries[id]
	if cur != ent {
		p.mu.Unlock()
		return
	}
	delete(p.entries, id)
	p.mu.Unlock()
	if cur != nil {
		cur.retire()
	}
}

func (p *mcpPool) Invalidate(id int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.gen == nil {
		p.gen = map[int64]uint64{}
	}
	p.gen[id]++
	cur := p.entries[id]
	delete(p.entries, id)
	delete(p.syncedToolSig, id)
	p.mu.Unlock()
	if cur != nil {
		cur.markClosed()
		go func(e *pooledMCPEntry) { _ = e.closeClient() }(cur)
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
		var schemaRaw json.RawMessage
		if s := t.InputSchema(); len(s) > 0 {
			if b, err := json.Marshal(s); err == nil {
				schemaRaw = b
			}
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
		var annRaw json.RawMessage
		if len(ann) > 0 {
			if b, err := json.Marshal(ann); err == nil {
				annRaw = b
			}
		}
		dbTools = append(dbTools, db.MCPTool{
			Name:        t.Name(),
			Description: t.Description(),
			InputSchema: schemaRaw,
			Annotations: annRaw,
		})
	}
	return dbTools
}

// syncToolsAsync persists tool-list deltas discovered by the runtime pool back
// to mcp_tools_cache so UI and DB queries stay in sync with newly added tools.
func (p *mcpPool) syncToolsAsync(m *db.MCPServer, ts []actool.CoreTool) {
	if p == nil || p.onToolsSynced == nil || m == nil || m.ID <= 0 {
		return
	}
	names := make([]string, 0, len(ts))
	dbTools := extractDBMCPTools(ts)
	for _, t := range ts {
		names = append(names, t.Name())
	}
	newSig := mcpToolNamesSig(names)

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
	if prevSig == newSig {
		p.syncedToolSig[m.ID] = newSig
		p.mu.Unlock()
		return
	}
	p.syncedToolSig[m.ID] = newSig
	cb := p.onToolsSynced
	p.mu.Unlock()

	go cb(m.ID, dbTools)
}

func (p *mcpPool) CloseAll() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	all := make([]*pooledMCPEntry, 0, len(p.entries))
	for id, ent := range p.entries {
		if ent != nil {
			ent.markClosed()
		}
		all = append(all, ent)
		delete(p.entries, id)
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
	ent    *pooledMCPEntry
}

// isMCPTransportError identifies genuine transport-level failures returned by
// stdio/HTTP/SSE MCP clients (as opposed to domain-level tool errors whose text
// may incidentally contain words like "disclosed", "port closed", or "eof").
func isMCPTransportError(res actool.Result) bool {
	if !res.IsError {
		return false
	}
	for _, b := range res.Content {
		low := strings.ToLower(strings.TrimSpace(b.Text))
		if !strings.HasPrefix(low, "error:") {
			continue
		}
		if strings.Contains(low, "mcp: connection closed") ||
			strings.Contains(low, "broken pipe") ||
			strings.Contains(low, "connection refused") ||
			strings.Contains(low, "connection reset") ||
			strings.Contains(low, "use of closed network connection") ||
			strings.Contains(low, "file already closed") ||
			strings.Contains(low, "mcp sse stream:") ||
			strings.Contains(low, "mcp http 404") ||
			strings.Contains(low, "mcp http 502") ||
			strings.Contains(low, "mcp http 503") ||
			strings.Contains(low, "mcp http 504") ||
			strings.Contains(low, "mcp sse http 404") ||
			strings.Contains(low, "context deadline exceeded") ||
			strings.Contains(low, "i/o timeout") ||
			strings.Contains(low, "server closed") ||
			strings.Contains(low, "process already finished") ||
			strings.HasSuffix(low, ": eof") ||
			strings.HasSuffix(low, " eof") ||
			strings.Contains(low, "unexpected eof") {
			return true
		}
	}
	return false
}

// isSafePreExecMCPError identifies transport errors where the remote MCP server
// rejected the request before executing the tool (expired Streamable HTTP or
// legacy SSE session returning HTTP 404), making a single reconnect-and-retry
// safe even for non-readOnly tools per the MCP Streamable HTTP specification.
func isSafePreExecMCPError(res actool.Result) bool {
	if !res.IsError {
		return false
	}
	for _, b := range res.Content {
		low := strings.ToLower(strings.TrimSpace(b.Text))
		if !strings.HasPrefix(low, "error:") {
			continue
		}
		if strings.Contains(low, "mcp http 404: session expired") ||
			strings.Contains(low, "mcp sse http 404") {
			return true
		}
	}
	return false
}

func findToolByName(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, candidate := range tools {
		if candidate.Name() == name {
			return candidate
		}
	}
	return nil
}

// activeServerConfig resolves the latest config when lookupFn is wired, ensuring
// disabled or deleted MCP servers are never respawned by an older session.
func (t pooledMCPTool) activeServerConfig() (*db.MCPServer, error) {
	if t.pool != nil && t.pool.lookupFn != nil {
		fresh, ok := t.pool.lookupFn(t.id)
		if !ok || fresh == nil || !fresh.Enabled {
			name := ""
			if t.server != nil {
				name = t.server.Name
			}
			return nil, fmt.Errorf("mcp server %q is disabled or removed", name)
		}
		return cloneMCPServer(fresh), nil
	}
	return t.server, nil
}

// resolveAndBegin returns an active pooled entry (with inFlight already
// incremented via beginCall) and CoreTool for this tool name. If the originally
// captured entry was reaped for idleness, invalidated, or crashed mid-session,
// it transparently re-acquires a fresh client from the pool.
func (t pooledMCPTool) resolveAndBegin(ctx context.Context, forceReacquire bool) (*pooledMCPEntry, actool.CoreTool, *db.MCPServer, error) {
	if !forceReacquire && t.ent != nil {
		if !t.ent.clientAlive() {
			if t.pool != nil {
				t.pool.evictIfMatch(t.id, t.ent)
			} else {
				t.ent.markClosed()
			}
		} else if t.ent.beginCall() {
			return t.ent, t.CoreTool, t.server, nil
		}
	}
	if t.pool == nil || t.server == nil {
		if t.ent != nil {
			t.ent.beginCall()
		}
		return t.ent, t.CoreTool, t.server, nil
	}
	srv, err := t.activeServerConfig()
	if err != nil {
		return nil, nil, nil, err
	}
	for retry := 0; retry < 2; retry++ {
		ent, tools, aerr := t.pool.acquireEntry(ctx, srv, t.priv)
		if aerr != nil {
			return nil, nil, nil, aerr
		}
		live := findToolByName(tools, t.Name())
		if live == nil {
			return nil, nil, nil, fmt.Errorf("mcp tool %s not advertised after reconnect", t.Name())
		}
		if !ent.clientAlive() {
			t.pool.evictIfMatch(t.id, ent)
			continue
		}
		if ent.beginCall() {
			return ent, live, srv, nil
		}
	}
	return nil, nil, nil, fmt.Errorf("mcp entry closed during reconnect")
}

func (t pooledMCPTool) IsIdempotent() bool {
	if id, ok := t.CoreTool.(interface{ IsIdempotent() bool }); ok {
		return id.IsIdempotent()
	}
	return false
}

func (t pooledMCPTool) IsDestructive() bool {
	if ds, ok := t.CoreTool.(interface{ IsDestructive() bool }); ok {
		return ds.IsDestructive()
	}
	return false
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
	readOnly := t.IsReadOnly(input)
	idempotent := t.IsIdempotent()
	start := time.Now()
	reconnected := false
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			reconnected = true
		}
		ent, live, srv, err := t.resolveAndBegin(ctx, attempt > 0)
		if err != nil {
			if t.pool != nil {
				t.pool.recordCallOutcome(t.id, time.Since(start).Milliseconds(), true, false, false, reconnected, err.Error())
			}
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
		if ent != nil {
			ent.endCallTouch(!isTransport)
		}

		if callErr != nil {
			t.pool.evictIfMatch(t.id, ent)
			if attempt == 0 && (readOnly || idempotent) && ctx.Err() == nil && t.pool != nil && t.server != nil {
				continue
			}
			if t.pool != nil {
				t.pool.recordCallOutcome(t.id, time.Since(start).Milliseconds(), true, isTimeout, true, reconnected, callErr.Error())
			}
			return res, callErr
		}
		if isTransport {
			t.pool.evictIfMatch(t.id, ent)
			if attempt == 0 && (readOnly || idempotent || isSafePreExecMCPError(res)) && ctx.Err() == nil && t.pool != nil && t.server != nil {
				continue
			}
		}
		if t.pool != nil {
			errMsg := ""
			if res.IsError {
				errMsg = mcpResultText(res)
			}
			t.pool.recordCallOutcome(t.id, time.Since(start).Milliseconds(), res.IsError, isTimeout, isTransport, reconnected, errMsg)
		}
		return res, nil
	}
	if t.pool != nil {
		t.pool.recordCallOutcome(t.id, time.Since(start).Milliseconds(), true, false, true, reconnected, "mcp call failed after reconnect")
	}
	return actool.Errorf("Error: mcp call failed after reconnect"), nil
}

// TestServer performs an explicit live connectivity check (bypassing any open
// circuit), runs ping when supported, refreshes tools, and returns diagnostics.
func (p *mcpPool) TestServer(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) MCPTestResult {
	start := time.Now()
	if p == nil || m == nil {
		return MCPTestResult{OK: false, Error: "mcp server not configured"}
	}
	srvCopy := cloneMCPServer(m)
	p.ResetCircuit(srvCopy.ID)
	ent, tools, err := p.acquireEntry(ctx, srvCopy, priv)
	if err != nil {
		return MCPTestResult{
			OK:        false,
			LatencyMS: time.Since(start).Milliseconds(),
			Error:     err.Error(),
			Runtime:   p.RuntimeSnapshot(srvCopy.ID),
		}
	}
	if ent != nil && ent.client != nil {
		if pinger, ok := ent.client.(interface{ Ping(context.Context) error }); ok && ent.beginCall() {
			pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			perr := pinger.Ping(pingCtx)
			cancel()
			ent.endCallTouch(perr == nil)
			if perr != nil {
				// Some older MCP servers do not implement ping (-32601 Method not found);
				// treat method-not-found as non-fatal since tools/list just succeeded.
				low := strings.ToLower(perr.Error())
				if !strings.Contains(low, "method not found") && !strings.Contains(low, "-32601") {
					p.evictIfMatch(srvCopy.ID, ent)
					p.recordConnectFailure(srvCopy.ID, perr)
					return MCPTestResult{
						OK:        false,
						LatencyMS: time.Since(start).Milliseconds(),
						Error:     "ping: " + perr.Error(),
						Runtime:   p.RuntimeSnapshot(srvCopy.ID),
					}
				}
			}
		}
	}
	dbTools := extractDBMCPTools(tools)
	proto := ""
	ins := ""
	if ent != nil {
		proto = ent.protocol
		ins = ent.instructions
	}
	return MCPTestResult{
		OK:           true,
		LatencyMS:    time.Since(start).Milliseconds(),
		Protocol:     proto,
		Instructions: ins,
		ToolCount:    len(dbTools),
		Tools:        dbTools,
		Runtime:      p.RuntimeSnapshot(srvCopy.ID),
	}
}

// CallTool executes a single tool on an MCP server on behalf of the interactive
// MCP test runner UI, validating input against the tool's JSON schema first.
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
	for _, candidate := range tools {
		if candidate.Name() == want || strings.HasSuffix(candidate.Name(), "__"+want) {
			target = candidate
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
	return MCPCallResult{
		Output:     mcpResultText(res),
		IsError:    res.IsError,
		DurationMS: dur,
	}, nil
}

// PrewarmEnabled warms enabled MCP servers in the background (at most 2
// concurrently) so the first agent turn hits a live pooled connection.
func (p *mcpPool) PrewarmEnabled(ctx context.Context, servers []*db.MCPServer, priv ExecPrivilege) {
	if p == nil || len(servers) == 0 {
		return
	}
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for _, srv := range servers {
		if srv == nil || !srv.Enabled {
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
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		out[i] = pooledMCPTool{CoreTool: t, pool: p, server: server, priv: priv, id: server.ID, ent: ent}
	}
	return out
}

// skillsCache caches loadSkillsConfined(skillDir) with a short TTL + directory
// mtime check so parallel workers do not walk the filesystem on every launch.
type cachedSkillsEntry struct {
	reg       *skill.Registry
	dirMtime  int64
	fetchedAt time.Time
}

var skillsCache struct {
	mu sync.Mutex
	m  map[string]cachedSkillsEntry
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
	if skillsCache.m != nil {
		if ent, ok := skillsCache.m[dir]; ok && ent.dirMtime == mtime && time.Since(ent.fetchedAt) < 5*time.Second {
			reg := ent.reg
			skillsCache.mu.Unlock()
			return reg, nil
		}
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
