package server

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeMCPClient struct {
	closed  atomic.Int32
	dead    atomic.Bool
	onTools func(context.Context) ([]actool.CoreTool, error)
}

func (f *fakeMCPClient) Alive() bool {
	return !f.dead.Load() && f.closed.Load() == 0
}

func (f *fakeMCPClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	if f.onTools != nil {
		return f.onTools(ctx)
	}
	return nil, nil
}
func (f *fakeMCPClient) Close() error {
	f.closed.Add(1)
	return nil
}

func TestMCPPoolIdleReaper(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newMCPPool(ctx)
	staleClient := &fakeMCPClient{}
	freshClient := &fakeMCPClient{}

	stale := &pooledMCPEntry{id: 1, client: staleClient}
	stale.setLastUsedForTest(time.Now().Add(-5 * time.Minute).UnixNano())
	fresh := &pooledMCPEntry{id: 2, client: freshClient}
	fresh.touch()

	p.mu.Lock()
	p.entries[1] = stale
	p.entries[2] = fresh
	p.mu.Unlock()

	p.reapIdle(1 * time.Minute)

	if staleClient.closed.Load() != 1 {
		t.Fatalf("expected stale client closed once, got %d", staleClient.closed.Load())
	}
	if freshClient.closed.Load() != 0 {
		t.Fatalf("expected fresh client untouched, got %d", freshClient.closed.Load())
	}
	p.mu.Lock()
	_, hasStale := p.entries[1]
	_, hasFresh := p.entries[2]
	p.mu.Unlock()
	if hasStale || !hasFresh {
		t.Fatalf("unexpected pool state after reap: hasStale=%v hasFresh=%v", hasStale, hasFresh)
	}
}

func TestMCPPoolAcquireRefreshProtectsAgainstReapIdle(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newMCPPool(ctx)
	m := &db.MCPServer{ID: 7, Transport: "stdio", Command: "echo"}
	priv := ExecPrivilege{}
	fp := mcpFingerprint(m, priv)

	reapedDuringRefresh := false
	cl := &fakeMCPClient{}
	cl.onTools = func(context.Context) ([]actool.CoreTool, error) {
		p.reapIdle(1 * time.Minute)
		reapedDuringRefresh = cl.closed.Load() > 0
		return nil, nil
	}

	ent := &pooledMCPEntry{
		id:          m.ID,
		fingerprint: fp,
		client:      cl,
		toolsAt:     time.Now().Add(-2 * mcpToolsCacheTTL),
	}
	ent.setLastUsedForTest(time.Now().Add(-5 * time.Minute).UnixNano())

	p.mu.Lock()
	p.entries[m.ID] = ent
	p.mu.Unlock()

	if _, err := p.Acquire(ctx, m, priv); err != nil {
		t.Fatalf("Acquire failed: %v", err)
	}
	if reapedDuringRefresh || cl.closed.Load() != 0 {
		t.Fatalf("entry was reaped/closed during tools refresh (closed=%d)", cl.closed.Load())
	}
	if ent.inFlightCount() != 0 {
		t.Fatalf("expected inFlight=0 after Acquire, got %d", ent.inFlightCount())
	}
	p.mu.Lock()
	cur := p.entries[m.ID]
	p.mu.Unlock()
	if cur != ent {
		t.Fatalf("expected original entry to remain pooled")
	}
}

func TestMCPPoolAutoReconnectAfterIdleReapAndReadOnlyRetry(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	var calls atomic.Int32

	p := newMCPPool(ctx)
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		gen := dials.Add(1)
		cl := &fakeMCPClient{}
		cl.onTools = func(context.Context) ([]actool.CoreTool, error) {
			return []actool.CoreTool{
				actool.Build(actool.Spec{
					Name:        "mcp__secrag__kb_search",
					Description: "search",
					Schema:      map[string]any{"type": "object"},
					ReadOnly:    func(json.RawMessage) bool { return true },
					Concurrent:  func(json.RawMessage) bool { return true },
					Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
						n := calls.Add(1)
						// Simulate a dead pipe on gen 2's first call to verify transparent read-only retry.
						if gen == 2 && n == 2 {
							return actool.Errorf("Error: mcp: connection closed"), nil
						}
						return actool.Text("ok-gen-" + string(rune('0'+gen))), nil
					},
				}),
			}, nil
		}
		return cl, nil
	}

	m := &db.MCPServer{ID: 8, Name: "secrag", Transport: "stdio", Command: "secrag-mcp"}
	tools, err := p.Acquire(ctx, m, ExecPrivilege{})
	if err != nil || len(tools) != 1 {
		t.Fatalf("initial Acquire failed: len=%d err=%v", len(tools), err)
	}
	kbSearch := tools[0]

	// 1. Normal call on gen 1.
	res, err := kbSearch.Call(ctx, []byte(`{"query":"ssrf"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "ok-gen-1") {
		t.Fatalf("gen1 call failed: res=%+v err=%v", res, err)
	}

	// 2. Idle reap kills gen 1 while the long-running agent keeps holding kbSearch.
	p.mu.Lock()
	p.entries[m.ID].setLastUsedForTest(time.Now().Add(-20 * time.Minute).UnixNano())
	p.mu.Unlock()
	p.reapIdle(10 * time.Minute)

	// 3. Next call transparently reconnects (gen 2), hits a simulated transport drop on gen 2,
	// evicts gen 2, retries once on gen 3 (because kb_search is ReadOnly), and succeeds!
	res, err = kbSearch.Call(ctx, []byte(`{"query":"ssti"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "ok-gen-3") {
		t.Fatalf("expected transparent reconnect + retry to gen 3, got res=%+v err=%v", res, err)
	}
	if dials.Load() != 3 {
		t.Fatalf("expected 3 dials, got %d", dials.Load())
	}
}

func TestMCPPoolDomainErrorDoesNotEvictOrKillWarmServer(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	var calls atomic.Int32
	cl := &fakeMCPClient{}
	cl.onTools = func(context.Context) ([]actool.CoreTool, error) {
		return []actool.CoreTool{
			actool.Build(actool.Spec{
				Name:        "mcp__secrag__kb_search",
				Description: "search",
				Schema:      map[string]any{"type": "object"},
				ReadOnly:    func(json.RawMessage) bool { return true },
				Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
					calls.Add(1)
					// Domain errors mentioning "disclosed" or "port closed" must NOT trigger eviction/SIGKILL.
					return actool.Errorf("Target port 443 is closed; CVE not yet disclosed"), nil
				},
			}),
		}, nil
	}

	p := newMCPPool(ctx)
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		dials.Add(1)
		return cl, nil
	}

	m := &db.MCPServer{ID: 9, Name: "secrag", Transport: "stdio", Command: "secrag-mcp", Enabled: true}
	tools, err := p.Acquire(ctx, m, ExecPrivilege{})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	res, err := tools[0].Call(ctx, []byte(`{"query":"test"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected domain error result, got res=%+v err=%v", res, err)
	}
	if cl.closed.Load() != 0 || dials.Load() != 1 || calls.Load() != 1 {
		t.Fatalf("domain error must not kill/evict/retry warm client: closed=%d dials=%d calls=%d",
			cl.closed.Load(), dials.Load(), calls.Load())
	}

	// Disabling the server and invalidating prevents reconnect from respawning it.
	disabled := *m
	disabled.Enabled = false
	p.lookupFn = func(id int64) (*db.MCPServer, bool) {
		if id == m.ID {
			return &disabled, true
		}
		return nil, false
	}
	p.Invalidate(m.ID)
	res, _ = tools[0].Call(ctx, []byte(`{"query":"test"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "disabled or removed") {
		t.Fatalf("expected disabled-server refusal on reconnect, got %+v", res)
	}
	if dials.Load() != 1 {
		t.Fatalf("expected no respawn after disable, got dials=%d", dials.Load())
	}
}

func TestMCPPool404SessionExpiredEvictsAndRetries(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	p := newMCPPool(ctx)
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		gen := dials.Add(1)
		cl := &fakeMCPClient{}
		cl.onTools = func(context.Context) ([]actool.CoreTool, error) {
			return []actool.CoreTool{
				actool.Build(actool.Spec{
					Name:        "mcp__remote__ping",
					Description: "ping",
					Schema:      map[string]any{"type": "object"},
					ReadOnly:    func(json.RawMessage) bool { return true },
					Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
						if gen == 1 {
							return actool.Errorf("Error: mcp http 404: session expired"), nil
						}
						return actool.Text("pong-gen-2"), nil
					},
				}),
			}, nil
		}
		return cl, nil
	}

	m := &db.MCPServer{ID: 10, Name: "remote", Transport: "http", URL: "http://127.0.0.1:9999/mcp", Enabled: true}
	tools, err := p.Acquire(ctx, m, ExecPrivilege{})
	if err != nil || len(tools) != 1 {
		t.Fatalf("Acquire: len=%d err=%v", len(tools), err)
	}
	res, err := tools[0].Call(ctx, []byte(`{}`), nil)
	if err != nil || res.IsError || res.Flatten() != "pong-gen-2" {
		t.Fatalf("expected 404 eviction + retry to gen 2, got res=%+v err=%v", res, err)
	}
	if dials.Load() != 2 {
		t.Fatalf("expected 2 dials, got %d", dials.Load())
	}
}

func TestMCPPoolStaleDialInvalidationAndNameFingerprint(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m1 := &db.MCPServer{ID: 11, Name: "oldname", Transport: "stdio", Command: "echo", Enabled: true}
	m2 := &db.MCPServer{ID: 11, Name: "newname", Transport: "stdio", Command: "echo", Enabled: true}
	if mcpFingerprint(m1, ExecPrivilege{}) == mcpFingerprint(m2, ExecPrivilege{}) {
		t.Fatal("mcpFingerprint must include server Name")
	}

	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	staleClient := &fakeMCPClient{}
	p := newMCPPool(ctx)
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		close(dialStarted)
		<-releaseDial
		return staleClient, nil
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := p.Acquire(ctx, m1, ExecPrivilege{})
		errCh <- err
	}()
	<-dialStarted
	p.Invalidate(m1.ID)
	close(releaseDial)

	if err := <-errCh; err == nil {
		t.Fatal("expected invalidated dial to return error")
	}
	if staleClient.closed.Load() != 1 {
		t.Fatalf("expected invalidated dial client closed once, got %d", staleClient.closed.Load())
	}
	p.mu.Lock()
	_, present := p.entries[m1.ID]
	p.mu.Unlock()
	if present {
		t.Fatal("invalidated dial must not be installed in pool")
	}
}

func TestMCPPoolRefreshDoesNotDialAfterInvalidation(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	p := newMCPPool(ctx)
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		dials.Add(1)
		return &fakeMCPClient{}, nil
	}

	m := &db.MCPServer{ID: 12, Name: "warm", Transport: "stdio", Command: "echo", Enabled: true}
	priv := ExecPrivilege{}
	fp := mcpFingerprint(m, priv)

	// Case 1: Tools() succeeds after Invalidate() — must NOT fall through to dial.
	cl1 := &fakeMCPClient{}
	cl1.onTools = func(context.Context) ([]actool.CoreTool, error) {
		p.Invalidate(m.ID)
		return nil, nil
	}
	p.mu.Lock()
	p.entries[m.ID] = &pooledMCPEntry{
		id:          m.ID,
		fingerprint: fp,
		client:      cl1,
		toolsAt:     time.Now().Add(-2 * mcpToolsCacheTTL),
	}
	p.mu.Unlock()

	if _, err := p.Acquire(ctx, m, priv); err == nil || !strings.Contains(err.Error(), "invalidated") {
		t.Fatalf("expected invalidation error after refresh success, got %v", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("expected 0 dials after refresh invalidation, got %d", dials.Load())
	}

	// Case 2: Tools() fails because Invalidate() closed cur — must NOT fall through to dial.
	cl2 := &fakeMCPClient{}
	cl2.onTools = func(context.Context) ([]actool.CoreTool, error) {
		p.Invalidate(m.ID)
		return nil, context.Canceled
	}
	p.mu.Lock()
	p.entries[m.ID] = &pooledMCPEntry{
		id:          m.ID,
		fingerprint: fp,
		client:      cl2,
		toolsAt:     time.Now().Add(-2 * mcpToolsCacheTTL),
	}
	p.mu.Unlock()

	if _, err := p.Acquire(ctx, m, priv); err == nil || !strings.Contains(err.Error(), "invalidated") {
		t.Fatalf("expected invalidation error after refresh failure, got %v", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("expected 0 dials after invalidated refresh failure, got %d", dials.Load())
	}
}

func TestMCPPoolNonReadOnly404SessionExpiredRetries(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	p := newMCPPool(ctx)
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		gen := dials.Add(1)
		cl := &fakeMCPClient{}
		cl.onTools = func(context.Context) ([]actool.CoreTool, error) {
			return []actool.CoreTool{
				actool.Build(actool.Spec{
					Name:        "mcp__browser__click",
					Description: "click",
					Schema:      map[string]any{"type": "object"},
					ReadOnly:    func(json.RawMessage) bool { return false },
					Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
						if gen == 1 {
							return actool.Errorf("Error: mcp http 404: session expired: unknown session"), nil
						}
						if gen == 2 {
							return actool.Errorf("Error: mcp sse http 404: session gone"), nil
						}
						return actool.Text("clicked-gen-3"), nil
					},
				}),
			}, nil
		}
		return cl, nil
	}

	m := &db.MCPServer{ID: 13, Name: "browser", Transport: "http", URL: "http://127.0.0.1:9999/mcp", Enabled: true}
	tools, err := p.Acquire(ctx, m, ExecPrivilege{})
	if err != nil || len(tools) != 1 {
		t.Fatalf("Acquire: len=%d err=%v", len(tools), err)
	}
	// First call hits Streamable HTTP 404 on gen 1 -> retries once on gen 2 (which hits SSE 404).
	res, err := tools[0].Call(ctx, []byte(`{}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "mcp sse http 404") {
		t.Fatalf("expected retry from gen 1 to gen 2, got res=%+v err=%v", res, err)
	}
	if dials.Load() != 2 {
		t.Fatalf("expected 2 dials after single retry, got %d", dials.Load())
	}
	// Next call reconnects to gen 3 and succeeds!
	res, err = tools[0].Call(ctx, []byte(`{}`), nil)
	if err != nil || res.IsError || res.Flatten() != "clicked-gen-3" {
		t.Fatalf("expected gen 3 success, got res=%+v err=%v", res, err)
	}
}

func TestMCPPoolEvictsDeadClientBeforeNonReadOnlyCallAndAcquire(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	var firstClient *fakeMCPClient
	p := newMCPPool(ctx)
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		gen := dials.Add(1)
		cl := &fakeMCPClient{}
		if gen == 1 {
			firstClient = cl
		}
		cl.onTools = func(context.Context) ([]actool.CoreTool, error) {
			return []actool.CoreTool{
				actool.Build(actool.Spec{
					Name:        "mcp__browser__navigate",
					Description: "navigate",
					Schema:      map[string]any{"type": "object"},
					ReadOnly:    func(json.RawMessage) bool { return false },
					Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
						if gen == 1 {
							return actool.Errorf("Error: mcp: connection closed"), nil
						}
						return actool.Text("navigated-gen-2"), nil
					},
				}),
			}, nil
		}
		return cl, nil
	}

	m := &db.MCPServer{ID: 21, Name: "browser", Transport: "stdio", Command: "patchright-mcp", Enabled: true}
	tools1, err := p.Acquire(ctx, m, ExecPrivilege{})
	if err != nil || len(tools1) != 1 {
		t.Fatalf("Acquire 1: len=%d err=%v", len(tools1), err)
	}
	if firstClient == nil {
		t.Fatal("expected firstClient")
	}

	// Simulate underlying subprocess crashing while idle.
	firstClient.dead.Store(true)

	// Calling a non-readOnly tool on tools1 must detect !Alive() before execution
	// and transparently reconnect to gen 2 without failing on gen 1!
	res, err := tools1[0].Call(ctx, []byte(`{}`), nil)
	if err != nil || res.IsError || res.Flatten() != "navigated-gen-2" {
		t.Fatalf("expected transparent reconnect for dead client, got res=%+v err=%v", res, err)
	}
	if dials.Load() != 2 {
		t.Fatalf("expected 2 dials, got %d", dials.Load())
	}

	// Also verify Acquire() fast-path evicts a dead pooled client immediately.
	p.mu.Lock()
	ent2 := p.entries[m.ID]
	p.mu.Unlock()
	ent2.client.(*fakeMCPClient).dead.Store(true)
	if _, err := p.Acquire(ctx, m, ExecPrivilege{}); err != nil {
		t.Fatalf("Acquire after dead entry failed: %v", err)
	}
	if dials.Load() != 3 {
		t.Fatalf("expected Acquire to reconnect after dead client, dials=%d", dials.Load())
	}
}

func TestMCPConfigChangedDetectsEnvAndInsecure(t *testing.T) {
	base := &db.MCPServer{
		ID:        1,
		Name:      "remote",
		Transport: "http",
		URL:       "https://mcp.example.com",
		Args:      json.RawMessage(`[]`),
		Env:       json.RawMessage(`{"Authorization":"Bearer old"}`),
		Insecure:  false,
	}
	same := &db.MCPServer{
		ID:        1,
		Name:      "remote",
		Transport: "http",
		URL:       "https://mcp.example.com",
		Args:      json.RawMessage(`null`),
		Env:       json.RawMessage(`{ "Authorization" : "Bearer old" }`),
		Insecure:  false,
	}
	if mcpConfigChanged(base, same) {
		t.Fatal("expected canonical-equivalent configs to report unchanged")
	}

	envChanged := *base
	envChanged.Env = json.RawMessage(`{"Authorization":"Bearer new"}`)
	if !mcpConfigChanged(base, &envChanged) {
		t.Fatal("expected Env change to be detected")
	}

	insecureChanged := *base
	insecureChanged.Insecure = true
	if !mcpConfigChanged(base, &insecureChanged) {
		t.Fatal("expected Insecure toggle to be detected")
	}
}

func TestMCPPoolSyncsToolsOnDeltaOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newMCPPool(ctx)
	syncedCh := make(chan []db.MCPTool, 4)
	p.onToolsSynced = func(_ int64, tools []db.MCPTool) {
		syncedCh <- tools
	}
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		return &fakeMCPClient{
			onTools: func(context.Context) ([]actool.CoreTool, error) {
				return []actool.CoreTool{
					actool.Build(actool.Spec{Name: "mcp__secrag__kb_search", Description: "search", Schema: map[string]any{"type": "object"}}),
					actool.Build(actool.Spec{Name: "mcp__secrag__kb_check_package", Description: "check", Schema: map[string]any{"type": "object"}}),
				}, nil
			},
		}, nil
	}

	m := &db.MCPServer{
		ID:        8,
		Name:      "secrag",
		Transport: "stdio",
		Command:   "secrag-mcp",
		Enabled:   true,
		Tools:     []string{"mcp__secrag__kb_search"},
	}
	if _, err := p.Acquire(ctx, m, ExecPrivilege{}); err != nil {
		t.Fatalf("Acquire 1: %v", err)
	}
	select {
	case got := <-syncedCh:
		if len(got) != 2 {
			t.Fatalf("expected 2 synced tools, got %d", len(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial tool sync")
	}

	// Second acquire with same live tool set must not re-trigger sync.
	if _, err := p.Acquire(ctx, m, ExecPrivilege{}); err != nil {
		t.Fatalf("Acquire 2: %v", err)
	}
	select {
	case got := <-syncedCh:
		t.Fatalf("unexpected redundant sync: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}
}

type idempotentFakeTool struct {
	actool.CoreTool
	idempotent bool
}

func (t idempotentFakeTool) IsIdempotent() bool { return t.idempotent }

type pingableFakeMCPClient struct {
	fakeMCPClient
	proto    string
	ins      string
	pingErr  error
	pingHits atomic.Int32
}

func (c *pingableFakeMCPClient) ProtocolVersion() string { return c.proto }
func (c *pingableFakeMCPClient) Instructions() string    { return c.ins }
func (c *pingableFakeMCPClient) Ping(context.Context) error {
	c.pingHits.Add(1)
	return c.pingErr
}

func TestMCPPoolCircuitBreakerAndReset(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newMCPPool(ctx)
	p.circuitBaseBackoff = 30 * time.Second
	var dials atomic.Int32
	shouldFail := atomic.Bool{}
	shouldFail.Store(true)
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		dials.Add(1)
		if shouldFail.Load() {
			return nil, errors.New("dial tcp 127.0.0.1:9999: connection refused")
		}
		return &pingableFakeMCPClient{proto: "2025-11-25", ins: "Ready"}, nil
	}
	srv := &db.MCPServer{ID: 41, Name: "broken", Transport: "http", URL: "http://127.0.0.1:9999/mcp", Enabled: true}

	if _, err := p.Acquire(ctx, srv, ExecPrivilege{}); err == nil {
		t.Fatal("expected acquire 1 to fail")
	}
	if _, err := p.Acquire(ctx, srv, ExecPrivilege{}); err == nil {
		t.Fatal("expected acquire 2 to fail")
	}
	if dials.Load() != 2 {
		t.Fatalf("expected 2 dial attempts before circuit opens, got %d", dials.Load())
	}

	// 3rd call must fast-fail without dialing connectFn.
	start := time.Now()
	_, err := p.Acquire(ctx, srv, ExecPrivilege{})
	if err == nil || !strings.Contains(err.Error(), "circuit open") {
		t.Fatalf("expected circuit open fast-fail, got %v", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("circuit open took too long: %v", time.Since(start))
	}
	if dials.Load() != 2 {
		t.Fatalf("circuit open must not dial; dials=%d", dials.Load())
	}
	snap := p.RuntimeSnapshot(srv.ID)
	if snap.CircuitState != "open" || snap.State != "circuit_open" || snap.RetryAfterMS <= 0 {
		t.Fatalf("unexpected open circuit snapshot: %+v", snap)
	}

	// ResetCircuit clears breaker immediately.
	shouldFail.Store(false)
	p.ResetCircuit(srv.ID)
	if _, err := p.Acquire(ctx, srv, ExecPrivilege{}); err != nil {
		t.Fatalf("expected acquire after ResetCircuit to succeed, got %v", err)
	}
	snap = p.RuntimeSnapshot(srv.ID)
	if snap.CircuitState != "closed" || snap.State != "connected" || snap.Protocol != "2025-11-25" {
		t.Fatalf("unexpected healthy snapshot after recovery: %+v", snap)
	}
}

func TestMCPPoolTimeoutEvictionMetricsAndIdempotentRetry(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newMCPPool(ctx)
	var dials atomic.Int32
	var calls atomic.Int32
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		n := dials.Add(1)
		return &fakeMCPClient{
			onTools: func(context.Context) ([]actool.CoreTool, error) {
				base := actool.Build(actool.Spec{
					Name:        "mcp__demo__upsert",
					Description: "idempotent tool",
					Schema:      map[string]any{"type": "object"},
					Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
						c := calls.Add(1)
						if n == 1 && c == 1 {
							return actool.Errorf("Error: context deadline exceeded"), nil
						}
						return actool.Text("ok"), nil
					},
				})
				return []actool.CoreTool{idempotentFakeTool{CoreTool: base, idempotent: true}}, nil
			},
		}, nil
	}

	srv := &db.MCPServer{ID: 42, Name: "demo", Transport: "http", URL: "http://127.0.0.1:9998/mcp", Enabled: true}
	tools, err := p.Acquire(ctx, srv, ExecPrivilege{})
	if err != nil || len(tools) != 1 {
		t.Fatalf("Acquire failed: err=%v len=%d", err, len(tools))
	}

	// Non-readOnly but idempotent tool must evict on timeout and retry once on a fresh connection.
	res, err := tools[0].Call(ctx, json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil || res.IsError || res.Content[0].Text != "ok" {
		t.Fatalf("expected idempotent retry to succeed, got err=%v res=%+v", err, res)
	}
	if dials.Load() != 2 || calls.Load() != 2 {
		t.Fatalf("expected 2 dials and 2 calls across timeout eviction retry, got dials=%d calls=%d", dials.Load(), calls.Load())
	}
	snap := p.RuntimeSnapshot(srv.ID)
	if snap.TotalCalls != 1 || snap.Reconnects != 1 || snap.ErrorCount != 0 {
		t.Fatalf("unexpected metrics snapshot: %+v", snap)
	}
}

func TestMCPPoolTestServerAndCallTool(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newMCPPool(ctx)
	cl := &pingableFakeMCPClient{
		proto: "2025-11-25",
		ins:   "Demo server instructions",
	}
	cl.onTools = func(context.Context) ([]actool.CoreTool, error) {
		return []actool.CoreTool{
			actool.Build(actool.Spec{
				Name:        "mcp__demo__echo",
				Description: "echo mode",
				ReadOnly:    func(json.RawMessage) bool { return true },
				Schema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"mode": map[string]any{"type": "string", "enum": []any{"fast", "deep"}},
					},
					"required": []any{"mode"},
				},
				Run: func(_ context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
					return actool.Text("echo:" + string(raw)), nil
				},
			}),
		}, nil
	}
	p.connectFn = func(_ context.Context, _ *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		return cl, nil
	}
	srv := &db.MCPServer{ID: 43, Name: "demo", Transport: "http", URL: "http://127.0.0.1:9997/mcp", Enabled: true}

	tr := p.TestServer(ctx, srv, ExecPrivilege{})
	if !tr.OK || tr.ToolCount != 1 || tr.Protocol != "2025-11-25" || tr.Instructions != "Demo server instructions" || cl.pingHits.Load() != 1 {
		t.Fatalf("unexpected TestServer result: %+v pingHits=%d", tr, cl.pingHits.Load())
	}

	// Schema validation catches bad enum before calling server.
	badRes, err := p.CallTool(ctx, srv, ExecPrivilege{}, "echo", json.RawMessage(`{"mode":"invalid"}`))
	if err != nil || !badRes.IsError || !strings.Contains(badRes.Output, "allowed:") {
		t.Fatalf("expected enum validation error, got err=%v res=%+v", err, badRes)
	}

	// Valid short tool name succeeds.
	okRes, err := p.CallTool(ctx, srv, ExecPrivilege{}, "echo", json.RawMessage(`{"mode":"fast"}`))
	if err != nil || okRes.IsError || !strings.Contains(okRes.Output, "fast") {
		t.Fatalf("expected valid CallTool to succeed, got err=%v res=%+v", err, okRes)
	}
}

func TestBrowserMCPIsolatedPerTaskAndReapedOnStop(t *testing.T) {
	t.Setenv("ARTEX_MCP_IDLE_TTL_MIN", "0")
	t.Setenv("ARTEX_MAX_TASK_BROWSERS", "2")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dataDir := t.TempDir()
	m := &Manager{dir: dataDir, trafficOn: true}
	p := newMCPPool(ctx)
	m.SetMCPPool(p)

	baseBrowser := &db.MCPServer{
		ID:        55,
		Name:      browserMCPName,
		Transport: "stdio",
		Command:   "patchright-mcp",
		Args:      json.RawMessage(`["--headless"]`),
		Enabled:   true,
	}
	p.lookupFn = func(id int64) (*db.MCPServer, bool) {
		if id == baseBrowser.ID {
			return baseBrowser, true
		}
		return nil, false
	}
	p.browserConfigFn = func(base *db.MCPServer, taskID int64) *db.MCPServer {
		return materializeBrowserMCPForTask(base, taskID, "http://t-"+itoaTest(taskID)+"@127.0.0.1:8080", "/tmp/ca.pem", dataDir)
	}

	var mu sync.Mutex
	var dialed []*db.MCPServer
	var clients []*fakeMCPClient
	p.connectFn = func(_ context.Context, srv *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		cl := &fakeMCPClient{}
		cl.onTools = func(context.Context) ([]actool.CoreTool, error) {
			return []actool.CoreTool{
				actool.Build(actool.Spec{
					Name:        "mcp__browser__browser_navigate",
					Description: "nav",
					Schema:      map[string]any{"type": "object"},
					ReadOnly:    func(json.RawMessage) bool { return true },
					Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
						return actool.Text("ok:" + string(srv.Args)), nil
					},
				}),
			}, nil
		}
		mu.Lock()
		dialed = append(dialed, cloneMCPServer(srv))
		clients = append(clients, cl)
		mu.Unlock()
		return cl, nil
	}

	// 1. Acquire task:101 and task:102 — must dial 2 isolated clients with task-specific args/env.
	srv101 := p.browserConfigFn(baseBrowser, 101)
	tools101, err := p.AcquireScoped(ctx, srv101, ExecPrivilege{}, "task:101")
	if err != nil || len(tools101) != 1 {
		t.Fatalf("AcquireScoped(101): len=%d err=%v", len(tools101), err)
	}
	srv102 := p.browserConfigFn(baseBrowser, 102)
	tools102, err := p.AcquireScoped(ctx, srv102, ExecPrivilege{}, "task:102")
	if err != nil || len(tools102) != 1 {
		t.Fatalf("AcquireScoped(102): len=%d err=%v", len(tools102), err)
	}

	mu.Lock()
	if len(dialed) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 isolated browser dials, got %d", len(dialed))
	}
	args101 := string(dialed[0].Args)
	env101 := decodeStrMap(dialed[0].Env)
	args102 := string(dialed[1].Args)
	cl101, cl102 := clients[0], clients[1]
	mu.Unlock()

	wantOut101 := filepath.Join(dataDir, "tasks", "101", "browser-out")
	for _, needle := range []string{"--isolated", "--ignore-https-errors", "http://t-101@127.0.0.1:8080", wantOut101} {
		if !strings.Contains(args101, needle) {
			t.Fatalf("task 101 args missing %q: %s", needle, args101)
		}
	}
	if env101["NODE_EXTRA_CA_CERTS"] != "/tmp/ca.pem" {
		t.Fatalf("task 101 NODE_EXTRA_CA_CERTS = %q, want /tmp/ca.pem", env101["NODE_EXTRA_CA_CERTS"])
	}
	if !strings.Contains(args102, "http://t-102@127.0.0.1:8080") {
		t.Fatalf("task 102 args missing task proxy: %s", args102)
	}

	// 2. Pooled tool reconnect must preserve task config via activeServerConfig()!
	reconnectedCfg, err := tools101[0].(pooledMCPTool).activeServerConfig()
	if err != nil || !strings.Contains(string(reconnectedCfg.Args), "http://t-101@127.0.0.1:8080") {
		t.Fatalf("activeServerConfig dropped task proxy config: cfg=%+v err=%v", reconnectedCfg, err)
	}

	// 3. Reap task 101 on teardownTaskTrafficSuite — closes ONLY cl101, leaving cl102 alive.
	m.teardownTaskTrafficSuite(101)
	deadline := time.Now().Add(2 * time.Second)
	for cl101.closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cl101.closed.Load() != 1 || cl102.closed.Load() != 0 {
		t.Fatalf("expected only task 101 closed (cl101=%d, cl102=%d)", cl101.closed.Load(), cl102.closed.Load())
	}

	// 4. LRU cap (ARTEX_MAX_TASK_BROWSERS=2): acquiring task 103 & 104 evicts oldest (task 102).
	p.mu.Lock()
	if ent102 := p.scopedEntries[mcpPoolKey{serverID: baseBrowser.ID, scope: "task:102"}]; ent102 != nil {
		ent102.setLastUsedForTest(time.Now().Add(-5 * time.Minute).UnixNano())
	}
	p.mu.Unlock()
	if _, err := p.AcquireScoped(ctx, p.browserConfigFn(baseBrowser, 103), ExecPrivilege{}, "task:103"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AcquireScoped(ctx, p.browserConfigFn(baseBrowser, 104), ExecPrivilege{}, "task:104"); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for cl102.closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cl102.closed.Load() != 1 {
		t.Fatalf("expected LRU eviction to close task 102 browser (cl102.closed=%d)", cl102.closed.Load())
	}
}
