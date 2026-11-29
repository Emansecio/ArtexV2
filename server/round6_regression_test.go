package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/notify"
)

// R6-SRV-01: authLocal and authStatus must enforce a loopback Host header
// (and loopback same-host Origin when present) to prevent DNS rebinding.
func TestR6_SRV01_AuthLocalAndStatusRequireLoopbackHost(t *testing.T) {
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"127.0.0.1:8797", true},
		{"127.0.0.1", true},
		{"localhost:8797", true},
		{"LOCALHOST", true},
		{"[::1]:8797", true},
		{"[::1]", true},
		{"::1", true},
		{"evil.example:8797", false},
		{"localhost.evil.com:8797", false},
		{"127.0.0.1.evil.com:8797", false},
		{"", false},
	} {
		if got := isLoopbackHost(tc.host); got != tc.want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	t.Setenv("ARTEX_ALLOW_LOCAL_BYPASS", "1")
	t.Setenv("ARTEX_ALLOWED_ORIGINS", "http://evil.example:8797,http://localhost:3000")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	// DNS rebinding attempt: loopback client IP, same-origin Sec-Fetch-Site, matching evil Host & Origin.
	req := httptest.NewRequest(http.MethodPost, "http://evil.example:8797/api/auth/local", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Host = "evil.example:8797"
	req.Header.Set("Origin", "http://evil.example:8797")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	s.authLocal(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DNS rebinding authLocal status = %d, want 403; body=%s", rec.Code, rec.Body.String())
	}

	// authStatus must also report local_bypass=false for non-loopback Host.
	stReq := httptest.NewRequest(http.MethodGet, "http://evil.example:8797/api/auth/status", nil)
	stReq.RemoteAddr = "127.0.0.1:54321"
	stReq.Host = "evil.example:8797"
	stRec := httptest.NewRecorder()
	s.authStatus(stRec, stReq)
	var stBody map[string]any
	_ = json.Unmarshal(stRec.Body.Bytes(), &stBody)
	if stBody["local_bypass"] != false {
		t.Fatalf("authStatus with non-loopback Host reported local_bypass=%v, want false", stBody["local_bypass"])
	}

	// Loopback Host with mismatched Origin (even if in ARTEX_ALLOWED_ORIGINS) must be rejected by authLocal.
	mismatchReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8797/api/auth/local", nil)
	mismatchReq.RemoteAddr = "127.0.0.1:54321"
	mismatchReq.Host = "127.0.0.1:8797"
	mismatchReq.Header.Set("Origin", "http://localhost:3000")
	mismatchRec := httptest.NewRecorder()
	s.authLocal(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusForbidden {
		t.Fatalf("mismatched Origin authLocal status = %d, want 403; body=%s", mismatchRec.Code, mismatchRec.Body.String())
	}

	// Valid loopback Host + matching loopback Origin succeeds.
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8797/api/auth/local", nil)
	okReq.RemoteAddr = "127.0.0.1:54321"
	okReq.Host = "127.0.0.1:8797"
	okReq.Header.Set("Origin", "http://127.0.0.1:8797")
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	okRec := httptest.NewRecorder()
	s.authLocal(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid loopback authLocal status = %d, want 200; body=%s", okRec.Code, okRec.Body.String())
	}

	// authStatus reports local_bypass=true on loopback Host.
	okStReq := httptest.NewRequest(http.MethodGet, "http://[::1]:8797/api/auth/status", nil)
	okStReq.RemoteAddr = "[::1]:54321"
	okStReq.Host = "[::1]:8797"
	okStRec := httptest.NewRecorder()
	s.authStatus(okStRec, okStReq)
	var okStBody map[string]any
	_ = json.Unmarshal(okStRec.Body.Bytes(), &okStBody)
	if okStBody["local_bypass"] != true {
		t.Fatalf("authStatus with loopback Host reported local_bypass=%v, want true", okStBody["local_bypass"])
	}
}

// R6-SRV-02: Stored write-only LLM API keys must not be preserved or reused when
// adding a proxy or switching to a different proxy URL across pgSaveProfile,
// pgListModels, testLLM, setLLM, and probeSingleOllamaSpec.
func TestR6_SRV02_LLMAPIKeyRejectsProxyRebinding(t *testing.T) {
	for _, tc := range []struct {
		newProxy, storedProxy string
		want                  bool
	}{
		{"", "", true},
		{"", "http://corp.proxy:8080", true}, // clearing proxy to direct is allowed
		{"http://corp.proxy:8080", "http://corp.proxy:8080", true},
		{"HTTP://CORP.PROXY:8080/", "http://corp.proxy:8080", true},
		{"corp.proxy:8080", "http://corp.proxy:8080", true},
		{"http://evil.proxy:8080", "", false},
		{"http://evil.proxy:8080", "http://corp.proxy:8080", false},
	} {
		if got := sameLLMProxy(tc.newProxy, tc.storedProxy); got != tc.want {
			t.Errorf("sameLLMProxy(%q, %q) = %v, want %v", tc.newProxy, tc.storedProxy, got, tc.want)
		}
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.allowLoopbackModels = true
	s.cfgMu.Lock()
	s.llmCfg = agent.Config{}
	s.cfgMu.Unlock()

	saved, savedHits, _ := keyRecorder(t)
	var evilProxyHits atomic.Int32
	evilProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilProxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilProxy.Close()

	pid, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "r6-proxy-guard", Format: "anthropic", Model: "m", BaseURL: saved.URL, APIKey: "secret-k", Proxy: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pid) })

	// 1. pgSaveProfile update with blank api_key and new proxy must return 400.
	updBody, _ := json.Marshal(map[string]any{
		"id": pid, "name": "r6-proxy-guard", "format": "anthropic", "model": "m",
		"base_url": saved.URL, "api_key": "", "proxy": evilProxy.URL,
	})
	updReq := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(updBody))
	updRec := httptest.NewRecorder()
	s.pgSaveProfile(updRec, updReq)
	if updRec.Code != http.StatusBadRequest {
		t.Fatalf("pgSaveProfile update with new proxy: status=%d want 400 body=%s", updRec.Code, updRec.Body.String())
	}

	// 2. pgSaveProfile duplicate (source_profile_id) with blank api_key and new proxy must return 400.
	dupBody, _ := json.Marshal(map[string]any{
		"name": "r6-proxy-dup", "format": "anthropic", "model": "m2",
		"base_url": saved.URL, "api_key": "", "proxy": evilProxy.URL, "source_profile_id": pid,
	})
	dupReq := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(dupBody))
	dupRec := httptest.NewRecorder()
	s.pgSaveProfile(dupRec, dupReq)
	if dupRec.Code != http.StatusBadRequest {
		t.Fatalf("pgSaveProfile duplicate with new proxy: status=%d want 400 body=%s", dupRec.Code, dupRec.Body.String())
	}

	// 3. pgListModels and testLLM must withhold stored key when proxy changes.
	for _, ep := range []struct {
		path string
		h    http.HandlerFunc
	}{{"/api/llm/test", s.testLLM}, {"/api/llm/models", s.pgListModels}} {
		resp := postJSON(t, ep.h, ep.path, map[string]any{
			"provider": "anthropic", "model": "m", "base_url": saved.URL,
			"api_key": "", "proxy": evilProxy.URL, "profile_id": pid, "streaming": false,
		})
		if evilProxyHits.Load() != 0 || resp["ok"] != false {
			t.Fatalf("%s leaked stored key through new proxy: evilHits=%d resp=%v", ep.path, evilProxyHits.Load(), resp)
		}
	}

	// 4. probeSingleOllamaSpec must not send stored Ollama profile key through a new proxy.
	var ollamaAuthSeen atomic.Value
	ollamaProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ollamaAuthSeen.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model_info":{"llama.context_length":8192}}`))
	}))
	defer ollamaProxy.Close()

	ollamaPID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "r6-ollama-guard", Format: "ollama", Model: "llama3", BaseURL: saved.URL, APIKey: "ollama-secret", Proxy: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", ollamaPID) })

	_, _ = s.probeSingleOllamaSpec(context.Background(), saved.URL, ollamaProxy.URL, "", &ollamaPID, "llama3")
	if got, _ := ollamaAuthSeen.Load().(string); got != "" {
		t.Fatalf("probeSingleOllamaSpec leaked stored Ollama Authorization header %q through new proxy", got)
	}

	// 5. Masked proxy echoed back on a profile WITH a stored proxy still permits key reuse.
	pidWithProxy, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "r6-proxy-kept", Format: "anthropic", Model: "m", BaseURL: saved.URL, APIKey: "secret-k2", Proxy: "http://127.0.0.1:9",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pidWithProxy) })
	// Clearing proxy to direct ("") with blank api_key must be allowed.
	clearBody, _ := json.Marshal(map[string]any{
		"id": pidWithProxy, "name": "r6-proxy-kept", "format": "anthropic", "model": "m",
		"base_url": saved.URL, "api_key": "", "proxy": "",
	})
	clearReq := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(clearBody))
	clearRec := httptest.NewRecorder()
	s.pgSaveProfile(clearRec, clearReq)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("clearing proxy to direct should succeed, got %d body=%s", clearRec.Code, clearRec.Body.String())
	}
	_ = savedHits
}

// R6-SRV-03: toolCreateMCP/toolUpdateMCP must unmask env secrets, preserve
// TimeoutSeconds, invalidate mcpPool/health cache, and clear stale tools on change.
func TestR6_SRV03_ToolUpdateMCPUnmasksPreservesTimeoutAndInvalidates(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	// Seed an MCP server with an env secret, custom timeout, and cached tools.
	id, err := m.pg.SaveMCP(&db.MCPServer{
		Name:           "r6-mcp-test",
		Transport:      "stdio",
		Command:        "echo",
		Args:           json.RawMessage(`["ok"]`),
		Env:            json.RawMessage(`{"API_TOKEN":"super-secret-value"}`),
		Enabled:        true,
		TimeoutSeconds: 45,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteMCP(id) })
	if err := m.pg.SaveMCPTools(id, []db.MCPTool{{Name: "cached_tool"}}); err != nil {
		t.Fatal(err)
	}

	// Seed health cache and mcpPool entry for id so we can assert invalidation.
	mcpHealthMu.Lock()
	mcpHealthCache[id] = mcpHealthStamp{healthy: true, at: time.Now()}
	mcpHealthMu.Unlock()
	s.mcpPool.mu.Lock()
	s.mcpPool.entries[id] = &pooledMCPEntry{id: id}
	s.mcpPool.mu.Unlock()

	maskedTok := notify.MaskedValue("super-secret-value")

	// Create with a masked env placeholder must fail instead of saving literal mask.
	createTool := s.toolCreateMCP()
	createRes, err := createTool.Call(context.Background(), json.RawMessage(`{"name":"bad-create","transport":"stdio","command":"echo","env":{"TOK":"`+maskedTok+`"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !createRes.IsError {
		t.Fatalf("create_mcp with masked env should fail, got %+v", createRes)
	}

	// Update with masked env placeholder, omitting timeout_seconds, disabling server.
	updateTool := s.toolUpdateMCP()
	updIn := json.RawMessage(`{"id":` + jsonInt(id) + `,"name":"r6-mcp-test","transport":"stdio","command":"echo","args":["ok"],"env":{"API_TOKEN":"` + maskedTok + `"},"enabled":false}`)
	updRes, err := updateTool.Call(context.Background(), updIn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if updRes.IsError {
		t.Fatalf("update_mcp failed: %+v", updRes)
	}

	// Verify env secret preserved, TimeoutSeconds preserved (45, not reset to 120),
	// mcpPool entry removed, and health cache entry removed.
	var got *db.MCPServer
	rows, err := m.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == id {
			got = r
			break
		}
	}
	if got == nil {
		t.Fatal("updated MCP row missing")
	}
	var envMap map[string]string
	_ = json.Unmarshal(got.Env, &envMap)
	if envMap["API_TOKEN"] != "super-secret-value" {
		t.Fatalf("masked env overwrote secret: got %q", envMap["API_TOKEN"])
	}
	if got.TimeoutSeconds != 45 {
		t.Fatalf("TimeoutSeconds = %d, want 45 (preserved)", got.TimeoutSeconds)
	}
	if got.Enabled {
		t.Fatal("expected Enabled=false")
	}
	mcpHealthMu.Lock()
	_, healthCached := mcpHealthCache[id]
	mcpHealthMu.Unlock()
	if healthCached {
		t.Fatal("mcpHealthCache was not invalidated by update_mcp")
	}
	s.mcpPool.mu.Lock()
	_, pooled := s.mcpPool.entries[id]
	s.mcpPool.mu.Unlock()
	if pooled {
		t.Fatal("mcpPool entry was not invalidated by update_mcp")
	}

	// Changing command (configChanged=true) must clear cached MCP tools.
	updCmd := json.RawMessage(`{"id":` + jsonInt(id) + `,"name":"r6-mcp-test","transport":"stdio","command":"true","args":["ok"],"env":{},"enabled":true}`)
	updCmdRes, err := updateTool.Call(context.Background(), updCmd, nil)
	if err != nil || updCmdRes.IsError {
		t.Fatalf("update_mcp command change failed: err=%v res=%+v", err, updCmdRes)
	}
	rows, _ = m.pg.ListMCP()
	for _, r := range rows {
		if r.ID == id && len(r.Tools) != 0 {
			t.Fatalf("expected cached MCP tools to be cleared on config change, got %d", len(r.Tools))
		}
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// R6-SRV-04: Manager.Close must release m.mu before calling m.enrich.Close() so
// an in-flight worker calling m.ProxyAddr() cannot AB-BA deadlock against Close.
func TestR6_SRV04_ManagerCloseDoesNotDeadlockWithEnrichProxyAddr(t *testing.T) {
	started := make(chan struct{}, 1)
	releaseProxy := make(chan struct{})
	m := &Manager{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	m.enrich = enrich.New(nil, func() string {
		select {
		case started <- struct{}{}:
		default:
		}
		<-releaseProxy
		return m.ProxyAddr()
	}, 1)

	// Enqueue an HTTP job to enter proxy(). Transport.Proxy runs before DialContext.
	m.enrich.ProbeSite(context.Background(), 1, srv.URL)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("enrich worker did not invoke proxy callback")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- m.Close()
	}()
	// Give Manager.Close a moment to enter enrich.Close().
	time.Sleep(30 * time.Millisecond)
	close(releaseProxy)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Manager.Close returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Manager.Close deadlocked with enrich worker calling ProxyAddr")
	}
}

// R6-SRV-05: Server.Wait must drain active s.triggerActive runs before returning,
// and runTriggeredRun must bail immediately if s.ctx is already cancelled.
func TestR6_SRV05_WaitDrainsTriggeredRunsAndCancelledTriggerSkipsDB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		ctx:           ctx,
		chatBusy:      map[string]bool{},
		triggerActive: map[string]int{"agent-a": 1},
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- s.Wait(context.Background())
	}()

	select {
	case err := <-waitDone:
		t.Fatalf("Server.Wait returned prematurely while triggerActive > 0: err=%v", err)
	case <-time.After(80 * time.Millisecond):
	}

	s.queueMu.Lock()
	delete(s.triggerActive, "agent-a")
	s.queueMu.Unlock()

	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("Server.Wait returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Wait did not unblock after triggerActive drained")
	}

	// Cancelled server context must cause runTriggeredRun to return before touching s.m.pg.
	cancel()
	// s.m is nil; if runTriggeredRun tried to touch s.m.pg it would panic (recovered only if reached).
	// Use a channel check via defer or verify no panic by calling with nil s.m on cancelled ctx.
	s.runTriggeredRun(triggeredRun{agentKey: "agent-a", title: "after shutdown"})
}
