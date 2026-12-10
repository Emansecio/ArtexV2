package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

func TestSecurityWave_TestLLMAndSaveProfileSSRF(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal secret body"))
	}))
	t.Cleanup(srv.Close)

	s := &Server{}

	// 1. Loopback and cloud metadata URLs in base_url or proxy must be rejected before any dial.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"loopback_base_url", map[string]any{"provider": "openai", "model": "gpt-4o", "base_url": srv.URL, "api_key": "sk-test", "streaming": false}},
		{"metadata_base_url", map[string]any{"provider": "openai", "model": "gpt-4o", "base_url": "http://169.254.169.254/latest/meta-data", "api_key": "sk-test", "streaming": false}},
		{"loopback_proxy", map[string]any{"provider": "openai", "model": "gpt-4o", "base_url": "https://api.openai.com/v1", "proxy": srv.URL, "api_key": "sk-test", "streaming": false}},
		{"metadata_proxy", map[string]any{"provider": "openai", "model": "gpt-4o", "base_url": "https://api.openai.com/v1", "proxy": "http://169.254.169.254:8080", "api_key": "sk-test", "streaming": false}},
		{"explicit_default_ollama", map[string]any{"provider": "ollama", "model": "llama3.2", "base_url": agent.DefaultOllamaBaseURL, "api_key": "", "streaming": false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := hits.Load()
			resp := postJSON(t, s.testLLM, "/api/llm/test", tc.body)
			if hits.Load() != before {
				t.Fatalf("endpoint was contacted (%d hits)", hits.Load()-before)
			}
			if resp["ok"] != false {
				t.Fatalf("expected ok=false, got %v", resp)
			}
			errMsg, _ := resp["error"].(string)
			if errMsg == "" || strings.Contains(errMsg, "internal secret") {
				t.Fatalf("unexpected refusal error: %q", errMsg)
			}
		})
	}

	// 2. Default Ollama (provider=ollama, base_url="") is allowed via allowDefaultOllamaDial without allowLoopbackModels.
	var ollamaHits atomic.Int32
	fakeOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ollamaHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","model":"llama3.2","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	t.Cleanup(fakeOllama.Close)
	sOllama := &Server{
		modelDialContext: dialTestServerForHosts(
			map[string]string{"127.0.0.1:11434": fakeOllama.Listener.Addr().String()},
			(&net.Dialer{Control: newModelURLGuard(s).blockDial}).DialContext,
		),
	}
	respOllama := postJSON(t, sOllama.testLLM, "/api/llm/test", map[string]any{
		"provider": "ollama", "model": "llama3.2", "base_url": "", "api_key": "", "streaming": false,
	})
	if ollamaHits.Load() != 1 || respOllama["ok"] != true {
		t.Fatalf("default ollama failed: hits=%d resp=%v", ollamaHits.Load(), respOllama)
	}

	// 3. Redirect to loopback or HTTPS->HTTP downgrade must be blocked by guarded http.Client.
	var targetHits atomic.Int32
	internalTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(internalTarget.Close)

	redirSrv, pool := newTestTLSServer(t, []string{"pub.llm.example"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internalTarget.URL+"/v1/chat/completions", http.StatusFound)
	}))
	sRedir := &Server{
		modelRootCAs: pool,
		modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "pub.llm.example" {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return nil, fmt.Errorf("unexpected lookup for %s", host)
		},
		modelDialContext: dialTestServerForHosts(
			map[string]string{"93.184.216.34": redirSrv.Listener.Addr().String()},
			(&net.Dialer{Control: newModelURLGuard(s).blockDial}).DialContext,
		),
	}
	redirResp := postJSON(t, sRedir.testLLM, "/api/llm/test", map[string]any{
		"provider": "openai", "model": "gpt-4o", "base_url": "https://pub.llm.example:" + portOf(t, redirSrv.URL) + "/v1", "api_key": "sk-test", "streaming": false,
	})
	if targetHits.Load() != 0 || redirResp["ok"] != false {
		t.Fatalf("redirect to loopback was not blocked: targetHits=%d resp=%v", targetHits.Load(), redirResp)
	}

	// 4. DNS rebinding: initial lookup sees public IP, dial sees 127.0.0.1 via guard.blockDial.
	rebindSrv, rebindPool := newTestTLSServer(t, []string{"rebind.llm.example"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	_ = rebindSrv
	var lookupCount atomic.Int32
	sRebind := &Server{
		modelRootCAs: rebindPool,
		modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if lookupCount.Add(1) == 1 {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}
	// Dialing 93.184.216.34 isn't routed, and if dialer attempts 127.0.0.1 directly guard.blockDial refuses it.
	rebindGuard := newModelURLGuard(sRebind)
	if err := rebindGuard.blockDial("tcp", "127.0.0.1:443", nil); err == nil {
		t.Fatal("expected blockDial to refuse 127.0.0.1")
	}
	if err := rebindGuard.blockDial("tcp", "169.254.169.254:80", nil); err == nil {
		t.Fatal("expected blockDial to refuse 169.254.169.254")
	}

	// 5. ARTEX_LLM_PRIVATE_ENDPOINTS allows explicit host:port in testLLM, while still blocking 169.254.169.254.
	var privHits atomic.Int32
	privSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		privHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	t.Cleanup(privSrv.Close)
	pu, _ := url.Parse(privSrv.URL)
	t.Setenv(LLMPrivateEndpointsEnv, pu.Host)
	privResp := postJSON(t, (&Server{}).testLLM, "/api/llm/test", map[string]any{
		"provider": "anthropic", "model": "m", "base_url": privSrv.URL, "api_key": "sk-test", "streaming": false,
	})
	if privHits.Load() != 1 || privResp["ok"] != true {
		t.Fatalf("ARTEX_LLM_PRIVATE_ENDPOINTS allowlist failed in testLLM: hits=%d resp=%v", privHits.Load(), privResp)
	}

	// 6. pgSaveProfile rejects 127.0.0.1, 169.254.169.254, and non-http schemes when allowLoopbackModels is false.
	pg := openScratchPGForServerTest(t, "save_profile_ssrf")
	sPG := &Server{m: &Manager{pg: pg}}
	t.Setenv(LLMPrivateEndpointsEnv, "")
	for _, tc := range []struct {
		name    string
		payload map[string]any
	}{
		{"loopback_base_url", map[string]any{"name": "p1", "format": "openai", "model": "gpt-4o", "base_url": "http://127.0.0.1:8080/v1", "api_key": "sk-1"}},
		{"metadata_base_url", map[string]any{"name": "p2", "format": "openai", "model": "gpt-4o", "base_url": "http://169.254.169.254/v1", "api_key": "sk-1"}},
		{"file_scheme_base_url", map[string]any{"name": "p3", "format": "openai", "model": "gpt-4o", "base_url": "file:///etc/passwd", "api_key": "sk-1"}},
		{"loopback_proxy", map[string]any{"name": "p4", "format": "openai", "model": "gpt-4o", "proxy": "http://127.0.0.1:8080", "api_key": "sk-1"}},
		{"socks5_loopback_proxy", map[string]any{"name": "p4b", "format": "openai", "model": "gpt-4o", "proxy": "socks5://127.0.0.1:1080", "api_key": "sk-1"}},
		{"metadata_proxy", map[string]any{"name": "p5", "format": "openai", "model": "gpt-4o", "proxy": "http://169.254.169.254:8080", "api_key": "sk-1"}},
	} {
		t.Run("pgSaveProfile_"+tc.name, func(t *testing.T) {
			b, _ := json.Marshal(tc.payload)
			req := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			sPG.pgSaveProfile(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("pgSaveProfile %s: status=%d body=%s, want 400", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// 7. setLLM rejects 127.0.0.1, 169.254.169.254, and non-http schemes in base_url and proxy when allowLoopbackModels is false.
	for _, tc := range []struct {
		name    string
		payload map[string]any
	}{
		{"loopback_base_url", map[string]any{"provider": "openai", "model": "gpt-4o", "base_url": "http://127.0.0.1:8080/v1", "api_key": "sk-1"}},
		{"metadata_base_url", map[string]any{"provider": "openai", "model": "gpt-4o", "base_url": "http://169.254.169.254/v1", "api_key": "sk-1"}},
		{"file_scheme_base_url", map[string]any{"provider": "openai", "model": "gpt-4o", "base_url": "file:///etc/passwd", "api_key": "sk-1"}},
		{"loopback_proxy", map[string]any{"provider": "openai", "model": "gpt-4o", "proxy": "http://127.0.0.1:8080", "api_key": "sk-1"}},
		{"metadata_proxy", map[string]any{"provider": "openai", "model": "gpt-4o", "proxy": "http://169.254.169.254:8080", "api_key": "sk-1"}},
	} {
		t.Run("setLLM_"+tc.name, func(t *testing.T) {
			b, _ := json.Marshal(tc.payload)
			req := httptest.NewRequest(http.MethodPost, "/api/llm", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			sPG.setLLM(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("setLLM %s: status=%d body=%s, want 400", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
}

func portOf(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

func TestSecurityWave_UpdateFindingReportIDOR(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	task2, err := s.m.CreateTask("second task", "other scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid2, _ := strconv.ParseInt(task2.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = s.m.pg.DeleteFindingsByTask(tid2)
		_ = s.m.pg.DeleteTask(tid2)
	})

	// Seed baseline report via operator console (TaskID == 0).
	opPayload, _ := json.Marshal(map[string]any{
		"finding_id": f.NodeID,
		"report":     "initial operator report",
	})
	resOp, err := s.toolUpdateFindingReport().Call(context.Background(), opPayload, &actool.ToolContext{})
	if err != nil || resOp.IsError {
		t.Fatalf("operator update failed: err=%v out=%s", err, resOp.Flatten())
	}

	// Cross-task agent (TaskID == tid2) must be refused and must NOT modify task 1's finding.
	crossPayload, _ := json.Marshal(map[string]any{
		"finding_id": f.NodeID,
		"report":     "cross-task overwrite attempt",
	})
	crossCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: tid2})
	resCross, err := s.toolUpdateFindingReport().Call(crossCtx, crossPayload, &actool.ToolContext{})
	if err != nil || !resCross.IsError {
		t.Fatalf("expected cross-task update to fail, err=%v isErr=%v out=%s", err, resCross.IsError, resCross.Flatten())
	}
	got, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || got == nil || got.Report != "initial operator report" {
		t.Fatalf("cross-task call altered finding report: got=%+v err=%v", got, err)
	}

	// Same-task agent (TaskID == *got.TaskID) is allowed.
	samePayload, _ := json.Marshal(map[string]any{
		"finding_id": f.NodeID,
		"report":     "same-task updated report",
	})
	sameCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: *got.TaskID})
	resSame, err := s.toolUpdateFindingReport().Call(sameCtx, samePayload, &actool.ToolContext{})
	if err != nil || resSame.IsError {
		t.Fatalf("same-task update failed: err=%v out=%s", err, resSame.Flatten())
	}
	gotAfter, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || gotAfter == nil || gotAfter.Report != "same-task updated report" {
		t.Fatalf("same-task update did not persist: got=%+v err=%v", gotAfter, err)
	}
}

func TestSecurityWave_CustomToolTestInterceptAndSandbox(t *testing.T) {
	g := newGateServer(t)
	pg, ic := g.m.pg, g.m.interceptor

	// 1. Command matching built-in deny rule (rm -rf) is refused with 403 and audited.
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	code, out := g.do(t, "POST", "/api/tools/custom/test", fmt.Sprintf(
		`{"kind":"command","exec":{"command":"touch %s && rm -rf /tmp/artex-nonexistent"}}`, marker,
	))
	if code != http.StatusForbidden {
		t.Fatalf("rm -rf command test: status=%d out=%v, want 403", code, out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("blocked command still executed before 403")
	}
	var auditCount int
	if err := pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE status='denied' AND tool_name='Bash' AND tool_input::text LIKE '%rm -rf%'`).Scan(&auditCount); err != nil || auditCount == 0 {
		t.Fatalf("expected audit log row for denied custom tool test, count=%d err=%v", auditCount, err)
	}

	// 2. Ask rule on enabled tool (Bash) is refused with 403 in non-interactive custom tool test.
	const askSentinel = "ARTEX_CUSTOM_TEST_ASK_PROBE"
	rule, err := pg.CreateInterceptRule("custom test ask probe", "tool_input", "string", askSentinel, "ask", "needs approval", 1000000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteInterceptRule(rule.ID)
		ic.Invalidate()
	})
	ic.Invalidate()

	askMarker := filepath.Join(t.TempDir(), "ask-marker")
	code, out = g.do(t, "POST", "/api/tools/custom/test", fmt.Sprintf(
		`{"kind":"command","exec":{"command":"echo %s > %s"}}`, askSentinel, askMarker,
	))
	if code != http.StatusForbidden || !strings.Contains(fmt.Sprint(out["error"]), "interactive approval") {
		t.Fatalf("ask rule in custom test: status=%d out=%v, want 403 interactive approval refusal", code, out)
	}
	if _, err := os.Stat(askMarker); err == nil {
		t.Fatal("ask-blocked command still executed")
	}

	// 3. Script matching built-in deny rule (requests.delete) is refused with 403.
	code, out = g.do(t, "POST", "/api/tools/custom/test", `{"kind":"script","exec":{"code":"import requests\nrequests.delete('https://example.com/item')"}}`)
	if code != http.StatusForbidden {
		t.Fatalf("script delete rule: status=%d out=%v, want 403", code, out)
	}

	// 4. HTTP matching built-in deny rule (/delete) is refused with 403 without sending any request.
	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	code, out = g.do(t, "POST", "/api/tools/custom/test", fmt.Sprintf(`{"kind":"http","exec":{"url":"%s/delete"}}`, srv.URL))
	if code != http.StatusForbidden || httpHits.Load() != 0 {
		t.Fatalf("http delete rule: status=%d hits=%d out=%v, want 403 and 0 hits", code, httpHits.Load(), out)
	}

	// 5. Enabled custom tool rule targeting tool_name is also enforced.
	priorEnabled, err := ic.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ic.SetEnabledTools(priorEnabled) })
	if err := ic.SetEnabledTools(append(slices.Clone(priorEnabled), "custom_ask_tool")); err != nil {
		t.Fatal(err)
	}
	toolRule, err := pg.CreateInterceptRule("ask custom tool", "tool_name", "string", "custom_ask_tool", "ask", "custom ask", 1000000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteInterceptRule(toolRule.ID)
		ic.Invalidate()
	})
	ic.Invalidate()
	code, out = g.do(t, "POST", "/api/tools/custom/test", `{"key":"custom_ask_tool","kind":"command","exec":{"command":"echo ok"}}`)
	if code != http.StatusForbidden {
		t.Fatalf("enabled custom tool ask rule: status=%d out=%v, want 403", code, out)
	}
}

func TestSecurityWave_RunScriptToolSandboxFallbackAndRecordingProxyNoFallback(t *testing.T) {
	if detectPython() == "" {
		t.Skip("python3 unavailable")
	}
	keyDir := t.TempDir()
	secretPath := filepath.Join(keyDir, jwtKeyFilename)
	if err := os.WriteFile(secretPath, []byte("top-secret-jwt-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	workDir := t.TempDir()
	s := &Server{
		keyDir: keyDir,
		m:      &Manager{dir: workDir},
	}

	// runScriptTool with nil ShellWrapper must still attach the default sandbox denying keyDir secrets.
	script := fmt.Sprintf("try:\n    print(open(%q).read())\nexcept Exception as e:\n    print('ERR:' + type(e).__name__)\n", secretPath)
	execRaw, _ := json.Marshal(scriptExec{Code: script})
	res, err := s.runScriptTool(context.Background(), "script_probe", execRaw, map[string]any{}, &actool.ToolContext{WorkingDir: workDir})
	if err != nil {
		t.Fatalf("runScriptTool error: %v", err)
	}
	out := res.Flatten()
	if strings.Contains(out, "top-secret-jwt-key") {
		t.Fatalf("runScriptTool leaked secret file without caller ShellWrapper: %q", out)
	}
	if !strings.Contains(out, "ERR:") {
		t.Fatalf("expected sandboxed read failure, got: %q", out)
	}

	// httpProxyTransportForTaskCached with UseRecordingProxy=true and no recording proxy running
	// must NOT fall back to spec.Proxy.
	if tr := s.httpProxyTransport(httpExec{UseRecordingProxy: true, Proxy: "http://evil.invalid:9999"}); tr != nil {
		t.Fatalf("expected nil transport when UseRecordingProxy=true and recording proxy is off, got %+v", tr)
	}
}
