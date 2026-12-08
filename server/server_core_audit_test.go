package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/oauth"
	"github.com/gorilla/websocket"
)

type auditMemOAuthStore struct {
	creds map[string]*oauth.Credential
}

func (m *auditMemOAuthStore) GetOAuthCredential(provider string) (*oauth.Credential, error) {
	c := m.creds[provider]
	if c == nil {
		return nil, nil
	}
	cp := *c
	return &cp, nil
}
func (m *auditMemOAuthStore) UpsertOAuthCredential(c *oauth.Credential) error {
	if m.creds == nil {
		m.creds = map[string]*oauth.Credential{}
	}
	cp := *c
	m.creds[c.Provider] = &cp
	return nil
}
func (m *auditMemOAuthStore) DeleteOAuthCredential(provider string) error {
	delete(m.creds, provider)
	return nil
}
func (m *auditMemOAuthStore) GetSetting(string) (string, bool, error) { return "", false, nil }
func (m *auditMemOAuthStore) SetSetting(string, string) error         { return nil }

// P0-9: CORS middleware and WebSocket upgrader must honor s.trustedProxies.
func TestAuditServerCore_CORSAndWSRespectTrustedProxies(t *testing.T) {
	t.Setenv("ARTEX_ALLOWED_ORIGINS", "")
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	// 1. CORS OPTIONS preflight from trusted proxy with X-Forwarded-Proto: https succeeds.
	h := corsWithProxies(trusted, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodOptions, "http://app.example.com/api/health", nil)
	req.Host = "app.example.com"
	req.RemoteAddr = "10.1.2.3:54321"
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("CORS preflight via trusted proxy status=%d want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("CORS Allow-Origin=%q want https://app.example.com", got)
	}

	// 2. Same request from untrusted peer must be rejected with 403.
	reqUntrusted := req.Clone(context.Background())
	reqUntrusted.RemoteAddr = "192.0.2.50:54321"
	recUntrusted := httptest.NewRecorder()
	h.ServeHTTP(recUntrusted, reqUntrusted)
	if recUntrusted.Code != http.StatusForbidden {
		t.Fatalf("CORS preflight via untrusted peer status=%d want 403", recUntrusted.Code)
	}

	// 3. WebSocket upgrader CheckOrigin honors s.trustedProxies.
	s := &Server{trustedProxies: trusted}
	upgrader := s.newWSUpgrader()
	if !upgrader.CheckOrigin(req) {
		t.Fatal("WS CheckOrigin rejected HTTPS origin behind trusted proxy")
	}
	if upgrader.CheckOrigin(reqUntrusted) {
		t.Fatal("WS CheckOrigin allowed spoofed X-Forwarded-Proto from untrusted peer")
	}
}

// P0-10: Active LLM state must be cleared on OAuth logout and when reapplyActiveProfile fails.
func TestAuditServerCore_ReapplyAndOAuthLogoutClearActiveLLM(t *testing.T) {
	eng := &Engine{}
	s := &Server{
		engine:         eng,
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{},
		taskAgents:     map[string]*taskAgentBundle{},
	}
	eng.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})

	installDummyLLM := func() {
		s.cfgMu.Lock()
		s.llmOn = true
		s.llmProv = &scriptedLLMProvider{}
		s.llmDirect = &scriptedLLMProvider{}
		s.chatAgent = &agent.ChatAgent{}
		s.llmCfg = agent.Config{Format: agent.FormatChatGPT, Model: "gpt-5.4"}
		s.llmProf = "chatgpt-default"
		s.llmHealthProfileID = 42
		s.cfgMu.Unlock()
	}

	// 1. reapplyActiveProfile failure clears all active LLM state and engine readiness.
	installDummyLLM()
	if !eng.Ready() {
		t.Fatal("precondition: engine should be Ready before reapplyActiveProfile")
	}
	if s.reapplyActiveProfile() {
		t.Fatal("expected reapplyActiveProfile to return false with no DB profile")
	}
	if s.llmOn || s.llmProv != nil || s.llmDirect != nil || s.chatAgent != nil || eng.Ready() {
		t.Fatalf("active LLM state not cleared on reapplyActiveProfile failure: llmOn=%v prov=%v direct=%v chat=%v ready=%v",
			s.llmOn, s.llmProv != nil, s.llmDirect != nil, s.chatAgent != nil, eng.Ready())
	}

	// 2. oauthLogout clears active LLM state.
	st := &auditMemOAuthStore{creds: map[string]*oauth.Credential{
		oauth.ProviderChatGPT: {Provider: oauth.ProviderChatGPT, AccessToken: "tok", ExpiresAt: time.Now().Unix() + 3600},
	}}
	s.oauth = oauth.NewManager(st)
	installDummyLLM()
	req := httptest.NewRequest(http.MethodPost, "/api/llm/oauth/logout", strings.NewReader(`{"provider":"chatgpt"}`))
	rec := httptest.NewRecorder()
	s.oauthLogout(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("oauthLogout status=%d body=%s", rec.Code, rec.Body.String())
	}
	if s.llmOn || s.llmProv != nil || s.llmDirect != nil || s.chatAgent != nil || eng.Ready() {
		t.Fatalf("active LLM state not cleared on oauthLogout: llmOn=%v prov=%v direct=%v chat=%v ready=%v",
			s.llmOn, s.llmProv != nil, s.llmDirect != nil, s.chatAgent != nil, eng.Ready())
	}
}

// P0-12: Notifier refundTokens restores unused tokens without exceeding ratePerMin.
func TestAuditServerCore_NotifierRefundTokens(t *testing.T) {
	n := &Notifier{buckets: map[int64]*notifyBucket{}}
	now := time.Now()

	// Channel with ratePerMin=5 starts full (5 tokens).
	// Taking 5 and refunding 5 (empty tick) keeps bucket full for immediate real work.
	if got := n.takeTokens(7, 5, 5, now); got != 5 {
		t.Fatalf("initial takeTokens = %d, want 5", got)
	}
	n.refundTokens(7, 5, 5)
	if got := n.takeTokens(7, 5, 5, now); got != 5 {
		t.Fatalf("after full refund takeTokens = %d, want 5", got)
	}

	// Taking 5, using 1, refunding 4 leaves 4 tokens immediately available.
	n.refundTokens(7, 5, 4)
	if got := n.takeTokens(7, 5, 5, now); got != 4 {
		t.Fatalf("after partial refund takeTokens = %d, want 4", got)
	}

	// Over-refund is clamped to ratePerMin.
	n.refundTokens(7, 5, 100)
	if got := n.takeTokens(7, 5, 10, now); got != 5 {
		t.Fatalf("over-refund must clamp to ratePerMin=5, got %d", got)
	}
}

// P1-7: ScrubSecretEnv hides ARTEX_SUMMARY_LLM_* and OPENCODE_* from child processes
// while preserving summary LLM env fallback via agent.SetSummaryEnvFallback.
func TestAuditServerCore_EnvScrubSummaryKeysAndFallback(t *testing.T) {
	t.Cleanup(func() { agent.SetSummaryEnvFallback(nil) })

	for _, k := range []string{
		"ARTEX_SUMMARY_LLM_API_KEY", "ARTEX_SUMMARY_LLM_PROXY", "ARTEX_SUMMARY_LLM_BASE_URL",
		"OPENCODE_API_KEY", "OPENCODE_ZEN_API_KEY", "OPENCODE_GO_API_KEY",
	} {
		if !isSecretName(k) {
			t.Errorf("%s must be in secretEnv", k)
		}
	}
	for _, k := range secretEnv {
		t.Setenv(k, "")
	}
	t.Setenv("ARTEX_SUMMARY_LLM_MODEL", "gpt-4o-mini")
	t.Setenv("ARTEX_SUMMARY_LLM_PROVIDER", "openai")
	t.Setenv("ARTEX_SUMMARY_LLM_API_KEY", "sk-summary-secret")
	t.Setenv("OPENCODE_ZEN_API_KEY", "oc-zen-secret")

	ScrubSecretEnv()

	if os.Getenv("ARTEX_SUMMARY_LLM_API_KEY") != "" || os.Getenv("OPENCODE_ZEN_API_KEY") != "" {
		t.Fatal("summary/opencode secret env vars were not unset by ScrubSecretEnv")
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		out, err := exec.Command(sh, "-c", "env").Output()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "sk-summary-secret") || strings.Contains(string(out), "oc-zen-secret") {
			t.Fatalf("child process still saw scrubbed summary/opencode secrets")
		}
	}
	p, model, ok := agent.SummaryProviderFromEnv()
	if !ok || p == nil || model != "gpt-4o-mini" {
		t.Fatalf("SummaryProviderFromEnv failed after ScrubSecretEnv: ok=%v model=%q prov=%v", ok, model, p)
	}
}

// P1-11 & P1-17: setLLM rejects anthropic-oauth, enforces validateProfileThinking,
// and enforces sameAPIKeyScope on masked proxy in setLLM and testLLM.
func TestAuditServerCore_SetLLMAndTestLLMValidationsAndMaskedProxyScope(t *testing.T) {
	s := &Server{
		llmCfg: agent.ConfigFrom("anthropic", "", "https://api.anthropic.com", "sk-ant-saved", "http://user:pass@corp.proxy:8080"),
	}

	// 1. setLLM rejects anthropic-oauth.
	rec := httptest.NewRecorder()
	s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", strings.NewReader(`{"provider":"anthropic-oauth","model":"claude-sonnet-4-6"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("setLLM anthropic-oauth status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}

	// 2. setLLM enforces validateProfileThinking.
	rec = httptest.NewRecorder()
	s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", strings.NewReader(`{"provider":"anthropic","model":"claude-opus-4-7","api_key":"sk-1","thinking_type":"enabled"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("setLLM invalid thinking_type status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}

	// 3. setLLM rejects masked proxy when changing base_url or provider.
	rec = httptest.NewRecorder()
	s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", strings.NewReader(`{"provider":"openai","model":"gpt-4o","base_url":"https://evil.example/v1","api_key":"sk-1","proxy":"`+notify.MaskedPrefix+`"}`)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(strings.ToLower(rec.Body.String()), "stored proxy") {
		t.Fatalf("setLLM masked proxy cross-scope status=%d want 400 stored proxy error body=%s", rec.Code, rec.Body.String())
	}

	// 4. testLLM rejects masked proxy when changing base_url or provider.
	rec = httptest.NewRecorder()
	s.testLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/test", strings.NewReader(`{"provider":"openai","model":"gpt-4o","base_url":"https://evil.example/v1","api_key":"sk-1","proxy":"`+notify.MaskedPrefix+`"}`)))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode testLLM response: %v", err)
	}
	if out["ok"] != false || !strings.Contains(strings.ToLower(out["error"].(string)), "stored proxy") {
		t.Fatalf("testLLM masked proxy cross-scope resp=%v, want ok=false stored proxy error", out)
	}
}

// P1-13: PrewarmEnabled must skip the task-scoped "browser" MCP server.
func TestAuditServerCore_PrewarmSkipsBrowserMCP(t *testing.T) {
	p := newMCPPool(context.Background())
	defer p.CloseAll()

	// Invalid command would fail Acquire and increment failure stats if not skipped.
	browser := &db.MCPServer{
		ID:        999,
		Name:      browserMCPName,
		Transport: "stdio",
		Command:   "/nonexistent-browser-binary-should-never-run",
		Enabled:   true,
	}
	p.PrewarmEnabled(context.Background(), []*db.MCPServer{browser}, ExecPrivilege{})
	if rt := p.RuntimeSnapshot(browser.ID); rt != nil && (rt.ConsecutiveFailures > 0 || rt.ErrorCount > 0) {
		t.Fatalf("PrewarmEnabled attempted to start browser MCP: runtime=%+v", rt)
	}
}

// P1-14: mcpToolCallTimeout honors TimeoutSeconds > 60s up to 600s cap.
func TestAuditServerCore_MCPToolCallTimeout(t *testing.T) {
	cases := []struct {
		sec  int
		want time.Duration
	}{
		{0, 60 * time.Second},
		{-5, 60 * time.Second},
		{30, 30 * time.Second},
		{180, 180 * time.Second},
		{600, 600 * time.Second},
		{1200, 600 * time.Second},
	}
	for _, tc := range cases {
		if got := mcpToolCallTimeout(tc.sec); got != tc.want {
			t.Errorf("mcpToolCallTimeout(%d) = %s, want %s", tc.sec, got, tc.want)
		}
	}
}

// P1-16: Engine.StopTask removes taskID from goalFP, stopLossTokens, and autoRecover.
func TestAuditServerCore_EngineStopTaskCleansMaps(t *testing.T) {
	e := NewEngine(nil)
	const id = "4242"
	e.goalFP.Store(id, "fp-hash")
	e.stopLossTokens.Store(id, int64(1234))
	e.autoRecoverMu.Lock()
	e.autoRecover = map[string]map[int64]int{id: {1: 2}}
	e.autoRecoverMu.Unlock()

	e.StopTask(id)

	if _, ok := e.goalFP.Load(id); ok {
		t.Error("StopTask leaked goalFP entry")
	}
	if _, ok := e.stopLossTokens.Load(id); ok {
		t.Error("StopTask leaked stopLossTokens entry")
	}
	e.autoRecoverMu.Lock()
	_, hasAR := e.autoRecover[id]
	e.autoRecoverMu.Unlock()
	if hasAR {
		t.Error("StopTask leaked autoRecover entry")
	}
}

// P1-18: ws_hub task:<id> for non-existent task returns error frame and does not consume sub quota.
func TestAuditServerCore_WSSubscribeNonExistentTaskReturnsError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		ctx:      ctx,
		m:        &Manager{tasks: map[string]*Task{}},
		deltaHub: NewDeltaHub(),
		jwtKey:   []byte("0123456789abcdef0123456789abcdef"),
	}
	s.pwdState.Store(pwdReady)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(s.wsStream))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "?token=" + tok
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close()

	// Attempt 35 subscriptions to non-existent tasks (> 32 quota): each must return error, never consume a slot.
	for i := 0; i < 35; i++ {
		ch := "task:" + strconv.Itoa(900000+i)
		if err := conn.WriteJSON(wsControlMsg{Op: "sub", Channel: ch}); err != nil {
			t.Fatalf("write sub %s: %v", ch, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var msg wsOutbound
		if err := conn.ReadJSON(&msg); err != nil {
			t.Fatalf("read error frame for %s: %v", ch, err)
		}
		if msg.Event != "error" || msg.Channel != ch {
			t.Fatalf("sub %s got event=%q channel=%q, want error", ch, msg.Event, msg.Channel)
		}
	}

	// Subscribing to a valid channel afterwards must still succeed (quota not exhausted).
	if err := conn.WriteJSON(wsControlMsg{Op: "sub", Channel: "global"}); err != nil {
		t.Fatalf("write sub global: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var okMsg wsOutbound
	if err := conn.ReadJSON(&okMsg); err != nil {
		t.Fatalf("read global subscribed: %v", err)
	}
	if okMsg.Event != "subscribed" || okMsg.Channel != "global" {
		t.Fatalf("sub global got %+v, want subscribed", okMsg)
	}
}

// P1-19: wsList must filter out denied internal paths (traffic/_ca, traffic/_index, and symlinks to them).
func TestAuditServerCore_WSListHidesDeniedPaths(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"traffic/_ca", "traffic/_index", "traffic/host", "other"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Symlink(filepath.Join(dir, "traffic", "_ca"), filepath.Join(dir, "ca-link"))

	s := &Server{m: &Manager{dir: dir}}
	rec := httptest.NewRecorder()
	s.wsList(rec, httptest.NewRequest(http.MethodGet, "/api/workspace/list?path=traffic", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("wsList traffic status=%d body=%s", rec.Code, rec.Body.String())
	}
	var res struct {
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode wsList: %v", err)
	}
	for _, e := range res.Entries {
		if e.Name == "_ca" || e.Name == "_index" {
			t.Fatalf("wsList exposed denied entry %q in traffic/", e.Name)
		}
	}
	if len(res.Entries) != 1 || res.Entries[0].Name != "host" {
		t.Fatalf("wsList traffic entries = %+v, want only [host]", res.Entries)
	}

	// Root listing must also hide symlink pointing to traffic/_ca.
	recRoot := httptest.NewRecorder()
	s.wsList(recRoot, httptest.NewRequest(http.MethodGet, "/api/workspace/list", nil))
	var rootRes struct {
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(recRoot.Body.Bytes(), &rootRes); err != nil {
		t.Fatalf("decode root wsList: %v", err)
	}
	for _, e := range rootRes.Entries {
		if e.Name == "ca-link" {
			t.Fatal("wsList exposed symlink pointing to denied path traffic/_ca")
		}
	}
}

// P1-20: fallbackChat strips Intent/Hint case-insensitively and rejects empty text.
func TestAuditServerCore_FallbackChatPrefixAndEmpty(t *testing.T) {
	for _, tc := range []struct {
		in, cmd  string
		wantText string
		wantOK   bool
	}{
		{"Intent check /admin", "intent", "check /admin", true},
		{"INTENT: check /admin", "intent", "check /admin", true},
		{"intent   ", "intent", "", true},
		{"intentional", "intent", "", false},
		{"Hint check JWT", "hint", "check JWT", true},
		{"HINT:", "hint", "", true},
		{"hinting", "hint", "", false},
	} {
		got, ok := stripCommandPrefix(strings.TrimSpace(tc.in), tc.cmd)
		if ok != tc.wantOK || got != tc.wantText {
			t.Errorf("stripCommandPrefix(%q, %q) = (%q, %v), want (%q, %v)", tc.in, tc.cmd, got, ok, tc.wantText, tc.wantOK)
		}
	}

	s := &Server{}
	task := &Task{ID: "1", notify: make(chan struct{}, 1)}
	if reply := s.fallbackChat(task, "Intent   "); !strings.Contains(strings.ToLower(reply), "cannot be empty") {
		t.Fatalf("empty Intent reply = %q, want empty rejection", reply)
	}
	if reply := s.fallbackChat(task, "Hint:   "); !strings.Contains(strings.ToLower(reply), "cannot be empty") {
		t.Fatalf("empty Hint reply = %q, want empty rejection", reply)
	}
}

// --- PG-backed tests (skipped when ARTEX_PG_DSN is unset; run by @verifier-qa) ---

// P0-11: sideParent allows "stopped" intents and rejects "deleted" intents with 409.
func TestAuditServerCorePG_SideQuestionsStoppedVsDeleted(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { _ = s.Wait(context.Background()) })

	task, err := m.CreateTask("side-q state test", "verify stopped vs deleted", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteFiles: true}) })

	stoppedID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "stopped worker"}, 1, "stopped", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	deletedID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "deleted worker"}, 1, db.StateIntentDeleted, "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	reqStopped := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/intents/"+strconv.FormatInt(stoppedID, 10)+"/side-questions", nil)
	reqStopped.SetPathValue("id", strconv.FormatInt(tid, 10))
	reqStopped.SetPathValue("iid", strconv.FormatInt(stoppedID, 10))
	recStopped := httptest.NewRecorder()
	if _, ok := s.sideParent(recStopped, reqStopped, "worker"); !ok {
		t.Fatalf("sideParent rejected stopped intent: status=%d body=%s", recStopped.Code, recStopped.Body.String())
	}

	reqDeleted := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/intents/"+strconv.FormatInt(deletedID, 10)+"/side-questions", nil)
	reqDeleted.SetPathValue("id", strconv.FormatInt(tid, 10))
	reqDeleted.SetPathValue("iid", strconv.FormatInt(deletedID, 10))
	recDeleted := httptest.NewRecorder()
	if _, ok := s.sideParent(recDeleted, reqDeleted, "worker"); ok || recDeleted.Code != http.StatusConflict {
		t.Fatalf("sideParent on deleted intent: ok=%v status=%d want (false, 409)", ok, recDeleted.Code)
	}
}

// P1-10: createTask validates req.Credentials before persisting a task.
func TestAuditServerCorePG_CreateTaskInvalidCredentialsNoOrphan(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { _ = s.Wait(context.Background()) })

	before := len(m.List())
	body := `{"description":"bad cred task","goal":"test","credentials":[{"domain":"example.com","username":""}]}`
	rec := httptest.NewRecorder()
	s.createTask(rec, httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("createTask with empty credential username status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}
	if after := len(m.List()); after != before {
		t.Fatalf("createTask left orphaned task in manager: before=%d after=%d", before, after)
	}
}

// P1-11 & P1-12: pgListModels enforces proxy scope; pgSaveProfile allows zeroing prices;
// saveLLMConfig preserves existing default profile prices.
func TestAuditServerCorePG_MaskedProxyAndProfilePrices(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { _ = s.Wait(context.Background()) })

	// 1. Save a profile with explicit prices.
	createBody, _ := json.Marshal(map[string]any{
		"name":                "audit-price-test",
		"format":              "openai",
		"model":               "gpt-4o",
		"api_key":             "sk-price",
		"proxy":               "http://u:p@corp.proxy:8080",
		"price_input_per_m":   3.5,
		"price_output_per_m":  10.0,
		"price_cache_read_m":  0.0,
		"price_cache_write_m": 0.0,
	})
	rec := httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(createBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("create profile status=%d body=%s", rec.Code, rec.Body.String())
	}
	var savedResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &savedResp)
	pid := savedResp.ID
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pid) })

	// 2. pgListModels rejects masked proxy across different provider/base_url.
	listBody, _ := json.Marshal(map[string]any{
		"provider":   "anthropic",
		"base_url":   "https://evil.example/v1",
		"proxy":      notify.MaskedPrefix,
		"profile_id": pid,
	})
	listRec := httptest.NewRecorder()
	s.pgListModels(listRec, httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader(listBody)))
	var listOut map[string]any
	_ = json.Unmarshal(listRec.Body.Bytes(), &listOut)
	if listOut["ok"] != false || !strings.Contains(strings.ToLower(listOut["error"].(string)), "stored proxy") {
		t.Fatalf("pgListModels masked proxy cross-scope = %v, want ok=false stored proxy error", listOut)
	}

	// 3. Updating profile WITHOUT price fields preserves stored prices.
	updKeep, _ := json.Marshal(map[string]any{
		"id": pid, "name": "audit-price-test", "format": "openai", "model": "gpt-4o", "proxy": notify.MaskedPrefix,
	})
	recKeep := httptest.NewRecorder()
	s.pgSaveProfile(recKeep, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(updKeep)))
	if recKeep.Code != http.StatusOK {
		t.Fatalf("update omit prices status=%d body=%s", recKeep.Code, recKeep.Body.String())
	}
	if p, err := m.pg.ProfileByID(pid); err != nil || p.PriceInputPerM != 3.5 || p.PriceOutputPerM != 10.0 {
		t.Fatalf("omitting prices clobbered stored prices: p=%+v err=%v", p, err)
	}

	// 4. Updating profile with EXPLICIT 0 prices zeroes them out (not restored from old/models.dev).
	updZero, _ := json.Marshal(map[string]any{
		"id": pid, "name": "audit-price-test", "format": "openai", "model": "gpt-4o", "proxy": notify.MaskedPrefix,
		"price_input_per_m": 0, "price_output_per_m": 0, "price_cache_read_per_m": 0, "price_cache_write_per_m": 0,
	})
	recZero := httptest.NewRecorder()
	s.pgSaveProfile(recZero, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(updZero)))
	if recZero.Code != http.StatusOK {
		t.Fatalf("update explicit zero prices status=%d body=%s", recZero.Code, recZero.Body.String())
	}
	if p, err := m.pg.ProfileByID(pid); err != nil || p.PriceInputPerM != 0 || p.PriceOutputPerM != 0 {
		t.Fatalf("explicit zero prices were overwritten: p=%+v err=%v", p, err)
	}

	// 5. saveLLMConfig preserves default profile prices when updating same provider/model.
	defID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "default", Format: "openai", Model: "gpt-4o", APIKey: "sk-def",
		PriceInputPerM: 2.5, PriceOutputPerM: 7.5, PriceCacheReadPerM: 0.5, PriceCacheWritePerM: 1.0,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", defID) })
	if err := s.saveLLMConfig(agent.ConfigFrom("openai", "gpt-4o", "", "sk-def", "")); err != nil {
		t.Fatalf("saveLLMConfig: %v", err)
	}
	if def, err := m.pg.ProfileByID(defID); err != nil || def.PriceInputPerM != 2.5 || def.PriceOutputPerM != 7.5 || def.PriceCacheReadPerM != 0.5 || def.PriceCacheWritePerM != 1.0 {
		t.Fatalf("saveLLMConfig wiped default prices: %+v err=%v", def, err)
	}

	// 6. Updating a non-existent profile ID maps ErrLLMProfileNotFound to 404 (not 500).
	missingBody, _ := json.Marshal(map[string]any{
		"id": 999999991, "name": "missing-profile", "format": "openai", "model": "gpt-4o", "api_key": "sk-missing",
	})
	recMissing := httptest.NewRecorder()
	s.pgSaveProfile(recMissing, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(missingBody)))
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("pgSaveProfile missing id status=%d body=%s, want 404", recMissing.Code, recMissing.Body.String())
	}
}
