package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func TestTaskRewritesCRUDDryRunAndTeardown(t *testing.T) {
	pg := openScratchPGForServerTest(t, "task_rewrites")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task1, err := pg.CreateTask("rewrites task 1", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task1.ID) })
	task2, err := pg.CreateTask("rewrites task 2", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task2.ID) })

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := proxyLn.Addr().String()
	_ = proxyLn.Close()
	tr, err := traffic.Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, derr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); derr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() { _ = tr.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if k := r.Header.Get("X-Keep"); k != "" {
			w.Header().Set("X-Saw-Keep", k)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"isAdmin":false,"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	seed, err := tr.Replay(context.Background(), traffic.ReplayRequest{
		Method:             http.MethodGet,
		URL:                srv.URL + "/config",
		PreserveRawFraming: true,
	})
	if err != nil || seed.ExchangeID == "" {
		t.Fatalf("seed exchange: res=%+v err=%v", seed, err)
	}

	m := &Manager{pg: pg, traffic: tr, oob: newOOBManager(pg), trafficOn: true}
	t.Cleanup(m.oob.Close)
	s := &Server{m: m}
	tool := s.toolTrafficRewriteRule()
	ctx1 := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task1.ID})
	ctx2 := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task2.ID})

	// 1. dry_run validates response rewrite without persisting.
	dryOut, err := tool.Call(ctx1, json.RawMessage(`{
		"action": "dry_run",
		"name": "flip-admin",
		"phase": "response",
		"matchers": {},
		"actions": [{"type": "replace_body", "regex": "\"isAdmin\":false", "value": "\"isAdmin\":true"}],
		"sample_traffic_id": "`+seed.ExchangeID+`"
	}`), nil)
	if err != nil || dryOut.IsError || !strings.Contains(dryOut.Flatten(), `"changed":true`) || !strings.Contains(dryOut.Flatten(), `isAdmin\":true`) {
		t.Fatalf("dry_run failed: err=%v out=%s", err, dryOut.Flatten())
	}

	// 2. create_rule creates an agent-owned rule on task1.
	createOut, err := tool.Call(ctx1, json.RawMessage(`{
		"action": "create_rule",
		"name": "task1-csp-strip",
		"phase": "response",
		"matchers": {"host": "127.0.0.1"},
		"actions": [{"type": "delete_header", "name": "Content-Security-Policy"}]
	}`), nil)
	if err != nil || createOut.IsError {
		t.Fatalf("create_rule failed: err=%v out=%s", err, createOut.Flatten())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(createOut.Flatten()), &created); err != nil || created.ID == 0 {
		t.Fatalf("unexpected create_rule output: %s", createOut.Flatten())
	}

	// Task2 cannot see or delete task1's rule.
	list2, err := tool.Call(ctx2, json.RawMessage(`{"action":"list"}`), nil)
	if err != nil || list2.IsError || strings.Contains(list2.Flatten(), "task1-csp-strip") {
		t.Fatalf("task2 leaked task1 rule: %s", list2.Flatten())
	}
	del2, err := tool.Call(ctx2, json.RawMessage(`{"action":"delete","id":`+strconv.FormatInt(created.ID, 10)+`}`), nil)
	if err != nil || !del2.IsError {
		t.Fatalf("expected cross-task delete to fail, got err=%v out=%s", err, del2.Flatten())
	}

	// User-created task rule must survive agent teardown.
	userRule, err := pg.CreateTaskRewriteRule(task1.ID, db.TrafficRewriteRule{
		CreatedBy: "user",
		Name:      "task1-user-keep",
		Enabled:   true,
		Phase:     "request",
		Matchers:  json.RawMessage(`{}`),
		Actions:   json.RawMessage(`[{"type":"set_header","name":"X-Keep","value":"1"}]`),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Teardown removes created_by='agent' rules and clears overlay, preserving user rule.
	m.teardownTaskTrafficSuite(task1.ID)
	remaining, err := pg.ListTaskRewriteRules(task1.ID)
	if err != nil || len(remaining) != 1 || remaining[0].ID != userRule.ID {
		t.Fatalf("after teardown remaining = %+v err=%v, want only userRule", remaining, err)
	}

	// Regression 1: ARTEX_TAMPER_HOOKS_ENABLED="0" explicitly disables task tamper hook live execution,
	// whereas unset ("") enables task-scoped HookVM hooks by default.
	t.Setenv("ARTEX_TAMPER_HOOKS_ENABLED", "0")
	hookRes, herr := tool.Call(ctx1, json.RawMessage(`{
		"action": "create_hook",
		"name": "disabled-hook",
		"phase": "response",
		"matchers": {},
		"hook_source": "package hook\nfunc OnResponse(req *Request, resp *Response) error { resp.SetHeader(\"X-Hook-Ran\", \"1\"); return nil }"
	}`), nil)
	if herr != nil || hookRes.IsError || !strings.Contains(hookRes.Flatten(), `"active_in_proxy":false`) {
		t.Fatalf("expected active_in_proxy=false when env explicitly disabled, got err=%v out=%s", herr, hookRes.Flatten())
	}
	resNoHook, err := tr.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet, URL: srv.URL + "/no-hook", TaskID: strconv.FormatInt(task1.ID, 10), ApplyRules: true,
	})
	if err != nil || strings.Contains(resNoHook.Raw, "X-Hook-Ran") {
		t.Fatalf("tamper hook executed despite ARTEX_TAMPER_HOOKS_ENABLED=0: err=%v raw=%s", err, resNoHook.Raw)
	}
	t.Setenv("ARTEX_TAMPER_HOOKS_ENABLED", "")
	m.syncTaskRewriteOverlay(task1.ID)
	resDefaultHook, err := tr.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet, URL: srv.URL + "/default-hook", TaskID: strconv.FormatInt(task1.ID, 10), ApplyRules: true,
	})
	if err != nil || !strings.Contains(resDefaultHook.Raw, "X-Hook-Ran: 1") {
		t.Fatalf("expected task tamper hook to execute by default when env unset: err=%v raw=%s", err, resDefaultHook.Raw)
	}

	// Regression 2: TTL expiration evicts in-memory rewrite rule without manual reload.
	expSoon := time.Now().UTC().Add(150 * time.Millisecond)
	if _, err := pg.CreateTaskRewriteRule(task2.ID, db.TrafficRewriteRule{
		CreatedBy: "agent",
		ExpiresAt: &expSoon,
		Name:      "short-ttl-rule",
		Enabled:   true,
		Phase:     "response",
		Matchers:  json.RawMessage(`{}`),
		Actions:   json.RawMessage(`[{"type":"set_header","name":"X-TTL-Rule","value":"alive"}]`),
	}); err != nil {
		t.Fatal(err)
	}
	m.syncTaskRewriteOverlay(task2.ID)
	resAlive, err := tr.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet, URL: srv.URL + "/ttl-alive", TaskID: strconv.FormatInt(task2.ID, 10), ApplyRules: true,
	})
	if err != nil || !strings.Contains(resAlive.Raw, "X-Ttl-Rule: alive") {
		t.Fatalf("expected TTL rule to apply initially: err=%v raw=%s", err, resAlive.Raw)
	}
	time.Sleep(350 * time.Millisecond)
	resDead, err := tr.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet, URL: srv.URL + "/ttl-dead", TaskID: strconv.FormatInt(task2.ID, 10), ApplyRules: true,
	})
	if err != nil || strings.Contains(resDead.Raw, "X-Ttl-Rule") {
		t.Fatalf("expired TTL rule remained active: err=%v raw=%s", err, resDead.Raw)
	}

	// Regression 3: LoadExisting restores task rewrite overlay for non-terminal task on fresh Manager.
	m2 := &Manager{pg: pg, traffic: tr, tasks: map[string]*Task{}}
	m2.LoadExisting()
	resReload, err := tr.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet, URL: srv.URL + "/reload", TaskID: strconv.FormatInt(task1.ID, 10), ApplyRules: true,
	})
	if err != nil || !strings.Contains(resReload.Raw, "X-Saw-Keep: 1") {
		t.Fatalf("LoadExisting failed to restore task1 userRule overlay: err=%v raw=%s", err, resReload.Raw)
	}

	// Regression 4: Concurrent syncTaskRewriteOverlay + teardownTaskTrafficSuite leaves no zombie agent overlay.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); m.syncTaskRewriteOverlay(task2.ID) }()
	go func() { defer wg.Done(); m.teardownTaskTrafficSuite(task2.ID) }()
	wg.Wait()
	m.teardownTaskTrafficSuite(task2.ID)
	m2.teardownTaskTrafficSuite(task1.ID)
	m.teardownTaskTrafficSuite(task1.ID)
}

func TestDefaultTrafficCaptureAndIntentModeGating(t *testing.T) {
	pg := openScratchPGForServerTest(t, "traffic_default_gate")

	// Default is true when neither DB setting nor env var is set.
	t.Setenv("ARTEX_TRAFFIC_CAPTURE", "")
	if !defaultTrafficCaptureEnabled(pg) {
		t.Fatal("defaultTrafficCaptureEnabled must default to true")
	}
	t.Setenv("ARTEX_TRAFFIC_CAPTURE", "false")
	if defaultTrafficCaptureEnabled(pg) {
		t.Fatal("ARTEX_TRAFFIC_CAPTURE=false must override default true")
	}
	// Explicit DB setting takes precedence over env.
	if err := pg.SetBool(settingTrafficCapture, true); err != nil {
		t.Fatal(err)
	}
	if !defaultTrafficCaptureEnabled(pg) {
		t.Fatal("explicit DB setting true must override env false")
	}
	if err := pg.SetBool(settingTrafficCapture, false); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_TRAFFIC_CAPTURE", "true")
	if defaultTrafficCaptureEnabled(pg) {
		t.Fatal("explicit DB setting false must override env true")
	}

	// Passive/static/reporting workers must NOT receive active traffic tools in ToolResolve.
	wireTools(pg, nil, nil)
	t.Cleanup(func() { agent.SetToolResolve(nil) })

	all := traffic.SeedToolMetas()
	all = append(all, (&Server{m: &Manager{pg: pg}}).trafficSuiteTools()...)
	for _, st := range (&Server{m: &Manager{pg: pg}}).trafficSuiteTools() {
		schema, _ := json.Marshal(st.InputSchema())
		agents, _ := json.Marshal(trafficToolDefaultAgents(st.Name()))
		_ = pg.SeedTool(st.Name(), st.Description(), schema, agents)
	}

	for _, mode := range []string{agent.IntentModeStaticAnalysis, agent.IntentModeReporting, agent.IntentModePassiveDiscovery} {
		ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1, IntentID: 2, IntentMode: mode})
		got := names(agent.ToolResolve()(ctx, "worker", all))
		for _, active := range []string{"traffic_replay", "traffic_session", "traffic_auth_matrix", "traffic_rewrite_rule"} {
			if _, ok := got[active]; ok {
				t.Fatalf("mode %q must gate out active tool %q", mode, active)
			}
		}
		if _, ok := got["traffic_search"]; !ok {
			t.Fatalf("mode %q must retain read-only traffic_search", mode)
		}
		if _, ok := got["traffic_sitemap"]; !ok {
			t.Fatalf("mode %q must retain read-only traffic_sitemap", mode)
		}
	}

	activeCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1, IntentID: 3, IntentMode: agent.IntentModeActiveVerification})
	gotActive := names(agent.ToolResolve()(activeCtx, "worker", all))
	for _, name := range []string{"traffic_replay", "traffic_session", "traffic_auth_matrix", "traffic_oob", "traffic_rewrite_rule"} {
		if _, ok := gotActive[name]; !ok {
			t.Fatalf("active_verification worker missing %q", name)
		}
	}

	// Verify upgradeTrafficSuiteToolsV1 refreshes legacy schema & description while preserving custom descriptions.
	s := &Server{m: &Manager{pg: pg}}
	row, _ := pg.GetTool("traffic_search")
	if row == nil {
		t.Fatal("missing traffic_search")
	}
	origAgents, _ := json.Marshal(row.Agents)
	legacyDesc := "Query the target traffic already captured by the recording proxy (host is required; URL substrings or body keywords can further filter). body_contains runs a full-text search across captured request/response headers and bodies, supporting any substring and Chinese (at least 3 characters) — useful for finding passwords, keys, errors, intranet addresses, etc. in responses. Only an ultra-light index (id/method/url/status/resp_len) is returned, without any response content. By default only 3 entries are returned, at most 10 per page; use page to paginate when there are many results (page starts at 0); use traffic_get(id) to see the raw request/response of an entry. Use it first to review visited resources and find endpoints, avoiding repeated curl of the same URL."
	if err := pg.UpdateTool("traffic_search", legacyDesc, json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"}}}`), origAgents, true); err != nil {
		t.Fatal(err)
	}
	_ = pg.SetSetting("traffic_suite_tools_v1", "false")
	s.upgradeTrafficSuiteToolsV1()
	upgraded, _ := pg.GetTool("traffic_search")
	if upgraded.Description != traffic.TrafficSearchDescription || !strings.Contains(string(upgraded.Schema), `"exclude_static"`) {
		t.Fatalf("upgradeTrafficSuiteToolsV1 did not upgrade legacy traffic_search: desc=%q schema=%s", upgraded.Description, upgraded.Schema)
	}
	var _ actool.CoreTool
}

func TestDeleteTaskTearsDownTrafficSuiteAndMissingOverlayIsNilSafe(t *testing.T) {
	pg := openScratchPGForServerTest(t, "delete_teardown")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("delete teardown task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := proxyLn.Addr().String()
	_ = proxyLn.Close()
	tr, err := traffic.Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	oob := newOOBManager(pg)
	oob.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		b, err := newLocalOOBBackend()
		return b, "local_http", err
	}
	defer oob.Close()
	m := &Manager{pg: pg, traffic: tr, oob: oob, tasks: map[string]*Task{}}

	// Arm OOB poller and rewrite timer/overlay for the task.
	if _, _, merr := oob.Mint(context.Background(), task.ID, 0, "worker", "", "", "ssrf"); merr != nil {
		t.Fatalf("Mint: %v", merr)
	}
	if !oob.Status(task.ID).Active {
		t.Fatal("expected OOB runner to be active before DeleteTask")
	}
	m.taskRewriteMu.Lock()
	m.taskRewriteTimers = map[int64]*time.Timer{
		task.ID: time.AfterFunc(time.Hour, func() {}),
	}
	m.taskRewriteMu.Unlock()

	taskStr := strconv.FormatInt(task.ID, 10)
	if _, err := m.DeleteTask(taskStr, DeleteTaskOptions{}); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	if oob.Status(task.ID).Active {
		t.Fatal("DeleteTask left task OOB runner active")
	}
	m.taskRewriteMu.Lock()
	_, timerStillArmed := m.taskRewriteTimers[task.ID]
	m.taskRewriteMu.Unlock()
	if timerStillArmed {
		t.Fatal("DeleteTask left taskRewriteTimer armed")
	}

	// Regression: syncTaskRewriteOverlay on deleted/nonexistent task ID must not panic when GetTask returns (nil, nil).
	m.syncTaskRewriteOverlay(task.ID)
	m.syncTaskRewriteOverlay(task.ID + 999999)
}
