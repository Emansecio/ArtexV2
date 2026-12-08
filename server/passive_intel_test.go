package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func TestPassiveIntelEndToEndAttributionAndPlannerSurface(t *testing.T) {
	srv, _ := replayServer(t, true, true)
	m := srv.m
	if err := m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}

	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"42"}`))
	unsignedJWT := hdr + "." + pl + "."

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.Header().Set("Server", "ArtexTest/1.0")
			_, _ = io.WriteString(w, `fetch("/api/internal/admin/export", { method: "POST", body: JSON.stringify({ role: "admin", tenantId: "1" }) });`)
		case "/api/profile":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Access-Control-Allow-Origin", "https://evil.example")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			_, _ = io.WriteString(w, `{"user":"alice"}`)
		case "/fallback":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"msg":"goroutine 1 [running]:\nruntime/debug.Stack()"}`)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(target.Close)

	// Task 1: Direct task proxy attribution via ProxyAddrForTask.
	t1, err := m.pg.CreateTaskWithOptions("passive-direct", "verify passive MITM mining", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteTaskCascadePrepared(t1.ID, true, true, true, nil) })
	t1Str := strconv.FormatInt(t1.ID, 10)
	t1Handle := taskFromPG(t1, m.pg.Exploration(t1.ExplorationID), m.interceptor)
	m.mu.Lock()
	m.tasks[t1Str] = t1Handle
	m.mu.Unlock()

	proxyTask1, err := url.Parse(m.ProxyAddrForTask(t1Str))
	if err != nil {
		t.Fatal(err)
	}
	cli1 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyTask1)}, Timeout: 10 * time.Second}
	t.Cleanup(cli1.Transport.(*http.Transport).CloseIdleConnections)

	reqJS, _ := http.NewRequest(http.MethodGet, target.URL+"/app.js", nil)
	if r, err := cli1.Do(reqJS); err != nil {
		t.Fatalf("GET /app.js: %v", err)
	} else {
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}

	reqCORS, _ := http.NewRequest(http.MethodGet, target.URL+"/api/profile", nil)
	reqCORS.Header.Set("Origin", "https://evil.example")
	reqCORS.Header.Set("Authorization", "Bearer "+unsignedJWT)
	if r, err := cli1.Do(reqCORS); err != nil {
		t.Fatalf("GET /api/profile: %v", err)
	} else {
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}

	// Task 2: Fallback scope attribution when proxy userinfo is absent (e.g. Patchright MCP).
	t2, err := m.pg.CreateTaskWithOptions("passive-fallback", "verify host scope fallback", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteTaskCascadePrepared(t2.ID, true, true, true, nil) })
	if _, err := m.pg.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES ($1, 'root_domain', 'localhost', 'manual') ON CONFLICT DO NOTHING`, t2.ID); err != nil {
		t.Fatal(err)
	}
	m.pg.BumpGraphVersion()

	proxyPlain, err := url.Parse(m.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	cli2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyPlain)}, Timeout: 10 * time.Second}
	t.Cleanup(cli2.Transport.(*http.Transport).CloseIdleConnections)

	localhostURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	if r, err := cli2.Get(localhostURL + "/fallback"); err != nil {
		t.Fatalf("GET /fallback: %v", err)
	} else {
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}

	// Drain traffic recorder -> analyzer workers -> batch PG writer deterministically.
	_ = m.traffic.DB() // flushes traffic pending records
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		m.passiveIntel.Flush()
		s1, _ := m.pg.ListTaskPassiveSignals(t1.ID, "medium", 20)
		s2, _ := m.pg.ListTaskPassiveSignals(t2.ID, "medium", 20)
		if len(s1) >= 4 && len(s2) >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	s1, err := m.pg.ListTaskPassiveSignals(t1.ID, "medium", 20)
	if err != nil {
		t.Fatal(err)
	}
	wantT1 := map[string]bool{
		"cors_credentialed_origin_reflection": false,
		"jwt_alg_none":                        false,
		"js_bopla_client_schema":              false,
		"js_hidden_privileged_routes":         false,
	}
	for _, s := range s1 {
		if _, ok := wantT1[s.RuleID]; ok {
			wantT1[s.RuleID] = true
		}
	}
	for rule, seen := range wantT1 {
		if !seen {
			t.Fatalf("Task 1 missing passive signal %s; got %+v", rule, s1)
		}
	}

	s2, err := m.pg.ListTaskPassiveSignals(t2.ID, "medium", 20)
	if err != nil || len(s2) == 0 || s2[0].RuleID != "debug_go_panic" {
		t.Fatalf("Task 2 fallback attribution failed: got %+v, err=%v", s2, err)
	}

	// Zero urgent Planner wake-ups or hint nodes allowed from passive mining.
	if t1Handle.hasUrgentTrigger() {
		t.Fatal("passive signal triggered urgent planner wake")
	}
	hints, err := m.pg.Exploration(t1.ExplorationID).ListByKind(pgdb.KindHint, 20)
	if err != nil || len(hints) != 0 {
		t.Fatalf("passive mining created hints=%+v err=%v, want 0", hints, err)
	}

	// GraphOverviewTool must expose passive_signals cleanly.
	ts := agent.NewToolSet(m.pg.Exploration(t1.ExplorationID), "planner")
	ts.SetAssetStore(m.assets, m.assets.Companies())
	ts.SetTaskID(t1.ID)
	res, err := ts.GraphOverviewTool().Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("GraphOverviewTool err=%v res=%+v", err, res)
	}
	var overview map[string]any
	if len(res.Content) == 0 || json.Unmarshal([]byte(res.Content[0].Text), &overview) != nil {
		t.Fatalf("unmarshal overview: %+v", res.Content)
	}
	psRaw, ok := overview["passive_signals"].([]any)
	if !ok || len(psRaw) < 4 {
		t.Fatalf("GraphOverview missing passive_signals: %#v", overview["passive_signals"])
	}

	// Verify Replay via traffic.Replay never feeds back into analyzer (IsReplay skips).
	if _, err := m.traffic.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet, URL: target.URL + "/fallback", TaskID: t1Str,
	}); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	_ = m.traffic.DB()
	m.passiveIntel.Flush()
	afterReplay, err := m.pg.ListTaskPassiveSignals(t1.ID, "medium", 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range afterReplay {
		if s.RuleID == "debug_go_panic" {
			t.Fatalf("replay exchange leaked into Task 1 passive_signals: %+v", s)
		}
	}
}

func TestPassiveIntelActive5xxDBMSErrorFastPath(t *testing.T) {
	pg := openScratchPGForServerTest(t, "passive_5xx_dbms")
	task, err := pg.CreateTask("passive-5xx", "verify active 5xx DBMS corroboration", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	m := &Manager{pg: pg, tasks: map[string]*Task{}}
	bridge := newPassiveIntelBridge(m)
	defer bridge.Close()

	tidStr := strconv.FormatInt(task.ID, 10)
	// 1. Replay with Status 200 and Go panic MUST still produce 0 signals.
	bridge.Observe(traffic.ObservedExchange{
		ID:       "ex-200",
		TaskID:   tidStr,
		IsReplay: true,
		Method:   http.MethodGet,
		Host:     "app.example",
		URL:      "https://app.example/search?q=test",
		Status:   http.StatusOK,
		RespBody: []byte(`goroutine 1 [running]: runtime/debug.Stack()`),
	})

	// 2. Replay with Status 500 and real PostgreSQL syntax error MUST emit sqli_5xx_corroboration.
	bridge.Observe(traffic.ObservedExchange{
		ID:       "ex-500",
		TaskID:   tidStr,
		IsReplay: true,
		Method:   http.MethodGet,
		Host:     "app.example",
		URL:      "https://app.example/search?q='",
		Status:   http.StatusInternalServerError,
		RespBody: []byte(`ERROR: syntax error at or near "'" (SQLSTATE 42601)`),
	})

	bridge.Flush()
	sigs, err := pg.ListTaskPassiveSignals(task.ID, "low", 20)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, s := range sigs {
		if s.Category == "sqli_5xx_corroboration" && strings.HasPrefix(s.RuleID, "active_5xx_dbms_error_") {
			found = true
		}
		if s.RuleID == "debug_go_panic" {
			t.Fatalf("unexpected 200 IsReplay signal: %+v", s)
		}
	}
	if !found {
		t.Fatalf("expected sqli_5xx_corroboration signal from active 500 DBMS error, got %+v", sigs)
	}
}
