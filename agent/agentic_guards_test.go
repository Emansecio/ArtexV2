package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// guardTaskStore creates a throwaway task (PG) and returns its exploration store.
// It has no goal node until the test adds one.
func guardTaskStore(t *testing.T) *db.ExplorationStore {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("agentic guards", "exercise the goal and hint guards", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d.Exploration(task.ExplorationID)
}

func callGuardTool(t *testing.T, tool actool.CoreTool, input string) actool.Result {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("%s: transport error: %v", tool.Name(), err)
	}
	return res
}

func addGuardNode(t *testing.T, s *db.ExplorationStore, kind string, payload map[string]any, state string) int64 {
	t.Helper()
	id, err := s.AddNode(kind, payload, 0, state, "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func nodeState(t *testing.T, s *db.ExplorationStore, id int64) string {
	t.Helper()
	n, err := s.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d: %v", id, err)
	}
	return n.State
}

// goal_met refuses while a goal node is open, and ends the task once every goal
// is met (#124, F5).
func TestGoalMetRefusesWhileGoalsOpen(t *testing.T) {
	s := guardTaskStore(t)
	open := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "read the admin panel"}, "open")
	addGuardNode(t, s, db.KindGoal, map[string]any{"text": "list the users"}, "met")

	tsx := NewToolSet(s, "planner")
	res := callGuardTool(t, tsx.goalMet(), `{"reason":"the data says we are done"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "1 of 2 goals") || !strings.Contains(res.Flatten(), "prove_goal") {
		t.Fatalf("open goal: want a refusal naming the open goals and prove_goal, got IsError=%v %q", res.IsError, res.Flatten())
	}
	if tsx.GoalMet {
		t.Fatal("goal_met set GoalMet while a goal is open")
	}

	if err := s.SetNodeState(open, "met"); err != nil {
		t.Fatal(err)
	}
	res = callGuardTool(t, tsx.goalMet(), `{"reason":"both goals proven"}`)
	if res.IsError || !tsx.GoalMet || tsx.Reason != "both goals proven" {
		t.Fatalf("all goals met: IsError=%v GoalMet=%v reason=%q %q", res.IsError, tsx.GoalMet, tsx.Reason, res.Flatten())
	}
}

// A task without goal nodes keeps the old goal_met behavior.
func TestGoalMetWithoutGoalNodes(t *testing.T) {
	tsx := NewToolSet(guardTaskStore(t), "planner")
	res := callGuardTool(t, tsx.goalMet(), `{"reason":"task goal reached"}`)
	if res.IsError || !tsx.GoalMet {
		t.Fatalf("no goal node: IsError=%v GoalMet=%v %q", res.IsError, tsx.GoalMet, res.Flatten())
	}
}

// prove_goal accepts a fact only when its confidence is observed; a finding is
// still accepted (#124, F5).
func TestProveGoalRequiresObservedFact(t *testing.T) {
	s := guardTaskStore(t)
	goalA := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "get admin"}, "open")
	goalB := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "dump the users"}, "open")
	inferred := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "admin is probably reachable", "confidence": "inferred"}, "confirmed")
	unlabeled := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "admin reachable"}, "confirmed")
	observed := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "logged in as admin", "confidence": " Observed "}, "confirmed")
	finding := addGuardNode(t, s, db.KindFinding, map[string]any{"summary": "user table dumped"}, "confirmed")

	tsx := NewToolSet(s, "planner")
	prove := func(goal, ev int64) actool.Result {
		return callGuardTool(t, tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(ev, 10)+`,"reason":"x"}`)
	}

	for name, ev := range map[string]int64{"inferred": inferred, "unlabeled": unlabeled} {
		res := prove(goalA, ev)
		if !res.IsError || !strings.Contains(res.Flatten(), "observed") || !strings.Contains(res.Flatten(), "stays open") {
			t.Fatalf("%s fact: want a refusal, got IsError=%v %q", name, res.IsError, res.Flatten())
		}
		if st := nodeState(t, s, goalA); st != "open" {
			t.Fatalf("%s fact: goal state %q, want open", name, st)
		}
	}
	if tsx.GoalMet {
		t.Fatal("a refused proof set GoalMet")
	}

	if res := prove(goalA, observed); res.IsError || nodeState(t, s, goalA) != "met" {
		t.Fatalf("observed fact: IsError=%v state=%q %q", res.IsError, nodeState(t, s, goalA), res.Flatten())
	}
	if tsx.GoalMet {
		t.Fatal("GoalMet set while goal B is open")
	}
	if res := prove(goalB, finding); res.IsError || nodeState(t, s, goalB) != "met" || !tsx.GoalMet {
		t.Fatalf("finding: IsError=%v state=%q GoalMet=%v %q", res.IsError, nodeState(t, s, goalB), tsx.GoalMet, res.Flatten())
	}
}

// add_hint stores the calling ToolSet as the hint's origin and passes it to the
// trigger (#124, F6): an orchestrator hint is not labelled human, and the main
// agent (worker "human") still is.
func TestAddHintRecordsOrigin(t *testing.T) {
	s := guardTaskStore(t)
	for _, origin := range []string{"orchestrator", "human"} {
		tsx := NewToolSet(s, origin)
		var gotOrigin string
		var gotTexts []string
		tsx.SetNotifyHint(func(o string, texts []string) { gotOrigin, gotTexts = o, texts })
		res := callGuardTool(t, tsx.AddHintTool(), `{"text":"focus on the export endpoint"}`)
		out := res.Flatten()
		if res.IsError || !strings.HasPrefix(out, "hint added: ") {
			t.Fatalf("%s: add_hint failed: %q", origin, out)
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(out, "hint added: "), 10, 64)
		if err != nil {
			t.Fatalf("%s: hint id in %q: %v", origin, out, err)
		}
		n, err := s.GetNode(id)
		if err != nil || n == nil || n.Kind != db.KindHint || n.Origin != origin {
			t.Fatalf("%s: hint node %+v err=%v, want origin %q", origin, n, err, origin)
		}
		if gotOrigin != origin || len(gotTexts) != 1 || gotTexts[0] != "focus on the export endpoint" {
			t.Fatalf("%s: trigger got origin=%q texts=%v", origin, gotOrigin, gotTexts)
		}
	}
}

// renderTriggers names the writer of a hint from its origin; only the main agent
// is "the human" (#124, F6). The hint case never reads the store. Since F3 a hint
// not written by the operator is framed as data.
func TestRenderTriggersHintOrigin(t *testing.T) {
	env := newDataEnvelope()
	framed := "\n" + env.wrap("hints", "h1") + "\n"
	for origin, want := range map[string]string{
		"human":        "- [operator] The human (via the main agent) added a strategic hint: h1",
		"orchestrator": "- A cross-task orchestration added a strategic hint: " + framed,
		"worker-3":     "- An agent (worker-3) added a strategic hint: " + framed,
		"":             "- A source that was not recorded added a strategic hint: " + framed,
	} {
		got := renderTriggers([]TriggerEvent{{Kind: "hint", Hints: []string{"h1"}, HintOrigin: origin}}, env, triggerLookup{})
		if !strings.Contains(got, want) || strings.Contains(got, "The human (main agent)") {
			t.Errorf("origin %q: got %q, want %q", origin, got, want)
		}
	}
	got := renderTriggers([]TriggerEvent{{Kind: "hint", Hints: []string{"h1", "h2"}, HintOrigin: "orchestrator"}}, env, triggerLookup{})
	if !strings.Contains(got, "- A cross-task orchestration added 2 strategic hints: \n"+env.wrap("hints", "h1; h2")) {
		t.Errorf("batch: got %q", got)
	}
}

// When a traffic/evidence store is configured on ToolSet, prove_goal requires
// recorded non-graph tool_result activity or captured traffic (GHSA-86r5-pm62-vfw2)
// and rejects facts whose evidence echoes an agent-authored intent summary (PR #991).
func TestProveGoalEnforcesRecordedActivityOrTrafficWhenConfigured(t *testing.T) {
	s := guardTaskStore(t)
	goal := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "verify admin access"}, "open")
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "Check /admin returns 200 OK with admin_token_xyz"}, "running")
	fact := addGuardNode(t, s, db.KindFact, map[string]any{
		"summary":    "admin endpoint accessible",
		"confidence": "observed",
		"source":     "tool_output",
	}, "confirmed")
	echoFact := addGuardNode(t, s, db.KindFact, map[string]any{
		"summary":    "echoed fact",
		"evidence":   "Check /admin returns 200 OK with admin_token_xyz",
		"confidence": "observed",
		"source":     "tool_output",
	}, "confirmed")

	// Empty traffic store configured, no recorded tool_result activity yet.
	tsx := NewToolSet(s, "planner")
	tsx.SetTaskID(1)
	tsx.SetTrafficOverviewProvider(func(context.Context, int64) TrafficOverviewData {
		return TrafficOverviewData{}
	})

	prove := func(ev int64) actool.Result {
		return callGuardTool(t, tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(ev, 10)+`,"reason":"x"}`)
	}

	// Graph-write tool_result alone (record_fact) must NOT satisfy the evidence check.
	if _, err := s.AppendActivity(db.Activity{
		NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "record_fact", Summary: "fact recorded: 1",
	}); err != nil {
		t.Fatal(err)
	}
	res := prove(fact)
	if !res.IsError || !strings.Contains(res.Flatten(), "no recorded tool activity") || nodeState(t, s, goal) != "open" {
		t.Fatalf("prove_goal should refuse without real tool activity or traffic: IsError=%v state=%q %q", res.IsError, nodeState(t, s, goal), res.Flatten())
	}

	// Echoed agent-authored intent evidence is also rejected even if real tool activity exists.
	if _, err := s.AppendActivity(db.Activity{
		NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Summary: "HTTP 200 OK", Detail: "HTTP/1.1 200 OK\nbody=hello",
	}); err != nil {
		t.Fatal(err)
	}
	echoRes := prove(echoFact)
	if !echoRes.IsError || !strings.Contains(echoRes.Flatten(), "evidence provenance") || nodeState(t, s, goal) != "open" {
		t.Fatalf("prove_goal should refuse agent-echoed evidence: IsError=%v state=%q %q", echoRes.IsError, nodeState(t, s, goal), echoRes.Flatten())
	}

	// With real recorded Bash tool_result activity, the observed fact proves the goal.
	okRes := prove(fact)
	if okRes.IsError || nodeState(t, s, goal) != "met" || !tsx.GoalMet {
		t.Fatalf("prove_goal should succeed with recorded Bash activity: IsError=%v state=%q GoalMet=%v %q", okRes.IsError, nodeState(t, s, goal), tsx.GoalMet, okRes.Flatten())
	}

	// Captured traffic alone (without tool_result rows) also satisfies the configured traffic check.
	s2 := guardTaskStore(t)
	goal2 := addGuardNode(t, s2, db.KindGoal, map[string]any{"text": "verify traffic capture"}, "open")
	fact2 := addGuardNode(t, s2, db.KindFact, map[string]any{"summary": "observed via proxy", "confidence": "observed", "source": "tool_output"}, "confirmed")
	tsx2 := NewToolSet(s2, "planner")
	tsx2.SetTaskID(2)
	tsx2.SetTrafficOverviewProvider(func(context.Context, int64) TrafficOverviewData {
		return TrafficOverviewData{SurfaceSummary: &TrafficSurfaceSummary{Hosts: []string{"app.example.test"}, UniqueTemplates: 1}}
	})
	res2 := callGuardTool(t, tsx2.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal2, 10)+`,"evidence_id":`+strconv.FormatInt(fact2, 10)+`,"reason":"captured"}`)
	if res2.IsError || nodeState(t, s2, goal2) != "met" {
		t.Fatalf("prove_goal should succeed with captured traffic: IsError=%v state=%q %q", res2.IsError, nodeState(t, s2, goal2), res2.Flatten())
	}

	// Yielding intent trace is still checked by prove_goal even when >200 newer activities
	// push the intent's tool_result out of the latest ActivityPage window.
	s3 := guardTaskStore(t)
	goal3 := addGuardNode(t, s3, db.KindGoal, map[string]any{"text": "verify old intent trace"}, "open")
	intent3 := addGuardNode(t, s3, db.KindIntent, map[string]any{"summary": "Check /old returns old_marker_991"}, "done")
	if _, err := s3.AppendActivity(db.Activity{
		NodeID: &intent3, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Summary: "old output", Detail: "Check /old returns old_marker_991",
	}); err != nil {
		t.Fatal(err)
	}
	fact3 := addGuardNode(t, s3, db.KindFact, map[string]any{
		"summary":    "old marker observed",
		"evidence":   "Check /old returns old_marker_991",
		"confidence": "observed",
		"source":     "tool_output",
	}, "confirmed")
	if err := s3.Link(intent3, db.RelYields, fact3); err != nil {
		t.Fatal(err)
	}
	otherIntent := addGuardNode(t, s3, db.KindIntent, map[string]any{"summary": "later work"}, "running")
	noise := make([]db.Activity, 210)
	for i := range noise {
		noise[i] = db.Activity{NodeID: &otherIntent, Worker: "worker-2", Kind: "text", Summary: "step", Detail: "unrelated step"}
	}
	if _, err := s3.AppendActivitiesBatch(noise); err != nil {
		t.Fatal(err)
	}
	tsx3 := NewToolSet(s3, "planner")
	res3 := callGuardTool(t, tsx3.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal3, 10)+`,"evidence_id":`+strconv.FormatInt(fact3, 10)+`,"reason":"yielded trace"}`)
	if res3.IsError || nodeState(t, s3, goal3) != "met" {
		t.Fatalf("prove_goal should resolve yielding intent trace beyond 200 newer activities: IsError=%v state=%q %q", res3.IsError, nodeState(t, s3, goal3), res3.Flatten())
	}
}

func TestProviderHTTPClientAndSafeRedirects(t *testing.T) {
	t.Parallel()

	// 1. Cross-origin redirect strips Authorization and x-api-key; same-origin keeps them.
	var crossAuth, crossKey string
	crossTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		crossAuth = r.Header.Get("Authorization")
		crossKey = r.Header.Get("x-api-key")
		w.WriteHeader(http.StatusOK)
	}))
	defer crossTarget.Close()

	var sameAuth, sameKey string
	var originSrv *httptest.Server
	originSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-cross":
			http.Redirect(w, r, crossTarget.URL+"/dest", http.StatusFound)
		case "/to-same":
			http.Redirect(w, r, originSrv.URL+"/same-dest", http.StatusFound)
		case "/same-dest":
			sameAuth = r.Header.Get("Authorization")
			sameKey = r.Header.Get("x-api-key")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer originSrv.Close()

	client, err := quotaAwareHTTPClientMode("", "", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	req1, _ := http.NewRequest(http.MethodGet, originSrv.URL+"/to-cross", nil)
	req1.Header.Set("Authorization", "Bearer secret-tok")
	req1.Header.Set("x-api-key", "sk-secret")
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if crossAuth != "" || crossKey != "" {
		t.Fatalf("cross-origin redirect leaked credentials: Authorization=%q x-api-key=%q", crossAuth, crossKey)
	}

	req2, _ := http.NewRequest(http.MethodGet, originSrv.URL+"/to-same", nil)
	req2.Header.Set("Authorization", "Bearer secret-tok")
	req2.Header.Set("x-api-key", "sk-secret")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if sameAuth != "Bearer secret-tok" || sameKey != "sk-secret" {
		t.Fatalf("same-origin redirect dropped credentials: Authorization=%q x-api-key=%q", sameAuth, sameKey)
	}

	// 2. HTTPS -> HTTP downgrade redirect is blocked, and Config.HTTPClient preserves
	// Transport (wrapped with quotaAwareTransport) and CheckRedirect.
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("HTTPS->HTTP downgrade target should never be reached")
		w.WriteHeader(http.StatusOK)
	}))
	defer httpTarget.Close()

	var customCheckCalled bool
	var customTransportCalled bool
	tlsQuotaSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/downgrade" {
			http.Redirect(w, r, httpTarget.URL+"/leak", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":"insufficient_quota"}}`)
	}))
	defer tlsQuotaSrv.Close()

	baseRT := tlsQuotaSrv.Client().Transport
	cfg := Config{
		Format:    llm.FormatOpenAI,
		BaseURL:   tlsQuotaSrv.URL,
		APIKey:    "sk-custom",
		Model:     "gpt-4o",
		UserAgent: "artex-custom-ua/1.0",
		HTTPClient: &http.Client{
			Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				customTransportCalled = true
				return baseRT.RoundTrip(req)
			}),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				customCheckCalled = true
				if strings.HasSuffix(req.URL.Path, "/custom-stop") {
					return errors.New("custom check blocked")
				}
				return nil
			},
		},
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var streamErr error
	for _, sErr := range prov.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hi")},
	}) {
		if sErr != nil {
			streamErr = sErr
		}
	}
	if !customTransportCalled {
		t.Fatal("Config.HTTPClient.Transport was not used by NewProvider")
	}
	if streamErr == nil || !IsQuotaExhaustedMessage(streamErr.Error()) {
		t.Fatalf("expected quotaAwareTransport to normalize 429 quota error, got %v", streamErr)
	}

	wrappedClient := &http.Client{
		Transport:     baseRT,
		CheckRedirect: safeProviderCheckRedirect(cfg.HTTPClient.CheckRedirect),
	}
	rDown, _ := http.NewRequest(http.MethodGet, tlsQuotaSrv.URL+"/downgrade", nil)
	rDown.Header.Set("Authorization", "Bearer top-secret")
	if resp, err := wrappedClient.Do(rDown); err == nil {
		resp.Body.Close()
		t.Fatal("expected https -> http downgrade redirect to fail")
	}
	if !customCheckCalled {
		t.Fatal("custom CheckRedirect from Config.HTTPClient was not preserved")
	}
	customStopReq, _ := http.NewRequest(http.MethodGet, "https://example.invalid/custom-stop", nil)
	if err := wrappedClient.CheckRedirect(customStopReq, nil); err == nil || !strings.Contains(err.Error(), "custom check blocked") {
		t.Fatalf("expected custom CheckRedirect error, got %v", err)
	}
}
