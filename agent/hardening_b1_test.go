package agent

import (
	"context"
	"encoding/json"
	"iter"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/noa"
	"github.com/Autumn-27/norma/noaadapter"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

type scriptedHarnessProvider struct {
	mu       sync.Mutex
	turns    int
	requests []llm.CompletionRequest
	onTurn   func(turn int, req llm.CompletionRequest) []llm.StreamEvent
}

func (p *scriptedHarnessProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.turns++
	turn := p.turns
	p.requests = append(p.requests, req)
	p.mu.Unlock()
	events := p.onTurn(turn, req)
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *scriptedHarnessProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

type nextBlockingHook struct {
	nextCalls int
	reason    string
}

func (h *nextBlockingHook) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}

func (h *nextBlockingHook) PostToolUse(context.Context, string, []byte, []byte, bool) {}

func (h *nextBlockingHook) Stop(context.Context, []llm.Message) (bool, []string, string) {
	h.nextCalls++
	if h.nextCalls == 1 && h.reason != "" {
		return false, []string{h.reason}, ""
	}
	return false, nil, ""
}

// A01: Real end-to-end harness.Query tests for workerStopHook, plannerStopHook,
// h.next blockingErrors propagation, and record_coverage incrementing ToolSet.writes.
func TestStopHooksEndToEndWithHarnessQuery(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("a01-stop-hooks", "verify stop hook nudge via harness.Query", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	as := d.Assets()
	if _, err := es.AddGoal(map[string]any{"text": "verify sqli"}, "human"); err != nil {
		t.Fatal(err)
	}

	// 1) Worker stop hook: 3 probes, 0 writes -> harness.Query injects nudge (never ReasonStopHookPrevented),
	// worker then calls record_coverage (incrementing writes.Coverage) and completes cleanly.
	workerTS := NewToolSet(es, "worker")
	workerTS.SetTaskID(task.ID)
	workerTS.SetAssetStore(as, d.Companies())

	stubTrafficGet := actool.Build(actool.Spec{
		Name:        "traffic_get",
		Description: "stub traffic_get",
		ReadOnly:    func(json.RawMessage) bool { return true },
		Schema:      obj(map[string]any{"id": str("id")}),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	reg := actool.NewRegistry(stubTrafficGet, workerTS.recordCoverage())
	wh := newWorkerStopHook(nil, workerTS)

	var sawWorkerNudge bool
	workerProv := &scriptedHarnessProvider{
		onTurn: func(turn int, req llm.CompletionRequest) []llm.StreamEvent {
			switch turn {
			case 1, 2, 3:
				return []llm.StreamEvent{
					{Type: llm.SEToolUseStart, ToolID: "c" + string(rune('0'+turn)), ToolName: "traffic_get"},
					{Type: llm.SEToolInputJSON, Text: `{"id":"1"}`},
					{Type: llm.SEMessageDelta, StopReason: "tool_use"},
				}
			case 4:
				// Attempt to stop with 3 probes and 0 writes.
				return []llm.StreamEvent{
					{Type: llm.SETextDelta, Text: "stopping early"},
					{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				}
			case 5:
				// Verify nudge was injected as a user message!
				for _, m := range req.Messages {
					if m.Role == llm.RoleUser && strings.Contains(m.Text(), "record_coverage") {
						sawWorkerNudge = true
					}
				}
				return []llm.StreamEvent{
					{Type: llm.SEToolUseStart, ToolID: "cov1", ToolName: "record_coverage"},
					{Type: llm.SEToolInputJSON, Text: `{"surface":"https://app.example.test/login","risk_area":"sqli","outcome":"needs_follow_up","reason":"checked params"}`},
					{Type: llm.SEMessageDelta, StopReason: "tool_use"},
				}
			default:
				return []llm.StreamEvent{
					{Type: llm.SETextDelta, Text: "done after coverage"},
					{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				}
			}
		},
	}

	var wTerm *harness.Terminal
	for ev, qerr := range harness.Query(context.Background(), harness.QueryInput{
		Provider:       workerProv,
		Messages:       []llm.Message{llm.UserText("investigate login")},
		Tools:          reg,
		PermissionMode: permission.ModeBypass,
		Hooks:          wh,
		MaxTurns:       10,
	}, harness.QueryDeps{}) {
		if qerr != nil {
			t.Fatalf("worker harness.Query err: %v", qerr)
		}
		if ev.Kind == harness.KindResult {
			wTerm = ev.Terminal
		}
	}
	if wTerm == nil || wTerm.Reason != harness.ReasonCompleted {
		t.Fatalf("worker terminal = %+v, want ReasonCompleted (never ReasonStopHookPrevented)", wTerm)
	}
	if !sawWorkerNudge {
		t.Fatal("worker did not receive stop hook nudge message on turn 5")
	}
	if got := workerTS.Writes(); got.Coverage != 1 || got.Total() != 1 {
		t.Fatalf("worker Writes() = %+v, want Coverage=1 Total=1", got)
	}

	// 2) Planner stop hook: open goal + empty frontier -> harness.Query injects nudge,
	// planner calls add_intent, then completes with ReasonCompleted.
	plannerTS := NewToolSet(es, "planner")
	plannerTS.SetTaskID(task.ID)
	plannerReg := actool.NewRegistry(plannerTS.addIntent())
	ph := newPlannerStopHook(nil, es, plannerTS)

	var sawPlannerNudge bool
	plannerProv := &scriptedHarnessProvider{
		onTurn: func(turn int, req llm.CompletionRequest) []llm.StreamEvent {
			switch turn {
			case 1:
				return []llm.StreamEvent{
					{Type: llm.SETextDelta, Text: "nothing to add"},
					{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				}
			case 2:
				for _, m := range req.Messages {
					if m.Role == llm.RoleUser && strings.Contains(m.Text(), "add_intent") {
						sawPlannerNudge = true
					}
				}
				return []llm.StreamEvent{
					{Type: llm.SEToolUseStart, ToolID: "ai1", ToolName: "add_intent"},
					{Type: llm.SEToolInputJSON, Text: `{"summary":"Verify SQLi on /login"}`},
					{Type: llm.SEMessageDelta, StopReason: "tool_use"},
				}
			default:
				return []llm.StreamEvent{
					{Type: llm.SETextDelta, Text: "dispatched"},
					{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				}
			}
		},
	}

	var pTerm *harness.Terminal
	for ev, qerr := range harness.Query(context.Background(), harness.QueryInput{
		Provider:       plannerProv,
		Messages:       []llm.Message{llm.UserText("plan next round")},
		Tools:          plannerReg,
		PermissionMode: permission.ModeBypass,
		Hooks:          ph,
		MaxTurns:       10,
	}, harness.QueryDeps{}) {
		if qerr != nil {
			t.Fatalf("planner harness.Query err: %v", qerr)
		}
		if ev.Kind == harness.KindResult {
			pTerm = ev.Terminal
		}
	}
	if pTerm == nil || pTerm.Reason != harness.ReasonCompleted {
		t.Fatalf("planner terminal = %+v, want ReasonCompleted", pTerm)
	}
	if !sawPlannerNudge {
		t.Fatal("planner did not receive stop hook nudge message on turn 2")
	}

	// 3) h.next returning (prevent=false, blockingErrors=["..."]) must be propagated by both wrappers.
	wn := &nextBlockingHook{reason: "from-next-worker"}
	whWrapped := newWorkerStopHook(wn, NewToolSet(nil, "worker"))
	if prevent, blocking, _ := whWrapped.Stop(context.Background(), nil); prevent || len(blocking) != 1 || blocking[0] != "from-next-worker" {
		t.Fatalf("workerStopHook dropped h.next blockingErrors: prevent=%v blocking=%v", prevent, blocking)
	}
	pn := &nextBlockingHook{reason: "from-next-planner"}
	phWrapped := newPlannerStopHook(pn, es, plannerTS)
	if prevent, blocking, _ := phWrapped.Stop(context.Background(), nil); prevent || len(blocking) != 1 || blocking[0] != "from-next-planner" {
		t.Fatalf("plannerStopHook dropped h.next blockingErrors: prevent=%v blocking=%v", prevent, blocking)
	}
}

// A02: Worker.execute preserves graph_overview on first turn even when AutoSkills are injected,
// persists AutoSkills into transcript, and fires SessionStart.
func TestWorkerExecutePreservesOverviewWithAutoSkills(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("a02-worker-autoskill", "test api security overview", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	intentID, err := es.AddIntent(map[string]any{"summary": "Audit /api/v1/users IDOR"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := es.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}

	oldAug := ToolAugment()
	defer SetToolAugment(oldAug)
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return nil, DeferredInfo{
			AutoSkills: []llm.Message{llm.SkillInvocationMessage("api-security", "/skills/api-security", "test api skill instructions")},
		}, nil
	})

	var sessionStarts atomic.Int32
	hooks := &sessionStartCountingHooks{onStart: func() { sessionStarts.Add(1) }}

	var firstTurnUserText string
	var sawSkillInHistory bool
	prov := &scriptedHarnessProvider{
		onTurn: func(turn int, req llm.CompletionRequest) []llm.StreamEvent {
			if turn == 1 {
				for _, m := range req.Messages {
					if name, ok := llm.SkillInvocationName(m); ok && name == "api-security" {
						sawSkillInHistory = true
					}
					if strings.Contains(m.Text(), "Global exploration overview") {
						firstTurnUserText = m.Text()
					}
				}
			}
			return []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "checked"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		},
	}

	tmpDir := t.TempDir()
	tx := transcript.NewStore(filepath.Join(tmpDir, "tx"))
	w := NewWorker(prov, "test-model", tmpDir, tx, 100_000, 4)
	reason, _, execErr := w.Execute(context.Background(), "w1", task.ID, d.Assets(), es, intent, hooks, nil, nil, nil)
	if execErr != nil || reason != harness.ReasonCompleted {
		t.Fatalf("Worker.Execute = (%s, %v), want completed", reason, execErr)
	}
	if sessionStarts.Load() != 1 {
		t.Fatalf("FireSessionStart count = %d, want 1", sessionStarts.Load())
	}
	if !sawSkillInHistory {
		t.Fatal("AutoSkill SkillInvocationMessage missing from first turn request")
	}
	if firstTurnUserText == "" || firstTurnUserText == "Continue." {
		t.Fatalf("graph_overview was discarded on fresh run with AutoSkills; got=%q", firstTurnUserText)
	}
}

type sessionStartCountingHooks struct {
	onStart func()
}

func (h *sessionStartCountingHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (h *sessionStartCountingHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (h *sessionStartCountingHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}
func (h *sessionStartCountingHooks) FireSessionStart(context.Context) {
	if h.onStart != nil {
		h.onStart()
	}
}
func (h *sessionStartCountingHooks) FireUserPromptSubmit(context.Context, string) string { return "" }

// A06: Cap of 4 new intents ONLY for planner, and deduplication against open/running
// intents by (trimmed_lower_summary, sorted_asset_ids, mode) without collapsing digits.
func TestAddIntentPlannerCapAndActiveDedup(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("a06-cap-dedup", "test planner cap and dedup", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	as := d.Assets()
	a1, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "a06-1.example.test", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "a06-2.example.test", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = as.DeleteByIDs([]int64{a1, a2}) }()

	es := d.Exploration(task.ExplorationID)
	plannerTS := NewToolSet(es, "planner")
	plannerTS.SetTaskID(task.ID)
	tool := plannerTS.addIntent()

	// Batch of 5 distinct intents: first 4 succeed, 5th hits planner round cap.
	batchPayload, _ := json.Marshal(map[string]any{
		"intents": []map[string]any{
			{"summary": "Check /api/users/1", "asset_ids": []int64{a2, a1}, "mode": "active_verification"},
			{"summary": "Check /api/users/2", "asset_ids": []int64{a1, a2}, "mode": "active_verification"},
			{"summary": "Check /api/orders/1", "asset_ids": []int64{a1}},
			{"summary": "Check /api/invoices/1", "asset_ids": []int64{a1}},
			{"summary": "Check /api/billing/1", "asset_ids": []int64{a1}},
		},
	})
	res, err := tool.Call(context.Background(), batchPayload, nil)
	if err != nil || res.IsError {
		t.Fatalf("batch add_intent err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		IDs      []int64           `json:"ids"`
		Errors   map[string]string `json:"errors"`
		Warnings map[string]string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal batch result: %v (%s)", err, res.Flatten())
	}
	for i := range 4 {
		if out.IDs[i] <= 0 {
			t.Fatalf("intent %d expected created ID > 0, got %+v", i, out)
		}
	}
	// /users/1 and /users/2 must NOT collapse digits into duplicates!
	if out.IDs[0] == out.IDs[1] {
		t.Fatalf("/users/1 and /users/2 collapsed into same ID %d", out.IDs[0])
	}
	if out.IDs[4] != 0 || !strings.Contains(out.Errors["4"], "cap of 4") {
		t.Fatalf("5th intent should fail planner cap of 4, got ids=%v errs=%v", out.IDs, out.Errors)
	}

	// Duplicate with different case, whitespace, and unsorted asset_ids returns existing ID[0] with warning.
	dupPayload, _ := json.Marshal(map[string]any{
		"summary":   "  check /API/users/1  ",
		"asset_ids": []int64{a1, a2},
		"mode":      "active_verification",
	})
	dupRes, err := tool.Call(context.Background(), dupPayload, nil)
	if err != nil || dupRes.IsError {
		t.Fatalf("duplicate add_intent failed: err=%v res=%s", err, dupRes.Flatten())
	}
	if !strings.Contains(dupRes.Flatten(), "duplicate") || !strings.Contains(dupRes.Flatten(), jsonNumber(out.IDs[0])) {
		t.Fatalf("expected existing ID %d and duplicate warning, got %s", out.IDs[0], dupRes.Flatten())
	}

	// Non-planner worker is NOT limited to 4 intents.
	mainTS := NewToolSet(es, "mainagent")
	mainTS.SetTaskID(task.ID)
	mainTool := mainTS.addIntent()
	for i := range 5 {
		r, err := mainTool.Call(context.Background(), json.RawMessage(`{"summary":"Mainagent extra intent `+string(rune('A'+i))+`"}`), nil)
		if err != nil || r.IsError {
			t.Fatalf("non-planner add_intent %d should not hit cap of 4: err=%v res=%s", i, err, r.Flatten())
		}
	}
}

func jsonNumber(id int64) string {
	b, _ := json.Marshal(id)
	return string(b)
}

// A07: Unrelated findings must not silence stagnation; multiple vuln classes must accumulate.
func TestStagnationAssetFilterAndMultiVulnAccumulation(t *testing.T) {
	mkIntent := func(id int64, summary string, assetID int64) *db.Node {
		raw, _ := json.Marshal(map[string]any{"summary": summary, "asset_ids": []int64{assetID}})
		return &db.Node{ID: id, Kind: db.KindIntent, Payload: raw}
	}
	keys := extractIntentAssetVulnKeys(map[string]any{"asset_ids": []any{float64(42)}}, "Test SQLi and XSS on /search")
	var gotKeys []string
	for _, k := range keys {
		gotKeys = append(gotKeys, k.key)
	}
	if !slices.Contains(gotKeys, "42:sqli") || !slices.Contains(gotKeys, "42:xss") {
		t.Fatalf("expected both 42:sqli and 42:xss accumulated, got %v", gotKeys)
	}

	done := []*db.Node{
		mkIntent(10, "Test error-based SQLi on /login", 42),
		mkIntent(11, "Test blind SQLi on /login", 42),
		mkIntent(12, "Test time-based SQLi on /login", 42),
	}
	// Finding on asset #99 (different asset) must NOT silence stagnation on asset #42.
	unrelatedPay, _ := json.Marshal(map[string]any{"summary": "Reflected XSS on /help", "vulnclass": "xss", "asset_ids": []int64{99}})
	if stale := detectStagnationScoped(done, []*db.Node{{ID: 20, Kind: db.KindFinding, Payload: unrelatedPay}}, nil, nil); len(stale) == 0 {
		t.Fatal("unrelated finding on asset #99 silenced stagnation on asset #42")
	}
	// Finding on asset #42 for sqli DOES silence stagnation on asset #42.
	relatedPay, _ := json.Marshal(map[string]any{"summary": "Error-based SQLi on /login", "vulnclass": "sqli", "asset_ids": []int64{42}})
	if stale := detectStagnationScoped(done, []*db.Node{{ID: 21, Kind: db.KindFinding, Payload: relatedPay}}, nil, nil); len(stale) != 0 {
		t.Fatalf("related SQLi finding on asset #42 should clear stagnation, got %+v", stale)
	}
}

// A24 + A26: split-cache worker system includes <bounty-scope-guidance>, inspect_subagent,
// egress_health, 11 scan formats, and oob_interactions in planner triggers.
func TestPromptsAndSystemAssemblyHardening(t *testing.T) {
	def := DeferredInfo{
		GlobalNames: []string{"bounty_program_lookup"},
	}
	sys, boundary := assembleWorkerSystem("static-head", "dynamic-tail", def, true)
	if boundary != 1 || len(sys) < 1 || !strings.Contains(sys[0], "<bounty-scope-guidance>") {
		t.Fatalf("split assembleWorkerSystem missing <bounty-scope-guidance>: boundary=%d sys=%v", boundary, sys)
	}
	if !slices.Contains(workerWrapupDisabledTools, "inspect_subagent") {
		t.Fatalf("workerWrapupDisabledTools missing inspect_subagent: %v", workerWrapupDisabledTools)
	}
	if !strings.Contains(workerDefaultTmpl, "inspect_subagent") || !strings.Contains(workerDefaultTmpl, "egress_health") {
		t.Fatal("workerDefaultTmpl missing inspect_subagent or egress_health")
	}
	if !strings.Contains(plannerDefaultTmpl, "company_surface_memory") || !strings.Contains(plannerDefaultTmpl, "egress_health") {
		t.Fatal("plannerDefaultTmpl missing company_surface_memory or egress_health")
	}
	trigText := renderTriggers([]TriggerEvent{{Kind: "oob_hit", Detail: "dns callback"}}, newDataEnvelope(), triggerLookup{})
	if !strings.Contains(trigText, "oob_interactions") || strings.Contains(trigText, "oob_hits") {
		t.Fatalf("oob_hit trigger text should reference oob_interactions, got: %s", trigText)
	}
	ingestDesc := (&ToolSet{}).ingestScanOutput().Description()
	for _, fmtName := range []string{"nmap-xml", "nuclei-jsonl", "httpx-jsonl", "ffuf-json", "katana-jsonl", "naabu-jsonl", "dalfox-jsonl", "tlsx-jsonl", "dnsx-jsonl", "subfinder-jsonl", "gau-lines"} {
		if !strings.Contains(ingestDesc, fmtName) {
			t.Fatalf("ingest_scan_output description missing format %q", fmtName)
		}
	}
}

// A31: Actionable low-severity signals (stream_idor_surface) included in graph_overview,
// and BuildFrontierFromOverview runs inside computeGraphOverviewDataCtx.
func TestGraphOverviewIncludesActionableLowSignalsAndFrontier(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("a31-overview-frontier", "test low signals and frontier", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	if _, err := d.UpsertPassiveSignalsBatch([]db.PassiveSignal{
		{
			TaskID:      task.ID,
			RuleID:      "stream_idor_surface",
			Category:    "stream",
			Severity:    "low",
			Host:        "ws.example.test",
			Method:      "WS_FRAME",
			URLTemplate: "/ws/orders",
			Title:       "Stream frame exposes object identifier fields (order_id)",
			ExchangeID:  "ex-ws-1",
		},
		{
			TaskID:      task.ID,
			RuleID:      "noisy_cookie_flag",
			Category:    "headers",
			Severity:    "low",
			Host:        "ws.example.test",
			Method:      "GET",
			URLTemplate: "/",
			Title:       "Cookie missing SameSite",
			ExchangeID:  "ex-http-1",
		},
	}); err != nil {
		t.Fatal(err)
	}

	es := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(es, "planner")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())

	ov := tsx.graphOverviewDataCtx(context.Background())
	ps, _ := ov["passive_signals"].([]map[string]any)
	foundStreamIDOR, foundNoise := false, false
	for _, s := range ps {
		if s["rule_id"] == "stream_idor_surface" {
			foundStreamIDOR = true
		}
		if s["rule_id"] == "noisy_cookie_flag" {
			foundNoise = true
		}
	}
	if !foundStreamIDOR || foundNoise {
		t.Fatalf("passive_signals = %+v; want stream_idor_surface=true noisy_cookie_flag=false", ps)
	}
	hyps, _ := ov["hypothesis_queue"].([]HypothesisCandidate)
	if len(hyps) == 0 {
		t.Fatalf("expected hypothesis_queue populated inside graph_overview, got %+v", ov["hypothesis_queue"])
	}
}

// A35: Worker-invoked SecRAG refs are tracked via kbRefRegistry and merged into intent.payload.kb_refs.
func TestWorkerKBRefsMergedIntoIntentPayload(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("a35-kb-refs", "test worker kb refs", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	intentID, err := es.AddIntent(map[string]any{
		"summary": "Verify OAuth redirect",
		"kb_refs": []string{"10:1"},
	}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	regs := newKBRefRegistry()
	regs.SetOnInvoked(func(added []string) {
		if merr := es.MergeIntentKBRefs(intentID, added); merr != nil {
			t.Errorf("MergeIntentKBRefs: %v", merr)
		}
	})
	kbRead := actool.Build(actool.Spec{
		Name:     kbReadSectionToolName,
		ReadOnly: func(json.RawMessage) bool { return true },
		Schema:   map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("## Section\ncontent"), nil
		},
	})
	kbSearch := actool.Build(actool.Spec{
		Name:     "mcp__secrag__kb_search",
		ReadOnly: func(json.RawMessage) bool { return true },
		Schema:   map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("- ref: `doc_id=42`, `section_id=7`"), nil
		},
	})
	wrapped := wrapKBTools([]actool.CoreTool{kbRead, kbSearch}, newKBReadDedup(), nil, regs)
	if _, err := wrapped[0].Call(context.Background(), json.RawMessage(`{"doc_id":15,"section_id":3}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped[1].Call(context.Background(), json.RawMessage(`{"query":"oauth"}`), nil); err != nil {
		t.Fatal(err)
	}

	node, err := es.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		KBRefs []string `json:"kb_refs"`
	}
	if err := json.Unmarshal(node.Payload, &p); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10:1", "15:3", "42:7"} {
		if !slices.Contains(p.KBRefs, want) {
			t.Fatalf("intent payload.kb_refs = %v, missing %q", p.KBRefs, want)
		}
	}
}

// A37: NOA ProtectedTools, artexCompactableTools, and restatementFn caching/throttling.
func TestNoaProtectedToolsCompactableAndRestatementCache(t *testing.T) {
	for _, want := range []string{
		"traffic_signals", "bounty_program_lookup", "inspect_subagent",
		"list_planted_artifacts", "list_goals", "list_llm_profiles",
	} {
		if !slices.Contains(artexCompactableTools, want) {
			t.Fatalf("artexCompactableTools missing %q", want)
		}
	}

	var calls atomic.Int32
	base := &noaCompactor{}
	now := time.Unix(1_700_000_000, 0)
	cv := &noaContextViewCompactor{
		noaCompactor: base,
		view: stubContextView{fn: func(msgs []llm.Message) []llm.Message {
			if len(msgs) > 1 {
				return msgs[:1]
			}
			return msgs
		}},
		restatementFn: func() string {
			calls.Add(1)
			return "anchor"
		},
		nowFn: func() time.Time { return now },
	}
	msgs := []llm.Message{llm.UserText("1"), llm.UserText("2"), llm.UserText("3")}
	_ = cv.View(context.Background(), msgs)
	_ = cv.View(context.Background(), msgs)
	if calls.Load() != 1 {
		t.Fatalf("expected cached restatementFn on same turn/gen, got %d calls", calls.Load())
	}
	// Advancing compactGen invalidates cache immediately.
	base.compactGen.Add(1)
	_ = cv.View(context.Background(), msgs)
	if calls.Load() != 2 {
		t.Fatalf("expected restatementFn refresh on compactGen bump, got %d calls", calls.Load())
	}
	// Advancing clock past TTL refreshes cache.
	now = now.Add(noaRestatementThrottleTTL + time.Second)
	_ = cv.View(context.Background(), msgs)
	if calls.Load() != 3 {
		t.Fatalf("expected restatementFn refresh after TTL, got %d calls", calls.Load())
	}

	// Verify enableNoa registers all required ProtectedTools.
	oldNoaEnable := noaEnable
	defer func() { noaEnable = oldNoaEnable }()
	var gotProtected []string
	noaEnable = func(_ *agentcore.Options, opts noaadapter.Options) error {
		if opts.Config != nil {
			gotProtected = append([]string(nil), opts.Config.ProtectedTools...)
		}
		return nil
	}
	_ = noa.CompressToolName
	enableNoa(&agentcore.Options{}, func() bool { return true }, t.TempDir(), "s1", nil)
	for _, want := range []string{
		"traffic_oob", "save_task_credential", "record_coverage",
		"traffic_rewrite_rule", "prove_goal", "add_intent", "insert_assets",
	} {
		if !slices.Contains(gotProtected, want) {
			t.Fatalf("NOA ProtectedTools missing %q: %v", want, gotProtected)
		}
	}
}

type stubContextView struct {
	fn func([]llm.Message) []llm.Message
}

func (s stubContextView) Pre(_ context.Context, msgs []llm.Message, _ int) []llm.Message {
	return msgs
}
func (s stubContextView) IsOverflow(error) bool { return false }
func (s stubContextView) Reactive(_ context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	return msgs, false
}
func (s stubContextView) View(_ context.Context, msgs []llm.Message) []llm.Message {
	return s.fn(msgs)
}

// A26: Worker.execute routes inspect_subagent through AugmentTools/ToolResolve and guardPanic.
func TestInspectSubagentRoutedThroughToolResolveAndGuardPanic(t *testing.T) {
	oldResolve := ToolResolve()
	defer SetToolResolve(oldResolve)

	var resolvedInspect atomic.Bool
	SetToolResolve(func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
		for _, tl := range tools {
			if tl != nil && tl.Name() == inspectSubagentToolName {
				resolvedInspect.Store(true)
			}
		}
		return tools
	})

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("a26-inspect-wrap", "test inspect_subagent wrap", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	intentID, err := es.AddIntent(map[string]any{"summary": "Inspect bundle.js", "mode": IntentModeStaticAnalysis}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := es.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}

	prov := &scriptedHarnessProvider{
		onTurn: func(turn int, _ llm.CompletionRequest) []llm.StreamEvent {
			return []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		},
	}
	tmpDir := t.TempDir()
	w := NewWorker(prov, "test-model", tmpDir, nil, 100_000, 3)
	reason, _, execErr := w.Execute(context.Background(), "w1", task.ID, d.Assets(), es, intent, nil, nil, nil, nil)
	if execErr != nil || reason != harness.ReasonCompleted {
		t.Fatalf("Worker.Execute = (%s, %v)", reason, execErr)
	}
	if !resolvedInspect.Load() {
		t.Fatal("inspect_subagent was not passed through ToolResolve inside AugmentTools")
	}
}

func TestHardeningA21InsertAssetsAndScanIngestFireOnTechDiscovered(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("a21-tech-hook", "test onTechDiscovered wiring", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	ts := NewToolSet(es, "worker")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(task.ID)

	var mu sync.Mutex
	var calls []struct {
		taskID  int64
		assetID int64
		techs   []string
	}
	ts.SetOnTechDiscovered(func(taskID, assetID int64, technologies []string) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, struct {
			taskID  int64
			assetID int64
			techs   []string
		}{taskID: taskID, assetID: assetID, techs: append([]string(nil), technologies...)})
	})

	in := `{"assets":[{"type":"service","url":"https://a21-tech.example/api","technologies":["express@4.18.0","Nginx"]}]}`
	res, err := ts.insertAssets().Call(context.Background(), json.RawMessage(in), nil)
	if err != nil || res.IsError {
		t.Fatalf("insert_assets failed: err=%v res=%+v", err, res)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls[0].taskID != task.ID || calls[0].assetID <= 0 || !slices.Equal(calls[0].techs, []string{"express@4.18.0", "Nginx"}) {
		t.Fatalf("unexpected onTechDiscovered calls: %+v", calls)
	}
}

func TestHardeningA38WorkerPassesExtractedCueAndTechToLessonsResolver(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("a38-worker-cue", "test worker cue lessons", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	aid, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:          "https://a38-worker.example/login",
		Technologies: []string{"Django/5.0"},
		TaskID:       task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	intentID, err := es.AddIntent(map[string]any{
		"summary":   "Check password reset SSTI in template preview",
		"asset_ids": []int64{aid},
	}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := es.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}

	var seenSystem string
	var resolvedCues, resolvedTags []string
	prov := &scriptedHarnessProvider{
		onTurn: func(_ int, req llm.CompletionRequest) []llm.StreamEvent {
			seenSystem = strings.Join(req.System, "\n")
			return []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		},
	}
	w := NewWorker(prov, "test-model", t.TempDir(), nil, 100_000, 3)
	w.SetLessonsNonce("nonce-a38")
	w.SetLessonsResolver(func(_ context.Context, cues, techTags []string) string {
		resolvedCues = append([]string(nil), cues...)
		resolvedTags = append([]string(nil), techTags...)
		return "## Prior evidence\n- [positive, 2 evidence] ssti: verify Jinja/Django template evaluation"
	})

	reason, _, execErr := w.Execute(context.Background(), "w1", task.ID, d.Assets(), es, intent, nil, nil, nil, nil)
	if execErr != nil || reason != harness.ReasonCompleted {
		t.Fatalf("Worker.Execute = (%s, %v)", reason, execErr)
	}
	if !slices.Contains(resolvedCues, "ssti") || !slices.Contains(resolvedTags, "Django/5.0") {
		t.Fatalf("unexpected resolver args: cues=%v tags=%v", resolvedCues, resolvedTags)
	}
	if !strings.Contains(seenSystem, "verify Jinja/Django template evaluation") {
		t.Fatalf("expected cue-matched lesson block in worker system prompt, got:\n%s", seenSystem)
	}
}
