package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// TestAllFeaturesPreservedWithTokenOptimizations verifies that deferring
// low-frequency tools only hides their upfront JSON schemas while keeping every
// tool present in the registry and unlocked for SearchExtraTools/ExecuteExtraTool.
func TestAllFeaturesPreservedWithTokenOptimizations(t *testing.T) {
	t.Setenv("ARTEX_DEFER_BUILTIN_TOOLS", "1")
	ts := &ToolSet{}
	workerBase := append(ts.DropCoverageTools(ts.WorkerTools()), defaultToolsExcept(t.TempDir(), "MultiEdit")...)
	workerDef := deferBuiltinTools(workerBase, DeferredInfo{Unlock: actool.NewUnlockSet()}, workerDeferredBuiltins)
	for _, name := range workerDeferredBuiltins {
		found := false
		for _, tl := range workerBase {
			if tl.Name() == name {
				found = true
				break
			}
		}
		if found && (!slices.Contains(workerDef.Deferred, name) || !workerDef.Unlock.Has(name)) {
			t.Fatalf("worker tool %q should be deferred AND unlocked, deferred=%v", name, workerDef.Deferred)
		}
	}

	planBase := withWebFetch(context.Background(), append(ts.DropCoverageTools(ts.PlannerTools()), defaultTools(t.TempDir())...), "", "")
	planDef := deferBuiltinTools(planBase, DeferredInfo{Unlock: actool.NewUnlockSet()}, plannerDeferredBuiltins)
	for _, name := range []string{"expand_digest", "get_worker_trace", "Bash", "WebFetch"} {
		if !slices.Contains(planDef.Deferred, name) || !planDef.Unlock.Has(name) {
			t.Fatalf("planner tool %q should be deferred AND unlocked", name)
		}
	}
}

// TestWorkerOverviewCompressionRatio ensures large real-world overviews
// (many credentials, goals, hints, intents) shrink by at least 60%.
func TestWorkerOverviewCompressionRatio(t *testing.T) {
	creds := make([]map[string]any, 25)
	for i := range creds {
		dom := fmt.Sprintf("svc%d.other.example.com", i)
		if i == 0 || i == 5 {
			dom = "target.example.com"
		}
		creds[i] = map[string]any{
			"domain":   dom,
			"username": fmt.Sprintf("user%d@example.com", i),
			"password": "Pass!1234",
			"source":   "user",
			"note":     "seeded engagement account with detailed operational context for role testing",
		}
	}
	goals := make([]map[string]any, 13)
	for i := range goals {
		st := "open"
		if i < 5 {
			st = "met"
		}
		goals[i] = map[string]any{
			"id":    i + 1,
			"state": st,
			"text":  fmt.Sprintf("Verify access control and multi-tenant isolation across endpoint group %d (%s)", i, strings.Repeat("details ", 40)),
		}
	}
	hints := make([]map[string]any, 19)
	for i := range hints {
		st := "active"
		if i < 6 {
			st = "done"
		}
		org := "worker-1"
		if i%5 == 0 {
			org = "human"
		}
		hints[i] = map[string]any{
			"id":     100 + i,
			"state":  st,
			"origin": org,
			"text":   fmt.Sprintf("Operational guidance note #%d regarding target.example.com and workflow paths %s", i, strings.Repeat("note ", 50)),
		}
	}
	openIntents := make([]map[string]any, 12)
	for i := range openIntents {
		openIntents[i] = map[string]any{
			"id":      200 + i,
			"summary": fmt.Sprintf("Investigate authorization bypass vector %d on https://target.example.com/api/v1/resource/%d %s", i, i, strings.Repeat("scope ", 50)),
			"parents": []int64{300},
		}
	}

	mkData := func() map[string]any {
		return map[string]any{
			"task":                  map[string]any{"description": strings.Repeat("Engagement scope details and rules. ", 120), "goal": "Identify all critical authorization flaws"},
			"goals":                 goals,
			"hints":                 hints,
			"open_intents":          openIntents,
			"running_intents":       openIntents[:3],
			"recent_done_intents":   openIntents[:6],
			"recent_facts":          openIntents[:8],
			"finding_list":          openIntents[:5],
			"task_credentials":      creds,
			"task_credentials_note": "test accounts note",
		}
	}

	intent := &db.Node{ID: 200, Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"Investigate authorization bypass vector 0","asset_ids":[1]}`)}
	assets := []*db.Asset{{ID: 1, Domain: "target.example.com", URL: "https://target.example.com/api"}}

	t.Setenv("ARTEX_WORKER_COMPACT_OVERVIEW", "0")
	raw := renderWorkerGraphOverviewForIntent(mkData(), newDataEnvelope(), intent, nil, assets, false)

	t.Setenv("ARTEX_WORKER_COMPACT_OVERVIEW", "1")
	t.Setenv("ARTEX_WORKER_GRAPH_SLICE", "1")
	compacted := renderWorkerGraphOverviewForIntent(mkData(), newDataEnvelope(), intent, nil, assets, false)

	savingsPct := 100.0 * float64(len(raw)-len(compacted)) / float64(len(raw))
	if savingsPct < 60.0 {
		t.Fatalf("worker overview compression = %.1f%% (raw=%d, compacted=%d), want >= 60%%", savingsPct, len(raw), len(compacted))
	}
	if !strings.Contains(compacted, "user0@example.com") || strings.Contains(compacted, "svc1.other.example.com") {
		t.Fatalf("expected target.example.com credentials preserved and unrelated omitted")
	}
}

// TestEndToEndCompactorTokenSavings replays a realistic 20-turn worker session
// through baseline vs optimized Compactor settings and verifies >= 30% token reduction
// while preserving spill recoverability.
func TestEndToEndCompactorTokenSavings(t *testing.T) {
	spillBase := t.TempDir()
	spillOpt := t.TempDir()

	buildTurns := func(maxOut int) [][]llm.Message {
		turns := make([][]llm.Message, 0, 20)
		for i := 0; i < 20; i++ {
			id := fmt.Sprintf("call_%d", i)
			var use llm.ContentBlock
			var resText string
			switch i % 3 {
			case 0:
				cmd := "python3 - <<'EOF'\n" + strings.Repeat("import requests; print('check')\n", 60) + "EOF"
				raw, _ := json.Marshal(map[string]any{"command": cmd})
				use = llm.ContentBlock{Type: llm.BlockToolUse, ID: id, Name: "Bash", Input: raw}
				var rawOut strings.Builder
				for j := 0; j < 180; j++ {
					fmt.Fprintf(&rawOut, "[200] /api/item/%d response payload data\n", i*180+j)
				}
				resText = actool.Capture(&actool.ToolContext{MaxOutputChars: maxOut}, rawOut.String())
			case 1:
				raw, _ := json.Marshal(map[string]any{"file_path": fmt.Sprintf("/tmp/poc_%d.py", i), "content": strings.Repeat("print('payload')\n", 90)})
				use = llm.ContentBlock{Type: llm.BlockToolUse, ID: id, Name: "Write", Input: raw}
				resText = "File written successfully"
			default:
				raw, _ := json.Marshal(map[string]any{"path": "."})
				use = llm.ContentBlock{Type: llm.BlockToolUse, ID: id, Name: "LS", Input: raw}
				resText = strings.Repeat("artifact_file_entry.json\n", 120)
			}
			turns = append(turns, []llm.Message{
				{Role: llm.RoleAssistant, Content: []llm.ContentBlock{use}},
				{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText(id, resText, false)}},
			})
		}
		return turns
	}

	replay := func(cfg compaction.Config, turns [][]llm.Message) int {
		comp := compaction.New(cfg, nil)
		msgs := []llm.Message{llm.UserText(strings.Repeat("overview context ", 200))}
		cumTokens := 0
		for _, pair := range turns {
			msgs = append(msgs, pair...)
			msgs = comp.Pre(context.Background(), msgs, 0)
			cumTokens += compaction.EstimateTokens(llm.MessagesForAPI(msgs))
		}
		return cumTokens
	}

	baseCfg := compaction.Config{
		ContextWindow:         160000,
		MicroThresholdRatio:   0.55,
		MicroKeepRecent:       4,
		MicroBatchInterval:    6,
		MicroStaleMaxChars:    24000,
		MicroSpillDir:         spillBase,
		ExtraCompactableTools: []string{"LS", "TodoWrite"},
		CompactToolInputs:     false,
	}
	optCfg := compaction.Config{
		ContextWindow:         96000,
		MicroThresholdRatio:   0.35,
		MicroKeepRecent:       2,
		MicroBatchInterval:    3,
		MicroStaleMaxChars:    10000,
		MicroSpillDir:         spillOpt,
		ExtraCompactableTools: artexCompactableTools,
		CompactToolInputs:     true,
	}

	baseTok := replay(baseCfg, buildTurns(8000))
	optTok := replay(optCfg, buildTurns(4500))
	pct := 100.0 * float64(baseTok-optTok) / float64(baseTok)
	if pct < 30.0 {
		t.Fatalf("compactor replay savings = %.1f%% (base=%d, opt=%d), want >= 30%%", pct, baseTok, optTok)
	}
	entries, err := os.ReadDir(spillOpt)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected spilled files in MicroSpillDir for lossless recovery, err=%v count=%d", err, len(entries))
	}
}

func TestPlannerTailTTLIs5mAndWorkerDefersTraceTools(t *testing.T) {
	t.Setenv("ARTEX_DEFER_BUILTIN_TOOLS", "1")
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask(fmt.Sprintf("planner-ttl-%d", time.Now().UnixNano()), "verify planner cache tail ttl", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	prov := &captureReqProvider{}
	ts := d.Exploration(task.ExplorationID)
	as := d.Assets()
	if _, _, err := NewPlanner(prov, "test-model", t.TempDir(), nil, 0, 2).Plan(t.Context(), task.ID, as, ts, "goal", nil, passHooks{}, nil); err != nil {
		t.Fatal(err)
	}
	req := prov.last()
	if req.PromptCacheTTL != "1h" {
		t.Fatalf("Planner PromptCacheTTL = %q, want 1h", req.PromptCacheTTL)
	}
	if req.PromptCacheTailTTL != "" {
		t.Fatalf("Planner PromptCacheTailTTL = %q, want empty (5m default)", req.PromptCacheTailTTL)
	}
	if req.ReasoningEffort != "low" {
		t.Fatalf("Planner heartbeat ReasoningEffort = %q, want low", req.ReasoningEffort)
	}

	tsw := &ToolSet{}
	workerBase := append(tsw.DropCoverageTools(tsw.WorkerTools()), defaultToolsExcept(t.TempDir(), "MultiEdit")...)
	for _, extraName := range []string{"ask_operator", "shell_open"} {
		workerBase = append(workerBase, actool.Build(actool.Spec{Name: extraName, Description: extraName}))
	}
	workerDef := deferBuiltinTools(workerBase, DeferredInfo{Unlock: actool.NewUnlockSet()}, workerDeferredBuiltins)
	for _, name := range []string{"search_all_worker_traces", "get_worker_trace", "ask_operator", "shell_open"} {
		if !slices.Contains(workerDef.Deferred, name) || !workerDef.Unlock.Has(name) {
			t.Fatalf("worker tool %q should be deferred AND unlocked, deferred=%v", name, workerDef.Deferred)
		}
	}
}

func TestRelatedTaskColdDigestsRespectBudget(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	src, err := d.CreateTask(fmt.Sprintf("rel-src-%d", time.Now().UnixNano()), "source goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := d.CreateTaskWithOptions(fmt.Sprintf("rel-cur-%d", time.Now().UnixNano()), "cur goal", db.TaskCreateOptions{
		SourceTaskIDs: []int64{src.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(cur.ID)
		_ = d.DeleteTask(src.ID)
	})

	srcStore := d.Exploration(src.ExplorationID)
	f1, err := srcStore.AddNode(db.KindFact, map[string]any{"summary": "src fact"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	hugeBody := strings.Repeat("digest_token_", 150) // ~1950 runes (> 600 cap)
	if _, err := srcStore.AddDigest(map[string]any{"body": hugeBody}, []int64{f1}); err != nil {
		t.Fatal(err)
	}

	tsx := NewToolSet(d.Exploration(cur.ExplorationID), "planner")
	rel := tsx.relatedTaskOverviews()
	if len(rel) != 1 {
		t.Fatalf("relatedTaskOverviews len=%d, want 1", len(rel))
	}
	cds, _ := rel[0]["cold_digests"].([]map[string]any)
	if len(cds) != 1 {
		t.Fatalf("cold_digests len=%d, want 1", len(cds))
	}
	body, _ := cds[0]["body"].(string)
	if len([]rune(body)) > 600 {
		t.Fatalf("related task cold_digest body rune len=%d, want <= 600", len([]rune(body)))
	}
}

func TestWorkerOverviewCapsColdDigestsAndPassiveSignals(t *testing.T) {
	sigs := make([]map[string]any, 12)
	for i := range sigs {
		host := "other.example.com"
		if i == 9 || i == 11 {
			host = "target.example.com"
		}
		sigs[i] = map[string]any{"rule_id": "cors", "host": host, "title": fmt.Sprintf("sig-%d", i)}
	}
	data := map[string]any{
		"task":            map[string]any{"goal": "test"},
		"cold_digests":    []map[string]any{{"id": 1, "body": strings.Repeat("z", 1200)}},
		"passive_signals": sigs,
	}
	intent := &db.Node{ID: 1, Payload: json.RawMessage(`{"summary":"check target","asset_ids":[1]}`)}
	assets := []*db.Asset{{ID: 1, Domain: "target.example.com"}}

	out := sliceWorkerOverviewData(data, intent, nil, assets)
	cds, _ := out["cold_digests"].([]map[string]any)
	if len(cds) != 1 || len([]rune(stringVal(cds[0]["body"]))) > 650 {
		t.Fatalf("worker cold_digests not truncated: %+v", cds)
	}
	keptSigs, _ := out["passive_signals"].([]map[string]any)
	if len(keptSigs) != 5 {
		t.Fatalf("worker passive_signals len=%d, want 5", len(keptSigs))
	}
	if keptSigs[0]["host"] != "target.example.com" || keptSigs[1]["host"] != "target.example.com" {
		t.Fatalf("expected target.example.com passive signals prioritized first, got %+v", keptSigs)
	}
}

func TestPentestCompactPromptOmitsAnalysisBlock(t *testing.T) {
	if strings.Contains(pentestCompactPrompt, "<analysis>") {
		t.Fatalf("pentestCompactPrompt must not request discarded <analysis> block")
	}
	if !strings.Contains(pentestCompactPrompt, "<summary>") {
		t.Fatalf("pentestCompactPrompt must request <summary> block")
	}
}

func TestChatAndMainAgentSetMicroCacheTTLAnd1hPrefix(t *testing.T) {
	t.Setenv("ARTEX_PROMPT_CACHE", "1")
	t.Setenv("ARTEX_MICRO_CACHE_TTL_SEC", "60")
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask(fmt.Sprintf("main-ttl-%d", time.Now().UnixNano()), "verify mainagent cache ttl", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	prov := &captureReqProvider{}
	ts := d.Exploration(task.ExplorationID)
	as := d.Assets()
	ma := NewMainAgent(prov, "test-model", t.TempDir(), nil, 100, 2)
	if _, err := ma.Chat(t.Context(), task.ID, 0, as, ts, "goal", "status?", passHooks{}, nil, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	req := prov.last()
	if req.PromptCacheTTL != "1h" {
		t.Fatalf("MainAgent PromptCacheTTL = %q, want 1h", req.PromptCacheTTL)
	}

	ca := NewChatAgent(prov, "test-model", t.TempDir(), nil, 100)
	if _, err := ca.Chat(t.Context(), "auto", fmt.Sprintf("sess-%d", time.Now().UnixNano()), "hi", 2, 0, false, nil); err != nil {
		t.Fatal(err)
	}
	creq := prov.last()
	if creq.PromptCacheTTL != "1h" || creq.PromptCacheTailTTL != "1h" {
		t.Fatalf("ChatAgent TTLs = (%q, %q), want (1h, 1h)", creq.PromptCacheTTL, creq.PromptCacheTailTTL)
	}
	if ttl := microCacheTTLFor("1h"); ttl != 60*time.Second {
		t.Fatalf("microCacheTTLFor(\"1h\") with ARTEX_MICRO_CACHE_TTL_SEC=60 = %v, want 60s", ttl)
	}
}

func TestPlannerAndGoalsClampProfileMaxTokens(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask(fmt.Sprintf("cap-tok-%d", time.Now().UnixNano()), "verify planner/goals max_tokens clamp", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	prov := &captureReqProvider{}
	ts := d.Exploration(task.ExplorationID)
	as := d.Assets()

	pl := NewPlanner(prov, "test-model", t.TempDir(), nil, 0, 2)
	pl.maxTokensFn = func() int { return 128000 }
	if _, _, err := pl.Plan(t.Context(), task.ID, as, ts, "goal", nil, passHooks{}, nil); err != nil {
		t.Fatal(err)
	}
	if got := prov.last().MaxTokens; got != 16384 {
		t.Fatalf("Planner clamped MaxTokens = %d, want 16384", got)
	}
	pl.maxTokensFn = func() int { return 8192 }
	if _, _, err := pl.Plan(t.Context(), task.ID, as, ts, "goal", nil, passHooks{}, nil); err != nil {
		t.Fatal(err)
	}
	if got := prov.last().MaxTokens; got != 8192 {
		t.Fatalf("Planner profile-clamped MaxTokens = %d, want 8192", got)
	}

	_ = DecomposeGoalsWithProvider(t.Context(), prov, t.TempDir(), "goal", "desc", as, ts, task.ID, false, 128000, nil)
	if got := prov.last().MaxTokens; got != 2048 {
		t.Fatalf("Goals clamped MaxTokens = %d, want 2048", got)
	}
}
