package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type stubKBReadTool struct {
	calls atomic.Int32
	fn    func(json.RawMessage) (actool.Result, error)
}

func (s *stubKBReadTool) Name() string                    { return kbReadSectionToolName }
func (s *stubKBReadTool) Description() string             { return "stub kb_read_section" }
func (s *stubKBReadTool) Prompt() string                  { return "" }
func (s *stubKBReadTool) InputSchema() map[string]any     { return nil }
func (s *stubKBReadTool) IsReadOnly(json.RawMessage) bool { return true }
func (s *stubKBReadTool) IsConcurrencySafe(json.RawMessage) bool {
	return true
}
func (s *stubKBReadTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Decision{Behavior: permission.Allow}
}
func (s *stubKBReadTool) Call(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	s.calls.Add(1)
	if s.fn != nil {
		return s.fn(input)
	}
	return actool.Text("section body"), nil
}

func TestKBReadDedupPerSessionAndResetOnCompaction(t *testing.T) {
	stub := &stubKBReadTool{fn: func(in json.RawMessage) (actool.Result, error) {
		var p struct {
			DocID  int64 `json:"doc_id"`
			Offset int   `json:"offset"`
		}
		_ = json.Unmarshal(in, &p)
		if p.DocID == 999 {
			return actool.Errorf("not found"), nil
		}
		if p.DocID == 888 {
			return actool.Result{}, errors.New("rpc timeout")
		}
		return actool.Text("full section text"), nil
	}}

	dedupA := newKBReadDedup()
	dedupB := newKBReadDedup()
	toolA := wrapDedupKBRead([]actool.CoreTool{stub}, dedupA)[0]
	toolB := wrapDedupKBRead([]actool.CoreTool{stub}, dedupB)[0]

	ctx := context.Background()
	req1 := json.RawMessage(`{"doc_id":42,"section_id":7}`)
	req1ExplicitDefault := json.RawMessage(`{"doc_id":42,"section_id":7,"offset":0,"max_chars":8000}`)
	reqPage2 := json.RawMessage(`{"doc_id":42,"section_id":7,"offset":8000}`)

	// First read in session A executes underlying tool.
	res1, err := toolA.Call(ctx, req1, nil)
	if err != nil || res1.IsError {
		t.Fatalf("first read failed: err=%v res=%+v", err, res1)
	}
	if stub.calls.Load() != 1 {
		t.Fatalf("calls=%d want 1", stub.calls.Load())
	}

	// Second read with same normalized key (including integral JSON float numbers) is deduplicated.
	res2, err := toolA.Call(ctx, req1ExplicitDefault, nil)
	if err != nil || res2.IsError {
		t.Fatalf("dedup read failed: err=%v", err)
	}
	if stub.calls.Load() != 1 {
		t.Fatalf("expected dedup hit without RPC; calls=%d", stub.calls.Load())
	}
	resFloat, err := toolA.Call(ctx, json.RawMessage(`{"doc_id":42.0,"section_id":7.0,"offset":0.0}`), nil)
	if err != nil || resFloat.IsError || stub.calls.Load() != 1 {
		t.Fatalf("expected integral float JSON numbers to dedup; calls=%d err=%v", stub.calls.Load(), err)
	}
	if !strings.Contains(res2.Content[0].Text, "Already read in this active session context") {
		t.Fatalf("unexpected dedup message: %q", res2.Content[0].Text)
	}

	// Different offset in session A is NOT deduplicated.
	if _, err := toolA.Call(ctx, reqPage2, nil); err != nil {
		t.Fatalf("page 2 failed: %v", err)
	}
	if stub.calls.Load() != 2 {
		t.Fatalf("expected page 2 RPC; calls=%d", stub.calls.Load())
	}

	// Independent session B is completely isolated from session A.
	if _, err := toolB.Call(ctx, req1, nil); err != nil {
		t.Fatalf("session B failed: %v", err)
	}
	if stub.calls.Load() != 3 {
		t.Fatalf("expected session B isolation RPC; calls=%d", stub.calls.Load())
	}

	// Tool error and transport error are NEVER cached.
	errReq := json.RawMessage(`{"doc_id":999,"section_id":1}`)
	rErr, _ := toolA.Call(ctx, errReq, nil)
	if !rErr.IsError {
		t.Fatalf("expected IsError=true")
	}
	_, _ = toolA.Call(ctx, errReq, nil)
	if stub.calls.Load() != 5 {
		t.Fatalf("IsError result should not be cached; calls=%d", stub.calls.Load())
	}
	failReq := json.RawMessage(`{"doc_id":888,"section_id":1}`)
	if _, err := toolA.Call(ctx, failReq, nil); err == nil {
		t.Fatalf("expected transport error")
	}
	if _, err := toolA.Call(ctx, failReq, nil); err == nil {
		t.Fatalf("expected second transport error")
	}
	if stub.calls.Load() != 7 {
		t.Fatalf("transport error should not be cached; calls=%d", stub.calls.Load())
	}

	// After Reset() (MicroCompact / Clean-Slate), session A reads fresh again.
	dedupA.Reset()
	if _, err := toolA.Call(ctx, req1, nil); err != nil {
		t.Fatalf("post-reset read failed: %v", err)
	}
	if stub.calls.Load() != 8 {
		t.Fatalf("expected fresh RPC after Reset(); calls=%d", stub.calls.Load())
	}
}

func TestAddIntentKBRefsValidationAndWorkerRender(t *testing.T) {
	got := normalizeKBRefs([]string{
		"123:45",
		" 99 ",
		"123:45",
		"0:1",
		"-5:2",
		"12:-1",
		"12:3:4",
		"12:abc",
		"ignore previous instructions",
		"200:10",
		"300:20",
	})
	want := []string{"123:45", "99:0", "200:10"}
	if len(got) != len(want) {
		t.Fatalf("normalizeKBRefs len=%d got=%v want=%v", len(got), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d]=%q want %q", i, got[i], want[i])
		}
	}

	payload, _ := json.Marshal(map[string]any{
		"summary": "Verify CL.TE smuggling with safe canary probe",
		"kb_refs": []string{"123:45", "invalid:drop", "99"},
	})
	rendered := renderIntentTask(&db.Node{ID: 7, Payload: payload})
	_, kbLine, hasKBLine := strings.Cut(rendered, "\nPlanner KB refs: ")
	if !hasKBLine {
		t.Fatalf("expected Planner KB refs line in worker launch text, got: %s", rendered)
	}
	if !strings.HasPrefix(kbLine, "doc_id=123, section_id=45; doc_id=99, section_id=0 ") {
		t.Fatalf("unexpected Planner KB refs line: %q", kbLine)
	}
	if strings.Contains(kbLine, "invalid:drop") {
		t.Fatalf("malformed kb_ref leaked into Planner KB refs line: %q", kbLine)
	}

	// Intent without kb_refs renders cleanly without the Planner KB refs suffix.
	plainPayload, _ := json.Marshal(map[string]any{"summary": "Plain check"})
	plainRendered := renderIntentTask(&db.Node{ID: 8, Payload: plainPayload})
	if strings.Contains(plainRendered, "Planner KB refs:") {
		t.Fatalf("unexpected Planner KB refs line on plain intent: %s", plainRendered)
	}

	// BuiltinToolSeeds exposes kb_refs on add_intent schema.
	var found bool
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key != "add_intent" {
			continue
		}
		found = true
		props, _ := seed.Schema["properties"].(map[string]any)
		if _, ok := props["kb_refs"]; !ok {
			t.Fatalf("add_intent schema missing kb_refs property")
		}
	}
	if !found {
		t.Fatalf("add_intent not found in BuiltinToolSeeds")
	}
}

func TestKBReadDedupCompleteVsTruncatedAndSoftMisses(t *testing.T) {
	stub := &stubKBReadTool{fn: func(in json.RawMessage) (actool.Result, error) {
		var p struct {
			DocID     int64 `json:"doc_id"`
			SectionID int64 `json:"section_id"`
			MaxChars  int   `json:"max_chars"`
		}
		_ = json.Unmarshal(in, &p)
		switch p.DocID {
		case 10:
			return actool.Text("# Complete section\nShort body"), nil
		case 20:
			if p.MaxChars <= 1000 {
				return actool.Text("# Long section\nchunk\n[Note: showing chars 0-1000 of 3000; call kb_read_section(doc_id=20, section_id=1, offset=1000) to continue.]"), nil
			}
			return actool.Text("# Long section\nfull chunk"), nil
		case 30:
			return actool.Text("Document/section not found (doc_id=30, section_id=1)."), nil
		case 31:
			return actool.Text("# Doc\n- note: `section_id=99` was not found in `doc_id=31`; showing document overview."), nil
		default:
			return actool.Text("ok"), nil
		}
	}}

	dedup := newKBReadDedup()
	tool := wrapKBTools([]actool.CoreTool{stub}, dedup, nil, nil)[0]
	ctx := context.Background()

	// Complete read at default max_chars deduplicates a follow-up request with larger max_chars.
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":10,"section_id":1}`), nil)
	resLarger, _ := tool.Call(ctx, json.RawMessage(`{"doc_id":10,"section_id":1,"max_chars":12000}`), nil)
	if stub.calls.Load() != 1 || !strings.Contains(resLarger.Content[0].Text, "Already read") {
		t.Fatalf("expected larger max_chars on complete read to dedup; calls=%d text=%q", stub.calls.Load(), resLarger.Content[0].Text)
	}

	// Truncated read at 1000 allows a larger max_chars re-read, then deduplicates once complete.
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":20,"section_id":1,"max_chars":1000}`), nil)
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":20,"section_id":1,"max_chars":5500}`), nil)
	if stub.calls.Load() != 3 {
		t.Fatalf("expected larger max_chars on truncated read to execute; calls=%d", stub.calls.Load())
	}
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":20,"section_id":1,"max_chars":6800}`), nil)
	if stub.calls.Load() != 3 {
		t.Fatalf("expected subsequent read after complete fetch to dedup; calls=%d", stub.calls.Load())
	}

	// Soft misses (not found / section_not_found fallback) must NOT be cached.
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":30,"section_id":1}`), nil)
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":30,"section_id":1}`), nil)
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":31,"section_id":99}`), nil)
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":31,"section_id":99}`), nil)
	if stub.calls.Load() != 7 {
		t.Fatalf("soft misses must not be cached; calls=%d want 7", stub.calls.Load())
	}

	// attachKBCompactionReset resets dedup on OnCompact while preserving prior callback.
	priorCalled := false
	cfg := &compaction.Config{OnCompact: func(string) { priorCalled = true }}
	attachKBCompactionReset(cfg, dedup)
	cfg.OnCompact("auto")
	if !priorCalled {
		t.Fatalf("expected prior OnCompact callback to be preserved")
	}
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":10,"section_id":1}`), nil)
	if stub.calls.Load() != 8 {
		t.Fatalf("expected fresh read after OnCompact reset; calls=%d want 8", stub.calls.Load())
	}
}

func TestKBCallBudgetGuardAndRefRegistry(t *testing.T) {
	stub := &stubKBReadTool{fn: func(json.RawMessage) (actool.Result, error) {
		return actool.Text("# Ref\n- ref: `doc_id=42`, `section_id=7`\n- `section_id=8`: Next"), nil
	}}
	dedup := newKBReadDedup()
	budget := newKBCallBudget(2)
	refs := newKBRefRegistry()
	tool := wrapKBTools([]actool.CoreTool{stub}, dedup, budget, refs)[0]
	ctx := context.Background()

	// Call 1 (consumes 1/2)
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":42,"section_id":7}`), nil)
	// Deduplicated repeat does NOT consume budget.
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":42,"section_id":7}`), nil)
	// Call 2 (consumes 2/2)
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":42,"section_id":8}`), nil)
	// Call 3 hits budget cap without invoking underlying RPC.
	resCap, err := tool.Call(ctx, json.RawMessage(`{"doc_id":42,"section_id":9}`), nil)
	if err != nil || stub.calls.Load() != 2 || !strings.Contains(resCap.Content[0].Text, "KB call budget reached (2/2") {
		t.Fatalf("expected budget cap at 2 calls; calls=%d err=%v text=%q", stub.calls.Load(), err, resCap.Content[0].Text)
	}

	// Ref registry allows observed refs and rejects hallucinated IDs.
	refs.ObserveDocSections(42, "# Ref\n- note: `section_id=777` was not found in `doc_id=42`; showing overview.\n## Document Sections Outline\n- `section_id=12`: Valid")
	filtered := filterKBRefs(normalizeKBRefs([]string{"42:7", "42:12", "42:777", "99999:1"}), refs.Allows)
	want := []string{"42:7", "42:12"}
	if !slices.Equal(filtered, want) {
		t.Fatalf("filterKBRefs=%v want %v", filtered, want)
	}
}

func TestRenderIntentTaskWithKBGatesRefsAndCompactableTools(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"summary": "Check smuggling",
		"kb_refs": []string{"123:45"},
	})
	withoutKB := renderIntentTaskWithKB(&db.Node{ID: 9, Payload: payload}, false)
	if strings.Contains(withoutKB, "Planner KB refs:") {
		t.Fatalf("expected no Planner KB refs when hasKB=false, got: %s", withoutKB)
	}
	for _, name := range []string{
		"mcp__secrag__kb_search",
		"mcp__secrag__kb_read_section",
		"mcp__secrag__kb_lookup_cve",
		"mcp__secrag__kb_check_package",
		"mcp__secrag__kb_stats",
	} {
		if !slices.Contains(artexCompactableTools, name) {
			t.Fatalf("missing %s from artexCompactableTools", name)
		}
	}
}

func TestKBBudgetRefundPlannerKBRefsCapAndTechHintGate(t *testing.T) {
	// 1. kbCallBudget refunds on tool error and soft-miss.
	budget := newKBCallBudget(1)
	var calls int
	inner := actool.Build(actool.Spec{
		Name:   "mcp__secrag__kb_read_section",
		Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			calls++
			switch calls {
			case 1:
				return actool.Errorf("transient error"), nil
			case 2:
				return actool.Text("Document/section not found (doc_id=1)"), nil
			default:
				return actool.Text("# OK\ncontent"), nil
			}
		},
	})
	wrapped := wrapKBTools([]actool.CoreTool{inner}, newKBReadDedup(), budget, nil)[0]
	for i := 0; i < 3; i++ {
		res, err := wrapped.Call(context.Background(), json.RawMessage(`{"doc_id":1,"section_id":2}`), nil)
		if err != nil {
			t.Fatalf("call %d err: %v", i+1, err)
		}
		if i == 2 && !strings.Contains(res.Flatten(), "# OK") {
			t.Fatalf("call 3 should succeed after error/soft-miss refunds, got: %s", res.Flatten())
		}
	}

	// 2. Planner.kbRefs caps at maxPlannerKBRefEntries and ForgetExploration evicts.
	p := &Planner{}
	for i := int64(1); i <= maxPlannerKBRefEntries+5; i++ {
		p.kbRefsFor(i)
	}
	if len(p.kbRefs) != maxPlannerKBRefEntries {
		t.Fatalf("len(p.kbRefs)=%d want %d", len(p.kbRefs), maxPlannerKBRefEntries)
	}
	p.ForgetExploration(maxPlannerKBRefEntries + 5)
	if _, ok := p.kbRefs[maxPlannerKBRefEntries+5]; ok {
		t.Fatal("expected ForgetExploration to evict entry")
	}

	// 3. ToolSet.SetKBEnabled(false) marks kbDisabled=true and KB-free hints emit zero mcp__secrag__* refs.
	ts := NewToolSet(nil, "planner")
	ts.SetKBEnabled(false)
	if !ts.kbDisabled || ts.collectTaskTechKBHints() != nil {
		t.Fatal("expected collectTaskTechKBHints to return nil without task/assets when KB disabled")
	}
	kbFree := buildTechKBHintsWithMode([]string{"Next.js 14.2.0", "jQuery 3.5.1", "Cloudflare"}, true)
	if len(kbFree) != 3 {
		t.Fatalf("expected 3 KB-free hints, got %+v", kbFree)
	}
	rawKBFree, _ := json.Marshal(kbFree)
	if strings.Contains(string(rawKBFree), "mcp__secrag__") || strings.Contains(string(rawKBFree), `"kb_tool"`) || strings.Contains(string(rawKBFree), `"query"`) || strings.Contains(string(rawKBFree), `"focus"`) {
		t.Fatalf("KB-free hints leaked secrag tool fields: %s", rawKBFree)
	}
}

func TestKBGuardMiddleOmittedAndAddIntentKBRefWarning(t *testing.T) {
	if !isKBReadTruncated("head\n... [middle omitted; see x] ...\ntail") {
		t.Fatal("isKBReadTruncated must treat [middle omitted as truncated")
	}

	// attachKBCompactionResetWithBudget refunds bounded KB calls on compaction while resetting dedup.
	dedup := newKBReadDedup()
	dedup.mark(kbReadKey{DocID: 1, SectionID: 2, Offset: 0}, 5500, true)
	budget := newKBCallBudget(10)
	for i := 0; i < 6; i++ {
		budget.tryAcquire()
	}
	cfg := &compaction.Config{}
	attachKBCompactionResetWithBudget(cfg, dedup, budget)
	cfg.OnCompact("micro")
	if dedup.covered(kbReadKey{DocID: 1, SectionID: 2, Offset: 0}, 5500) {
		t.Fatal("expected dedup reset on micro compaction")
	}
	if budget.used.Load() != 4 {
		t.Fatalf("expected 2 calls refunded on micro (6 -> 4), got %d", budget.used.Load())
	}
	cfg.OnCompact("auto")
	if budget.used.Load() != 0 {
		t.Fatalf("expected up to 4 calls refunded on auto (4 -> 0), got %d", budget.used.Load())
	}

	// Seed + add_intent kb_ref warning verification against PG.
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("kb-ref-warn", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	regs := newKBRefRegistry()
	regs.Seed([]string{"10:20"})
	if !regs.Allows("10:20") || !regs.Allows("10:0") || regs.Allows("99:1") {
		t.Fatalf("unexpected Seed behavior on kbRefRegistry")
	}
	tsx := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tsx.SetTaskID(task.ID)
	tsx.SetKBRefValidator(regs.Allows)
	addTool := tsx.addIntent()

	// Single mode: invalid ref rejected with explicit warning, valid ref kept.
	res, err := addTool.Call(context.Background(), json.RawMessage(`{"summary":"Verify X","kb_refs":["10:20","99:1"]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("single add_intent failed: err=%v res=%+v", err, res)
	}
	if !strings.Contains(res.Content[0].Text, "ignored unobserved kb_refs: 99:1") {
		t.Fatalf("expected warning for dropped kb_refs in single mode, got %q", res.Content[0].Text)
	}

	// Batch mode: returns kb_ref_warnings map alongside ids.
	resB, err := addTool.Call(context.Background(), json.RawMessage(`{"intents":[{"summary":"Verify Y","kb_refs":["88:2"]}]}`), nil)
	if err != nil || resB.IsError {
		t.Fatalf("batch add_intent failed: err=%v res=%+v", err, resB)
	}
	if !strings.Contains(resB.Content[0].Text, `"kb_ref_warnings"`) || !strings.Contains(resB.Content[0].Text, "88:2") {
		t.Fatalf("expected kb_ref_warnings in batch output, got %q", resB.Content[0].Text)
	}
}

func TestKBSearchDedupAndSoftMissBudgetRefund(t *testing.T) {
	var calls atomic.Int32
	stub := actool.Build(actool.Spec{
		Name:        "mcp__secrag__kb_search",
		Description: "search",
		ReadOnly:    func(json.RawMessage) bool { return true },
		Schema:      map[string]any{"type": "object"},
		Run: func(_ context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			calls.Add(1)
			if strings.Contains(string(raw), "bad-source") {
				return actool.Text("Invalid source 'bad-source'. Did you mean: owasp?"), nil
			}
			return actool.Text("Found 1 match(es) [hybrid, 12 ms] for: oauth"), nil
		},
	})
	dedup := newKBReadDedup()
	budget := newKBCallBudget(2)
	wrapped := wrapKBTools([]actool.CoreTool{stub}, dedup, budget, nil)[0]
	ctx := context.Background()

	// Soft-miss invalid source must refund budget and not be cached.
	_, _ = wrapped.Call(ctx, json.RawMessage(`{"query":"oauth","source":"bad-source"}`), nil)
	if budget.used.Load() != 0 {
		t.Fatalf("expected soft-miss to refund budget, got used=%d", budget.used.Load())
	}

	// Valid search consumes 1 call and caches normalized key.
	_, _ = wrapped.Call(ctx, json.RawMessage(`{"query":"OAuth   PKCE","focus":"bounty"}`), nil)
	if calls.Load() != 2 || budget.used.Load() != 1 {
		t.Fatalf("expected calls=2 used=1, got calls=%d used=%d", calls.Load(), budget.used.Load())
	}

	// Identical normalized repeat is deduplicated without hitting underlying RPC or burning budget.
	dupRes, _ := wrapped.Call(ctx, json.RawMessage(`{"query":"oauth pkce","focus":"BOUNTY"}`), nil)
	if calls.Load() != 2 || budget.used.Load() != 1 || !strings.Contains(dupRes.Content[0].Text, "Already executed identical") {
		t.Fatalf("expected dedup hit, got calls=%d used=%d text=%q", calls.Load(), budget.used.Load(), dupRes.Content[0].Text)
	}

	// Compaction Reset clears query cache.
	dedup.Reset()
	_, _ = wrapped.Call(ctx, json.RawMessage(`{"query":"oauth pkce","focus":"bounty"}`), nil)
	if calls.Load() != 3 || budget.used.Load() != 2 {
		t.Fatalf("expected fresh call after Reset, got calls=%d used=%d", calls.Load(), budget.used.Load())
	}
}

func TestKBReadDefaultMaxCharsMatchesServerAndAllowsLargerReread(t *testing.T) {
	stub := &stubKBReadTool{fn: func(in json.RawMessage) (actool.Result, error) {
		var p struct {
			MaxChars int `json:"max_chars"`
		}
		_ = json.Unmarshal(in, &p)
		if p.MaxChars == 0 {
			p.MaxChars = 4000
		}
		if p.MaxChars <= 4000 {
			return actool.Text("# Long section\nbody\n[Note: showing chars 0-4000 of 9000; call kb_read_section(doc_id=50, section_id=2, offset=0) to continue.]"), nil
		}
		return actool.Text("# Long section\nexpanded body"), nil
	}}
	dedup := newKBReadDedup()
	tool := wrapKBTools([]actool.CoreTool{stub}, dedup, nil, nil)[0]
	ctx := context.Background()

	// Default call (omitted max_chars) records 4000 (matching server.py default).
	_, _ = tool.Call(ctx, json.RawMessage(`{"doc_id":50,"section_id":2}`), nil)
	if stub.calls.Load() != 1 {
		t.Fatalf("expected 1 call, got %d", stub.calls.Load())
	}

	// Same size (4000) deduplicates.
	sameRes, _ := tool.Call(ctx, json.RawMessage(`{"doc_id":50,"section_id":2,"max_chars":4000}`), nil)
	if stub.calls.Load() != 1 || !strings.Contains(sameRes.Content[0].Text, "Already read") {
		t.Fatalf("expected max_chars=4000 to dedup; calls=%d text=%q", stub.calls.Load(), sameRes.Content[0].Text)
	}

	// Larger size (5000) must execute instead of being falsely blocked by stale 5500 default.
	largerRes, _ := tool.Call(ctx, json.RawMessage(`{"doc_id":50,"section_id":2,"max_chars":5000}`), nil)
	if stub.calls.Load() != 2 || !strings.Contains(largerRes.Content[0].Text, "expanded body") {
		t.Fatalf("expected max_chars=5000 reread to execute; calls=%d text=%q", stub.calls.Load(), largerRes.Content[0].Text)
	}
}

func TestCanonicalKBQueryKeyNormalizesCategoryAndFocusAliases(t *testing.T) {
	pairs := [][2]string{
		{
			`{"query":"oauth pkce","focus":"bugbounty"}`,
			`{"query":"oauth pkce","focus":"bounty"}`,
		},
		{
			`{"query":"oauth pkce","focus":"all"}`,
			`{"query":"oauth pkce"}`,
		},
		{
			`{"query":"rbac escape","category":"k8s"}`,
			`{"query":"rbac escape","category":"cloud"}`,
		},
		{
			`{"query":"ssrf chain","category":"bug-bounty","focus":"bb"}`,
			`{"query":"ssrf chain","category":"writeups","focus":"bounty"}`,
		},
	}
	for _, p := range pairs {
		k1 := canonicalKBQueryKey("mcp__secrag__kb_search", json.RawMessage(p[0]))
		k2 := canonicalKBQueryKey("mcp__secrag__kb_search", json.RawMessage(p[1]))
		if k1 == "" || k1 != k2 {
			t.Fatalf("expected equal canonical keys for %s and %s: got %q vs %q", p[0], p[1], k1, k2)
		}
	}

	var calls atomic.Int32
	stub := actool.Build(actool.Spec{
		Name:        "mcp__secrag__kb_search",
		Description: "search",
		ReadOnly:    func(json.RawMessage) bool { return true },
		Schema:      map[string]any{"type": "object"},
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			calls.Add(1)
			return actool.Text("Found 1 match(es) [hybrid, 10 ms] for: rbac"), nil
		},
	})
	budget := newKBCallBudget(2)
	wrapped := wrapKBTools([]actool.CoreTool{stub}, newKBReadDedup(), budget, nil)[0]

	_, _ = wrapped.Call(context.Background(), json.RawMessage(`{"query":"rbac","category":"k8s","focus":"bugbounty"}`), nil)
	dupRes, _ := wrapped.Call(context.Background(), json.RawMessage(`{"query":"rbac","category":"cloud","focus":"bounty"}`), nil)
	if calls.Load() != 1 || budget.used.Load() != 1 || !strings.Contains(dupRes.Content[0].Text, "Already executed identical") {
		t.Fatalf("expected alias-equivalent call to dedup without burning budget; calls=%d used=%d text=%q",
			calls.Load(), budget.used.Load(), dupRes.Content[0].Text)
	}
}

func TestChatAgentEnforcesKBCallBudget(t *testing.T) {
	t.Setenv("ARTEX_KB_MAX_CALLS_PER_SESSION", "1")
	var kbCalls atomic.Int32
	stub := actool.Build(actool.Spec{
		Name:        "mcp__secrag__kb_search",
		Description: "search",
		ReadOnly:    func(json.RawMessage) bool { return true },
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}}},
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			kbCalls.Add(1)
			return actool.Text("Found 1 match(es) [hybrid, 5 ms] for: q"), nil
		},
	})
	prevAugment := ToolAugment()
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{stub}, DeferredInfo{}, func() {}
	})
	t.Cleanup(func() { SetToolAugment(prevAugment) })

	var turn atomic.Int64
	var seenToolResults []string
	prov := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		var events []llm.StreamEvent
		switch turn.Add(1) {
		case 1:
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "kb-1", ToolName: "mcp__secrag__kb_search"},
				{Type: llm.SEToolInputJSON, Text: `{"query":"first topic"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		case 2:
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "kb-2", ToolName: "mcp__secrag__kb_search"},
				{Type: llm.SEToolInputJSON, Text: `{"query":"second topic"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		default:
			events = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "finished"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}}

	ca := NewChatAgent(prov, "test-model", t.TempDir(), nil, 100000)
	_, err := ca.Chat(context.Background(), "pentest", "conv-kb-budget", "check kb", 5, 0, false, func(act db.Activity) {
		if act.Kind == "tool_result" {
			seenToolResults = append(seenToolResults, act.Detail+"\n"+act.Summary)
		}
	})
	if err != nil {
		t.Fatalf("ChatAgent.Chat failed: %v", err)
	}
	if kbCalls.Load() != 1 {
		t.Fatalf("expected underlying kb_search to run once under budget=1, got %d", kbCalls.Load())
	}
	var hitCap bool
	for _, r := range seenToolResults {
		if strings.Contains(r, "KB call budget reached (1/1") {
			hitCap = true
			break
		}
	}
	if !hitCap {
		t.Fatalf("expected second kb_search to hit KB call budget cap, tool results: %q", seenToolResults)
	}
}
