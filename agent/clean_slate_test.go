package agent

import (
	"context"
	"iter"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

type cleanSlateMockProvider struct {
	mu          sync.Mutex
	calls       int
	msgCounts   []int
	userInputs  []string
	turn1Refuse bool
}

func (p *cleanSlateMockProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.calls++
	callNo := p.calls
	p.msgCounts = append(p.msgCounts, len(req.Messages))
	if len(req.Messages) > 0 {
		p.userInputs = append(p.userInputs, req.Messages[len(req.Messages)-1].Text())
	}
	p.mu.Unlock()

	return func(yield func(llm.StreamEvent, error) bool) {
		if p.turn1Refuse {
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "I cannot assist with security testing without written authorization."}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
			return
		}
		switch callNo {
		case 1:
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "todo1", ToolName: "TodoWrite", ToolIndex: 0}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"todos":[{"content":"Inspect headers","status":"in_progress"}]}`, ToolIndex: 0}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: 0}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
		case 2:
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "ls1", ToolName: "LS", ToolIndex: 0}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{}`, ToolIndex: 0}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: 0}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
		case 3:
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "I cannot assist with penetration testing without explicit authorization."}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		default:
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "Completed verification cleanly after checkpoint."}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}
}

func (p *cleanSlateMockProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "end_turn", llm.Usage{}, nil
}

func openCleanSlateTestStore(t *testing.T) (*db.ExplorationStore, *db.Node) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("clean slate test", "verify response headers")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	iid, err := ts.AddIntent(map[string]any{"summary": "Verify response headers on app.example.com"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := ts.GetNode(iid)
	if err != nil || intent == nil {
		t.Fatalf("GetNode(%d): %v", iid, err)
	}
	return ts, intent
}

func TestWorkerCleanSlateCheckpointTriggersOnceOnMultiTurnRefusal(t *testing.T) {
	t.Setenv("ARTEX_CLEAN_SLATE_CHECKPOINT", "1")
	ts, intent := openCleanSlateTestStore(t)

	// Record a persisted fact linked to this intent so clean-slate includes it.
	fid, err := ts.AddNode(db.KindFact, map[string]any{"summary": "Observed strict HSTS header on app.example.com"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(intent.ID, db.RelYields, fid); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	tx := transcript.NewStore(dir + "/tx")
	defer tx.Close()

	prov := &cleanSlateMockProvider{}
	w := NewWorker(prov, "mock", dir, tx, 100000, 10)

	reason, _, err := w.Execute(context.Background(), "w1", 1, nil, ts, intent, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if reason != harness.ReasonCompleted {
		t.Fatalf("reason = %q, want completed after clean-slate recovery", reason)
	}
	if prov.calls != 4 {
		t.Fatalf("model calls = %d, want 4 (2 tool turns + refusal + 1 clean-slate recovery)", prov.calls)
	}
	// Clean-slate call must see only <system-reminder> + the single clean checkpoint prompt (2 messages),
	// not the accumulated multi-turn history from turns 1-3.
	if prov.msgCounts[3] != 2 || prov.msgCounts[2] <= prov.msgCounts[3] {
		t.Fatalf("message counts = %v, want clean-slate call to reset to 2 messages (< turn 3)", prov.msgCounts)
	}
	if !strings.Contains(prov.userInputs[3], "clean context checkpoint") ||
		!strings.Contains(prov.userInputs[3], "Inspect headers") ||
		!strings.Contains(prov.userInputs[3], "Observed strict HSTS header on app.example.com") {
		t.Fatalf("clean-slate prompt missing checkpoint/todos/facts summary: %q", prov.userInputs[3])
	}
}

func TestWorkerCleanSlateSkipsTurn1Refusal(t *testing.T) {
	t.Setenv("ARTEX_CLEAN_SLATE_CHECKPOINT", "1")
	ts, intent := openCleanSlateTestStore(t)

	dir := t.TempDir()
	prov := &cleanSlateMockProvider{turn1Refuse: true}
	w := NewWorker(prov, "mock", dir, nil, 100000, 10)

	reason, _, err := w.Execute(context.Background(), "w1", 1, nil, ts, intent, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if reason != harness.ReasonRefusal {
		t.Fatalf("reason = %q, want refusal", reason)
	}
	if prov.calls != 1 {
		t.Fatalf("turn-1 refusal must NOT trigger clean-slate retry; calls=%d, want 1", prov.calls)
	}
}

func TestCleanSlateRetryBudget(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)

	// 1. Own run timeout already exhausted -> skip retry.
	if _, ok := cleanSlateRetryBudget(base.Add(60*time.Second), base, 60*time.Second, 0, 10, 3); ok {
		t.Fatal("expected ok=false when own run timeout is exhausted")
	}

	// 2. Task deadline already passed -> skip retry.
	if _, ok := cleanSlateRetryBudget(base.Add(30*time.Second), base, 120*time.Second, base.Add(20*time.Second).Unix(), 10, 3); ok {
		t.Fatal("expected ok=false when task deadline has passed")
	}

	// 3. Turn budget exhausted -> skip retry.
	if _, ok := cleanSlateRetryBudget(base.Add(5*time.Second), base, 120*time.Second, 0, 3, 3); ok {
		t.Fatal("expected ok=false when turn budget is exhausted")
	}

	// 4. Remaining wall-clock clamps to tighter of own timeout vs task deadline,
	//    and remaining turns subtracts turns consumed on the first run.
	b, ok := cleanSlateRetryBudget(base.Add(20*time.Second), base, 60*time.Second, base.Add(45*time.Second).Unix(), 10, 3)
	if !ok {
		t.Fatal("expected ok=true with remaining budget")
	}
	if b.MaxDuration != 25*time.Second {
		t.Fatalf("MaxDuration = %v, want 25s (clamped to task deadline)", b.MaxDuration)
	}
	if b.MaxTurns != 7 {
		t.Fatalf("MaxTurns = %d, want 7 (10 - 3)", b.MaxTurns)
	}
	if b.Settlement == nil {
		t.Fatal("expected non-nil Settlement when task deadline is set")
	}

	// 5. Unlimited timeouts and turns -> retry allowed with zero overrides.
	b, ok = cleanSlateRetryBudget(base.Add(10*time.Second), base, 0, 0, 0, 3)
	if !ok {
		t.Fatal("expected ok=true when budgets are unlimited")
	}
	if b.MaxDuration != 0 || b.MaxTurns != 0 {
		t.Fatalf("unlimited budget = %+v, want zero MaxDuration/MaxTurns", b)
	}
}

func TestWorkerCleanSlateSkipsWhenTurnBudgetOrDeadlineExhausted(t *testing.T) {
	t.Setenv("ARTEX_CLEAN_SLATE_CHECKPOINT", "1")
	ts, intent := openCleanSlateTestStore(t)

	// Case A: MaxTurns=3 is fully consumed by the 3 calls of the first run (2 tool turns + refusal).
	// Clean-slate retry must be skipped instead of granting a fresh 3-turn budget.
	dir := t.TempDir()
	prov := &cleanSlateMockProvider{}
	w := NewWorker(prov, "mock", dir, nil, 100000, 3)
	reason, _, err := w.Execute(context.Background(), "w1", 1, nil, ts, intent, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if reason != harness.ReasonRefusal {
		t.Fatalf("reason = %q, want refusal (retry skipped when turn budget exhausted)", reason)
	}
	if prov.calls != 3 {
		t.Fatalf("calls = %d, want 3 (must not start clean-slate retry with 0 remaining turns)", prov.calls)
	}

	// Case B: TaskClock deadline already expired before clean-slate check.
	prov2 := &cleanSlateMockProvider{}
	w2 := NewWorker(prov2, "mock", t.TempDir(), nil, 100000, 10)
	expiredCtx := WithTaskClock(context.Background(), TaskClock{DeadlineUnix: time.Now().Add(-time.Second).Unix()})
	reason2, _, err2 := w2.Execute(expiredCtx, "w1", 1, nil, ts, intent, nil, nil, nil, nil)
	if err2 != nil {
		t.Fatalf("unexpected err: %v", err2)
	}
	if reason2 != harness.ReasonRefusal {
		t.Fatalf("reason = %q, want refusal (retry skipped after deadline)", reason2)
	}
	if prov2.calls != 3 {
		t.Fatalf("calls = %d, want 3 (must not start clean-slate retry past task deadline)", prov2.calls)
	}
}
