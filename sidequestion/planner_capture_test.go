package sidequestion

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestPlannerContextCaptureAndRequireTools(t *testing.T) {
	p := Parent{TaskID: 42, ExplorationID: 7, Role: "planner"}
	if got := p.Key(); got != "task-42-exp-7-planner" {
		t.Fatalf("planner Parent.Key() = %q, want task-42-exp-7-planner", got)
	}
	mainP := Parent{TaskID: 42, ExplorationID: 7}
	if got := mainP.Key(); got != "task-42-exp-7-main" {
		t.Fatalf("main Parent.Key() = %q, want task-42-exp-7-main", got)
	}

	var snaps []Snapshot
	ctx := WithPublisher(context.Background(), func(s Snapshot) {
		snaps = append(snaps, s)
	})
	ctx = WithContextCapture(ctx, p, true)

	stub := &capturingProvider{
		onComplete: func(_ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("planner reply")}}, "end_turn", llm.Usage{}, nil
		},
	}
	bound := Bind(stub, Model{ProfileID: 9, Name: "planner-model", Format: "openai", Model: "gpt-5"})

	// Tool-less auxiliary call (e.g. compaction summary) must be ignored when requireTools=true.
	if _, _, _, err := bound.Complete(ctx, llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("summarize earlier turns")},
	}); err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 0 {
		t.Fatalf("tool-less auxiliary call should not capture planner snapshot, got %d", len(snaps))
	}

	// Tool-bearing planner call must be captured.
	if _, _, _, err := bound.Complete(ctx, llm.CompletionRequest{
		Tools:    []llm.ToolSchema{{Name: "add_intent", Description: "add intent"}},
		Messages: []llm.Message{llm.UserText("plan next step")},
	}); err != nil {
		t.Fatal(err)
	}
	if len(snaps) == 0 {
		t.Fatal("expected planner snapshot to be captured")
	}
	last := snaps[len(snaps)-1]
	if last.Parent != p || last.Model.ProfileID != 9 {
		t.Fatalf("unexpected captured planner snapshot: parent=%+v model=%+v", last.Parent, last.Model)
	}
}

func TestRespondAppliesLowReasoningEffortForNonAnthropic(t *testing.T) {
	var seenReq llm.CompletionRequest
	prov := &capturingProvider{
		onComplete: func(req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			seenReq = req
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Try testing IDOR on /api/v2/export.")}}, "end_turn", llm.Usage{}, nil
		},
	}
	snap := Snapshot{
		Parent: Parent{TaskID: 1, ExplorationID: 1, IntentID: 10},
		Model:  Model{Format: "openai", Model: "o3", Streaming: false, WindowTokens: 128000},
		Request: llm.CompletionRequest{
			ReasoningEffort: "high",
			Messages:        []llm.Message{llm.UserText("context")},
		},
	}
	ans, _, err := (SideQuestionService{Provider: prov}).Respond(context.Background(), snap, "one alternative angle", Replay{}, ContextOptions{OutputTokens: 512}, nil)
	if err != nil {
		t.Fatalf("Respond: %v", err)
	}
	if ans.Text == "" {
		t.Fatal("expected non-empty answer")
	}
	if seenReq.ReasoningEffort != "low" {
		t.Fatalf("Respond openai ReasoningEffort = %q, want low", seenReq.ReasoningEffort)
	}

	// Anthropic must preserve its reasoning effort so cache key stays warm.
	snap.Model.Format = "anthropic"
	snap.Request.ReasoningEffort = "high"
	if _, _, err := (SideQuestionService{Provider: prov}).Respond(context.Background(), snap, "one alternative angle", Replay{}, ContextOptions{OutputTokens: 512}, nil); err != nil {
		t.Fatalf("Respond anthropic: %v", err)
	}
	if seenReq.ReasoningEffort != "high" {
		t.Fatalf("Respond anthropic ReasoningEffort = %q, want preserved high", seenReq.ReasoningEffort)
	}
}

type capturingProvider struct {
	onComplete func(llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (p *capturingProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *capturingProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.onComplete(req)
}
