package harness

import (
	"context"
	"encoding/json"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

func TestQueryWithPromptBudgetOverridesLimits(t *testing.T) {
	noop := tool.Build(tool.Spec{
		Name: "Noop",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return tool.Text("ok"), nil
		},
	})
	reg := tool.NewRegistry(noop)

	calls := 0
	callModel := func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		calls++
		return func(yield func(llm.StreamEvent, error) bool) {
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "u", ToolName: "Noop", ToolIndex: 0}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{}`, ToolIndex: 0}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: 0}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
		}
	}

	ctx := WithPromptBudget(context.Background(), PromptBudget{
		MaxTurns:    2,
		MaxDuration: 5 * time.Second,
	})
	var term *Terminal
	for ev, err := range Query(ctx, QueryInput{
		Messages:    []llm.Message{llm.UserText("go")},
		Tools:       reg,
		MaxTurns:    10,
		MaxDuration: time.Minute,
	}, QueryDeps{CallModel: callModel}) {
		if err != nil {
			t.Fatalf("query err: %v", err)
		}
		if ev.Kind == KindResult {
			term = ev.Terminal
		}
	}
	if term == nil || term.Reason != ReasonMaxTurns {
		t.Fatalf("terminal = %+v, want ReasonMaxTurns", term)
	}
	if calls != 2 {
		t.Fatalf("model calls = %d, want 2 (clamped by WithPromptBudget)", calls)
	}
}
