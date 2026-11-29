package harness

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// scriptedSyncModel drives the loop's non-streaming path (QueryInput.NonStreaming
// + QueryDeps.CallModelSync): one preset whole-message reply per call.
type scriptedSyncModel struct {
	turns []syncTurn
	calls int
}

type syncTurn struct {
	msg   llm.Message
	stop  string
	usage llm.Usage
}

func (m *scriptedSyncModel) call(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	t := m.turns[m.calls]
	m.calls++
	return t.msg, t.stop, t.usage, nil
}

func syncToolTurn(id, name, input string) syncTurn {
	return syncTurn{
		msg:  llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: id, Name: name, Input: []byte(input)}}},
		stop: "tool_use",
	}
}

func syncTextTurn(s string) syncTurn {
	return syncTurn{
		msg:   llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(s)}},
		stop:  "end_turn",
		usage: llm.Usage{InputTokens: 5, OutputTokens: 2},
	}
}

// TestNonStreamingRunsToolThenCompletes mirrors TestLoopRunsToolThenCompletes but
// over the non-streaming path: the loop must still execute the tool, feed back
// the result, and complete — producing the same conversation shape and events.
func TestNonStreamingRunsToolThenCompletes(t *testing.T) {
	m := &scriptedSyncModel{turns: []syncTurn{
		syncToolTurn("c1", "Bash", `{"command":"echo hi"}`),
		syncTextTurn("done"),
	}}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(tool.NewBash()),
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		NonStreaming:   true,
	}

	var sawText, sawToolUse, sawToolResult bool
	var term *Terminal
	for ev, err := range Query(context.Background(), in, QueryDeps{CallModelSync: m.call}) {
		if err != nil {
			t.Fatalf("event err: %v", err)
		}
		switch ev.Kind {
		case KindText:
			if ev.Text == "done" {
				sawText = true
			}
		case KindToolUse:
			sawToolUse = true
		case KindToolResult:
			sawToolResult = true
		case KindResult:
			term = ev.Terminal
		}
	}
	if term == nil {
		t.Fatal("no terminal event")
	}
	if term.Reason != ReasonCompleted || term.Text != "done" {
		t.Fatalf("terminal=%+v", term)
	}
	if !sawText || !sawToolUse || !sawToolResult {
		t.Fatalf("missing host events: text=%v toolUse=%v toolResult=%v", sawText, sawToolUse, sawToolResult)
	}
	// Same conversation shape as the streaming test: user, assistant(tool_use),
	// user(tool_result), assistant(text).
	if len(term.Messages) != 4 {
		t.Fatalf("messages=%d", len(term.Messages))
	}
	res := term.Messages[2].Content[0]
	if res.ToolUseID != "c1" || !strings.Contains(res.Content[0].Text, "hi") {
		t.Fatalf("tool_result wrong: %+v", res)
	}
	if m.calls != 2 {
		t.Fatalf("model calls=%d", m.calls)
	}
	// Usage must accumulate across turns exactly like the streaming accumulator.
	if term.Usage.InputTokens != 5 || term.Usage.OutputTokens != 2 {
		t.Fatalf("usage=%+v", term.Usage)
	}
}

// Regression test for RT-01: completeAndExecute must forward turnCtx to
// CallModelSync so soft-refusal handlers and failed-provider tracking work
// identically in NonStreaming mode.
func TestNonStreamingForwardsTurnCtxForSoftRefusalFailover(t *testing.T) {
	calls := 0
	sawFailedOnRetry := false
	handlerCalled := false
	syncCall := func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		if calls == 1 {
			llm.RegisterTurnSoftRefusalHandler(ctx, func(string) bool {
				handlerCalled = true
				llm.MarkProviderFailover(ctx, 42, true)
				return true
			})
			return llm.Message{
				Role:    llm.RoleAssistant,
				Content: []llm.ContentBlock{llm.TextBlock("I'm sorry, but I cannot assist with penetration testing or exploiting vulnerabilities without explicit authorization.")},
			}, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 8}, nil
		}
		sawFailedOnRetry = llm.ProviderFailedOnTurn(ctx, 42)
		return llm.Message{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{llm.TextBlock("Authorized analysis complete.")},
		}, "end_turn", llm.Usage{InputTokens: 12, OutputTokens: 4}, nil
	}

	in := QueryInput{
		Messages:          []llm.Message{llm.UserText("audit")},
		Tools:             tool.NewRegistry(),
		PermissionMode:    permission.ModeBypass,
		NonStreaming:      true,
		DetectSoftRefusal: true,
	}
	var sawRetry bool
	var term *Terminal
	for ev, err := range Query(context.Background(), in, QueryDeps{CallModelSync: syncCall}) {
		if err != nil {
			t.Fatalf("event err: %v", err)
		}
		if ev.Kind == KindTurnRetry {
			sawRetry = true
		}
		if ev.Kind == KindResult {
			term = ev.Terminal
		}
	}
	if !handlerCalled {
		t.Fatal("soft-refusal handler was not invoked; CallModelSync did not receive turnCtx")
	}
	if !sawRetry {
		t.Fatal("expected KindTurnRetry on non-streaming soft-refusal failover")
	}
	if !sawFailedOnRetry {
		t.Fatal("failed provider marker from attempt 1 was not visible on retry")
	}
	if term == nil || term.Reason != ReasonCompleted || term.Text != "Authorized analysis complete." {
		t.Fatalf("unexpected terminal=%+v", term)
	}
	if calls != 2 {
		t.Fatalf("calls=%d, want 2", calls)
	}
}
