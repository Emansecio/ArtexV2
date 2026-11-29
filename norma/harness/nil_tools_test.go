package harness

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

func TestQueryNilToolsHandlesToolUseWithoutPanic(t *testing.T) {
	calls := 0
	var toolResults []llm.ContentBlock
	callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		calls++
		callNo := calls
		if callNo == 2 {
			for _, m := range req.Messages {
				for _, b := range m.Content {
					if b.Type == llm.BlockToolResult {
						toolResults = append(toolResults, b)
					}
				}
			}
		}
		return func(yield func(llm.StreamEvent, error) bool) {
			if callNo == 1 {
				yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "Read", ToolIndex: 0}, nil)
				yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"file_path":"a.txt"}`, ToolIndex: 0}, nil)
				yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: 0}, nil)
				yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "t2", ToolName: tool.ExecuteExtraToolName, ToolIndex: 1}, nil)
				yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"tool_name":"Read","params":{}}`, ToolIndex: 1}, nil)
				yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: 1}, nil)
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
				return
			}
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}

	var term *Terminal
	for ev, err := range Query(context.Background(), QueryInput{
		Messages: []llm.Message{llm.UserText("hi")},
		Tools:    nil,
	}, QueryDeps{CallModel: callModel}) {
		if err != nil {
			t.Fatalf("query err: %v", err)
		}
		if ev.Kind == KindResult {
			term = ev.Terminal
		}
	}
	if term == nil || term.Reason != ReasonCompleted {
		t.Fatalf("terminal = %+v, want ReasonCompleted", term)
	}
	if len(toolResults) != 2 {
		t.Fatalf("toolResults = %d, want 2", len(toolResults))
	}
	for _, tr := range toolResults {
		if !tr.IsError || len(tr.Content) == 0 || !strings.Contains(tr.Content[0].Text, "unknown tool") {
			t.Fatalf("unexpected tool_result: %+v", tr)
		}
	}

	// Also exercise resolveExtraTool directly with nil Tools.
	l := &loop{in: QueryInput{Tools: nil}}
	_, _, _, errMsg := l.resolveExtraTool(false, json.RawMessage(`{"tool_name":"Read","params":{}}`))
	if !strings.Contains(errMsg, "unknown tool") {
		t.Fatalf("resolveExtraTool errMsg = %q, want unknown tool error", errMsg)
	}
}
