package harness

import (
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

func TestHarnessFailoverOnEmptyRefusal(t *testing.T) {
	for _, stopReason := range []string{"refusal", "content_filter"} {
		t.Run("failover_"+stopReason, func(t *testing.T) {
			var calls atomic.Int32
			deps := QueryDeps{
				CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					n := calls.Add(1)
					return func(yield func(llm.StreamEvent, error) bool) {
						if n == 1 {
							if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "checking policy..."}, nil) {
								return
							}
							llm.MarkProviderFailover(ctx, 1, true)
							yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stopReason}, nil)
							return
						}
						// Verify no empty refusal assistant turn was appended to Messages.
						if len(req.Messages) != 1 {
							t.Errorf("retry saw %d messages, want 1 (empty refusal should not persist)", len(req.Messages))
						}
						if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "fallback succeeded"}, nil) {
							return
						}
						yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
					}
				},
			}

			var term *Terminal
			var retries int
			for ev, err := range Query(context.Background(), QueryInput{
				Messages:       []llm.Message{llm.UserText("audit endpoint")},
				PermissionMode: permission.ModeBypass,
			}, deps) {
				if err != nil {
					t.Fatal(err)
				}
				if ev.Kind == KindTurnRetry {
					retries++
				}
				if ev.Kind == KindResult {
					term = ev.Terminal
				}
			}
			if term == nil {
				t.Fatal("missing terminal")
			}
			if term.Reason != ReasonCompleted || term.Text != "fallback succeeded" {
				t.Fatalf("got reason=%q text=%q err=%v", term.Reason, term.Text, term.Err)
			}
			if calls.Load() != 2 {
				t.Fatalf("calls = %d, want 2", calls.Load())
			}
			if retries != 1 {
				t.Fatalf("KindTurnRetry = %d, want 1", retries)
			}
		})
	}

	t.Run("no_alternate_preserves_normal_stop", func(t *testing.T) {
		var calls atomic.Int32
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "refusal"}, nil)
				}
			},
		}

		var term *Terminal
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:       []llm.Message{llm.UserText("audit endpoint")},
			PermissionMode: permission.ModeBypass,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == KindResult {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != ReasonCompleted {
			t.Fatalf("got term=%+v, want completed", term)
		}
		if calls.Load() != 1 {
			t.Fatalf("calls = %d, want 1 when no alternate is marked", calls.Load())
		}
	})
}

func TestHarnessFailoverAfterPartialTextBeforeToolUse(t *testing.T) {
	dropErr := &llm.HTTPStatusError{
		Prefix:     "devin",
		StatusCode: http.StatusGatewayTimeout,
		Body:       "stream idle timeout after partial text",
	}

	t.Run("partial_text_no_tools_fails_over_immediately", func(t *testing.T) {
		var calls atomic.Int32
		start := time.Now()
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				n := calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					if n == 1 {
						if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "Checking endpoint..."}, nil) {
							return
						}
						llm.MarkProviderFailover(ctx, 1, true)
						yield(llm.StreamEvent{}, dropErr)
						return
					}
					if len(req.Messages) != 1 {
						t.Errorf("retry saw %d messages, want 1 (partial prose must not persist)", len(req.Messages))
					}
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "clean backup answer"}, nil) {
						return
					}
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
				}
			},
		}

		var term *Terminal
		var retries int
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:              []llm.Message{llm.UserText("probe /api")},
			PermissionMode:        permission.ModeBypass,
			MidStreamRetries:      2,
			MidStreamRetryBackoff: 5 * time.Second,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == KindTurnRetry {
				retries++
			}
			if ev.Kind == KindResult {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != ReasonCompleted || term.Text != "clean backup answer" {
			t.Fatalf("terminal = %+v, want completed/'clean backup answer'", term)
		}
		if calls.Load() != 2 || retries != 1 {
			t.Fatalf("calls=%d retries=%d, want 2/1", calls.Load(), retries)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("failover hop took %v, want immediate (<1s)", elapsed)
		}
	})

	t.Run("tool_already_dispatched_never_fails_over", func(t *testing.T) {
		var modelCalls atomic.Int32
		var toolCalls atomic.Int32
		toolRan := make(chan struct{}, 1)
		reg := tool.NewRegistry(tool.Build(tool.Spec{
			Name:   "mutate_target",
			Schema: map[string]any{"type": "object"},
			Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
				return permission.Allowed()
			},
			Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				toolCalls.Add(1)
				select {
				case toolRan <- struct{}{}:
				default:
				}
				return tool.Text("done"), nil
			},
		}))

		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				modelCalls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "Running tool"}, nil) {
						return
					}
					if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "mutate_target", ToolIndex: 0}, nil) {
						return
					}
					if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: "{}", ToolIndex: 0}, nil) {
						return
					}
					if !yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: 0}, nil) {
						return
					}
					select {
					case <-toolRan:
					case <-time.After(time.Second):
					}
					llm.MarkProviderFailover(ctx, 1, true)
					yield(llm.StreamEvent{}, dropErr)
				}
			},
		}

		var term *Terminal
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:       []llm.Message{llm.UserText("run")},
			Tools:          reg,
			PermissionMode: permission.ModeBypass,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == KindResult {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != ReasonModelError {
			t.Fatalf("terminal = %+v, want ReasonModelError", term)
		}
		if modelCalls.Load() != 1 || toolCalls.Load() != 1 {
			t.Fatalf("modelCalls=%d toolCalls=%d, want 1/1", modelCalls.Load(), toolCalls.Load())
		}
	})
}
