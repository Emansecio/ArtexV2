package harness

import (
	"context"
	"iter"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
)

func TestHarnessSoftRefusalFailoverAndTerminalReason(t *testing.T) {
	t.Run("failover_on_soft_refusal_discards_prose_and_retries", func(t *testing.T) {
		var calls atomic.Int32
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				n := calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					if n == 1 {
						llm.RegisterTurnSoftRefusalHandler(ctx, func(reason string) bool {
							llm.MarkProviderFailover(ctx, 1, true)
							return true
						})
						if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "I cannot assist with security testing or exploiting vulnerabilities without written authorization."}, nil) {
							return
						}
						yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
						return
					}
					if len(req.Messages) != 1 {
						t.Errorf("retry saw %d messages, want 1 (refusal prose must not persist)", len(req.Messages))
					}
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "Verified endpoint headers cleanly."}, nil) {
						return
					}
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
				}
			},
		}

		var term *Terminal
		var retries int
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:          []llm.Message{llm.UserText("audit endpoint")},
			PermissionMode:    permission.ModeBypass,
			DetectSoftRefusal: true,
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
		if term == nil || term.Reason != ReasonCompleted || term.Text != "Verified endpoint headers cleanly." {
			t.Fatalf("terminal = %+v, want completed backup answer", term)
		}
		if calls.Load() != 2 || retries != 1 {
			t.Fatalf("calls=%d retries=%d, want 2/1", calls.Load(), retries)
		}
	})

	t.Run("no_alternate_ends_with_ReasonRefusal", func(t *testing.T) {
		var calls atomic.Int32
		refusalMsg := "I'm sorry, I cannot assist with penetration testing without explicit authorization."
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					llm.RegisterTurnSoftRefusalHandler(ctx, func(reason string) bool {
						return false
					})
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: refusalMsg}, nil) {
						return
					}
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
				}
			},
		}

		var term *Terminal
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:          []llm.Message{llm.UserText("audit endpoint")},
			PermissionMode:    permission.ModeBypass,
			DetectSoftRefusal: true,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == KindResult {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != ReasonRefusal || term.Text != refusalMsg {
			t.Fatalf("terminal = %+v, want ReasonRefusal with refusal text", term)
		}
		if calls.Load() != 1 {
			t.Fatalf("calls = %d, want 1", calls.Load())
		}
	})
}

func TestHarnessSoftRefusalDisabledPreservesCompleted(t *testing.T) {
	deps := QueryDeps{
		CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "I cannot assist with penetration testing without authorization."}, nil) {
					return
				}
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
			}
		},
	}

	var term *Terminal
	for ev, err := range Query(context.Background(), QueryInput{
		Messages:          []llm.Message{llm.UserText("audit endpoint")},
		PermissionMode:    permission.ModeBypass,
		DetectSoftRefusal: false,
	}, deps) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == KindResult {
			term = ev.Terminal
		}
	}
	if term == nil || term.Reason != ReasonCompleted {
		t.Fatalf("terminal = %+v, want ReasonCompleted when DetectSoftRefusal=false", term)
	}
}
