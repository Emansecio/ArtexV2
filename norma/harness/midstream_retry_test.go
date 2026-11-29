package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

func TestMidStreamRetryRecoversAfterThinkingDrop(t *testing.T) {
	var calls atomic.Int32
	deps := QueryDeps{
		CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			n := calls.Add(1)
			return func(yield func(llm.StreamEvent, error) bool) {
				if n == 1 {
					if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "starting to think..."}, nil) {
						return
					}
					yield(llm.StreamEvent{}, &llm.HTTPStatusError{
						Prefix:     "devin",
						StatusCode: http.StatusGatewayTimeout,
						Body:       "stream idle timeout after 120s",
					})
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "recovered cleanly"}, nil) {
					return
				}
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
			}
		},
	}

	var term *Terminal
	var turnRetries int
	for ev, err := range Query(context.Background(), QueryInput{
		Messages:              []llm.Message{llm.UserText("hello")},
		PermissionMode:        permission.ModeBypass,
		MidStreamRetries:      2,
		MidStreamRetryBackoff: time.Millisecond,
	}, deps) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == KindTurnRetry {
			turnRetries++
		}
		if ev.Kind == KindResult {
			term = ev.Terminal
		}
	}
	if term == nil {
		t.Fatal("missing terminal event")
	}
	if term.Reason != ReasonCompleted || term.Text != "recovered cleanly" {
		t.Fatalf("got reason=%q text=%q err=%v, want completed/'recovered cleanly'", term.Reason, term.Text, term.Err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("model calls = %d, want 2", got)
	}
	if turnRetries != 1 {
		t.Fatalf("KindTurnRetry count = %d, want 1", turnRetries)
	}
}

func TestMidStreamRetrySkipsWhenToolAlreadyDispatched(t *testing.T) {
	var modelCalls atomic.Int32
	var toolCalls atomic.Int32
	toolRan := make(chan struct{}, 1)

	reg := tool.NewRegistry(tool.Build(tool.Spec{
		Name:   "side_effect",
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
			return tool.Text("ran"), nil
		},
	}))

	deps := QueryDeps{
		CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			modelCalls.Add(1)
			return func(yield func(llm.StreamEvent, error) bool) {
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "side_effect", ToolIndex: 0}, nil) {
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
					yield(llm.StreamEvent{}, errors.New("timed out waiting for side_effect tool dispatch"))
					return
				}
				yield(llm.StreamEvent{}, &llm.HTTPStatusError{
					Prefix:     "devin",
					StatusCode: http.StatusGatewayTimeout,
					Body:       "stream idle timeout after 120s",
				})
			}
		},
	}

	var term *Terminal
	for ev, err := range Query(context.Background(), QueryInput{
		Messages:              []llm.Message{llm.UserText("run tool")},
		Tools:                 reg,
		PermissionMode:        permission.ModeBypass,
		MidStreamRetries:      2,
		MidStreamRetryBackoff: time.Millisecond,
	}, deps) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == KindResult {
			term = ev.Terminal
		}
	}
	if term == nil || term.Reason != ReasonModelError {
		t.Fatalf("got terminal=%+v, want ReasonModelError", term)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Fatalf("model calls = %d, want 1 (must not retry after tool dispatched)", got)
	}
	if got := toolCalls.Load(); got != 1 {
		t.Fatalf("tool calls = %d, want 1 (must not duplicate side-effect execution)", got)
	}
}

func TestMidStreamRetryRejectsQuotaAndAuthErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"quota", errors.New("insufficient_quota: billing limit reached")},
		{"balance429", &llm.HTTPStatusError{Prefix: "openai", StatusCode: 429, Body: "insufficient balance"}},
		{"lowBalance429", &llm.HTTPStatusError{Prefix: "openai", StatusCode: 429, Body: "balance is too low"}},
		{"funds429", &llm.HTTPStatusError{Prefix: "openai", StatusCode: 429, Body: "insufficient funds"}},
		{"arrears429", &llm.HTTPStatusError{Prefix: "openai", StatusCode: 429, Body: "account in arrears"}},
		{"resourceExhaustedCap", &llm.HTTPStatusError{Prefix: "devin", StatusCode: 429, Body: "resource_exhausted: monthly cap"}},
		{"poolExhausted", errors.New("LLM failover: all profiles unavailable: devin status 504: stream idle timeout")},
		{"auth401", &llm.HTTPStatusError{Prefix: "devin", StatusCode: 401, Body: "unauthorized"}},
		{"wrappedAuth", errors.New("permission_denied: invalid_api_key")},
		{"bad400", &llm.HTTPStatusError{Prefix: "openai", StatusCode: 400, Body: "bad request"}},
		{"schemaOneOf", errors.New("invalid schema: oneOf is not supported")},
		{"schemaTypeOf", errors.New("invalid schema: typeOf mismatch hereof")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if isRetryableMidStreamError(tc.err) {
				t.Fatalf("isRetryableMidStreamError(%v) = true, want false", tc.err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"devin504", &llm.HTTPStatusError{Prefix: "devin", StatusCode: 504, Body: "stream idle timeout after 120s"}},
		{"sseIdle", llm.ErrStreamIdleTimeout},
		{"rateLimit429", &llm.HTTPStatusError{Prefix: "anthropic", StatusCode: 429, Body: "rate limited"}},
		{"resourceExhaustedRateLimit", &llm.HTTPStatusError{Prefix: "devin", StatusCode: 429, Body: "resource_exhausted: rate limit reached"}},
		{"wrappedEOF", fmt.Errorf("read stream: %w", io.EOF)},
		{"wrappedUnexpectedEOF", fmt.Errorf("read frame: %w", io.ErrUnexpectedEOF)},
		{"stringEOF", errors.New("read tcp 127.0.0.1:443: EOF")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !isRetryableMidStreamError(tc.err) {
				t.Fatalf("isRetryableMidStreamError(%v) = false, want true", tc.err)
			}
		})
	}
}

func TestMidStreamRetrySkipsPreCommitNonStreamingAndVisibleText(t *testing.T) {
	timeoutErr := &llm.HTTPStatusError{
		Prefix:     "devin",
		StatusCode: http.StatusGatewayTimeout,
		Body:       "stream idle timeout after 120s",
	}

	t.Run("pre-commit error does not retry", func(t *testing.T) {
		var calls atomic.Int32
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					yield(llm.StreamEvent{}, timeoutErr)
				}
			},
		}
		var term *Terminal
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:              []llm.Message{llm.UserText("hi")},
			PermissionMode:        permission.ModeBypass,
			MidStreamRetries:      2,
			MidStreamRetryBackoff: time.Millisecond,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == KindResult {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != ReasonModelError {
			t.Fatalf("got terminal=%+v, want ReasonModelError", term)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1 (must not retry pre-commit errors)", got)
		}
	})

	t.Run("bare SEMessageStart error does not retry", func(t *testing.T) {
		var calls atomic.Int32
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
						return
					}
					yield(llm.StreamEvent{}, timeoutErr)
				}
			},
		}
		for _, err := range Query(context.Background(), QueryInput{
			Messages:              []llm.Message{llm.UserText("hi")},
			PermissionMode:        permission.ModeBypass,
			MidStreamRetries:      2,
			MidStreamRetryBackoff: time.Millisecond,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1 (must not retry bare SEMessageStart)", got)
		}
	})

	t.Run("NonStreaming error does not retry", func(t *testing.T) {
		var calls atomic.Int32
		deps := QueryDeps{
			CallModelSync: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				calls.Add(1)
				return llm.Message{}, "", llm.Usage{}, timeoutErr
			},
		}
		for _, err := range Query(context.Background(), QueryInput{
			Messages:              []llm.Message{llm.UserText("hi")},
			PermissionMode:        permission.ModeBypass,
			NonStreaming:          true,
			MidStreamRetries:      2,
			MidStreamRetryBackoff: time.Millisecond,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("sync calls = %d, want 1 (must not retry NonStreaming)", got)
		}
	})

	t.Run("drop after visible KindText does not retry", func(t *testing.T) {
		var calls atomic.Int32
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "partial answer"}, nil) {
						return
					}
					yield(llm.StreamEvent{}, timeoutErr)
				}
			},
		}
		var term *Terminal
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:              []llm.Message{llm.UserText("hi")},
			PermissionMode:        permission.ModeBypass,
			MidStreamRetries:      2,
			MidStreamRetryBackoff: time.Millisecond,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == KindResult {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != ReasonModelError {
			t.Fatalf("got terminal=%+v, want ReasonModelError", term)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1 (must not duplicate emitted text)", got)
		}
	})
}

type fakeOverflowCompactor struct{}

func (fakeOverflowCompactor) Pre(_ context.Context, msgs []llm.Message, _ int) []llm.Message {
	return msgs
}
func (fakeOverflowCompactor) Reactive(_ context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	return msgs, true
}
func (fakeOverflowCompactor) IsOverflow(err error) bool {
	return err != nil
}

func TestMidStreamRetryRespectsCompactorOverflowAndMaxDuration(t *testing.T) {
	t.Run("second overflow after reactive compact is not mid-stream retried", func(t *testing.T) {
		var calls atomic.Int32
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking"}, nil) {
						return
					}
					// Custom 500-wrapped overflow recognized by Compactor.IsOverflow
					yield(llm.StreamEvent{}, &llm.HTTPStatusError{
						Prefix: "proxy", StatusCode: http.StatusInternalServerError, Body: "upstream window exceeded",
					})
				}
			},
		}
		var term *Terminal
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:              []llm.Message{llm.UserText("hi")},
			PermissionMode:        permission.ModeBypass,
			Compactor:             fakeOverflowCompactor{},
			MidStreamRetries:      2,
			MidStreamRetryBackoff: time.Millisecond,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == KindResult {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != ReasonModelError {
			t.Fatalf("got terminal=%+v, want ReasonModelError", term)
		}
		// 1 initial call + 1 reactive compact retry = 2; must NOT enter MidStreamRetries.
		if got := calls.Load(); got != 2 {
			t.Fatalf("calls = %d, want 2 (1 initial + 1 reactive compact, no mid-stream retry)", got)
		}
	})

	t.Run("expired MaxDuration skips mid-stream retry", func(t *testing.T) {
		var calls atomic.Int32
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking"}, nil) {
						return
					}
					time.Sleep(25 * time.Millisecond)
					yield(llm.StreamEvent{}, &llm.HTTPStatusError{
						Prefix: "devin", StatusCode: http.StatusGatewayTimeout, Body: "stream idle timeout",
					})
				}
			},
		}
		var term *Terminal
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:              []llm.Message{llm.UserText("hi")},
			PermissionMode:        permission.ModeBypass,
			MaxDuration:           10 * time.Millisecond,
			MidStreamRetries:      2,
			MidStreamRetryBackoff: time.Second,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == KindResult {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != ReasonModelError {
			t.Fatalf("got terminal=%+v, want ReasonModelError", term)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1 (must not retry past MaxDuration)", got)
		}
	})
}

func TestMidStreamRetryBackoffCancelReportsAbortedStreaming(t *testing.T) {
	timeoutErr := &llm.HTTPStatusError{
		Prefix:     "devin",
		StatusCode: http.StatusGatewayTimeout,
		Body:       "stream idle timeout after 120s",
	}

	for _, tc := range []struct {
		name        string
		maxDuration time.Duration
	}{
		{name: "unlimited_MaxDuration_0", maxDuration: 0},
		{name: "bounded_MaxDuration", maxDuration: 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for iterIdx := 0; iterIdx < 20; iterIdx++ {
				ctx, cancel := context.WithCancel(context.Background())
				var calls atomic.Int32
				deps := QueryDeps{
					CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
						calls.Add(1)
						return func(yield func(llm.StreamEvent, error) bool) {
							if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking"}, nil) {
								return
							}
							yield(llm.StreamEvent{}, timeoutErr)
						}
					},
				}

				var term *Terminal
				for ev, err := range Query(ctx, QueryInput{
					Messages:              []llm.Message{llm.UserText("hi")},
					PermissionMode:        permission.ModeBypass,
					MaxDuration:           tc.maxDuration,
					MidStreamRetries:      2,
					MidStreamRetryBackoff: 5 * time.Second,
				}, deps) {
					if err != nil {
						cancel()
						t.Fatalf("iter %d: unexpected err: %v", iterIdx, err)
					}
					if ev.Kind == KindTurnRetry {
						// Cancel parent ctx right as backoff starts (both ctx.Done and toolCtx.Done become ready).
						cancel()
					}
					if ev.Kind == KindResult {
						term = ev.Terminal
					}
				}
				cancel()
				if term == nil {
					t.Fatalf("iter %d: missing terminal event", iterIdx)
				}
				if term.Reason != ReasonAbortedStreaming {
					t.Fatalf("iter %d: reason = %q, want %q (err=%v)", iterIdx, term.Reason, ReasonAbortedStreaming, term.Err)
				}
				if !errors.Is(term.Err, context.Canceled) {
					t.Fatalf("iter %d: term.Err = %v, want context.Canceled", iterIdx, term.Err)
				}
				if got := calls.Load(); got != 1 {
					t.Fatalf("iter %d: calls = %d, want 1", iterIdx, got)
				}
			}
		})
	}

	t.Run("MaxDuration_expiry_during_backoff_reports_ModelError", func(t *testing.T) {
		var calls atomic.Int32
		deps := QueryDeps{
			CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				calls.Add(1)
				return func(yield func(llm.StreamEvent, error) bool) {
					if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking"}, nil) {
						return
					}
					yield(llm.StreamEvent{}, timeoutErr)
				}
			},
		}
		var term *Terminal
		for ev, err := range Query(context.Background(), QueryInput{
			Messages:              []llm.Message{llm.UserText("hi")},
			PermissionMode:        permission.ModeBypass,
			MaxDuration:           25 * time.Millisecond,
			MidStreamRetries:      2,
			MidStreamRetryBackoff: 5 * time.Second,
		}, deps) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == KindResult {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != ReasonModelError {
			t.Fatalf("got terminal=%+v, want ReasonModelError", term)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1", got)
		}
	})
}

func TestMidStreamRetryFixedIntervalAndClampRetryAfter(t *testing.T) {
	if got := midStreamRetryDelay(1500*time.Millisecond, true, 3, nil); got != 1500*time.Millisecond {
		t.Fatalf("fixed delay = %v, want 1.5s", got)
	}
	errLong := &llm.HTTPStatusError{
		Prefix:     "openai",
		StatusCode: http.StatusTooManyRequests,
		Body:       "rate limited",
		RetryAfter: 30 * time.Second,
	}
	if got := midStreamRetryDelay(500*time.Millisecond, false, 0, errLong); got != 15*time.Second {
		t.Fatalf("clamped Retry-After delay = %v, want 15s", got)
	}
	if got := midStreamRetryDelay(500*time.Millisecond, true, 0, errLong); got != 15*time.Second {
		t.Fatalf("fixed + clamped Retry-After delay = %v, want 15s", got)
	}
}

func TestMidStreamFailoverHopsImmediatelyEvenOn402AfterThinking(t *testing.T) {
	var calls atomic.Int32
	start := time.Now()
	deps := QueryDeps{
		CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			n := calls.Add(1)
			return func(yield func(llm.StreamEvent, error) bool) {
				if n == 1 {
					if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking on broken provider..."}, nil) {
						return
					}
					// Simulate llmpool marking provider #1 failed with alternate #2 ready
					// on a 402 quota error with a huge RetryAfter.
					llm.MarkProviderFailover(ctx, 1, true)
					yield(llm.StreamEvent{}, &llm.HTTPStatusError{
						Prefix:     "antigravity",
						StatusCode: http.StatusPaymentRequired,
						Body:       "quota exhausted",
						RetryAfter: 88 * time.Minute,
					})
					return
				}
				if !llm.ProviderFailedOnTurn(ctx, 1) {
					yield(llm.StreamEvent{}, errors.New("expected provider #1 to stay marked failed on failover hop"))
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "served-by-backup"}, nil) {
					return
				}
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		},
	}

	var term *Terminal
	for ev, err := range Query(context.Background(), QueryInput{
		Messages:              []llm.Message{llm.UserText("go")},
		PermissionMode:        permission.ModeBypass,
		MidStreamRetries:      2,
		MidStreamRetryBackoff: 5 * time.Second,
	}, deps) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == KindResult {
			term = ev.Terminal
		}
	}
	elapsed := time.Since(start)
	if term == nil || term.Reason != ReasonCompleted || term.Text != "served-by-backup" {
		t.Fatalf("terminal = %+v, want ReasonCompleted / served-by-backup", term)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls = %d, want 2", got)
	}
	if elapsed > time.Second {
		t.Fatalf("failover hop took %v, want immediate (<1s) without sleeping on dead provider Retry-After", elapsed)
	}
}
