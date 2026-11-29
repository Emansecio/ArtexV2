package agent

import (
	"context"
	"errors"
	"iter"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
)

type captureUsageProvider struct {
	stream func(context.Context, func(llm.StreamEvent, error) bool)
}

func (p captureUsageProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { p.stream(ctx, yield) }
}

func (p captureUsageProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestCaptureRunPersistsUsageOnProviderFailure(t *testing.T) {
	wantErr := errors.New("provider failed after reporting usage")
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		// Follow the iterator protocol: stop immediately after yield returns false; never call it again.
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 11, CacheReadTokens: 3}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "partial"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 7, CacheWriteTokens: 2}}, nil) {
			return
		}
		yield(llm.StreamEvent{}, wantErr)
	}}

	var activities []db.Activity
	_, _, err := captureRun(context.Background(), agentcore.Options{Provider: provider, MaxTurns: 1}, "test", func(a db.Activity) {
		activities = append(activities, a)
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("captureRun error=%v, want %v", err, wantErr)
	}
	assertCapturedResultUsage(t, activities, 11, 7, 3, 2)
}

func TestCaptureRunPersistsUsageOnCancellation(t *testing.T) {
	started := make(chan struct{})
	provider := captureUsageProvider{stream: func(ctx context.Context, yield func(llm.StreamEvent, error) bool) {
		// Follow the iterator protocol: stop immediately after yield returns false; never call it again.
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 13, CacheReadTokens: 5}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "partial"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 9, CacheWriteTokens: 4}}, nil) {
			return
		}
		close(started)
		<-ctx.Done()
		yield(llm.StreamEvent{}, ctx.Err())
	}}

	ctx, cancel := context.WithCancel(context.Background())
	var activities []db.Activity
	done := make(chan error, 1)
	go func() {
		_, _, err := captureRun(ctx, agentcore.Options{Provider: provider, MaxTurns: 1}, "test", func(a db.Activity) {
			activities = append(activities, a)
		})
		done <- err
	}()
	<-started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("captureRun error=%v, want context canceled", err)
	}
	assertCapturedResultUsage(t, activities, 13, 9, 5, 4)
}

func TestCaptureRunDiscardsPartialThinkingOnMidStreamTurnRetry(t *testing.T) {
	var calls atomic.Int32
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		n := calls.Add(1)
		if n == 1 {
			if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "aborted thought"}, nil) {
				return
			}
			yield(llm.StreamEvent{}, &llm.HTTPStatusError{
				Prefix:     "devin",
				StatusCode: http.StatusGatewayTimeout,
				Body:       "stream idle timeout after 120s",
			})
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "fresh thought"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "final answer"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}}

	var activities []db.Activity
	text, _, err := captureRun(context.Background(), agentcore.Options{
		Provider:              provider,
		MaxTurns:              1,
		MidStreamRetries:      1,
		MidStreamRetryBackoff: time.Millisecond,
	}, "test", func(a db.Activity) {
		activities = append(activities, a)
	})
	if err != nil {
		t.Fatalf("captureRun error=%v", err)
	}
	if text != "final answer" {
		t.Fatalf("text=%q, want 'final answer'", text)
	}
	var thinkings []string
	var texts []string
	for _, a := range activities {
		switch a.Kind {
		case "thinking":
			thinkings = append(thinkings, a.Detail)
		case "text":
			texts = append(texts, a.Detail)
		}
	}
	if len(thinkings) != 1 || thinkings[0] != "fresh thought" {
		t.Fatalf("thinking activities = %q, want [\"fresh thought\"] (aborted thought must be discarded)", thinkings)
	}
	if len(texts) != 0 {
		t.Fatalf("unexpected duplicate text activities = %q (KindResult should deduplicate cleanly)", texts)
	}
}

func TestCaptureRunDiscardsPartialTextOnMidTextFailoverRetry(t *testing.T) {
	var calls atomic.Int32
	provider := captureUsageProvider{stream: func(ctx context.Context, yield func(llm.StreamEvent, error) bool) {
		n := calls.Add(1)
		if n == 1 {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "aborted prose draft"}, nil) {
				return
			}
			llm.MarkProviderFailover(ctx, 1, true)
			yield(llm.StreamEvent{}, &llm.HTTPStatusError{
				Prefix:     "devin",
				StatusCode: http.StatusGatewayTimeout,
				Body:       "stream dropped mid-text",
			})
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "clean backup prose"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}}

	var activities []db.Activity
	text, _, err := captureRun(context.Background(), agentcore.Options{
		Provider: provider,
		MaxTurns: 1,
	}, "test", func(a db.Activity) {
		activities = append(activities, a)
	})
	if err != nil {
		t.Fatalf("captureRun error=%v", err)
	}
	if text != "clean backup prose" {
		t.Fatalf("text=%q, want 'clean backup prose'", text)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls=%d, want 2", calls.Load())
	}
	for _, a := range activities {
		if a.Detail == "aborted prose draft" || a.Summary == "aborted prose draft" {
			t.Fatalf("aborted prose draft leaked into persisted activities: %+v", a)
		}
	}
}

func assertCapturedResultUsage(t *testing.T, activities []db.Activity, input, output, read, write int) {
	t.Helper()
	results := 0
	for _, activity := range activities {
		if activity.Kind != "result" {
			continue
		}
		results++
		if activity.InputTokens == nil || *activity.InputTokens != input ||
			activity.OutputTokens == nil || *activity.OutputTokens != output ||
			activity.CacheReadTokens == nil || *activity.CacheReadTokens != read ||
			activity.CacheWriteTokens == nil || *activity.CacheWriteTokens != write {
			t.Fatalf("result usage=%+v, want input=%d output=%d read=%d write=%d", activity, input, output, read, write)
		}
	}
	if results != 1 {
		t.Fatalf("result activity count=%d, activities=%+v", results, activities)
	}
}
