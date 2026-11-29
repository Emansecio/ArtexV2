package llmpool

import (
	"context"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type delayedOKProv struct {
	delay time.Duration
	text  string
	calls atomic.Int32
}

func (p *delayedOKProv) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		timer := time.NewTimer(p.delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			yield(llm.StreamEvent{}, ctx.Err())
			return
		case <-timer.C:
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.text}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *delayedOKProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// LLMPOOL-01: Anthropic (and some OpenAI-compatible gateways) return HTTP 400
// invalid_request_error with "Your credit balance is too low" when credits are
// exhausted. shouldFailover must treat llm.IsQuotaExhausted(err) as failover-
// eligible so Pool.Stream, Pool.Complete, and streamHedgedFirstTwo fail over to
// healthy backup profiles and trip the broken profile's breaker as a hard failure.
func TestHTTP400CreditBalanceExhaustedFailsOverAndTripsBreaker(t *testing.T) {
	lowCreditErr := &llm.HTTPStatusError{
		Prefix:     "anthropic",
		StatusCode: 400,
		Body:       `{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."}}`,
	}

	t.Run("Pool.Stream", func(t *testing.T) {
		a := &fakeProv{name: "a", errs: []error{lowCreditErr}}
		b := okProv("b", "from-backup-stream")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil {
			t.Fatalf("Stream should fail over on HTTP 400 low credit balance, got err: %v", err)
		}
		if got != "from-backup-stream" {
			t.Fatalf("Stream text = %q, want %q", got, "from-backup-stream")
		}
		if !reg.IsOpen(1) {
			t.Fatal("HTTP 400 credit balance exhaustion must trip breaker immediately as a hard failure")
		}
		// Second call must skip the tripped primary.
		got2, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got2 != "from-backup-stream" {
			t.Fatalf("second Stream got (%q, %v), want (%q, nil)", got2, err, "from-backup-stream")
		}
		if a.calls != 1 || b.calls != 2 {
			t.Fatalf("calls: a=%d b=%d, want 1/2", a.calls, b.calls)
		}
	})

	t.Run("Pool.Complete", func(t *testing.T) {
		a := &fakeProv{name: "a", errs: []error{lowCreditErr}}
		b := okProv("b", "from-backup-complete")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

		msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
		if err != nil {
			t.Fatalf("Complete should fail over on HTTP 400 low credit balance, got err: %v", err)
		}
		if msg.Text() != "from-backup-complete" {
			t.Fatalf("Complete text = %q, want %q", msg.Text(), "from-backup-complete")
		}
		if !reg.IsOpen(1) {
			t.Fatal("Pool.Complete must trip breaker (not reset health to clean) on HTTP 400 low credit balance")
		}
		if a.calls != 1 || b.calls != 1 {
			t.Fatalf("calls: a=%d b=%d, want 1/1", a.calls, b.calls)
		}
	})

	t.Run("streamHedgedFirstTwo", func(t *testing.T) {
		// Primary stalls slightly past hedgeDelay so backup starts concurrently,
		// then primary returns HTTP 400 low credit balance. The hedge path must
		// NOT cancel the healthy backup in emitNonFailover; it must let backup
		// win and trip primary's breaker.
		a := &delayedErrProv{delay: 20 * time.Millisecond, err: lowCreditErr}
		b := &delayedOKProv{delay: 35 * time.Millisecond, text: "from-hedged-backup"}
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 10, b)}, reg)
		p.SetHedgeDelay(5 * time.Millisecond)

		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil {
			t.Fatalf("hedged Stream should fail over on HTTP 400 low credit balance, got err: %v", err)
		}
		if got != "from-hedged-backup" {
			t.Fatalf("hedged Stream text = %q, want %q", got, "from-hedged-backup")
		}
		if !reg.IsOpen(1) {
			t.Fatal("hedged Stream must trip primary breaker on HTTP 400 low credit balance")
		}
		if a.calls.Load() != 1 || b.calls.Load() != 1 {
			t.Fatalf("calls: a=%d b=%d, want 1/1", a.calls.Load(), b.calls.Load())
		}
	})

	t.Run("OrdinaryHTTP400StillDoesNotFailOver", func(t *testing.T) {
		badReqErr := &llm.HTTPStatusError{
			Prefix:     "anthropic",
			StatusCode: 400,
			Body:       `{"type":"error","error":{"type":"invalid_request_error","message":"messages: at least one message is required"}}`,
		}
		a := &fakeProv{name: "a", errs: []error{badReqErr}}
		b := okProv("b", "should-not-run")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

		_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err == nil || !strings.Contains(err.Error(), "at least one message") {
			t.Fatalf("ordinary HTTP 400 should be returned directly, got %v", err)
		}
		if b.calls != 0 {
			t.Fatalf("backup was called %d times on ordinary HTTP 400, want 0", b.calls)
		}
		if reg.IsOpen(1) {
			t.Fatal("ordinary HTTP 400 must not trip breaker")
		}
	})
}

type delayedErrProv struct {
	delay time.Duration
	err   error
	calls atomic.Int32
}

func (p *delayedErrProv) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		timer := time.NewTimer(p.delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			yield(llm.StreamEvent{}, ctx.Err())
			return
		case <-timer.C:
		}
		yield(llm.StreamEvent{}, p.err)
	}
}

func (p *delayedErrProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	for _, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
	}
	return llm.Message{}, "", llm.Usage{}, nil
}
