package llmpool

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestPoolFailoverOnContextOverflowToLargerWindow(t *testing.T) {
	overflowErr := &llm.HTTPStatusError{
		Prefix:     "anthropic",
		StatusCode: 400,
		Body:       "prompt is too long: 210000 tokens > 200000 maximum",
	}

	t.Run("stream_skips_equal_window_and_does_not_trip_breaker", func(t *testing.T) {
		small := &fakeProv{name: "small", errs: []error{overflowErr}}
		same := &fakeProv{name: "same", events: [][]llm.StreamEvent{{{Type: llm.SETextDelta, Text: "should-skip"}}}}
		large := okProv("large", "large ok")

		reg := NewRegistry(nil, nil)
		mSmall := member(1, "small", 10, small)
		mSmall.WindowTokens = 200000
		mSame := member(2, "same", 8, same)
		mSame.WindowTokens = 200000
		mLarge := member(3, "large", 5, large)
		mLarge.WindowTokens = 1000000

		p := New([]*Member{mSmall, mSame, mLarge}, reg)
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil {
			t.Fatalf("expected failover to larger window, got %v", err)
		}
		if got != "large ok" {
			t.Fatalf("text = %q, want %q", got, "large ok")
		}
		if small.calls != 1 || same.calls != 0 || large.calls != 1 {
			t.Fatalf("calls: small=%d same=%d large=%d, want 1/0/1", small.calls, same.calls, large.calls)
		}
		if snap := reg.Snapshot()[1]; snap.Fails != 0 || snap.Trips != 0 {
			t.Fatalf("context overflow should not trip breaker on small member: %+v", snap)
		}
	})

	t.Run("complete_fails_over_and_returns_error_when_no_larger_window", func(t *testing.T) {
		small := &fakeProv{name: "small", errs: []error{overflowErr}}
		large := okProv("large", "complete large")

		reg := NewRegistry(nil, nil)
		mSmall := member(1, "small", 10, small)
		mSmall.WindowTokens = 200000
		mLarge := member(2, "large", 5, large)
		mLarge.WindowTokens = 1000000

		p := New([]*Member{mSmall, mLarge}, reg)
		msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
		if err != nil || msg.Text() != "complete large" {
			t.Fatalf("Complete overflow failover: msg=%q err=%v", msg.Text(), err)
		}
		if snap := reg.Snapshot()[1]; snap.Fails != 0 || snap.Trips != 0 {
			t.Fatalf("Complete overflow should not trip breaker: %+v", snap)
		}

		// When no remaining member has a larger window, error returns immediately without calling the peer.
		peer := okProv("peer", "unused")
		mSmall2 := member(10, "small2", 10, &fakeProv{name: "small2", errs: []error{overflowErr}})
		mSmall2.WindowTokens = 200000
		mPeer := member(11, "peer", 5, peer)
		mPeer.WindowTokens = 128000
		p2 := New([]*Member{mSmall2, mPeer}, NewRegistry(nil, nil))
		_, err = drain(p2.Stream(context.Background(), llm.CompletionRequest{}))
		if err == nil {
			t.Fatal("expected overflow error when no larger window exists")
		}
		if peer.calls != 0 {
			t.Fatalf("smaller peer was called %d times, want 0", peer.calls)
		}
	})
}

func TestPoolFailoverOnEmptyRefusal(t *testing.T) {
	t.Run("stream_pre_emit_refusal_fails_over_without_tripping_breaker", func(t *testing.T) {
		refuse := &fakeProv{
			name: "refuse",
			events: [][]llm.StreamEvent{{
				{Type: llm.SEMessageStart},
				{Type: llm.SEMessageDelta, StopReason: "refusal"},
			}},
		}
		backup := okProv("backup", "answered cleanly")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "refuse", 10, refuse), member(2, "backup", 5, backup)}, reg)

		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil {
			t.Fatalf("Stream refusal failover err: %v", err)
		}
		if got != "answered cleanly" {
			t.Fatalf("text = %q, want %q", got, "answered cleanly")
		}
		if refuse.calls != 1 || backup.calls != 1 {
			t.Fatalf("calls refuse=%d backup=%d, want 1/1", refuse.calls, backup.calls)
		}
		if snap := reg.Snapshot()[1]; snap.Fails != 0 || snap.Trips != 0 {
			t.Fatalf("refusal should not trip breaker: %+v", snap)
		}
	})

	t.Run("stream_post_thinking_refusal_marks_harness_failover", func(t *testing.T) {
		refuse := &fakeProv{
			name: "refuse",
			events: [][]llm.StreamEvent{{
				{Type: llm.SEThinkingDelta, Text: "hmm"},
				{Type: llm.SEMessageDelta, StopReason: "content_filter"},
			}},
		}
		backup := okProv("backup", "backup after thinking")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "refuse", 10, refuse), member(2, "backup", 5, backup)}, reg)

		ctx := llm.WithFailedProviderTracker(context.Background())
		_, err := drain(p.Stream(ctx, llm.CompletionRequest{}))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !llm.ConsumeProviderFailover(ctx) {
			t.Fatal("expected post-thinking empty refusal to mark provider failover for harness")
		}
		// Second attempt with the same tracker context must skip profile 1 and hit backup.
		got, err := drain(p.Stream(ctx, llm.CompletionRequest{}))
		if err != nil || got != "backup after thinking" {
			t.Fatalf("second attempt got %q err=%v", got, err)
		}
		if refuse.calls != 1 || backup.calls != 1 {
			t.Fatalf("calls refuse=%d backup=%d, want 1/1", refuse.calls, backup.calls)
		}
	})

	t.Run("complete_empty_refusal_fails_over", func(t *testing.T) {
		refuse := &fakeProv{
			name: "refuse",
			events: [][]llm.StreamEvent{{
				{Type: llm.SEMessageDelta, StopReason: "refusal"},
			}},
		}
		backup := okProv("backup", "complete ok")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "refuse", 10, refuse), member(2, "backup", 5, backup)}, reg)

		msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
		if err != nil || msg.Text() != "complete ok" {
			t.Fatalf("Complete refusal failover: msg=%q err=%v", msg.Text(), err)
		}
	})
}

func TestRegistryOnRecoverAndAllOpen(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(1, 30*time.Second)

	var recoveredCount atomic.Int32
	var lastRecoveredID atomic.Int64
	reg.SetOnRecover(func(id int64) {
		// Calling back into reg inside onRecover verifies the callback runs outside r.mu.Lock().
		_, _ = reg.AllOpen([]int64{1, 2})
		recoveredCount.Add(1)
		lastRecoveredID.Store(id)
	})

	// Pass on an already-clean profile must NOT fire onRecover.
	reg.Pass(1)
	if recoveredCount.Load() != 0 {
		t.Fatalf("onRecover fired on clean profile: %d", recoveredCount.Load())
	}

	// Trip profile 1 and profile 2.
	reg.Trip(1, "503", true)
	reg.Trip(2, "503", true)

	allOpen, earliest := reg.AllOpen([]int64{1, 2})
	if !allOpen || earliest <= 0 {
		t.Fatalf("AllOpen([1,2]) = (%v, %v), want (true, >0)", allOpen, earliest)
	}
	// Including an untracked healthy profile 3 means NOT all are open.
	if allOpen3, _ := reg.AllOpen([]int64{1, 2, 3}); allOpen3 {
		t.Fatal("AllOpen([1,2,3]) = true, want false when profile 3 is untracked/healthy")
	}

	// Recovering profile 1 fires onRecover once and clears AllOpen([1,2]).
	reg.Pass(1)
	if recoveredCount.Load() != 1 || lastRecoveredID.Load() != 1 {
		t.Fatalf("onRecover count=%d id=%d, want 1/1", recoveredCount.Load(), lastRecoveredID.Load())
	}
	if allOpenAfter, _ := reg.AllOpen([]int64{1, 2}); allOpenAfter {
		t.Fatal("AllOpen([1,2]) = true after profile 1 recovered, want false")
	}
}

func TestPoolMidTextDropMarksFailoverWithoutSwitchingInline(t *testing.T) {
	dropErr := &llm.HTTPStatusError{Prefix: "devin", StatusCode: 504, Body: "mid-text stream drop"}

	t.Run("stream_mid_text_marks_failover_and_routes_next_turn_attempt", func(t *testing.T) {
		a := &fakeProv{
			name:   "a",
			events: [][]llm.StreamEvent{{{Type: llm.SETextDelta, Text: "partial prose"}}},
			errs:   []error{dropErr},
		}
		b := okProv("b", "clean backup")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

		turnCtx := llm.WithFailedProviderTracker(context.Background())
		got, err := drain(p.Stream(turnCtx, llm.CompletionRequest{}))
		if err == nil || got != "partial prose" {
			t.Fatalf("inline stream got=(%q, %v), want ('partial prose', err)", got, err)
		}
		if b.calls != 0 {
			t.Fatalf("backup called inline (%d), want 0", b.calls)
		}
		if !llm.ProviderFailedOnTurn(turnCtx, 1) || !llm.ConsumeProviderFailover(turnCtx) {
			t.Fatal("expected mid-text drop without tool_use to mark provider failover for harness")
		}
		if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("committed mid-text drop must preserve breaker cleanliness: %+v", st)
		}

		// Harness retries on the same turnCtx -> pool skips member 1 and succeeds on backup.
		got2, err2 := drain(p.Stream(turnCtx, llm.CompletionRequest{}))
		if err2 != nil || got2 != "clean backup" {
			t.Fatalf("second attempt got=(%q, %v), want ('clean backup', nil)", got2, err2)
		}
		if a.calls != 1 || b.calls != 1 {
			t.Fatalf("calls a=%d b=%d, want 1/1", a.calls, b.calls)
		}
	})

	t.Run("stream_after_tool_use_does_not_mark_failover", func(t *testing.T) {
		a := &fakeProv{
			name: "a",
			events: [][]llm.StreamEvent{{
				{Type: llm.SETextDelta, Text: "calling tool"},
				{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "Bash"},
			}},
			errs: []error{dropErr},
		}
		b := okProv("b", "unused")
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

		turnCtx := llm.WithFailedProviderTracker(context.Background())
		_, err := drain(p.Stream(turnCtx, llm.CompletionRequest{}))
		if err == nil {
			t.Fatal("expected stream drop error")
		}
		if llm.ProviderFailedOnTurn(turnCtx, 1) || llm.ConsumeProviderFailover(turnCtx) {
			t.Fatal("must NOT mark provider failover after tool_use events were emitted")
		}
	})

	t.Run("hedged_drainWinner_mid_text_marks_failover", func(t *testing.T) {
		a := &fakeProv{
			name:   "a",
			events: [][]llm.StreamEvent{{{Type: llm.SETextDelta, Text: "hedged partial"}}},
			errs:   []error{dropErr},
		}
		b := &slowProv{text: "slow backup", delay: 200 * time.Millisecond}
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
		p.SetHedgeDelay(10 * time.Millisecond)

		turnCtx := llm.WithFailedProviderTracker(context.Background())
		got, err := drain(p.Stream(turnCtx, llm.CompletionRequest{}))
		if err == nil || got != "hedged partial" {
			t.Fatalf("hedged mid-text got=(%q, %v), want ('hedged partial', err)", got, err)
		}
		if !llm.ProviderFailedOnTurn(turnCtx, 1) || !llm.ConsumeProviderFailover(turnCtx) {
			t.Fatal("hedged drainWinner mid-text drop must mark provider failover")
		}
	})
}

func TestPoolFailoverOn422AndProviderSpecific400WithoutTrippingBreaker(t *testing.T) {
	err422 := &llm.HTTPStatusError{Prefix: "devin", StatusCode: 422, Body: "unprocessable entity: invalid tool parameter"}
	errSpecific400 := &llm.HTTPStatusError{Prefix: "devin", StatusCode: 400, Body: "unsupported parameter: reasoning_effort"}
	errGeneric400 := &llm.HTTPStatusError{Prefix: "openai", StatusCode: 400, Body: "malformed json body"}

	t.Run("422_stream_complete_and_hedged_failover_no_trip", func(t *testing.T) {
		for _, mode := range []string{"stream", "complete", "hedged"} {
			t.Run(mode, func(t *testing.T) {
				a := &fakeProv{name: "a", errs: []error{err422}}
				b := okProv("b", "ok-"+mode)
				reg := NewRegistry(nil, nil)
				ma := member(1, "devin", 10, a)
				ma.Format = "devin"
				mb := member(2, "opus", 5, b)
				mb.Format = "anthropic-oauth"
				p := New([]*Member{ma, mb}, reg)
				if mode == "hedged" {
					p.SetHedgeDelay(20 * time.Millisecond)
				}

				if mode == "complete" {
					msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
					if err != nil || msg.Text() != "ok-complete" {
						t.Fatalf("Complete 422 got=(%q, %v)", msg.Text(), err)
					}
				} else {
					got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
					if err != nil || got != "ok-"+mode {
						t.Fatalf("Stream(%s) 422 got=(%q, %v)", mode, got, err)
					}
				}
				if snap := reg.Snapshot()[1]; snap.Fails != 0 || snap.Trips != 0 {
					t.Fatalf("422 must not trip breaker: %+v", snap)
				}
			})
		}
	})

	t.Run("provider_specific_400_fails_over_only_to_distinct_format_or_model", func(t *testing.T) {
		a := &fakeProv{name: "a", errs: []error{errSpecific400}}
		b := okProv("b", "opus-ok")
		reg := NewRegistry(nil, nil)
		ma := member(1, "devin", 10, a)
		ma.Format, ma.Model = "devin", "swe-2-1"
		mb := member(2, "opus", 5, b)
		mb.Format, mb.Model = "anthropic-oauth", "claude-opus-4-6"
		p := New([]*Member{ma, mb}, reg)

		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got != "opus-ok" {
			t.Fatalf("specific 400 failover got=(%q, %v)", got, err)
		}
		if snap := reg.Snapshot()[1]; snap.Fails != 0 || snap.Trips != 0 {
			t.Fatalf("provider-specific 400 must not trip breaker: %+v", snap)
		}

		// Identical format+model peer must NOT fail over on provider-specific 400.
		samePeer := okProv("same", "unused")
		m1 := member(10, "d1", 10, &fakeProv{name: "d1", errs: []error{errSpecific400}})
		m1.Format, m1.Model = "devin", "swe-2-1"
		m2 := member(11, "d2", 5, samePeer)
		m2.Format, m2.Model = "devin", "swe-2-1"
		pSame := New([]*Member{m1, m2}, NewRegistry(nil, nil))
		if _, err := drain(pSame.Stream(context.Background(), llm.CompletionRequest{})); err == nil {
			t.Fatal("expected error when remaining peer has identical format and model")
		}
		if samePeer.calls != 0 {
			t.Fatalf("identical peer was called %d times, want 0", samePeer.calls)
		}
	})

	t.Run("generic_400_does_not_fail_over", func(t *testing.T) {
		a := &fakeProv{name: "a", errs: []error{errGeneric400}}
		b := okProv("b", "unused")
		ma := member(1, "devin", 10, a)
		ma.Format = "devin"
		mb := member(2, "opus", 5, b)
		mb.Format = "anthropic-oauth"
		p := New([]*Member{ma, mb}, NewRegistry(nil, nil))

		if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); err == nil {
			t.Fatal("expected generic 400 to fail without failover")
		}
		if b.calls != 0 {
			t.Fatalf("backup called %d times on generic 400, want 0", b.calls)
		}
	})
}

func TestPoolExhaustedErrorIncludesTriedProfileTrail(t *testing.T) {
	errDevin := &llm.HTTPStatusError{Prefix: "devin", StatusCode: 429, Body: "free limit"}
	errOpus := &llm.HTTPStatusError{Prefix: "anthropic", StatusCode: 429, Body: "rate_limit_error", RetryAfter: 12 * time.Second}
	m1 := member(1, "Devin · SWE-2.1", 10, &fakeProv{name: "d1", errs: []error{errDevin}})
	m2 := member(2, "Opus 4.6", 5, &fakeProv{name: "opus", errs: []error{errOpus}})
	p := New([]*Member{m1, m2}, NewRegistry(nil, nil))

	_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("expected ErrExhausted, got %v", err)
	}
	if got := llm.StatusCodeOf(err); got != 429 {
		t.Fatalf("StatusCodeOf = %d, want 429", got)
	}
	if got := llm.RetryAfterOf(err); got != 12*time.Second {
		t.Fatalf("RetryAfterOf = %v, want 12s", got)
	}
	wantTrail := "[tried: Devin · SWE-2.1 (HTTP 429) → Opus 4.6 (HTTP 429)]"
	if !strings.Contains(err.Error(), wantTrail) {
		t.Fatalf("error %q missing tried trail %q", err.Error(), wantTrail)
	}
}

func TestPoolFailoverOnSafeguardRefusalHTTP400(t *testing.T) {
	cyber400 := &llm.HTTPStatusError{
		Prefix:     "claude-cli",
		StatusCode: 400,
		Body:       "API Error: Opus 4.7's safeguards flagged this message. Learn more: https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude Details: [cyber]",
	}

	t.Run("stream_pre_emit_fails_over_to_different_model_skips_same_model_and_keeps_breaker_clean", func(t *testing.T) {
		opus1 := &fakeProv{name: "opus1", errs: []error{cyber400}}
		opusDup := okProv("opusDup", "should-skip-duplicate-model")
		sonnet := okProv("sonnet", "sonnet ok")

		reg := NewRegistry(nil, nil)
		m1 := member(1, "Opus 4.7", 10, opus1)
		m1.Format, m1.Model = "claude-cli", "claude-opus-4-7"
		m2 := member(2, "Opus 4.7 Dup", 8, opusDup)
		m2.Format, m2.Model = "claude-cli", "claude-opus-4-7"
		m3 := member(3, "Sonnet 4.6", 5, sonnet)
		m3.Format, m3.Model = "claude-cli", "claude-sonnet-4-6"

		p := New([]*Member{m1, m2, m3}, reg)
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil {
			t.Fatalf("expected failover to Sonnet 4.6, got err=%v", err)
		}
		if got != "sonnet ok" {
			t.Fatalf("text = %q, want %q", got, "sonnet ok")
		}
		if opus1.calls != 1 || opusDup.calls != 0 || sonnet.calls != 1 {
			t.Fatalf("calls opus1=%d opusDup=%d sonnet=%d, want 1/0/1", opus1.calls, opusDup.calls, sonnet.calls)
		}
		if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("safeguard refusal must not trip circuit breaker: %+v", st)
		}
	})

	t.Run("stream_post_thinking_safeguard_400_marks_failover_without_tripping_breaker", func(t *testing.T) {
		opus := &fakeProv{
			name:   "opus",
			events: [][]llm.StreamEvent{{{Type: llm.SEThinkingDelta, Text: "analyzing"}}},
			errs:   []error{cyber400},
		}
		sonnet := okProv("sonnet", "sonnet after thinking")
		reg := NewRegistry(nil, nil)
		m1 := member(1, "Opus 4.7", 10, opus)
		m1.Format, m1.Model = "claude-cli", "claude-opus-4-7"
		m2 := member(2, "Sonnet 4.6", 5, sonnet)
		m2.Format, m2.Model = "claude-cli", "claude-sonnet-4-6"
		p := New([]*Member{m1, m2}, reg)

		turnCtx := llm.WithFailedProviderTracker(context.Background())
		_, err := drain(p.Stream(turnCtx, llm.CompletionRequest{}))
		if err == nil || !llm.IsSafeguardRefusal(err) {
			t.Fatalf("expected safeguard refusal error, got %v", err)
		}
		if !llm.ProviderFailedOnTurn(turnCtx, 1) || !llm.ConsumeProviderFailover(turnCtx) {
			t.Fatal("expected post-thinking safeguard refusal to mark provider failover for harness")
		}
		if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("safeguard refusal must not trip breaker: %+v", st)
		}
		got, err := drain(p.Stream(turnCtx, llm.CompletionRequest{}))
		if err != nil || got != "sonnet after thinking" {
			t.Fatalf("second attempt got=(%q, %v), want ('sonnet after thinking', nil)", got, err)
		}
	})

	t.Run("complete_fails_over_and_returns_error_when_only_same_model_remains", func(t *testing.T) {
		opus := &fakeProv{name: "opus", errs: []error{cyber400}}
		sonnet := okProv("sonnet", "complete sonnet")
		reg := NewRegistry(nil, nil)
		m1 := member(1, "Opus 4.7", 10, opus)
		m1.Format, m1.Model = "claude-cli", "claude-opus-4-7"
		m2 := member(2, "Sonnet 4.6", 5, sonnet)
		m2.Format, m2.Model = "claude-cli", "claude-sonnet-4-6"
		p := New([]*Member{m1, m2}, reg)

		msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
		if err != nil || msg.Text() != "complete sonnet" {
			t.Fatalf("Complete safeguard failover: msg=%q err=%v", msg.Text(), err)
		}
		if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("Complete safeguard refusal must not trip breaker: %+v", st)
		}

		// Identical format + model peer must not be called.
		samePeer := okProv("samePeer", "unused")
		s1 := member(10, "Opus A", 10, &fakeProv{name: "opusA", errs: []error{cyber400}})
		s1.Format, s1.Model = "claude-cli", "claude-opus-4-7"
		s2 := member(11, "Opus B", 5, samePeer)
		s2.Format, s2.Model = "claude-cli", "claude-opus-4-7"
		pSame := New([]*Member{s1, s2}, NewRegistry(nil, nil))
		if _, _, _, err := pSame.Complete(context.Background(), llm.CompletionRequest{}); !llm.IsSafeguardRefusal(err) {
			t.Fatalf("expected safeguard refusal when no distinct model exists, got %v", err)
		}
		if samePeer.calls != 0 {
			t.Fatalf("identical peer was called %d times, want 0", samePeer.calls)
		}
	})

	t.Run("family_jump_skips_sibling_opus", func(t *testing.T) {
		opus47 := &fakeProv{name: "opus47", errs: []error{cyber400}}
		opus48 := okProv("opus48", "opus48 unused")
		opus46 := okProv("opus46", "opus46 unused")
		sonnet46 := okProv("sonnet46", "sonnet direct")

		reg := NewRegistry(nil, nil)
		m1 := member(1, "Opus 4.7", 40, opus47)
		m1.Format, m1.Model = "claude-cli", "claude-opus-4-7"
		m2 := member(2, "Opus 4.8", 30, opus48)
		m2.Format, m2.Model = "claude-cli", "claude-opus-4-8"
		m3 := member(3, "Opus 4.6", 20, opus46)
		m3.Format, m3.Model = "claude-cli", "claude-opus-4-6"
		m4 := member(4, "Sonnet 4.6", 10, sonnet46)
		m4.Format, m4.Model = "claude-cli", "claude-sonnet-4-6"
		p := New([]*Member{m1, m2, m3, m4}, reg)

		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "exp1-planner"}))
		if err != nil || got != "sonnet direct" {
			t.Fatalf("got=(%q, %v), want ('sonnet direct', nil)", got, err)
		}
		if opus47.calls != 1 || opus48.calls != 0 || opus46.calls != 0 || sonnet46.calls != 1 {
			t.Fatalf("calls 47=%d 48=%d 46=%d sonnet=%d, want 1/0/0/1", opus47.calls, opus48.calls, opus46.calls, sonnet46.calls)
		}
		st := reg.Get(1)
		if st.SafeguardRefusals != 1 || st.Fails != 0 || st.Trips != 0 || st.LastSafeguardErr == "" {
			t.Fatalf("unexpected safeguard state on Opus 4.7: %+v", st)
		}
	})

	t.Run("session_sticky_demotes_refused_family_on_next_turn", func(t *testing.T) {
		opus47 := &fakeProv{
			name:   "opus47",
			events: [][]llm.StreamEvent{nil, {{Type: llm.SETextDelta, Text: "opus fresh ok"}}},
			errs:   []error{cyber400, nil},
		}
		opus48 := okProv("opus48", "opus48 unused")
		sonnet46 := okProv("sonnet46", "sonnet sticky")

		reg := NewRegistry(nil, nil)
		m1 := member(1, "Opus 4.7", 30, opus47)
		m1.Format, m1.Model = "claude-cli", "claude-opus-4-7"
		m2 := member(2, "Opus 4.8", 20, opus48)
		m2.Format, m2.Model = "claude-cli", "claude-opus-4-8"
		m3 := member(3, "Sonnet 4.6", 10, sonnet46)
		m3.Format, m3.Model = "claude-cli", "claude-sonnet-4-6"
		p := New([]*Member{m1, m2, m3}, reg)

		// Turn 1 on session A: Opus 4.7 refuses -> jumps straight to Sonnet 4.6.
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "exp1-worker-i414"}))
		if err != nil || got != "sonnet sticky" {
			t.Fatalf("turn1 got=(%q, %v)", got, err)
		}
		// Turn 2 on SAME session A: goes straight to Sonnet 4.6 without re-hitting Opus 4.7 or Opus 4.8.
		got, err = drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "exp1-worker-i414"}))
		if err != nil || got != "sonnet sticky" {
			t.Fatalf("turn2 got=(%q, %v)", got, err)
		}
		if opus47.calls != 1 || opus48.calls != 0 || sonnet46.calls != 2 {
			t.Fatalf("after turn2 calls 47=%d 48=%d sonnet=%d, want 1/0/2", opus47.calls, opus48.calls, sonnet46.calls)
		}

		// Turn on DIFFERENT session B still tries Opus 4.7 first (no global ban).
		got, err = drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "exp1-worker-i415"}))
		if err != nil || got != "opus fresh ok" {
			t.Fatalf("session B got=(%q, %v), want ('opus fresh ok', nil)", got, err)
		}
		if opus47.calls != 2 {
			t.Fatalf("session B should have retried Opus 4.7, calls=%d", opus47.calls)
		}

		// Compactor path: Complete() with PromptCacheKey and empty SessionID stays sticky too.
		opusComp := &fakeProv{name: "opusComp", errs: []error{cyber400, cyber400}}
		sonnetComp := okProv("sonnetComp", "digest ok")
		regC := NewRegistry(nil, nil)
		c1 := member(10, "Opus 4.7", 20, opusComp)
		c1.Format, c1.Model = "claude-cli", "claude-opus-4-7"
		c2 := member(11, "Sonnet 4.6", 10, sonnetComp)
		c2.Format, c2.Model = "claude-cli", "claude-sonnet-4-6"
		pC := New([]*Member{c1, c2}, regC)

		if msg, _, _, err := pC.Complete(context.Background(), llm.CompletionRequest{PromptCacheKey: "artex-exp-1-compactor"}); err != nil || msg.Text() != "digest ok" {
			t.Fatalf("compactor turn1: msg=%q err=%v", msg.Text(), err)
		}
		if msg, _, _, err := pC.Complete(context.Background(), llm.CompletionRequest{PromptCacheKey: "artex-exp-1-compactor"}); err != nil || msg.Text() != "digest ok" {
			t.Fatalf("compactor turn2: msg=%q err=%v", msg.Text(), err)
		}
		if opusComp.calls != 1 || sonnetComp.calls != 2 {
			t.Fatalf("compactor sticky calls opus=%d sonnet=%d, want 1/2", opusComp.calls, sonnetComp.calls)
		}
	})

	t.Run("session_sticky_expires_and_reset_clears", func(t *testing.T) {
		opus47 := &fakeProv{
			name: "opus47",
			events: [][]llm.StreamEvent{
				nil,
				{{Type: llm.SETextDelta, Text: "opus recovered"}},
				nil,
				{{Type: llm.SETextDelta, Text: "opus recovered"}},
			},
			errs: []error{cyber400, nil, cyber400, nil},
		}
		sonnet46 := okProv("sonnet46", "sonnet fallback")

		reg := NewRegistry(nil, nil)
		reg.SetSafeguardSessionTTL(25 * time.Millisecond)
		m1 := member(1, "Opus 4.7", 20, opus47)
		m1.Format, m1.Model = "claude-cli", "claude-opus-4-7"
		m2 := member(2, "Sonnet 4.6", 10, sonnet46)
		m2.Format, m2.Model = "claude-cli", "claude-sonnet-4-6"
		p := New([]*Member{m1, m2}, reg)

		// Refuse on turn 1 -> TTL expires -> Opus 4.7 tried again.
		if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "ttl-sess"})); err != nil {
			t.Fatalf("turn1 err=%v", err)
		}
		time.Sleep(35 * time.Millisecond)
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "ttl-sess"}))
		if err != nil || got != "opus recovered" {
			t.Fatalf("after TTL got=(%q, %v), want ('opus recovered', nil)", got, err)
		}

		// Reset(1) immediately clears both SafeguardRefusals and active session marks.
		reg.SetSafeguardSessionTTL(time.Hour)
		if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "reset-sess"})); err != nil {
			t.Fatalf("reset turn1 err=%v", err)
		}
		if reg.Get(1).SafeguardRefusals == 0 {
			t.Fatal("expected SafeguardRefusals > 0 before Reset")
		}
		reg.Reset(1)
		if st := reg.Get(1); st.SafeguardRefusals != 0 || st.LastSafeguardErr != "" {
			t.Fatalf("Reset did not clear safeguard telemetry: %+v", st)
		}
		got, err = drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "reset-sess"}))
		if err != nil || got != "opus recovered" {
			t.Fatalf("after Reset got=(%q, %v), want ('opus recovered', nil)", got, err)
		}
	})

	t.Run("falls_back_to_sibling_when_non_opus_down", func(t *testing.T) {
		opus47 := &fakeProv{name: "opus47", errs: []error{cyber400}}
		opus46 := okProv("opus46", "opus46 backup ok")
		sonnet46 := failProv("sonnet46", 503)

		reg := NewRegistry(nil, nil)
		m1 := member(1, "Opus 4.7", 30, opus47)
		m1.Format, m1.Model = "claude-cli", "claude-opus-4-7"
		m2 := member(2, "Opus 4.6", 20, opus46)
		m2.Format, m2.Model = "claude-cli", "claude-opus-4-6"
		m3 := member(3, "Sonnet 4.6", 10, sonnet46)
		m3.Format, m3.Model = "claude-cli", "claude-sonnet-4-6"
		p := New([]*Member{m1, m2, m3}, reg)

		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "failopen-sess"}))
		if err != nil || got != "opus46 backup ok" {
			t.Fatalf("got=(%q, %v), want ('opus46 backup ok', nil)", got, err)
		}
		// Order tried: Opus 4.7 ([cyber]) -> Sonnet 4.6 (503, prioritized over sibling Opus) -> Opus 4.6 (ok).
		if opus47.calls != 1 || sonnet46.calls != 1 || opus46.calls != 1 {
			t.Fatalf("calls 47=%d sonnet=%d 46=%d, want 1/1/1", opus47.calls, sonnet46.calls, opus46.calls)
		}
	})

	t.Run("tracks_safeguard_refusals_once_on_solo_and_complete", func(t *testing.T) {
		solo := &fakeProv{name: "solo", errs: []error{cyber400, cyber400}}
		reg := NewRegistry(nil, nil)
		m := member(9, "Opus Solo", 10, solo)
		m.Format, m.Model = "claude-cli", "claude-opus-4-7"
		p := New([]*Member{m}, reg)

		if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{SessionID: "solo-s"})); !llm.IsSafeguardRefusal(err) {
			t.Fatalf("solo stream expected safeguard refusal, got %v", err)
		}
		if st := reg.Get(9); st.SafeguardRefusals != 1 || st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("after solo stream want SafeguardRefusals=1 Fails=0 Trips=0, got %+v", st)
		}
		if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{SessionID: "solo-c"}); !llm.IsSafeguardRefusal(err) {
			t.Fatalf("solo complete expected safeguard refusal, got %v", err)
		}
		if st := reg.Get(9); st.SafeguardRefusals != 2 || st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("after solo complete want SafeguardRefusals=2 Fails=0 Trips=0, got %+v", st)
		}
	})
}

// LLM-R2-05: Hard refusal stop_reasons ("refusal" / "content_filter") across Stream,
// streamHedgedFirstTwo, and Complete must record safeguard telemetry, mark refused
// model/family, prioritize other model families, and check distinct models on
// post-thinking refusals.
func TestPoolHardRefusalRecordsSafeguardAndPrioritizesOtherFamilies(t *testing.T) {
	t.Run("stream_pre_emit_skips_same_model_and_prioritizes_other_family", func(t *testing.T) {
		opusA := &fakeProv{name: "opusA", events: [][]llm.StreamEvent{{{Type: llm.SEMessageStart}, {Type: llm.SEMessageDelta, StopReason: "refusal"}}}}
		opusB := okProv("opusB", "same-model-should-skip")
		opus46 := okProv("opus46", "same-family-should-demote")
		gpt5 := okProv("gpt5", "cross-family-ok")

		reg := NewRegistry(nil, nil)
		pool := New([]*Member{
			{ID: 1, Name: "Opus 4.7 A", Format: "anthropic", Model: "claude-opus-4-7", Rank: 40, Prov: opusA},
			{ID: 2, Name: "Opus 4.7 B", Format: "anthropic", Model: "claude-opus-4-7", Rank: 30, Prov: opusB},
			{ID: 3, Name: "Opus 4.6", Format: "anthropic", Model: "claude-opus-4-6", Rank: 20, Prov: opus46},
			{ID: 4, Name: "GPT-5", Format: "openai", Model: "gpt-5", Rank: 10, Prov: gpt5},
		}, reg)
		pool.SetHedgeDelay(0)

		got, err := drain(pool.Stream(context.Background(), llm.CompletionRequest{SessionID: "hard-refusal-stream"}))
		if err != nil || got != "cross-family-ok" {
			t.Fatalf("got=(%q, %v), want (cross-family-ok, nil)", got, err)
		}
		if opusA.calls != 1 || opusB.calls != 0 || opus46.calls != 0 || gpt5.calls != 1 {
			t.Fatalf("calls opusA=%d opusB=%d opus46=%d gpt5=%d, want 1/0/0/1", opusA.calls, opusB.calls, opus46.calls, gpt5.calls)
		}
		if st := reg.Get(1); st.SafeguardRefusals != 1 || st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("expected SafeguardRefusals=1 without breaker trip, got %+v", st)
		}
		rm, rf := reg.SafeguardSessionMarks("sid:hard-refusal-stream")
		if !rm[safeguardModelKey("anthropic", "claude-opus-4-7")] || !rf[safeguardModelFamily("anthropic", "claude-opus-4-7")] {
			t.Fatalf("session marks missing refused model/family: rm=%v rf=%v", rm, rf)
		}
	})

	t.Run("stream_post_thinking_checks_distinct_model_and_records_safeguard", func(t *testing.T) {
		// Same-model pair: no distinct alternate model -> must record refusal and NOT mark failover.
		refuseSame := &fakeProv{name: "r1", events: [][]llm.StreamEvent{{{Type: llm.SEThinkingDelta, Text: "hmm"}, {Type: llm.SEMessageDelta, StopReason: "content_filter"}}}}
		dupSame := okProv("r2", "same-model")
		regSame := NewRegistry(nil, nil)
		poolSame := New([]*Member{
			{ID: 10, Name: "Opus A", Format: "anthropic", Model: "claude-opus-4-7", Rank: 20, Prov: refuseSame},
			{ID: 11, Name: "Opus B", Format: "anthropic", Model: "claude-opus-4-7", Rank: 10, Prov: dupSame},
		}, regSame)
		poolSame.SetHedgeDelay(0)

		ctxSame := llm.WithFailedProviderTracker(context.Background())
		if _, err := drain(poolSame.Stream(ctxSame, llm.CompletionRequest{SessionID: "post-think-same"})); err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if llm.ConsumeProviderFailover(ctxSame) {
			t.Fatal("must not mark failover when only identical model remains")
		}
		if st := regSame.Get(10); st.SafeguardRefusals != 1 {
			t.Fatalf("SafeguardRefusals=%d, want 1", st.SafeguardRefusals)
		}

		// Distinct-family chain: post-thinking refusal records session marks so harness retry jumps to GPT-5.
		refuseOpus := &fakeProv{name: "opus47", events: [][]llm.StreamEvent{{{Type: llm.SEThinkingDelta, Text: "hmm"}, {Type: llm.SEMessageDelta, StopReason: "content_filter"}}}}
		sibOpus := okProv("opus46", "sibling-should-be-demoted")
		gpt := okProv("gpt5", "gpt-recovery")
		regDist := NewRegistry(nil, nil)
		poolDist := New([]*Member{
			{ID: 20, Name: "Opus 4.7", Format: "anthropic", Model: "claude-opus-4-7", Rank: 30, Prov: refuseOpus},
			{ID: 21, Name: "Opus 4.6", Format: "anthropic", Model: "claude-opus-4-6", Rank: 20, Prov: sibOpus},
			{ID: 22, Name: "GPT-5", Format: "openai", Model: "gpt-5", Rank: 10, Prov: gpt},
		}, regDist)
		poolDist.SetHedgeDelay(0)

		ctxDist := llm.WithFailedProviderTracker(context.Background())
		req := llm.CompletionRequest{SessionID: "post-think-distinct"}
		if _, err := drain(poolDist.Stream(ctxDist, req)); err != nil {
			t.Fatalf("attempt 1 err: %v", err)
		}
		if !llm.ConsumeProviderFailover(ctxDist) {
			t.Fatal("expected failover marked when distinct model exists")
		}
		if st := regDist.Get(20); st.SafeguardRefusals != 1 {
			t.Fatalf("SafeguardRefusals=%d, want 1", st.SafeguardRefusals)
		}
		got, err := drain(poolDist.Stream(ctxDist, req))
		if err != nil || got != "gpt-recovery" {
			t.Fatalf("attempt 2 got=(%q, %v), want (gpt-recovery, nil)", got, err)
		}
		if sibOpus.calls != 0 || gpt.calls != 1 {
			t.Fatalf("calls sibOpus=%d gpt=%d, want 0/1", sibOpus.calls, gpt.calls)
		}
	})

	t.Run("hedged_pre_refusal_records_safeguard_skips_same_model_and_prioritizes_other_family", func(t *testing.T) {
		opusA := &refusalStreamProv{delay: 0, reason: "refusal"}
		opusB := okProv("opusB", "same-model-should-skip")
		opus46 := okProv("opus46", "same-family-should-demote")
		gpt5 := okProv("gpt5", "hedged-cross-family-ok")

		reg := NewRegistry(nil, nil)
		pool := New([]*Member{
			{ID: 30, Name: "Opus 4.7 A", Format: "anthropic", Model: "claude-opus-4-7", Rank: 40, Prov: opusA},
			{ID: 31, Name: "Opus 4.7 B", Format: "anthropic", Model: "claude-opus-4-7", Rank: 30, Prov: opusB},
			{ID: 32, Name: "Opus 4.6", Format: "anthropic", Model: "claude-opus-4-6", Rank: 20, Prov: opus46},
			{ID: 33, Name: "GPT-5", Format: "openai", Model: "gpt-5", Rank: 10, Prov: gpt5},
		}, reg)
		pool.SetHedgeDelay(15 * time.Millisecond)

		got, err := drain(pool.Stream(context.Background(), llm.CompletionRequest{SessionID: "hedged-hard-refusal"}))
		if err != nil || got != "hedged-cross-family-ok" {
			t.Fatalf("got=(%q, %v), want (hedged-cross-family-ok, nil)", got, err)
		}
		if opusA.calls.Load() != 1 || opusB.calls != 0 || opus46.calls != 0 || gpt5.calls != 1 {
			t.Fatalf("calls opusA=%d opusB=%d opus46=%d gpt5=%d, want 1/0/0/1", opusA.calls.Load(), opusB.calls, opus46.calls, gpt5.calls)
		}
		if st := reg.Get(30); st.SafeguardRefusals != 1 || st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("expected SafeguardRefusals=1 without breaker trip, got %+v", st)
		}
	})

	t.Run("complete_empty_refusal_records_safeguard_and_prioritizes_other_family", func(t *testing.T) {
		opusA := &fakeProv{name: "opusA", events: [][]llm.StreamEvent{{{Type: llm.SEMessageDelta, StopReason: "refusal"}}}}
		opusB := okProv("opusB", "same-model-should-skip")
		opus46 := okProv("opus46", "same-family-should-demote")
		gpt5 := okProv("gpt5", "complete-cross-family-ok")

		reg := NewRegistry(nil, nil)
		pool := New([]*Member{
			{ID: 40, Name: "Opus 4.7 A", Format: "anthropic", Model: "claude-opus-4-7", Rank: 40, Prov: opusA},
			{ID: 41, Name: "Opus 4.7 B", Format: "anthropic", Model: "claude-opus-4-7", Rank: 30, Prov: opusB},
			{ID: 42, Name: "Opus 4.6", Format: "anthropic", Model: "claude-opus-4-6", Rank: 20, Prov: opus46},
			{ID: 43, Name: "GPT-5", Format: "openai", Model: "gpt-5", Rank: 10, Prov: gpt5},
		}, reg)

		msg, _, _, err := pool.Complete(context.Background(), llm.CompletionRequest{SessionID: "complete-hard-refusal"})
		if err != nil || msg.Text() != "complete-cross-family-ok" {
			t.Fatalf("Complete got=(%q, %v), want (complete-cross-family-ok, nil)", msg.Text(), err)
		}
		if opusA.calls != 1 || opusB.calls != 0 || opus46.calls != 0 || gpt5.calls != 1 {
			t.Fatalf("calls opusA=%d opusB=%d opus46=%d gpt5=%d, want 1/0/0/1", opusA.calls, opusB.calls, opus46.calls, gpt5.calls)
		}
		if st := reg.Get(40); st.SafeguardRefusals != 1 || st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("expected SafeguardRefusals=1 without breaker trip, got %+v", st)
		}
	})
}

// LLM-R3-05: Pool.order fallback sort must use a transitive 1-second bucket key
// so sequentially-tripped breakers (0.5-0.9s apart) are never left reversed,
// while simultaneously-tripped breakers within 1s preserve chain order.
func TestPoolOrderAllOpenSequentialTrippedUsesTransitiveBuckets(t *testing.T) {
	t.Run("sequentially_tripped_reversed_input_moves_earliest_bucket_first", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		base := time.Now().Add(30 * time.Second)
		// Breakers tripped 0.6s apart in reverse order: [T+1.2s, T+0.6s, T+0.0s].
		// Previously pairwise diff < -1s left this completely reversed because
		// adjacent pairs differed by only 0.6s.
		reg.Restore(1, State{Trips: 1, OpenUntil: base.Add(1200 * time.Millisecond)})
		reg.Restore(2, State{Trips: 1, OpenUntil: base.Add(600 * time.Millisecond)})
		reg.Restore(3, State{Trips: 1, OpenUntil: base})

		pool := New([]*Member{
			{ID: 1, Name: "M1", Rank: 30, Prov: okProv("m1", "1")},
			{ID: 2, Name: "M2", Rank: 20, Prov: okProv("m2", "2")},
			{ID: 3, Name: "M3", Rank: 10, Prov: okProv("m3", "3")},
		}, reg)

		ordered, allOpen := pool.order(context.Background(), llm.CompletionRequest{})
		if !allOpen {
			t.Fatal("expected allOpen=true")
		}
		// M2 (0.6s) and M3 (0.0s) are in bucket 0; M1 (1.2s) is in bucket 1.
		if len(ordered) != 3 || ordered[2].ID != 1 {
			t.Fatalf("expected latest OpenUntil (ID=1) sorted last, got order [%d, %d, %d]", ordered[0].ID, ordered[1].ID, ordered[2].ID)
		}
		if ordered[0].ID != 2 || ordered[1].ID != 3 {
			t.Fatalf("expected bucket-0 members in stable chain order [2, 3], got [%d, %d]", ordered[0].ID, ordered[1].ID)
		}
	})

	t.Run("simultaneously_tripped_within_1s_keeps_chain_order", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		base := time.Now().Add(30 * time.Second)
		reg.Restore(1, State{Trips: 1, OpenUntil: base.Add(300 * time.Millisecond)})
		reg.Restore(2, State{Trips: 1, OpenUntil: base.Add(150 * time.Millisecond)})
		reg.Restore(3, State{Trips: 1, OpenUntil: base})

		pool := New([]*Member{
			{ID: 1, Name: "M1", Rank: 30, Prov: okProv("m1", "1")},
			{ID: 2, Name: "M2", Rank: 20, Prov: okProv("m2", "2")},
			{ID: 3, Name: "M3", Rank: 10, Prov: okProv("m3", "3")},
		}, reg)

		ordered, allOpen := pool.order(context.Background(), llm.CompletionRequest{})
		if !allOpen {
			t.Fatal("expected allOpen=true")
		}
		if len(ordered) != 3 || ordered[0].ID != 1 || ordered[1].ID != 2 || ordered[2].ID != 3 {
			t.Fatalf("expected chain order [1, 2, 3], got [%d, %d, %d]", ordered[0].ID, ordered[1].ID, ordered[2].ID)
		}
	})
}
