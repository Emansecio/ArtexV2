package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestHalfOpenSingleFlightProbe(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.Restore(1, State{Trips: 1, OpenUntil: time.Now().Add(-time.Second)})

	usable1, probe1 := reg.AcquireUsable(1)
	if !usable1 || !probe1 {
		t.Fatalf("first expired caller should acquire probe: usable=%v probe=%v", usable1, probe1)
	}
	usable2, probe2 := reg.AcquireUsable(1)
	if usable2 || probe2 {
		t.Fatalf("concurrent second caller should wait while probe active: usable=%v probe=%v", usable2, probe2)
	}
	reg.ReleaseProbe(1)
	usable3, probe3 := reg.AcquireUsable(1)
	if !usable3 || !probe3 {
		t.Fatalf("after ReleaseProbe should allow new probe: usable=%v probe=%v", usable3, probe3)
	}
}

func TestTripWithRetryAfterCooldown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	httpErr := &llm.HTTPStatusError{
		Prefix:     "anthropic",
		StatusCode: 429,
		Body:       "rate limit",
		RetryAfter: 5 * time.Second,
	}
	tripped, _ := reg.RecordCall(context.Background(), 1, true, false, httpErr)
	if !tripped || !reg.IsOpen(1) {
		t.Fatal("429 with RetryAfter should open breaker immediately for cooldown window")
	}
	d := time.Until(reg.Get(1).OpenUntil)
	if d < 3*time.Second || d > 10*time.Second {
		t.Fatalf("cooldown=%v, want ~5s", d)
	}
}

func TestEqualRankPrefersClearlyFasterTTFT(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.RecordTTFT(2, 2*time.Second)
	reg.RecordTTFT(3, 100*time.Millisecond)

	p := New([]*Member{
		member(2, "slow", 5, okProv("slow", "S")),
		member(3, "fast", 5, okProv("fast", "F")),
	}, reg)

	for range 4 {
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil {
			t.Fatalf("err=%v", err)
		}
		if got != "F" {
			t.Fatalf("expected faster TTFT member F, got %q", got)
		}
	}
}

type slowProv struct {
	text      string
	delay     time.Duration
	calls     atomic.Int32
	cancelled atomic.Int32
}

func (s *slowProv) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	s.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		if s.delay > 0 {
			timer := time.NewTimer(s.delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				s.cancelled.Add(1)
				yield(llm.StreamEvent{}, ctx.Err())
				return
			case <-timer.C:
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: s.text}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (s *slowProv) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.UserText(s.text), "end_turn", llm.Usage{}, nil
}

func TestSpeculativeHedgingPicksFasterBackupAndCancelsSlowPrimary(t *testing.T) {
	slowPrimary := &slowProv{text: "PRIMARY", delay: 500 * time.Millisecond}
	fastBackup := &slowProv{text: "BACKUP", delay: 5 * time.Millisecond}

	p := New([]*Member{
		member(1, "primary", 10, slowPrimary),
		member(2, "backup", 5, fastBackup),
	}, NewRegistry(nil, nil))
	p.SetHedgeDelay(25 * time.Millisecond)

	var sb strings.Builder
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("hedged stream failed: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	if sb.String() != "BACKUP" {
		t.Fatalf("got %q, want BACKUP", sb.String())
	}
	if fastBackup.calls.Load() != 1 || slowPrimary.calls.Load() != 1 {
		t.Fatalf("calls primary=%d backup=%d, want 1/1", slowPrimary.calls.Load(), fastBackup.calls.Load())
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for slowPrimary.cancelled.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if slowPrimary.cancelled.Load() == 0 {
		t.Fatal(fmt.Sprintf("expected slow primary context to be cancelled, count=%d", slowPrimary.cancelled.Load()))
	}
}

func TestPromptCacheKeyStickyAffinityAndFailover(t *testing.T) {
	reg := NewRegistry(nil, nil)
	// Even when member 3 has >500ms lower EWMA TTFT, sticky PromptCacheKey must
	// not ping-pong healthy sessions off their assigned profile.
	reg.RecordTTFT(2, 2*time.Second)
	reg.RecordTTFT(3, 50*time.Millisecond)

	p := New([]*Member{
		member(2, "m2", 5, okProv("m2", "M2")),
		member(3, "m3", 5, okProv("m3", "M3")),
		member(4, "m4", 5, okProv("m4", "M4")),
	}, reg)

	req := llm.CompletionRequest{PromptCacheKey: "artex-task-99-worker"}
	first, err := drain(p.Stream(context.Background(), req))
	if err != nil {
		t.Fatalf("first call err=%v", err)
	}
	for i := 0; i < 8; i++ {
		got, err := drain(p.Stream(context.Background(), req))
		if err != nil {
			t.Fatalf("call %d err=%v", i, err)
		}
		if got != first {
			t.Fatalf("call %d drifted from %q to %q", i, first, got)
		}
	}

	// Open the sticky member's circuit breaker and confirm failover moves cleanly.
	var stickyID int64 = 2
	if first == "M3" {
		stickyID = 3
	} else if first == "M4" {
		stickyID = 4
	}
	reg.Restore(stickyID, State{Trips: 1, OpenUntil: time.Now().Add(time.Minute)})
	fallback, err := drain(p.Stream(context.Background(), req))
	if err != nil {
		t.Fatalf("fallback err=%v", err)
	}
	if fallback == first {
		t.Fatalf("expected failover away from tripped member %q", first)
	}
}

func TestThinkingSkipsSpeculativeHedge(t *testing.T) {
	for _, tc := range []struct {
		name          string
		memberThink   bool
		reqThinking   string
		wantBackupHit int32
	}{
		{name: "member_thinking", memberThink: true, wantBackupHit: 0},
		{name: "request_thinking_enabled", reqThinking: "enabled", wantBackupHit: 0},
		{name: "request_thinking_disabled_overrides_member", memberThink: true, reqThinking: "disabled", wantBackupHit: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slowPrimary := &slowProv{text: "PRIMARY", delay: 60 * time.Millisecond}
			fastBackup := &slowProv{text: "BACKUP", delay: 5 * time.Millisecond}
			m0 := member(1, "primary", 10, slowPrimary)
			m0.Thinking = tc.memberThink
			m1 := member(2, "backup", 5, fastBackup)
			p := New([]*Member{m0, m1}, NewRegistry(nil, nil))
			p.SetHedgeDelay(15 * time.Millisecond)

			got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{Thinking: tc.reqThinking}))
			if err != nil {
				t.Fatalf("Stream err=%v", err)
			}
			if fastBackup.calls.Load() != tc.wantBackupHit {
				t.Fatalf("backup calls=%d, want %d (got=%q)", fastBackup.calls.Load(), tc.wantBackupHit, got)
			}
		})
	}
}

func TestRetryAfterCooldownCappedAt30Minutes(t *testing.T) {
	reg := NewRegistry(nil, nil)
	httpErr := &llm.HTTPStatusError{
		Prefix:     "gateway",
		StatusCode: 429,
		Body:       "rate limit",
		RetryAfter: 24 * time.Hour,
	}
	tripped, _ := reg.RecordCall(context.Background(), 42, true, false, httpErr)
	if !tripped || !reg.IsOpen(42) {
		t.Fatal("expected breaker open")
	}
	d := time.Until(reg.Get(42).OpenUntil)
	if d > maxRetryAfterCooldown+time.Second || d < maxRetryAfterCooldown-5*time.Second {
		t.Fatalf("cooldown = %v, want capped at %v", d, maxRetryAfterCooldown)
	}
}

func TestRecordCallAtomicCancelDoesNotResetFailures(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.RecordCall(context.Background(), 9, false, false, &llm.HTTPStatusError{
		Prefix: "openai", StatusCode: 503, Body: "down",
	})
	if st := reg.Get(9); st.Fails != 1 {
		t.Fatalf("seed fails=%d, want 1", st.Fails)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reg.RecordCall(ctx, 9, false, false, context.Canceled)
	if st := reg.Get(9); st.Fails != 1 {
		t.Fatalf("atomic cancel reset fails to %d, want 1", st.Fails)
	}
}

func TestStatusOfPrefersTypedHTTPStatusError(t *testing.T) {
	err := &llm.HTTPStatusError{
		Prefix:     "gateway",
		StatusCode: 502,
		Body:       "upstream returned status 400 in debug payload",
	}
	if got := statusOf(err); got != 502 {
		t.Fatalf("statusOf=%d, want 502", got)
	}
	if !shouldFailover(context.Background(), err) {
		t.Fatal("typed 502 must fail over even when body mentions status 400")
	}
}

func TestPrimaryPromptCacheFastRetryBudget(t *testing.T) {
	ctx := context.Background()
	primaryCtx := memberAttemptContext(ctx, 0, true, "artex-task-1-worker")
	backupCtx := memberAttemptContext(ctx, 1, true, "artex-task-1-worker")
	noCacheCtx := memberAttemptContext(ctx, 0, true, "")
	lastCtx := memberAttemptContext(ctx, 2, false, "artex-task-1-worker")

	if primaryCtx == ctx {
		t.Fatal("expected primary with PromptCacheKey to carry fast retry budget")
	}
	if backupCtx == ctx || noCacheCtx == ctx {
		t.Fatal("expected backup/no-cache non-final member to suppress connect retries")
	}
	if lastCtx != ctx {
		t.Fatal("expected last member to keep full caller context")
	}
}

type thinkingThenDropProv struct {
	calls atomic.Int32
}

func (p *thinkingThenDropProv) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "reasoning..."}, nil) {
			return
		}
		yield(llm.StreamEvent{}, &llm.HTTPStatusError{
			Prefix:     "devin",
			StatusCode: 504,
			Body:       "stream idle timeout after 45s",
		})
	}
}

func (p *thinkingThenDropProv) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("unused")
}

func TestPreTextThinkingDropMarksTurnFailedAndRoutesRetryToNextMember(t *testing.T) {
	reg := NewRegistry(nil, nil)
	broken := &thinkingThenDropProv{}
	backup := okProv("backup", "from-backup")
	p := New([]*Member{
		member(1, "devin", 10, broken),
		member(2, "opus", 5, backup),
	}, reg)

	turnCtx := llm.WithFailedProviderTracker(context.Background())

	// Attempt #1: emits thinking then drops with 504. Because thinking was emitted,
	// Pool cannot switch mid-stream, but it MUST mark member #1 failed on this turn
	// and record a breaker failure.
	var sawThinking bool
	var firstErr error
	for ev, err := range p.Stream(turnCtx, llm.CompletionRequest{}) {
		if err != nil {
			firstErr = err
			break
		}
		if ev.Type == llm.SEThinkingDelta {
			sawThinking = true
		}
	}
	if !sawThinking || firstErr == nil {
		t.Fatalf("attempt 1: sawThinking=%v err=%v, want thinking + 504 error", sawThinking, firstErr)
	}
	if !llm.ProviderFailedOnTurn(turnCtx, 1) {
		t.Fatal("expected member #1 to be marked failed on turn after pre-text thinking drop")
	}
	if st := reg.Get(1); st.Fails != 1 {
		t.Fatalf("member #1 breaker fails=%d, want 1", st.Fails)
	}

	// Attempt #2 (simulating harness MidStreamRetry on the same turn): Pool.order
	// moves member #1 to the back and immediately succeeds on member #2 without
	// hitting member #1 again.
	got, err := drain(p.Stream(turnCtx, llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("attempt 2 failed: %v", err)
	}
	if got != "from-backup" {
		t.Fatalf("attempt 2 got=%q, want from-backup", got)
	}
	if broken.calls.Load() != 1 {
		t.Fatalf("broken member calls=%d, want 1 (must not retry broken member ahead of healthy backup)", broken.calls.Load())
	}
}

func TestRegistryEarliestReopen(t *testing.T) {
	reg := NewRegistry(nil, nil)
	if got := reg.EarliestReopen(nil); got != 0 {
		t.Fatalf("empty EarliestReopen = %v, want 0", got)
	}
	now := time.Now()
	reg.Restore(1, State{Trips: 1, OpenUntil: now.Add(40 * time.Second)})
	reg.Restore(2, State{Trips: 1, OpenUntil: now.Add(15 * time.Second)})
	reg.Restore(3, State{Trips: 1, OpenUntil: now.Add(-5 * time.Second)}) // already expired

	all := reg.EarliestReopen(nil)
	if all < 12*time.Second || all > 16*time.Second {
		t.Fatalf("EarliestReopen(nil) = %v, want ~15s", all)
	}
	only1 := reg.EarliestReopen([]int64{1})
	if only1 < 37*time.Second || only1 > 41*time.Second {
		t.Fatalf("EarliestReopen([1]) = %v, want ~40s", only1)
	}
}

func TestAllTrippedWalksEarliestReopenAndTriesBackupWhenHeadStillDown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	now := time.Now()
	// Head #1 is cooling for 30m and still down; #2 cools for 10s (still down);
	// #3 cools for 20s and is back healthy. Pool must try #2 -> #3 -> succeed!
	reg.Restore(1, State{Trips: 3, OpenUntil: now.Add(30 * time.Minute)})
	reg.Restore(2, State{Trips: 1, OpenUntil: now.Add(10 * time.Second)})
	reg.Restore(3, State{Trips: 1, OpenUntil: now.Add(20 * time.Second)})

	m1 := failProv("m1", 429)
	m2 := failProv("m2", 503)
	m3 := okProv("m3", "m3-recovered")
	p := New([]*Member{
		member(1, "m1", RankActive, m1),
		member(2, "m2", 5, m2),
		member(3, "m3", 1, m3),
	}, reg)

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("expected recovery via member #3 when all tripped, got err=%v", err)
	}
	if got != "m3-recovered" {
		t.Fatalf("got=%q, want m3-recovered", got)
	}
	if m1.calls != 0 {
		t.Fatalf("m1 (30m cooldown) should not have been tried before #2/#3, calls=%d", m1.calls)
	}
	if m2.calls != 1 || m3.calls != 1 {
		t.Fatalf("expected m2=1 m3=1, got m2=%d m3=%d", m2.calls, m3.calls)
	}
}

func TestPoolExhaustedWrapsUnderlyingCause(t *testing.T) {
	httpErr := &llm.HTTPStatusError{
		Prefix:     "devin",
		StatusCode: 504,
		Body:       "stream idle timeout",
		RetryAfter: 10 * time.Second,
	}
	a := &fakeProv{name: "a", errs: []error{httpErr}}
	b := &fakeProv{name: "b", errs: []error{httpErr}}
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

	_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err == nil {
		t.Fatal("expected exhausted error")
	}
	if got := llm.StatusCodeOf(err); got != 504 {
		t.Fatalf("StatusCodeOf(ErrExhausted) = %d, want 504", got)
	}
	if got := llm.RetryAfterOf(err); got != 10*time.Second {
		t.Fatalf("RetryAfterOf(ErrExhausted) = %v, want 10s", got)
	}
}

type blockingStreamProv struct {
	started chan struct{}
	release chan struct{}
	text    string
	calls   atomic.Int32
}

func (b *blockingStreamProv) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	b.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		select {
		case b.started <- struct{}{}:
		default:
		}
		select {
		case <-b.release:
		case <-ctx.Done():
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: b.text}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (b *blockingStreamProv) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	b.calls.Add(1)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(b.text)}}, "end_turn", llm.Usage{}, nil
}

func TestHalfOpenLazyProbeDoesNotStarveOtherMembers(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.Restore(1, State{Trips: 1, OpenUntil: time.Now().Add(-time.Second)})
	reg.Restore(2, State{Trips: 1, OpenUntil: time.Now().Add(-time.Second)})

	p1 := &blockingStreamProv{started: make(chan struct{}, 1), release: make(chan struct{}), text: "M1"}
	p2 := okProv("m2", "M2")
	pool := New([]*Member{
		member(1, "m1", 10, p1),
		member(2, "m2", 5, p2),
	}, reg)
	pool.SetHedgeDelay(0)

	w1Done := make(chan string, 1)
	go func() {
		got, err := drain(pool.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil {
			t.Errorf("worker 1 err: %v", err)
		}
		w1Done <- got
	}()

	<-p1.started

	// While worker 1 is probing m1, m2 must NOT have its probe token held by worker 1.
	got2, err := drain(pool.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("worker 2 err: %v", err)
	}
	if got2 != "M2" {
		t.Fatalf("worker 2 got %q, want M2", got2)
	}
	if p1.calls.Load() != 1 {
		t.Fatalf("m1 calls = %d, want 1 (worker 2 must not fall back onto m1)", p1.calls.Load())
	}

	close(p1.release)
	if got1 := <-w1Done; got1 != "M1" {
		t.Fatalf("worker 1 got %q, want M1", got1)
	}
}

type refusalStreamProv struct {
	delay  time.Duration
	reason string
	calls  atomic.Int32
}

func (r *refusalStreamProv) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	r.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		if r.delay > 0 {
			timer := time.NewTimer(r.delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				yield(llm.StreamEvent{}, ctx.Err())
				return
			case <-timer.C:
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: r.reason}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (r *refusalStreamProv) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	r.calls.Add(1)
	return llm.Message{Role: llm.RoleAssistant}, r.reason, llm.Usage{}, nil
}

func TestHedgedStreamPreCommitRefusalFailsOverWithoutCancellingBackupOrPassingRefuser(t *testing.T) {
	t.Run("racing_refusal_does_not_cancel_healthy_backup_or_record_pass", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		// Seed 1 prior failure on m0 so we can assert RecordCall(Pass) is NOT called on refusal.
		reg.RecordCall(context.Background(), 1, true, false, &llm.HTTPStatusError{Prefix: "m0", StatusCode: 503, Body: "err"})
		if reg.Get(1).Fails != 1 {
			t.Fatalf("seed fails = %d, want 1", reg.Get(1).Fails)
		}

		// m0 refuses at 30ms (after hedgeWait=10ms has launched m1); m1 succeeds at 60ms.
		refuser := &refusalStreamProv{delay: 30 * time.Millisecond, reason: "refusal"}
		healthy := &slowProv{text: "HEALTHY", delay: 60 * time.Millisecond}

		pool := New([]*Member{
			member(1, "m0", 10, refuser),
			member(2, "m1", 5, healthy),
		}, reg)
		pool.SetHedgeDelay(10 * time.Millisecond)

		got, err := drain(pool.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil {
			t.Fatalf("Stream err: %v", err)
		}
		if got != "HEALTHY" {
			t.Fatalf("got %q, want HEALTHY", got)
		}
		if healthy.cancelled.Load() != 0 {
			t.Fatalf("healthy backup was cancelled %d times, want 0", healthy.cancelled.Load())
		}
		if st := reg.Get(1); st.Fails != 1 {
			t.Fatalf("refuser Fails = %d, want 1 (must not call RecordCall Pass on refusal)", st.Fails)
		}
	})

	t.Run("all_refusers_delivers_last_refusal_cleanly", func(t *testing.T) {
		r0 := &refusalStreamProv{delay: 0, reason: "refusal"}
		r1 := &refusalStreamProv{delay: 0, reason: "content_filter"}
		pool := New([]*Member{
			member(1, "m0", 10, r0),
			member(2, "m1", 5, r1),
		}, NewRegistry(nil, nil))
		pool.SetHedgeDelay(20 * time.Millisecond)

		var stopReason string
		for ev, err := range pool.Stream(context.Background(), llm.CompletionRequest{}) {
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if ev.Type == llm.SEMessageDelta {
				stopReason = ev.StopReason
			}
		}
		if stopReason != "content_filter" {
			t.Fatalf("stopReason = %q, want content_filter", stopReason)
		}
	})
}

type ctxInspectErrProv struct {
	err    error
	sawCtx context.Context
	calls  int
}

func (p *ctxInspectErrProv) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	p.sawCtx = ctx
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, p.err)
	}
}

func (p *ctxInspectErrProv) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	p.sawCtx = ctx
	return llm.Message{}, "", llm.Usage{}, p.err
}

func TestDisqualifiedTrailingMembersExcludedFromEligibleRest(t *testing.T) {
	safeguardErr := &llm.HTTPStatusError{
		Prefix:     "anthropic",
		StatusCode: 400,
		Body:       "safeguards flagged this message",
	}
	compatErr := &llm.HTTPStatusError{
		Prefix:     "openai",
		StatusCode: 422,
		Body:       "unprocessable schema",
	}

	for _, mode := range []string{"stream", "complete"} {
		t.Run(mode, func(t *testing.T) {
			// M1 (anthropic/opus) hits safeguard refusal -> marks anthropic/opus refused.
			// M2 (openai/gpt) is tried next; trailing M3 is anthropic/opus (already disqualified!).
			// Because M3 is disqualified, M2 must see hasNext=false and must NOT trigger
			// provider-incompatible failover against the disqualified M3.
			p1 := &ctxInspectErrProv{err: safeguardErr}
			p2 := &ctxInspectErrProv{err: compatErr}
			p3 := okProv("m3", "should-not-run")

			m1 := &Member{ID: 1, Name: "m1", Format: "anthropic", Model: "claude-opus-4", Rank: 10, Prov: p1}
			m2 := &Member{ID: 2, Name: "m2", Format: "openai", Model: "gpt-5", Rank: 5, Prov: p2}
			m3 := &Member{ID: 3, Name: "m3", Format: "anthropic", Model: "claude-opus-4", Rank: 1, Prov: p3}

			pool := New([]*Member{m1, m2, m3}, NewRegistry(nil, nil))
			pool.SetHedgeDelay(0)

			baseCtx := context.Background()
			var err error
			if mode == "stream" {
				_, err = drain(pool.Stream(baseCtx, llm.CompletionRequest{}))
			} else {
				_, _, _, err = pool.Complete(baseCtx, llm.CompletionRequest{})
			}
			if err == nil {
				t.Fatal("expected error from m2")
			}
			// Because m2 has NO eligible remaining members, m2's non-failover 422 must be
			// returned directly (not wrapped in ErrExhausted via false incompat failover).
			if strings.Contains(err.Error(), ErrExhausted.Error()) {
				t.Fatalf("mode=%s: expected direct m2 error without failing over to disqualified m3, got %v", mode, err)
			}
			if p2.sawCtx != baseCtx {
				t.Fatalf("mode=%s: m2 received retry-capped context despite having no eligible trailing members", mode)
			}
			if p3.calls != 0 {
				t.Fatalf("mode=%s: disqualified m3 was called %d times, want 0", mode, p3.calls)
			}
		})
	}
}

// LLM-R2-06: req.Thinking="adaptive" must suppress speculative TTFT hedging just
// like req.Thinking="enabled", preventing duplicate speculative calls.
func TestPoolStreamAdaptiveThinkingDisablesSpeculativeHedging(t *testing.T) {
	primary := &slowProv{text: "PRIMARY_ADAPTIVE", delay: 60 * time.Millisecond}
	backup := &slowProv{text: "BACKUP_FAST", delay: 5 * time.Millisecond}

	pool := New([]*Member{
		member(1, "primary", 10, primary),
		member(2, "backup", 5, backup),
	}, NewRegistry(nil, nil))
	pool.SetHedgeDelay(10 * time.Millisecond)

	got, err := drain(pool.Stream(context.Background(), llm.CompletionRequest{Thinking: "adaptive"}))
	if err != nil {
		t.Fatalf("Stream err: %v", err)
	}
	if got != "PRIMARY_ADAPTIVE" {
		t.Fatalf("got %q, want PRIMARY_ADAPTIVE", got)
	}
	if primary.calls.Load() != 1 || backup.calls.Load() != 0 {
		t.Fatalf("calls primary=%d backup=%d, want 1/0 (adaptive thinking must disable hedging)", primary.calls.Load(), backup.calls.Load())
	}
}

// LLM-R4-01: hasUntriedAlternate and hasUntriedAlternateModel must mirror
// Pool.order's health and context-window eligibility rules (including allFallback).
func TestHasUntriedAlternateRespectsHealthAndWindow(t *testing.T) {
	ctx := context.Background()

	t.Run("skips_unusable_and_small_window_while_anyOpen", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		m1 := &Member{ID: 1, Name: "primary", Model: "claude-opus", Format: "anthropic", WindowTokens: 200000, Prov: &slowProv{text: "ok"}}
		m2 := &Member{ID: 2, Name: "tripped", Model: "gpt-5", Format: "openai", WindowTokens: 200000, Prov: &slowProv{text: "ok"}}
		m3 := &Member{ID: 3, Name: "small", Model: "gemini-2.5", Format: "gemini", WindowTokens: 8000, Prov: &slowProv{text: "ok"}}
		reg.Trip(m2.ID, "hard 401", true)

		p := New([]*Member{m1, m2, m3}, reg)

		// At est=10000: m1 is open & fits (anyOpen=true), m2 is tripped, m3 doesn't fit.
		if p.hasUntriedAlternate(ctx, m1.ID, 10000) {
			t.Fatal("hasUntriedAlternate should be false when only alternates are tripped or too small")
		}
		if p.hasUntriedAlternateModel(ctx, m1, 10000) {
			t.Fatal("hasUntriedAlternateModel should be false when only alternates are tripped or too small")
		}
		// At est=4000: m3 fits and is healthy, so alternate exists.
		if !p.hasUntriedAlternate(ctx, m1.ID, 4000) {
			t.Fatal("hasUntriedAlternate should be true when m3 fits and is usable")
		}
		if !p.hasUntriedAlternateModel(ctx, m1, 4000) {
			t.Fatal("hasUntriedAlternateModel should be true when distinct-model m3 fits and is usable")
		}
	})

	t.Run("allFallback_respects_window_and_falls_back_when_none_fit", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		m1 := &Member{ID: 1, Name: "big", Model: "claude-opus", Format: "anthropic", WindowTokens: 200000, Prov: &slowProv{text: "ok"}}
		m2 := &Member{ID: 2, Name: "small", Model: "gpt-5", Format: "openai", WindowTokens: 8000, Prov: &slowProv{text: "ok"}}
		reg.Trip(m1.ID, "hard 401", true)
		reg.Trip(m2.ID, "hard 401", true)

		p := New([]*Member{m1, m2}, reg)

		// All breakers open, est=10000: m1 fits (anyFit=true), m2 does not fit -> no eligible alternate for m1.
		if p.hasUntriedAlternate(ctx, m1.ID, 10000) {
			t.Fatal("allFallback should not count too-small m2 when m1 fits est")
		}
		if p.hasUntriedAlternateModel(ctx, m1, 10000) {
			t.Fatal("allFallback hasUntriedAlternateModel should not count too-small m2 when m1 fits est")
		}
		// All breakers open, est=4000: both fit -> m2 is eligible.
		if !p.hasUntriedAlternate(ctx, m1.ID, 4000) {
			t.Fatal("allFallback should count window-fitting untried m2")
		}
		// All breakers open, est=500000: none fit (anyFit=false) -> Pool.order falls back to all members.
		if !p.hasUntriedAlternate(ctx, m1.ID, 500000) {
			t.Fatal("allFallback should count untried m2 when no member fits est")
		}
	})
}

// LLM-R4-05: Pool.Complete measures full end-to-end generation latency, not TTFT,
// so it must not record into p.health.RecordTTFT and pollute EWMA/P90 TTFT.
func TestPoolCompleteDoesNotPolluteTTFT(t *testing.T) {
	reg := NewRegistry(nil, nil)
	slow := &slowProv{text: "done", delay: 30 * time.Millisecond}
	p := New([]*Member{member(1, "primary", 10, slow)}, reg)

	for range 6 {
		msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{
			Messages: []llm.Message{llm.UserText("hi")},
		})
		if err != nil {
			t.Fatalf("Complete err: %v", err)
		}
		if msg.Text() != "done" {
			t.Fatalf("msg = %q, want done", msg.Text())
		}
	}
	if got := reg.TTFT(1); got != 0 {
		t.Fatalf("reg.TTFT(1) = %v after Pool.Complete, want 0", got)
	}
	if got := reg.P90TTFT(1); got != 0 {
		t.Fatalf("reg.P90TTFT(1) = %v after Pool.Complete, want 0", got)
	}
}

// cancelSilentProv exits its Stream without yielding once ctx is cancelled,
// causing runMember in streamHedgedFirstTwo to close its candidate channel empty.
type cancelSilentProv struct {
	started chan struct{}
}

func (c *cancelSilentProv) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {
		if c.started != nil {
			select {
			case c.started <- struct{}{}:
			default:
			}
		}
		<-ctx.Done()
	}
}

func (c *cancelSilentProv) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

// LLM-R5-03: Context cancellation during hedged streaming must yield ctx.Err()
// even when select picks a closed empty candidate channel instead of <-ctx.Done().
func TestHedgedStreamContextCancelNeverYieldsErrExhausted(t *testing.T) {
	t.Run("fast_path_ch0_cancel_race", func(t *testing.T) {
		for i := range 150 {
			started := make(chan struct{}, 1)
			p := New([]*Member{
				member(1, "m0", 10, &cancelSilentProv{started: started}),
				member(2, "m1", 5, &cancelSilentProv{}),
			}, NewRegistry(nil, nil))
			p.SetHedgeDelay(time.Hour)

			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() {
				var got error
				for _, err := range p.Stream(ctx, llm.CompletionRequest{}) {
					if err != nil {
						got = err
						break
					}
				}
				errCh <- got
			}()
			<-started
			cancel()
			err := <-errCh
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("iter %d: got %v, want context.Canceled (never ErrExhausted)", i, err)
			}
		}
	})

	t.Run("dual_candidate_race_cancel", func(t *testing.T) {
		for i := range 150 {
			s0 := make(chan struct{}, 1)
			s1 := make(chan struct{}, 1)
			p := New([]*Member{
				member(1, "m0", 10, &cancelSilentProv{started: s0}),
				member(2, "m1", 5, &cancelSilentProv{started: s1}),
			}, NewRegistry(nil, nil))
			p.SetHedgeDelay(time.Millisecond)

			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() {
				var got error
				for _, err := range p.Stream(ctx, llm.CompletionRequest{}) {
					if err != nil {
						got = err
						break
					}
				}
				errCh <- got
			}()
			<-s0
			<-s1
			cancel()
			err := <-errCh
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("iter %d: got %v, want context.Canceled (never ErrExhausted)", i, err)
			}
		}
	})
}

type silentEmptyProv struct{}

func (silentEmptyProv) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant}, "end_turn", llm.Usage{}, nil
}

func (silentEmptyProv) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil)
	}
}

type okTextProv struct{ text string }

func (o okTextProv) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: o.text}}}, "end_turn", llm.Usage{}, nil
}

func (o okTextProv) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: o.text}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestPoolFailoverOnSilentEmptyResponse(t *testing.T) {
	p := New([]*Member{
		member(1, "empty-primary", 10, silentEmptyProv{}),
		member(2, "healthy-backup", 5, okTextProv{text: "recovered-ok"}),
	}, NewRegistry(nil, nil))
	p.SetHedgeDelay(0)

	var got strings.Builder
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("unexpected stream error after empty primary: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			got.WriteString(ev.Text)
		}
	}
	if got.String() != "recovered-ok" {
		t.Fatalf("stream text = %q, want %q", got.String(), "recovered-ok")
	}
}
