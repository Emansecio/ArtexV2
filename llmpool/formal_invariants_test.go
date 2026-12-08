package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
)

// modelAction is one event in the bounded finite-state circuit-breaker model checker.
type modelAction uint8

const (
	actSuccess modelAction = iota
	actTransient429RetryAfter
	actTransient5xx
	actHard5xxOr401
	actContextCancel
	actExpireAndHalfOpenProbe
	actCount
)

func (a modelAction) String() string {
	switch a {
	case actSuccess:
		return "Success"
	case actTransient429RetryAfter:
		return "Transient429RetryAfter"
	case actTransient5xx:
		return "Transient5xx"
	case actHard5xxOr401:
		return "Hard401"
	case actContextCancel:
		return "ContextCancel"
	case actExpireAndHalfOpenProbe:
		return "ConcurrentHalfOpenProbe"
	default:
		return fmt.Sprintf("Action(%d)", a)
	}
}

// TestFormalCircuitBreakerStateMachine exhaustively explores all bounded event
// sequences (depth 5, 6^5 = 7,776 traces) of (Success, Transient429RetryAfter,
// Transient5xx, Hard401, ContextCancel, ConcurrentHalfOpenProbe) and verifies:
//   - Retry-After never prematurely escalates to backoff[1] (5m) or backoff[2] (30m)
//   - Single-flight half-open probe invariant (at most 1 active probe, non-owners
//     cannot evict another goroutine's probe token)
//   - softTrip < 0 never trips on soft transient failures (with or without Retry-After)
func TestFormalCircuitBreakerStateMachine(t *testing.T) {
	const (
		maxDepth = 5
		retryDur = 5 * time.Second
	)

	err429Retry := &llm.HTTPStatusError{Prefix: "anthropic", StatusCode: 429, Body: "rate_limit", RetryAfter: retryDur}
	err503 := &llm.HTTPStatusError{Prefix: "anthropic", StatusCode: 503, Body: "overloaded"}
	errHard := &llm.HTTPStatusError{Prefix: "anthropic", StatusCode: 401, Body: "invalid_api_key"}

	verifyTrace := func(t *testing.T, policySoftTrip int, seq []modelAction) {
		reg := NewRegistry(nil, nil)
		reg.SetPolicy(policySoftTrip, 0)

		const id int64 = 1
		consecSoft := 0
		hadHardOrLadder := false
		var activeOwnerTok uint64

		expireIfOpen := func() {
			reg.mu.Lock()
			if st := reg.m[id]; st != nil && !st.OpenUntil.IsZero() {
				st.OpenUntil = time.Now().Add(-time.Second)
			}
			reg.mu.Unlock()
		}

		for step, act := range seq {
			switch act {
			case actSuccess:
				if activeOwnerTok != 0 {
					// A non-owner Pass (token=0) MUST NOT evict the active probe token.
					reg.passWithToken(id, 0)
					reg.mu.Lock()
					stillOwned := reg.probing[id] == activeOwnerTok
					reg.mu.Unlock()
					if !stillOwned {
						t.Fatalf("policy=%d seq=%v step=%d: non-owner Pass evicted active probe token %d", policySoftTrip, seq, step, activeOwnerTok)
					}
					// Owner completes with Pass -> clears token and resets counters.
					reg.passWithToken(id, activeOwnerTok)
					activeOwnerTok = 0
				} else {
					reg.RecordCall(context.Background(), id, true, false, nil)
				}
				consecSoft = 0
				hadHardOrLadder = false
				if st := reg.Get(id); st.Fails != 0 || st.Trips != 0 || st.Open() {
					t.Fatalf("policy=%d seq=%v step=%d: Pass did not clear state: %+v", policySoftTrip, seq, step, st)
				}

			case actTransient429RetryAfter:
				// Simulate waiting out any prior Retry-After cooldown before the next attempt.
				if activeOwnerTok == 0 {
					expireIfOpen()
				}
				tok := activeOwnerTok
				activeOwnerTok = 0
				tripped, _ := reg.recordCallWithToken(context.Background(), id, true, false, err429Retry, tok)
				consecSoft++
				st := reg.Get(id)

				if policySoftTrip < 0 {
					if tripped {
						t.Fatalf("policy=%d seq=%v step=%d: softTrip<0 tripped on soft 429 Retry-After", policySoftTrip, seq, step)
					}
					continue
				}

				if !hadHardOrLadder && consecSoft < softTripAfter {
					// Invariant: fewer than softTripAfter consecutive soft 429 Retry-Afters
					// must NEVER promote Trips or escalate cooldown to backoff[1] (5m) / backoff[2] (30m).
					if st.Trips != 0 {
						t.Fatalf("policy=%d seq=%v step=%d: Retry-After prematurely promoted Trips=%d (consecSoft=%d)", policySoftTrip, seq, step, st.Trips, consecSoft)
					}
					if d := time.Until(st.OpenUntil); d > retryDur+time.Second {
						t.Fatalf("policy=%d seq=%v step=%d: Retry-After escalated cooldown to %v (want <= %v)", policySoftTrip, seq, step, d, retryDur)
					}
				} else if !hadHardOrLadder && consecSoft == softTripAfter {
					// Reaching softTripAfter graduates to ladder rung 1 (1m), NOT 5m/30m.
					hadHardOrLadder = true
					if st.Trips != 1 {
						t.Fatalf("policy=%d seq=%v step=%d: expected Trips=1 on softTripAfter graduation, got %d", policySoftTrip, seq, step, st.Trips)
					}
					if d := time.Until(st.OpenUntil); d > backoff[0]+time.Second {
						t.Fatalf("policy=%d seq=%v step=%d: graduated straight to %v, want rung 1 (%v)", policySoftTrip, seq, step, d, backoff[0])
					}
				}

			case actTransient5xx:
				if activeOwnerTok == 0 {
					expireIfOpen()
				}
				tok := activeOwnerTok
				activeOwnerTok = 0
				tripped, _ := reg.recordCallWithToken(context.Background(), id, true, false, err503, tok)
				consecSoft++
				if policySoftTrip < 0 {
					if tripped {
						t.Fatalf("policy=%d seq=%v step=%d: softTrip<0 tripped on transient 503", policySoftTrip, seq, step)
					}
					continue
				}
				if tripped {
					hadHardOrLadder = true
				}

			case actHard5xxOr401:
				tok := activeOwnerTok
				activeOwnerTok = 0
				tripped, _ := reg.recordCallWithToken(context.Background(), id, true, false, errHard, tok)
				if !tripped {
					t.Fatalf("policy=%d seq=%v step=%d: hard 401 failed to trip breaker", policySoftTrip, seq, step)
				}
				hadHardOrLadder = true
				consecSoft = 0

			case actContextCancel:
				cctx, cancel := context.WithCancel(context.Background())
				cancel()
				before := reg.Get(id)
				reg.RecordCall(cctx, id, false, false, context.Canceled)
				after := reg.Get(id)
				if after.Fails != before.Fails || after.Trips != before.Trips || !after.OpenUntil.Equal(before.OpenUntil) {
					t.Fatalf("policy=%d seq=%v step=%d: context cancel mutated breaker state: before=%+v after=%+v", policySoftTrip, seq, step, before, after)
				}
				if activeOwnerTok != 0 {
					reg.mu.Lock()
					stillOwned := reg.probing[id] == activeOwnerTok
					reg.mu.Unlock()
					if !stillOwned {
						t.Fatalf("policy=%d seq=%v step=%d: context cancel evicted active probe token", policySoftTrip, seq, step)
					}
				}

			case actExpireAndHalfOpenProbe:
				expireIfOpen()
				if activeOwnerTok != 0 {
					// Already have an active half-open probe: a second caller MUST be rejected
					// even with allowOpenFallback=true!
					if ok1, tok1 := reg.tryAcquireForAttempt(id, false); ok1 || tok1 != 0 {
						t.Fatalf("policy=%d seq=%v step=%d: double half-open probe admitted (normal): ok=%v tok=%d", policySoftTrip, seq, step, ok1, tok1)
					}
					if ok2, tok2 := reg.tryAcquireForAttempt(id, true); ok2 || tok2 != 0 {
						t.Fatalf("policy=%d seq=%v step=%d: double half-open probe admitted (fallback): ok=%v tok=%d", policySoftTrip, seq, step, ok2, tok2)
					}
					// A concurrent non-owner failure (token=0) MUST NOT evict activeOwnerTok!
					nonOwnerTripped := reg.tripWithCooldownToken(id, "concurrent-fallback-503", false, 0, 0)
					consecSoft++
					if nonOwnerTripped {
						hadHardOrLadder = true
					}
					reg.mu.Lock()
					stillOwned := reg.probing[id] == activeOwnerTok
					reg.mu.Unlock()
					if !stillOwned {
						t.Fatalf("policy=%d seq=%v step=%d: non-owner TripWithCooldown evicted active probe token %d", policySoftTrip, seq, step, activeOwnerTok)
					}
				} else {
					usable, tok := reg.tryAcquireForAttempt(id, false)
					st := reg.Get(id)
					if st.Trips > 0 || !st.OpenUntil.IsZero() {
						if !usable || tok == 0 {
							t.Fatalf("policy=%d seq=%v step=%d: expected half-open probe token for tripped state %+v, got usable=%v tok=%d", policySoftTrip, seq, step, st, usable, tok)
						}
						activeOwnerTok = tok
						// Immediately verify a second concurrent caller is denied.
						if u2, t2 := reg.tryAcquireForAttempt(id, false); u2 || t2 != 0 {
							t.Fatalf("policy=%d seq=%v step=%d: second concurrent caller acquired probe: u=%v t=%d", policySoftTrip, seq, step, u2, t2)
						}
						if u3, t3 := reg.tryAcquireForAttempt(id, true); u3 || t3 != 0 {
							t.Fatalf("policy=%d seq=%v step=%d: fallback concurrent caller acquired probe: u=%v t=%d", policySoftTrip, seq, step, u3, t3)
						}
					}
				}
			}
		}

		// Clean release of any live probe token via stale-token rejection check first.
		if activeOwnerTok != 0 {
			reg.releaseProbeToken(id, activeOwnerTok+999)
			reg.mu.Lock()
			if reg.probing[id] != activeOwnerTok {
				reg.mu.Unlock()
				t.Fatalf("policy=%d seq=%v: stale releaseProbeToken evicted owner %d", policySoftTrip, seq, activeOwnerTok)
			}
			reg.mu.Unlock()
			reg.releaseProbeToken(id, activeOwnerTok)
			reg.mu.Lock()
			if reg.probing[id] != 0 {
				reg.mu.Unlock()
				t.Fatalf("policy=%d seq=%v: owner releaseProbeToken did not clear slot", policySoftTrip, seq)
			}
			reg.mu.Unlock()
		}
	}

	// Exhaustively enumerate all sequences of length maxDepth for default policy (0)
	// and disabled-softTrip policy (-1).
	runExplore := func(t *testing.T, policy int) {
		seq := make([]modelAction, maxDepth)
		var explore func(depth int)
		explore = func(depth int) {
			if depth == maxDepth {
				verifyTrace(t, policy, seq)
				return
			}
			for a := modelAction(0); a < actCount; a++ {
				seq[depth] = a
				explore(depth + 1)
			}
		}
		explore(0)
	}

	t.Run("default_policy_exhaustive", func(t *testing.T) {
		runExplore(t, 0)
	})
	t.Run("negative_soft_trip_exhaustive", func(t *testing.T) {
		runExplore(t, -1)
	})
}

// TestFormalHalfOpenSingleFlightConcurrency proves under -race that N concurrent
// callers hitting a half-open 1-member pool (both Stream and Complete) NEVER
// admit more than 1 concurrent probe simultaneously.
func TestFormalHalfOpenSingleFlightConcurrency(t *testing.T) {
	for _, mode := range []string{"stream", "complete"} {
		t.Run(mode, func(t *testing.T) {
			reg := NewRegistry(nil, nil)
			reg.Restore(1, State{Trips: 1, OpenUntil: time.Now().Add(-time.Second)})

			var inflight, maxInflight, totalCalls atomic.Int32
			started := make(chan struct{}, 1)
			release := make(chan struct{})

			prov := &gateProv{
				onEnter: func() {
					cur := inflight.Add(1)
					for prev := maxInflight.Load(); cur > prev && !maxInflight.CompareAndSwap(prev, cur); prev = maxInflight.Load() {
					}
					totalCalls.Add(1)
					select {
					case started <- struct{}{}:
					default:
					}
					<-release
					inflight.Add(-1)
				},
			}

			pool := New([]*Member{member(1, "solo", 10, prov)}, reg)
			pool.SetHedgeDelay(0)

			const workers = 12
			var wg sync.WaitGroup
			// Start worker 0 first to claim the single half-open probe.
			wg.Add(1)
			go func() {
				defer wg.Done()
				if mode == "stream" {
					_, _ = drain(pool.Stream(context.Background(), llm.CompletionRequest{}))
				} else {
					_, _, _, _ = pool.Complete(context.Background(), llm.CompletionRequest{})
				}
			}()
			<-started

			// Launch remaining concurrent callers while the half-open probe is in flight.
			for range workers - 1 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if mode == "stream" {
						_, _ = drain(pool.Stream(context.Background(), llm.CompletionRequest{}))
					} else {
						_, _, _, _ = pool.Complete(context.Background(), llm.CompletionRequest{})
					}
				}()
			}

			// Give sibling goroutines time to execute and be rejected by single-flight.
			time.Sleep(25 * time.Millisecond)
			if got := maxInflight.Load(); got != 1 {
				close(release)
				wg.Wait()
				t.Fatalf("mode=%s: max concurrent half-open probes = %d, want 1", mode, got)
			}
			close(release)
			wg.Wait()

			if got := maxInflight.Load(); got != 1 {
				t.Fatalf("mode=%s: final max concurrent half-open probes = %d, want 1", mode, got)
			}
		})
	}
}

type gateProv struct {
	onEnter func()
}

func (g *gateProv) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		g.onEnter()
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (g *gateProv) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	g.onEnter()
	return llm.UserText("ok"), "end_turn", llm.Usage{}, nil
}

// TestFormalFailoverTermination proves attempts <= len(members) and finite
// termination across all combinations of failure classes and breaker states.
func TestFormalFailoverTermination(t *testing.T) {
	errs := []error{
		&llm.HTTPStatusError{Prefix: "p", StatusCode: 401, Body: "bad key"},
		&llm.HTTPStatusError{Prefix: "p", StatusCode: 429, Body: "rate limit", RetryAfter: 2 * time.Second},
		&llm.HTTPStatusError{Prefix: "p", StatusCode: 503, Body: "down"},
		&llm.HTTPStatusError{Prefix: "p", StatusCode: 400, Body: "bad request"},
		&llm.HTTPStatusError{Prefix: "p", StatusCode: 422, Body: "unprocessable"},
		&llm.HTTPStatusError{Prefix: "p", StatusCode: 400, Body: "safeguards flagged this message"},
		&llm.HTTPStatusError{Prefix: "p", StatusCode: 400, Body: "prompt is too long: 210000 tokens > 200000 maximum"},
	}

	for _, nMembers := range []int{1, 2, 3, 4} {
		for _, allOpen := range []bool{false, true} {
			for errIdx, e := range errs {
				reg := NewRegistry(nil, nil)
				provs := make([]*fakeProv, nMembers)
				members := make([]*Member, nMembers)
				for i := range nMembers {
					provs[i] = &fakeProv{name: fmt.Sprintf("m%d", i), errs: []error{e}}
					m := member(int64(i+1), fmt.Sprintf("m%d", i), 100-i*10, provs[i])
					m.Format = fmt.Sprintf("fmt%d", i)
					m.Model = fmt.Sprintf("model%d", i)
					m.WindowTokens = (i + 1) * 100000
					members[i] = m
					if allOpen {
						reg.Restore(m.ID, State{Trips: 1, OpenUntil: time.Now().Add(time.Minute)})
					}
				}

				for _, mode := range []string{"stream", "complete"} {
					// Reset counters per mode.
					for _, pr := range provs {
						pr.calls = 0
					}
					p := New(members, reg)
					p.SetHedgeDelay(0)
					if mode == "stream" {
						_, _ = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
					} else {
						_, _, _, _ = p.Complete(context.Background(), llm.CompletionRequest{})
					}
					total := 0
					for _, pr := range provs {
						if pr.calls > 1 {
							t.Fatalf("n=%d allOpen=%v errIdx=%d mode=%s: member called %d times (>1)", nMembers, allOpen, errIdx, mode, pr.calls)
						}
						total += pr.calls
					}
					if total > nMembers {
						t.Fatalf("n=%d allOpen=%v errIdx=%d mode=%s: total attempts=%d > len(members)=%d", nMembers, allOpen, errIdx, mode, total, nMembers)
					}
				}
			}
		}
	}
}

// TestFormalTrimErrUTF8Validity proves trimErr always produces valid UTF-8
// regardless of multi-byte rune alignment at byte 300 or malformed input bytes.
func TestFormalTrimErrUTF8Validity(t *testing.T) {
	if got := trimErr(nil); got != "" {
		t.Fatalf("trimErr(nil) = %q, want empty", got)
	}

	samples := []string{
		strings.Repeat("a", 350),
		strings.Repeat("é", 200),           // 2-byte UTF-8
		strings.Repeat("中", 150),           // 3-byte UTF-8
		strings.Repeat("🚀", 100),           // 4-byte UTF-8
		"\xff\xfe\xfd invalid binary body", // raw invalid UTF-8
		strings.Repeat("x", 298) + "\xff\xfe\x80\x81" + strings.Repeat("y", 20),
	}
	// Test every prefix byte offset around the 300-byte cut for 2-, 3-, and 4-byte runes.
	for pad := 0; pad < 8; pad++ {
		prefix := strings.Repeat("a", 295+pad)
		samples = append(samples,
			prefix+"éééééé",
			prefix+"中文测试字符串",
			prefix+"🚀🔥🔒🛡️",
			prefix+"\xc3", // truncated 2-byte sequence
			prefix+"\xe4\xb8",
			prefix+"\xf0\x9f\x9a",
		)
	}

	for idx, raw := range samples {
		got := trimErr(errors.New(raw))
		if !utf8.ValidString(got) {
			t.Fatalf("sample %d produced invalid UTF-8: %x", idx, []byte(got))
		}
		if len(got) > 300+len("…") {
			t.Fatalf("sample %d exceeded max trimmed length: %d bytes", idx, len(got))
		}
	}
}
