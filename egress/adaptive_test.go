package egress

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdmitLanePriorityDoesNotStarveBehindFuzz(t *testing.T) {
	t.Run("reserved_slot_for_verify_and_session_when_limit_gt_1", func(t *testing.T) {
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 3, MaxGlobal: 10})
		const host = "reserved.example"

		// Fuzz can take at most 2 of 3 slots (1 slot reserved for LaneVerify/LaneSession).
		relFuzz1, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneFuzz})
		if err != nil {
			t.Fatalf("fuzz 1: %v", err)
		}
		defer relFuzz1()

		relFuzz2, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneFuzz})
		if err != nil {
			t.Fatalf("fuzz 2: %v", err)
		}
		defer relFuzz2()

		fuzz3Started := make(chan func(), 1)
		fuzz3Ctx, fuzz3Cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer fuzz3Cancel()
		go func() {
			rel, err := g.Admit(fuzz3Ctx, AdmitReq{Host: host, Lane: LaneFuzz})
			if err == nil {
				fuzz3Started <- rel
			}
		}()

		// Give fuzz3 a moment to enter the waiter queue; it must NOT take the reserved 3rd slot.
		time.Sleep(25 * time.Millisecond)
		select {
		case rel := <-fuzz3Started:
			rel()
			t.Fatal("LaneFuzz #3 acquired the slot reserved for LaneVerify/LaneSession")
		default:
		}

		// LaneVerify must acquire the reserved 3rd slot immediately without waiting for fuzz.
		vCtx, vCancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer vCancel()
		relVerify, err := g.Admit(vCtx, AdmitReq{Host: host, Lane: LaneVerify})
		if err != nil {
			t.Fatalf("LaneVerify starved behind fuzz: %v", err)
		}
		relVerify()

		// LaneSession must also be able to use the reserved slot immediately.
		sCtx, sCancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer sCancel()
		relSession, err := g.Admit(sCtx, AdmitReq{Host: host, Lane: LaneSession})
		if err != nil {
			t.Fatalf("LaneSession starved behind fuzz: %v", err)
		}
		relSession()

		// Once a fuzz slot is released, fuzz3 should unblock.
		relFuzz1()
		select {
		case rel := <-fuzz3Started:
			rel()
		case <-time.After(time.Second):
			t.Fatal("fuzz #3 did not unblock after fuzz slot release")
		}
	})

	t.Run("strict_priority_order_when_limit_is_1", func(t *testing.T) {
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 1, MaxGlobal: 10})
		const host = "prio1.example"

		relHolder, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneFuzz})
		if err != nil {
			t.Fatalf("holder admit: %v", err)
		}

		var mu sync.Mutex
		var order []LanePriority
		var wg sync.WaitGroup
		waitersQueued := func(n int) {
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				g.mu.Lock()
				waiting := 0
				if h := g.hosts[host]; h != nil {
					waiting = h.waiting
				}
				g.mu.Unlock()
				if waiting >= n {
					return
				}
				time.Sleep(2 * time.Millisecond)
			}
			t.Fatalf("timed out waiting for %d queued waiters", n)
		}

		spawnWaiter := func(lane LanePriority) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rel, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: lane})
				if err != nil {
					t.Errorf("Admit(%s): %v", lane, err)
					return
				}
				mu.Lock()
				order = append(order, lane)
				mu.Unlock()
				rel()
			}()
		}

		for range 5 {
			spawnWaiter(LaneFuzz)
		}
		waitersQueued(5)

		// Enqueue LaneSession and LaneVerify AFTER the 5 fuzz waiters are queued.
		spawnWaiter(LaneSession)
		waitersQueued(6)
		spawnWaiter(LaneVerify)
		waitersQueued(7)

		// Release the single slot; Verify then Session must precede all 5 queued Fuzz callers.
		relHolder()
		wg.Wait()

		if len(order) != 7 {
			t.Fatalf("got %d admissions, want 7", len(order))
		}
		if order[0] != LaneVerify || order[1] != LaneSession {
			t.Fatalf("priority order = %v, want [verify, session, fuzz...]", order)
		}
		for i := 2; i < len(order); i++ {
			if order[i] != LaneFuzz {
				t.Fatalf("order[%d] = %v, want fuzz", i, order[i])
			}
		}
	})

	t.Run("no_global_slot_held_while_waiting_on_host_does_not_starve_verify", func(t *testing.T) {
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 2, MaxGlobal: 2})
		const host = "global-prio.example"

		relFuzz, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneFuzz})
		if err != nil {
			t.Fatalf("fuzz 1: %v", err)
		}
		defer relFuzz()

		// This fuzz waiter cannot take the 2nd host slot (reserved for Verify/Session)
		// and must NOT consume the 2nd global slot while waiting.
		fuzz2Done := make(chan struct{})
		go func() {
			defer close(fuzz2Done)
			rel, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneFuzz})
			if err == nil {
				rel()
			}
		}()
		time.Sleep(20 * time.Millisecond)

		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		relVerify, err := g.Admit(ctx, AdmitReq{Host: host, Lane: LaneVerify})
		if err != nil {
			t.Fatalf("LaneVerify blocked on global slot held by waiting fuzz: %v", err)
		}
		relVerify()
		relFuzz()
		<-fuzz2Done
	})
}

func TestAIMDReducesOnDistressAndRampsOnRecovery(t *testing.T) {
	t.Run("halves_with_1s_cooldown_and_ramps_after_4x_healthy", func(t *testing.T) {
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 8, MaxGlobal: 16})
		const host = "aimd.example"

		if got := g.HostLimit(host); got != 8 {
			t.Fatalf("initial limit = %d, want 8", got)
		}

		// 429 halves 8 -> 4.
		g.ObserveResponse(host, http.StatusTooManyRequests, nil, 10*time.Millisecond, false)
		if got := g.HostLimit(host); got != 4 {
			t.Fatalf("after 429: limit = %d, want 4", got)
		}

		// Immediate second 503 within 1s cooldown must NOT halve again.
		g.ObserveResponse(host, http.StatusServiceUnavailable, nil, 10*time.Millisecond, false)
		if got := g.HostLimit(host); got != 4 {
			t.Fatalf("within 1s cooldown: limit = %d, want 4", got)
		}

		// Simulate cooldown elapsed and halve again 4 -> 2.
		g.mu.Lock()
		g.hosts[host].lastHalved = time.Now().Add(-1100 * time.Millisecond)
		g.mu.Unlock()
		g.ObserveResponse(host, http.StatusServiceUnavailable, nil, 10*time.Millisecond, false)
		if got := g.HostLimit(host); got != 2 {
			t.Fatalf("after cooldown 503: limit = %d, want 2", got)
		}

		// Simulate cooldown elapsed and verify timeout burst (3 consecutive timeouts) halves 2 -> 1.
		g.mu.Lock()
		g.hosts[host].lastHalved = time.Now().Add(-1100 * time.Millisecond)
		g.mu.Unlock()
		g.ObserveResponse(host, 0, nil, time.Second, true)
		g.ObserveResponse(host, 0, nil, time.Second, true)
		if got := g.HostLimit(host); got != 2 {
			t.Fatalf("after 2 timeouts: limit = %d, want 2 (burst threshold 3)", got)
		}
		g.ObserveResponse(host, 0, nil, time.Second, true)
		if got := g.HostLimit(host); got != 1 {
			t.Fatalf("after 3rd timeout: limit = %d, want 1", got)
		}

		// Another distress at min=1 keeps limit at 1.
		g.mu.Lock()
		g.hosts[host].lastHalved = time.Now().Add(-1100 * time.Millisecond)
		g.mu.Unlock()
		g.ObserveResponse(host, http.StatusTooManyRequests, nil, 10*time.Millisecond, false)
		if got := g.HostLimit(host); got != 1 {
			t.Fatalf("at min limit: got = %d, want 1", got)
		}

		// Recovery: ramp +1 after 4 * curLimit consecutive healthy responses.
		for range 3 {
			g.ObserveResponse(host, http.StatusOK, nil, 5*time.Millisecond, false)
		}
		if got := g.HostLimit(host); got != 1 {
			t.Fatalf("before 4*1 healthy: limit = %d, want 1", got)
		}
		g.ObserveResponse(host, http.StatusOK, nil, 5*time.Millisecond, false)
		if got := g.HostLimit(host); got != 2 {
			t.Fatalf("after 4*1 healthy: limit = %d, want 2", got)
		}

		// Ramp 2 -> 3 requires 4*2 = 8 consecutive healthy responses.
		for range 7 {
			g.ObserveResponse(host, http.StatusNoContent, nil, 5*time.Millisecond, false)
		}
		if got := g.HostLimit(host); got != 2 {
			t.Fatalf("before 4*2 healthy: limit = %d, want 2", got)
		}
		g.ObserveResponse(host, http.StatusNoContent, nil, 5*time.Millisecond, false)
		if got := g.HostLimit(host); got != 3 {
			t.Fatalf("after 4*2 healthy: limit = %d, want 3", got)
		}

		// Ramp all the way up to ceiling 8 and ensure it never exceeds 8.
		for cur := 3; cur < 8; cur++ {
			for range 4 * cur {
				g.ObserveResponse(host, http.StatusOK, nil, 5*time.Millisecond, false)
			}
			if got := g.HostLimit(host); got != cur+1 {
				t.Fatalf("recovery step %d->%d: got %d", cur, cur+1, got)
			}
		}
		for range 64 {
			g.ObserveResponse(host, http.StatusOK, nil, 5*time.Millisecond, false)
		}
		if got := g.HostLimit(host); got != 8 {
			t.Fatalf("ceiling exceeded: got %d, want 8", got)
		}
	})

	t.Run("waf_challenge_headers_halve_while_normal_403_does_not", func(t *testing.T) {
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 8, MaxGlobal: 16})

		// Normal origin 403 behind Cloudflare (no cf-mitigated: challenge) must NOT halve.
		origin403 := http.Header{"Server": {"cloudflare"}, "CF-RAY": {"abc123"}}
		g.ObserveResponse("origin403.example", http.StatusForbidden, origin403, 5*time.Millisecond, false)
		if got := g.HostLimit("origin403.example"); got != 8 {
			t.Fatalf("origin 403 reduced limit to %d, want 8", got)
		}

		// Cloudflare challenge halves.
		g.ObserveResponse("cf.example", http.StatusForbidden, http.Header{"cf-mitigated": {"challenge"}}, 5*time.Millisecond, false)
		if got := g.HostLimit("cf.example"); got != 4 {
			t.Fatalf("cf-mitigated challenge: limit = %d, want 4", got)
		}

		// Akamai challenge halves.
		g.ObserveResponse("akamai.example", http.StatusForbidden, http.Header{"X-Akamai-Challenge": {"1"}}, 5*time.Millisecond, false)
		if got := g.HostLimit("akamai.example"); got != 4 {
			t.Fatalf("akamai challenge: limit = %d, want 4", got)
		}

		// Imperva challenge (header or reese84 cookie on 403) halves.
		g.ObserveResponse("imperva1.example", http.StatusForbidden, http.Header{"X-Imperva-Challenge": {"1"}}, 5*time.Millisecond, false)
		if got := g.HostLimit("imperva1.example"); got != 4 {
			t.Fatalf("imperva header challenge: limit = %d, want 4", got)
		}
		g.ObserveResponse("imperva2.example", http.StatusForbidden, http.Header{"Set-Cookie": {"reese84=tok; Path=/"}}, 5*time.Millisecond, false)
		if got := g.HostLimit("imperva2.example"); got != 4 {
			t.Fatalf("imperva cookie challenge: limit = %d, want 4", got)
		}
	})

	t.Run("disabled_when_ARTEX_EGRESS_ADAPTIVE_is_false", func(t *testing.T) {
		t.Setenv("ARTEX_EGRESS_ADAPTIVE", "0")
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 8, MaxGlobal: 16})
		g.ObserveResponse("static.example", http.StatusTooManyRequests, nil, 5*time.Millisecond, false)
		if got := g.HostLimit("static.example"); got != 8 {
			t.Fatalf("adaptive disabled: limit changed to %d, want 8", got)
		}
	})
}

func TestPreArmThrottlesOnWAFVendor(t *testing.T) {
	t.Run("throttles_waf_and_cdn_but_ignores_origin_servers", func(t *testing.T) {
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 8, MaxGlobal: 16})

		g.PreArm("waf.example", "Cloudflare")
		if got := g.HostLimit("waf.example"); got != 2 {
			t.Fatalf("PreArm(Cloudflare) limit = %d, want 2", got)
		}

		g.PreArm("cdn.example", "CloudFront")
		if got := g.HostLimit("cdn.example"); got > 4 || got < 2 {
			t.Fatalf("PreArm(CloudFront) limit = %d, want in [2,4]", got)
		}

		g.PreArm("origin.example", "nginx")
		if got := g.HostLimit("origin.example"); got != 8 {
			t.Fatalf("PreArm(nginx) limit = %d, want 8 (no throttle)", got)
		}

		// Idempotent after AIMD recovery.
		for range 8 {
			g.ObserveResponse("waf.example", http.StatusOK, nil, 5*time.Millisecond, false)
		}
		if got := g.HostLimit("waf.example"); got != 3 {
			t.Fatalf("after recovery: limit = %d, want 3", got)
		}
		g.PreArm("waf.example", "Cloudflare")
		if got := g.HostLimit("waf.example"); got != 3 {
			t.Fatalf("repeated PreArm clobbered recovered limit: %d, want 3", got)
		}
	})

	t.Run("respects_ARTEX_EGRESS_ADAPTIVE_disabled", func(t *testing.T) {
		t.Setenv("ARTEX_EGRESS_ADAPTIVE", "false")
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 8, MaxGlobal: 16})
		g.PreArm("waf.example", "Imperva")
		if got := g.HostLimit("waf.example"); got != 8 {
			t.Fatalf("adaptive disabled PreArm limit = %d, want 8", got)
		}
	})
}

func TestAuthAttemptBudgetInterlockBlocksLockoutAndResetsOnSuccess(t *testing.T) {
	t.Setenv("ARTEX_AUTH_MAX_ATTEMPTS", "3")
	g := New(Profile{Name: "off"})
	const host = "auth.example"
	const authKey = "login:/api/auth/login"

	// Cancelled context must not debit the attempt budget.
	cancelledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := g.Admit(cancelledCtx, AdmitReq{
		Host: host, TaskID: 42, Lane: LaneSession, AuthKey: authKey, IsAuthAttempt: true,
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Admit err = %v, want context.Canceled", err)
	}

	// First 3 attempts succeed.
	for i := range 3 {
		rel, err := g.Admit(t.Context(), AdmitReq{
			Host: host, TaskID: 42, Lane: LaneSession, AuthKey: authKey, IsAuthAttempt: true,
		})
		if err != nil {
			t.Fatalf("attempt %d unexpected err: %v", i+1, err)
		}
		rel()
	}

	// 4th attempt is blocked by the shared interlock before hitting the target.
	if _, err := g.Admit(t.Context(), AdmitReq{
		Host: host, TaskID: 42, Lane: LaneSession, AuthKey: authKey, IsAuthAttempt: true,
	}); !errors.Is(err, ErrAuthAttemptBudgetExceeded) {
		t.Fatalf("4th attempt err = %v, want ErrAuthAttemptBudgetExceeded", err)
	}

	// Non-auth traffic and distinct AuthKey / TaskID remain unaffected.
	relNonAuth, err := g.Admit(t.Context(), AdmitReq{Host: host, TaskID: 42, Lane: LaneActive})
	if err != nil {
		t.Fatalf("non-auth Admit err = %v", err)
	}
	relNonAuth()

	relOtherKey, err := g.Admit(t.Context(), AdmitReq{
		Host: host, TaskID: 42, Lane: LaneSession, AuthKey: "login:/other", IsAuthAttempt: true,
	})
	if err != nil {
		t.Fatalf("other authKey err = %v", err)
	}
	relOtherKey()

	relOtherTask, err := g.Admit(t.Context(), AdmitReq{
		Host: host, TaskID: 99, Lane: LaneSession, AuthKey: authKey, IsAuthAttempt: true,
	})
	if err != nil {
		t.Fatalf("other task err = %v", err)
	}
	relOtherTask()

	// RecordAuthSuccess resets the budget for (42, host, authKey).
	g.RecordAuthSuccess(42, host, authKey)
	relAfterReset, err := g.Admit(t.Context(), AdmitReq{
		Host: host, TaskID: 42, Lane: LaneSession, AuthKey: authKey, IsAuthAttempt: true,
	})
	if err != nil {
		t.Fatalf("after RecordAuthSuccess err = %v", err)
	}
	relAfterReset()

	// Concurrent burst cannot exceed ARTEX_AUTH_MAX_ATTEMPTS.
	g.RecordAuthSuccess(77, host, authKey)
	var admitted, blocked atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := g.Admit(t.Context(), AdmitReq{
				Host: host, TaskID: 77, Lane: LaneSession, AuthKey: authKey, IsAuthAttempt: true,
			})
			if err == nil {
				admitted.Add(1)
				rel()
				return
			}
			if errors.Is(err, ErrAuthAttemptBudgetExceeded) {
				blocked.Add(1)
				return
			}
			t.Errorf("unexpected concurrent auth Admit err: %v", err)
		}()
	}
	wg.Wait()
	if admitted.Load() != 3 || blocked.Load() != 9 {
		t.Fatalf("concurrent auth budget: admitted=%d blocked=%d, want 3 admitted and 9 blocked", admitted.Load(), blocked.Load())
	}
}

func TestOffProfilePreservesStaticPassthrough(t *testing.T) {
	t.Run("static_passthrough_and_adaptive_aimd_under_off", func(t *testing.T) {
		g := New(Profile{Name: "off"})

		base := &recordRT{}
		if got := g.Transport("ns", base); got == http.RoundTripper(base) {
			t.Fatalf("off Transport with adaptive enabled should wrap base so adaptive controls apply, got %T", got)
		}
		if err := g.Wait(t.Context(), "off.example"); err != nil {
			t.Fatalf("off Wait: %v", err)
		}
		u, _ := url.Parse("https://off.example/test")
		if v, err := Do(g, t.Context(), u, func() (int, error) { return 7, nil }); err != nil || v != 7 {
			t.Fatalf("off Do = (%d, %v), want (7, nil)", v, err)
		}

		// Admit under off imposes zero static RPS delay.
		start := time.Now()
		var wg sync.WaitGroup
		for range 12 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rel, err := g.Admit(t.Context(), AdmitReq{Host: "fast-off.example", Lane: LaneActive})
				if err != nil {
					t.Errorf("off Admit: %v", err)
					return
				}
				rel()
			}()
		}
		wg.Wait()
		if d := time.Since(start); d > 200*time.Millisecond {
			t.Fatalf("off Admit took %v, expected immediate passthrough with no static RPS wait", d)
		}

		// Adaptive AIMD still activates under off when distress is observed.
		before := g.HostLimit("aimd-off.example")
		g.ObserveResponse("aimd-off.example", http.StatusTooManyRequests, nil, 10*time.Millisecond, false)
		after := g.HostLimit("aimd-off.example")
		if after >= before || after < 1 {
			t.Fatalf("off AIMD did not halve on 429: before=%d after=%d", before, after)
		}
	})

	t.Run("off_with_adaptive_disabled_is_fully_unlimited", func(t *testing.T) {
		t.Setenv("ARTEX_EGRESS_ADAPTIVE", "0")
		g := New(Profile{Name: "off"})
		base := &recordRT{}
		if got := g.Transport("ns", base); got != http.RoundTripper(base) {
			t.Fatalf("off+adaptive=0 Transport = %T, want base unchanged", got)
		}
		if got := g.HostLimit("unbounded.example"); got != 0 {
			t.Fatalf("off+adaptive=0 HostLimit = %d, want 0 (unlimited)", got)
		}
		rels := make([]func(), 0, 25)
		for range 25 {
			rel, err := g.Admit(t.Context(), AdmitReq{Host: "unbounded.example", Lane: LaneFuzz})
			if err != nil {
				t.Fatalf("unbounded Admit: %v", err)
			}
			rels = append(rels, rel)
		}
		for _, rel := range rels {
			rel()
		}
	})
}

func TestAutoQuarantineOnWAFAndTimeoutBursts(t *testing.T) {
	t.Run("waf_challenge_burst_triggers_quarantine_and_surfaces_in_snapshot", func(t *testing.T) {
		t.Setenv("ARTEX_EGRESS_QUARANTINE_SEC", "2")
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 8, MaxGlobal: 16})
		const host = "waf-burst.example"
		wafHdr := http.Header{"cf-mitigated": {"challenge"}}

		for range autoQuarantineWAFThreshold - 1 {
			g.ObserveResponse(host, http.StatusForbidden, wafHdr, 10*time.Millisecond, false)
		}
		if rel, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneActive}); err != nil {
			t.Fatalf("admit before threshold should succeed, got %v", err)
		} else {
			rel()
		}

		// Threshold hit -> host automatically quarantined.
		g.ObserveResponse(host, http.StatusForbidden, wafHdr, 10*time.Millisecond, false)
		if _, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneActive}); !errors.Is(err, ErrHostQuarantined) {
			t.Fatalf("after WAF burst: err = %v, want ErrHostQuarantined", err)
		}

		snap := g.Snapshot()
		if len(snap) != 1 || snap[0].Host != host || !snap[0].Quarantined || snap[0].QuarantineReason != "waf_challenge_burst" || snap[0].QuarantineUntil == "" {
			t.Fatalf("unexpected snapshot after WAF quarantine: %+v", snap)
		}
		if snap[0].CurLimit >= snap[0].MaxLimit {
			t.Fatalf("expected reduced cur_limit in snapshot, got %+v", snap[0])
		}

		// Clearing quarantine via QuarantineHost(host, 0) unblocks immediately.
		g.QuarantineHost(host, 0)
		if rel, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneActive}); err != nil {
			t.Fatalf("admit after clearing quarantine: %v", err)
		} else {
			rel()
		}
	})

	t.Run("consecutive_timeouts_or_conn_errors_trigger_quarantine_and_healthy_resets_streak", func(t *testing.T) {
		t.Setenv("ARTEX_EGRESS_QUARANTINE_SEC", "2")
		g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 8, MaxGlobal: 16})
		const host = "dead-host.example"

		// Send threshold-1 failures, then 1 healthy response -> streak must reset.
		for range autoQuarantineTimeoutThreshold - 1 {
			g.ObserveResponse(host, 0, nil, time.Second, true)
		}
		g.ObserveResponse(host, http.StatusOK, nil, 5*time.Millisecond, false)
		g.ObserveResponse(host, 0, nil, time.Second, true)
		if rel, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneActive}); err != nil {
			t.Fatalf("healthy response should have reset failure streak, got %v", err)
		} else {
			rel()
		}

		// Now trigger full consecutive failure burst (mix of timeouts and status=0 conn errors).
		for range autoQuarantineTimeoutThreshold - 1 {
			g.ObserveResponse(host, 0, nil, 10*time.Millisecond, false)
		}
		if _, err := g.Admit(t.Context(), AdmitReq{Host: host, Lane: LaneActive}); !errors.Is(err, ErrHostQuarantined) {
			t.Fatalf("after timeout/conn failure burst: err = %v, want ErrHostQuarantined", err)
		}
		snap := g.Snapshot()
		if len(snap) != 1 || !snap[0].Quarantined || snap[0].QuarantineReason != "timeout_burst" {
			t.Fatalf("unexpected snapshot after timeout quarantine: %+v", snap)
		}
	})
}

func TestClassifyAuthAttemptRoutesAndMethods(t *testing.T) {
	cases := []struct {
		method string
		rawURL string
		want   bool
	}{
		{http.MethodPost, "https://app.example/login", true},
		{http.MethodPost, "https://app.example/admin/login", true},
		{http.MethodPost, "https://app.example/oauth2/token", true},
		{http.MethodPut, "https://app.example/api/auth/session", true},
		{http.MethodGet, "https://app.example/login", false},
		{http.MethodPost, "https://app.example/api/items", false},
	}
	for _, tc := range cases {
		u, _ := url.Parse(tc.rawURL)
		got, key := ClassifyAuthAttempt(tc.method, u)
		if got != tc.want {
			t.Errorf("ClassifyAuthAttempt(%s %s) = (%v, %q), want %v", tc.method, tc.rawURL, got, key, tc.want)
		}
		if got && key == "" {
			t.Errorf("ClassifyAuthAttempt(%s %s) returned empty authKey", tc.method, tc.rawURL)
		}
	}
}

func TestTaskAuthMaxAttemptsOverrideAndStepDownQuarantineCallback(t *testing.T) {
	g := New(Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 8, MaxGlobal: 16})
	g.SetTaskAuthMaxAttempts(77, 2)
	for i := range 2 {
		rel, err := g.Admit(t.Context(), AdmitReq{Host: "auth.example", TaskID: 77, Lane: LaneSession, AuthKey: "post:/login", IsAuthAttempt: true})
		if err != nil {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
		rel()
	}
	if _, err := g.Admit(t.Context(), AdmitReq{Host: "auth.example", TaskID: 77, Lane: LaneSession, AuthKey: "post:/login", IsAuthAttempt: true}); !errors.Is(err, ErrAuthAttemptBudgetExceeded) {
		t.Fatalf("3rd attempt err = %v, want ErrAuthAttemptBudgetExceeded", err)
	}

	// Verify quarantine callback runs outside g.mu (no deadlock when calling Snapshot inside callback).
	prev := CurrentProfile()
	t.Cleanup(func() {
		Current().QuarantineHost("waf-cb.example", 0)
		Current().SetTaskAuthMaxAttempts(78, 0)
		SetProfile(prev)
	})
	SetProfile(Profiles["aggressive"])
	gotHost, gotReason := "", ""
	Current().SetOnQuarantine(func(host, reason string) {
		_ = Current().Snapshot()
		gotHost, gotReason = host, reason
	})
	t.Cleanup(func() { Current().SetOnQuarantine(nil) })

	// Debit auth attempts before step-down to verify anti-lockout survives SetProfile.
	Current().SetTaskAuthMaxAttempts(78, 2)
	for i := range 2 {
		rel, err := Current().Admit(t.Context(), AdmitReq{Host: "auth-step.example", TaskID: 78, Lane: LaneSession, AuthKey: "post:/login", IsAuthAttempt: true})
		if err != nil {
			t.Fatalf("pre-stepdown auth attempt %d: %v", i+1, err)
		}
		rel()
	}

	wafHdr := http.Header{"cf-mitigated": {"challenge"}}
	for range autoQuarantineWAFThreshold {
		Current().ObserveResponse("waf-cb.example", http.StatusForbidden, wafHdr, time.Millisecond, false)
	}
	if gotHost != "waf-cb.example" || gotReason != "waf_challenge_burst" {
		t.Fatalf("onQuarantine = (%q, %q), want (waf-cb.example, waf_challenge_burst)", gotHost, gotReason)
	}

	if old, next, changed := StepDownProfile(); !changed || old != "aggressive" || next != "balanced" {
		t.Fatalf("StepDownProfile #1 = (%q, %q, %v), want (aggressive, balanced, true)", old, next, changed)
	}
	// Quarantine and auth-attempt budget must survive StepDownProfile / SetProfile.
	if _, err := Current().Admit(t.Context(), AdmitReq{Host: "waf-cb.example", Lane: LaneActive}); !errors.Is(err, ErrHostQuarantined) {
		t.Fatalf("after StepDownProfile, quarantined host admit err = %v, want ErrHostQuarantined", err)
	}
	if _, err := Current().Admit(t.Context(), AdmitReq{Host: "auth-step.example", TaskID: 78, Lane: LaneSession, AuthKey: "post:/login", IsAuthAttempt: true}); !errors.Is(err, ErrAuthAttemptBudgetExceeded) {
		t.Fatalf("after StepDownProfile, 3rd auth attempt err = %v, want ErrAuthAttemptBudgetExceeded", err)
	}
	if old, next, changed := StepDownProfile(); !changed || old != "balanced" || next != "quiet" {
		t.Fatalf("StepDownProfile #2 = (%q, %q, %v), want (balanced, quiet, true)", old, next, changed)
	}
	if old, next, changed := StepDownProfile(); changed || old != "quiet" || next != "quiet" {
		t.Fatalf("StepDownProfile #3 = (%q, %q, %v), want (quiet, quiet, false)", old, next, changed)
	}
}

func TestIsAuthSuccessResponseHTML200DoesNotResetBudget(t *testing.T) {
	// Classic web portals return 200 OK text/html on invalid password — must NOT count as auth success.
	if IsAuthSuccessResponse(http.StatusOK, http.Header{"Content-Type": {"text/html; charset=utf-8"}}, "post:/login") {
		t.Fatal("bare HTML 200 OK on /login must not be classified as auth success")
	}
	// 200 OK with real session Set-Cookie (including names containing "lang" substring) IS auth success.
	if !IsAuthSuccessResponse(http.StatusOK, http.Header{"Set-Cookie": {"sid=abc; HttpOnly"}}, "post:/login") {
		t.Fatal("200 OK with Set-Cookie should be classified as auth success")
	}
	if !IsAuthSuccessResponse(http.StatusOK, http.Header{"Set-Cookie": {"golang_session=abc; HttpOnly"}}, "post:/login") {
		t.Fatal("200 OK with golang_session Set-Cookie should be classified as auth success")
	}
	// OAuth /token and REST /api/login, /auth/login 200 OK application/json ARE auth success.
	for _, key := range []string{"post:/oauth/token", "post:/api/login", "post:/auth/login"} {
		if !IsAuthSuccessResponse(http.StatusOK, http.Header{"Content-Type": {"application/json"}}, key) {
			t.Fatalf("200 OK JSON on %s should be classified as auth success", key)
		}
	}
	// Deletion/expired/CSRF/flash cookies must NOT reset the anti-lockout budget.
	for _, cookie := range []string{
		"sid=; Max-Age=0; Path=/",
		"sid=abc; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
		"csrftoken=xyz123; Path=/",
		"flash_error=invalid_password; Path=/",
	} {
		if IsAuthSuccessResponse(http.StatusOK, http.Header{"Set-Cookie": {cookie}}, "post:/login") {
			t.Fatalf("non-session/deleted Set-Cookie %q must not be classified as auth success", cookie)
		}
	}
	// 302 redirect back to login or error page with Set-Cookie must NOT count as auth success.
	if IsAuthSuccessResponse(http.StatusFound, http.Header{
		"Location":   {"/login?error=invalid_credentials"},
		"Set-Cookie": {"sid=anon123; Path=/"},
	}, "post:/login") {
		t.Fatal("302 back to /login?error=... must not be classified as auth success")
	}
	// 302 redirect to dashboard with session Set-Cookie IS auth success.
	if !IsAuthSuccessResponse(http.StatusFound, http.Header{
		"Location":   {"/dashboard"},
		"Set-Cookie": {"sid=real-session; HttpOnly"},
	}, "post:/login") {
		t.Fatal("302 to /dashboard with session Set-Cookie should be classified as auth success")
	}
	// 401/403 is never auth success even with headers.
	if IsAuthSuccessResponse(http.StatusUnauthorized, http.Header{"Set-Cookie": {"sid=reset"}}, "post:/login") {
		t.Fatal("401 must never be classified as auth success")
	}
}

func TestWAFBodyDetectionAndSnapshotRates(t *testing.T) {
	t.Setenv("ARTEX_EGRESS_ADAPTIVE", "1")
	g := New(Profile{Name: "test", RPS: 100, Burst: 100, MaxPerHost: 4, MaxGlobal: 10})
	g.PreArm("waf.example.com", "cloudflare")
	g.ObserveResponseWithBody("waf.example.com", http.StatusOK, nil, []byte("ok"), 10*time.Millisecond, false)
	g.ObserveResponseWithBody("waf.example.com", http.StatusForbidden, nil, []byte("<html><title>Attention Required! | Cloudflare</title></html>"), 10*time.Millisecond, false)
	g.ObserveResponseWithBody("waf.example.com", http.StatusTooManyRequests, nil, []byte("rate limit"), 10*time.Millisecond, false)

	matched, vendor := detectWAFChallenge(http.StatusForbidden, nil, []byte("ModSecurity blocked this request"))
	if !matched || vendor != "modsecurity" {
		t.Fatalf("detectWAFChallenge(modsecurity) = (%v, %q), want (true, modsecurity)", matched, vendor)
	}
	matched, vendor = detectWAFChallenge(http.StatusForbidden, nil, []byte("Incapsula incident ID: 12345"))
	if !matched || vendor != "imperva" {
		t.Fatalf("detectWAFChallenge(imperva) = (%v, %q), want (true, imperva)", matched, vendor)
	}

	snap := g.Snapshot()
	var found *HostNoise
	for i := range snap {
		if snap[i].Host == "waf.example.com" {
			found = &snap[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected waf.example.com in Snapshot(), got %+v", snap)
	}
	if found.WAFVendor != "cloudflare" {
		t.Fatalf("WAFVendor = %q, want cloudflare", found.WAFVendor)
	}
	if found.Rate403 <= 0 || found.Rate429 <= 0 {
		t.Fatalf("expected positive Rate403 and Rate429, got 403=%v 429=%v", found.Rate403, found.Rate429)
	}
}
