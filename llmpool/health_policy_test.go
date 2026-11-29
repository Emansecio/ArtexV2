package llmpool

import (
	"testing"
	"time"
)

// A configured soft-trip threshold replaces the default: two transient failures
// are enough, and the fixed cooldown replaces the 1/5/30min ladder.
func TestSetPolicyOverridesThresholdAndCooldown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(2, 90*time.Second)
	if reg.Trip(1, "429", false) {
		t.Fatal("tripped on the first transient failure, want the second")
	}
	if !reg.Trip(1, "429", false) {
		t.Fatal("should trip on transient failure #2")
	}
	st := reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("cooldown=%v, want ~90s", d)
	}
	// Every later trip keeps the same fixed window instead of climbing the ladder.
	reg.Trip(1, "429", true)
	st = reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("second cooldown=%v, want ~90s (fixed)", d)
	}
}

// A negative threshold turns off soft tripping entirely: transient failures never
// open the breaker, deterministic ones still do immediately.
func TestSetPolicyDisablesSoftTrip(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(-1, 0)
	for i := range 10 {
		if reg.Trip(1, "429", false) {
			t.Fatalf("transient failure #%d tripped the breaker, want never", i+1)
		}
	}
	if reg.IsOpen(1) {
		t.Fatal("breaker should stay closed for transient failures")
	}
	if !reg.Trip(1, "no credit", true) {
		t.Fatal("a hard failure must still trip immediately")
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown=%v, want the default first rung (~1min)", d)
	}
}

// The zero policy is the historical behaviour: 3 transient failures, ladder cooldown.
func TestZeroPolicyKeepsDefaults(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(0, 0)
	for i := 1; i < softTripAfter; i++ {
		if reg.Trip(1, "429", false) {
			t.Fatalf("tripped after %d transient failures, want %d", i, softTripAfter)
		}
	}
	if !reg.Trip(1, "429", false) {
		t.Fatalf("should trip on failure #%d", softTripAfter)
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown=%v, want the first ladder rung (~1min)", d)
	}
}

// LLM-R2-07: A failed transient half-open probe must immediately re-open the
// circuit breaker instead of requiring softTripAfter (3) fresh failures, while
// still respecting negative softTrip overrides.
func TestTripWithCooldownReopensBreakerOnFailedHalfOpenProbe(t *testing.T) {
	t.Run("default_policy_reopens_on_first_half_open_failure", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		for range softTripAfter - 1 {
			if reg.Trip(1, "503", false) {
				t.Fatal("tripped too early")
			}
		}
		if !reg.Trip(1, "503", false) {
			t.Fatal("expected initial trip on failure #3")
		}
		// Expire OpenUntil so the breaker enters half-open state.
		reg.mu.Lock()
		reg.m[1].OpenUntil = time.Now().Add(-time.Second)
		reg.mu.Unlock()

		usable, tok := reg.acquireUsableToken(1)
		if !usable || tok == 0 {
			t.Fatalf("expected single-flight half-open probe token, got usable=%v tok=%d", usable, tok)
		}

		// A single transient failure on the half-open probe must immediately re-open.
		if !reg.Trip(1, "503", false) {
			t.Fatal("expected half-open transient failure to re-open breaker immediately")
		}
		st := reg.Get(1)
		if st.Trips != 2 {
			t.Fatalf("Trips = %d, want 2", st.Trips)
		}
		if !reg.IsOpen(1) {
			t.Fatal("expected breaker to be open after failed half-open probe")
		}
		if d := time.Until(st.OpenUntil); d < 4*time.Minute || d > 5*time.Minute+time.Second {
			t.Fatalf("cooldown = %v, want second ladder rung (~5m)", d)
		}
	})

	t.Run("negative_soft_trip_still_disables_transient_half_open_trip", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		reg.SetPolicy(-1, 0)
		// Open via a hard failure, then let cooldown expire into half-open.
		if !reg.Trip(2, "401", true) {
			t.Fatal("expected hard failure to open breaker")
		}
		reg.mu.Lock()
		reg.m[2].OpenUntil = time.Now().Add(-time.Second)
		reg.mu.Unlock()

		usable, tok := reg.acquireUsableToken(2)
		if !usable || tok == 0 {
			t.Fatalf("expected half-open probe token, got usable=%v tok=%d", usable, tok)
		}
		if reg.Trip(2, "503", false) {
			t.Fatal("negative softTrip policy must still prevent transient half-open tripping")
		}
	})
}
