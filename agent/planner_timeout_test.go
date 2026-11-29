package agent

import (
	"testing"
	"time"
)

func TestPlannerRunTimeoutAndSafetyMaxTurns(t *testing.T) {
	p := NewPlanner(nil, "test-model", t.TempDir(), nil, 100000, 0)
	if p.runTimeout != 0 {
		t.Fatalf("initial runTimeout = %v, want 0", p.runTimeout)
	}
	p.SetRunTimeout(15 * time.Minute)
	if p.runTimeout != 15*time.Minute {
		t.Fatalf("SetRunTimeout = %v, want 15m", p.runTimeout)
	}

	// Without a task deadline, clampMaxDuration honors p.runTimeout.
	dur, clamped := clampMaxDuration(0, p.runTimeout)
	if clamped || dur != 15*time.Minute {
		t.Fatalf("clampMaxDuration(0, 15m) = (%v, %v), want (15m, false)", dur, clamped)
	}
	// With a tighter task deadline (~5m), clampMaxDuration clamps to the deadline.
	tightDeadline := time.Now().Add(5 * time.Minute).Unix()
	dur, clamped = clampMaxDuration(tightDeadline, p.runTimeout)
	if !clamped || dur <= 0 || dur > 5*time.Minute+time.Second {
		t.Fatalf("clampMaxDuration(5m, 15m) = (%v, %v), want (~5m, true)", dur, clamped)
	}

	// Positive configured maxTurns always wins.
	if got := plannerEffectiveMaxTurns(12); got != 12 {
		t.Fatalf("plannerEffectiveMaxTurns(12) = %d, want 12", got)
	}

	// Unset env + configured=0 uses defaultPlannerSafetyMaxTurns (40).
	t.Setenv("ARTEX_PLANNER_SAFETY_MAX_TURNS", "")
	if got := plannerEffectiveMaxTurns(0); got != 40 || defaultPlannerSafetyMaxTurns != 40 {
		t.Fatalf("plannerEffectiveMaxTurns(0) = %d, want 40", got)
	}

	// Custom positive env overrides safety cap.
	t.Setenv("ARTEX_PLANNER_SAFETY_MAX_TURNS", "25")
	if got := plannerEffectiveMaxTurns(0); got != 25 {
		t.Fatalf("plannerEffectiveMaxTurns(0) with env=25 = %d, want 25", got)
	}

	// Negative env explicitly disables the safety cap (0 = unlimited).
	t.Setenv("ARTEX_PLANNER_SAFETY_MAX_TURNS", "-1")
	if got := plannerEffectiveMaxTurns(0); got != 0 {
		t.Fatalf("plannerEffectiveMaxTurns(0) with env=-1 = %d, want 0", got)
	}
}

func TestMainAgentRunTimeoutAndSafetyMaxTurns(t *testing.T) {
	m := NewMainAgent(nil, "test-model", t.TempDir(), nil, 100000, 0)
	if m.runTimeout != 0 {
		t.Fatalf("initial mainagent runTimeout = %v, want 0", m.runTimeout)
	}
	m.SetRunTimeout(20 * time.Minute)
	if m.runTimeout != 20*time.Minute {
		t.Fatalf("SetRunTimeout = %v, want 20m", m.runTimeout)
	}

	if got := mainAgentEffectiveMaxTurns(15); got != 15 {
		t.Fatalf("mainAgentEffectiveMaxTurns(15) = %d, want 15", got)
	}
	t.Setenv("ARTEX_MAINAGENT_SAFETY_MAX_TURNS", "")
	if got := mainAgentEffectiveMaxTurns(0); got != 40 || defaultMainAgentSafetyMaxTurns != 40 {
		t.Fatalf("mainAgentEffectiveMaxTurns(0) = %d, want 40", got)
	}
	t.Setenv("ARTEX_MAINAGENT_SAFETY_MAX_TURNS", "25")
	if got := mainAgentEffectiveMaxTurns(0); got != 25 {
		t.Fatalf("mainAgentEffectiveMaxTurns(0) with env=25 = %d, want 25", got)
	}
	t.Setenv("ARTEX_MAINAGENT_SAFETY_MAX_TURNS", "-1")
	if got := mainAgentEffectiveMaxTurns(0); got != 0 {
		t.Fatalf("mainAgentEffectiveMaxTurns(0) with env=-1 = %d, want 0", got)
	}
}
