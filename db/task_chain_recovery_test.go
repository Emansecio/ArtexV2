package db

import (
	"fmt"
	"testing"
	"time"
)

func TestRecoverTransientExhaustedTaskChain(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	first, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("chain-rec-first-%d", suffix), Format: "anthropic", Model: "claude-sonnet", APIKey: "k1",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("chain-rec-second-%d", suffix), Format: "devin", Model: "claude-opus", APIKey: "k2",
	})
	if err != nil {
		cleanupProfile(t, d, first)
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("chain recovery", "test transient chain recovery", TaskCreateOptions{
		LLMProfileIDs: []int64{first, second},
	})
	if err != nil {
		cleanupProfile(t, d, first)
		cleanupProfile(t, d, second)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "task", d.DeleteTask(task.ID))
		cleanupProfile(t, d, first)
		cleanupProfile(t, d, second)
	})

	// Exhaust both profiles with transient rate-limit messages.
	if _, err := d.MarkTaskLLMProfileQuotaExhausted(task.ID, first, "anthropic: status 429: rate_limit_error"); err != nil {
		t.Fatalf("exhaust first: %v", err)
	}
	if _, err := d.MarkTaskLLMProfileQuotaExhausted(task.ID, second, "devin: status 429: Your limit will reset in 5 minutes"); err != nil {
		t.Fatalf("exhaust second: %v", err)
	}
	got, err := d.GetTask(task.ID)
	if err != nil || got.ActiveLLMProfileID != nil || got.LLMFailoverState != "chain_exhausted" {
		t.Fatalf("expected chain_exhausted before recovery, got active=%v state=%q err=%v", got.ActiveLLMProfileID, got.LLMFailoverState, err)
	}

	// minAge=5m must NOT recover a just-exhausted chain.
	if recovered, _, err := d.RecoverTransientExhaustedTaskChain(task.ID, 5*time.Minute); err != nil || recovered {
		t.Fatalf("minAge=5m recovered=%v err=%v, want false/nil", recovered, err)
	}

	// minAge=0 recovers both transient profiles and restores first as active.
	recovered, activeID, err := d.RecoverTransientExhaustedTaskChain(task.ID, 0)
	if err != nil || !recovered || activeID != first {
		t.Fatalf("RecoverTransientExhaustedTaskChain = (%v, %d, %v), want (true, %d, nil)", recovered, activeID, err, first)
	}
	got, err = d.GetTask(task.ID)
	if err != nil || got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != first || got.LLMFailoverState != "ready" {
		t.Fatalf("after recovery: active=%v state=%q err=%v", got.ActiveLLMProfileID, got.LLMFailoverState, err)
	}

	// Permanent errors (billing 402 + auth 401) must NEVER be auto-recovered.
	if _, err := d.MarkTaskLLMProfileQuotaExhausted(task.ID, first, "anthropic: status 402: credit balance is too low"); err != nil {
		t.Fatalf("permanent exhaust first: %v", err)
	}
	if _, err := d.MarkTaskLLMProfileQuotaExhausted(task.ID, second, "openai: status 401: invalid_api_key"); err != nil {
		t.Fatalf("permanent exhaust second: %v", err)
	}
	if recovered, _, err := d.RecoverTransientExhaustedTaskChain(task.ID, 0); err != nil || recovered {
		t.Fatalf("permanent errors must not recover: recovered=%v err=%v", recovered, err)
	}
	got, err = d.GetTask(task.ID)
	if err != nil || got.ActiveLLMProfileID != nil {
		t.Fatalf("permanent chain unexpectedly restored: active=%v err=%v", got.ActiveLLMProfileID, err)
	}
}

// TestRecoverTransientExhaustedTaskChainPreservesMidChainCursor verifies DB2-02:
// when an operator manually starts a task chain at a mid-chain profile (leaving
// an earlier profile in status='ready') and the active suffix fails transiently,
// recovery must restore the first recovered profile rather than reviving the
// bypassed pre-cursor profile.
func TestRecoverTransientExhaustedTaskChainPreservesMidChainCursor(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	p1, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("chain-mid-p1-%d", suffix), Format: "anthropic", Model: "claude-sonnet", APIKey: "k1",
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("chain-mid-p2-%d", suffix), Format: "devin", Model: "claude-opus", APIKey: "k2",
	})
	if err != nil {
		cleanupProfile(t, d, p1)
		t.Fatal(err)
	}
	p3, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("chain-mid-p3-%d", suffix), Format: "openai", Model: "gpt-5", APIKey: "k3",
	})
	if err != nil {
		cleanupProfile(t, d, p1)
		cleanupProfile(t, d, p2)
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("mid-chain cursor recovery", "preserve manual cursor", TaskCreateOptions{
		LLMProfileIDs: []int64{p1, p2, p3},
	})
	if err != nil {
		cleanupProfile(t, d, p1)
		cleanupProfile(t, d, p2)
		cleanupProfile(t, d, p3)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "task", d.DeleteTask(task.ID))
		cleanupProfile(t, d, p1)
		cleanupProfile(t, d, p2)
		cleanupProfile(t, d, p3)
	})

	// Operator manually selects p2 (position 1), leaving p1 (position 0) ready.
	if err := d.ReplaceTaskLLMProfiles(task.ID, []int64{p1, p2, p3}, p2); err != nil {
		t.Fatalf("ReplaceTaskLLMProfiles: %v", err)
	}
	if _, err := d.MarkTaskLLMProfileQuotaExhausted(task.ID, p2, "devin: status 429: rate_limit_error"); err != nil {
		t.Fatalf("exhaust p2: %v", err)
	}
	if _, err := d.MarkTaskLLMProfileQuotaExhausted(task.ID, p3, "openai: status 503: upstream unavailable"); err != nil {
		t.Fatalf("exhaust p3: %v", err)
	}
	got, err := d.GetTask(task.ID)
	if err != nil || got.ActiveLLMProfileID != nil || got.LLMFailoverState != "chain_exhausted" {
		t.Fatalf("expected chain_exhausted before recovery, got active=%v state=%q err=%v", got.ActiveLLMProfileID, got.LLMFailoverState, err)
	}

	recovered, activeID, err := d.RecoverTransientExhaustedTaskChain(task.ID, 0)
	if err != nil || !recovered || activeID != p2 {
		t.Fatalf("RecoverTransientExhaustedTaskChain = (%v, %d, %v), want (true, %d, nil) (must not revive bypassed p1=%d)", recovered, activeID, err, p2, p1)
	}
	got, err = d.GetTask(task.ID)
	if err != nil || got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != p2 || got.LLMFailoverState != "ready" {
		t.Fatalf("after recovery: active=%v state=%q err=%v, want active=%d ready", got.ActiveLLMProfileID, got.LLMFailoverState, err, p2)
	}
}
