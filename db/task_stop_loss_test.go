package db

import (
	"context"
	"testing"
	"time"
)

func TestNormalizeStopLossConfig(t *testing.T) {
	cfg, err := NormalizeStopLossConfig(StopLossConfig{
		Seconds:     -5,
		Tokens:      1200,
		MinFindings: 0,
		MinSeverity: " HIGH ",
		Action:      "",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Seconds != 0 {
		t.Errorf("Seconds = %d, want 0", cfg.Seconds)
	}
	if cfg.Tokens != MinStopLossTokens {
		t.Errorf("Tokens = %d, want %d", cfg.Tokens, MinStopLossTokens)
	}
	if cfg.MinFindings != 1 {
		t.Errorf("MinFindings = %d, want 1", cfg.MinFindings)
	}
	if cfg.MinSeverity != SeverityHigh {
		t.Errorf("MinSeverity = %q, want %q", cfg.MinSeverity, SeverityHigh)
	}
	if cfg.Action != StopLossActionStop {
		t.Errorf("Action = %q, want %q", cfg.Action, StopLossActionStop)
	}

	cfg2, err := NormalizeStopLossConfig(StopLossConfig{
		Seconds: 15,
		Tokens:  -10,
		Action:  "Pause",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg2.Seconds != MinStopLossSeconds {
		t.Errorf("Seconds = %d, want %d", cfg2.Seconds, MinStopLossSeconds)
	}
	if cfg2.Tokens != 0 {
		t.Errorf("Tokens = %d, want 0", cfg2.Tokens)
	}
	if cfg2.Action != StopLossActionPause {
		t.Errorf("Action = %q, want %q", cfg2.Action, StopLossActionPause)
	}

	if _, err := NormalizeStopLossConfig(StopLossConfig{MinSeverity: "bogus"}); err == nil {
		t.Error("expected error for invalid min_severity")
	}
	if _, err := NormalizeStopLossConfig(StopLossConfig{Action: "kill"}); err == nil {
		t.Error("expected error for invalid action")
	}
}

func TestCountQualifyingFindingsForStopLoss(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("stop-loss filter test", "goal", TaskCreateOptions{
		StopLoss: &StopLossConfig{Seconds: 120, MinFindings: 1, Action: StopLossActionStop},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	insertFinding := func(severity, status, reportState, verifStatus string) {
		t.Helper()
		id, err := d.AddFinding(task.ID, 0, "sqli", "name", severity, "sum", "ev", "w1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`
UPDATE findings
   SET status = $2,
       report_state = $3,
       verification_status = $4
 WHERE id = $1`, id, status, reportState, verifStatus); err != nil {
			t.Fatal(err)
		}
	}

	// Excluded findings: false_positive (status or verification_status), duplicate (status or report_state), ignored, info/empty severity.
	insertFinding(SeverityHigh, FindingFalsePositive, "none", "unverified")
	insertFinding(SeverityHigh, FindingPending, "none", "false_positive")
	insertFinding(SeverityCritical, "duplicate", "none", "verified")
	insertFinding(SeverityCritical, FindingConfirmed, "duplicate", "verified")
	insertFinding(SeverityHigh, FindingIgnored, "none", "verified")
	insertFinding("info", FindingConfirmed, "none", "verified")

	// Qualifying candidates at different severities/verifications.
	insertFinding(SeverityLow, FindingPending, "none", "unverified")
	insertFinding(SeverityMedium, FindingConfirmed, "none", "unverified")
	insertFinding(SeverityHigh, FindingPending, "none", "verified")
	insertFinding(SeverityCritical, FindingPending, "none", "unverified")

	ctx := t.Context()
	if got, err := d.CountQualifyingFindingsForStopLoss(ctx, task.ID, "", false); err != nil || got != 4 {
		t.Fatalf("any severity unverified allowed = %d, err=%v; want 4", got, err)
	}
	if got, err := d.CountQualifyingFindingsForStopLoss(ctx, task.ID, SeverityMedium, false); err != nil || got != 3 {
		t.Fatalf("medium+ unverified allowed = %d, err=%v; want 3", got, err)
	}
	if got, err := d.CountQualifyingFindingsForStopLoss(ctx, task.ID, SeverityMedium, true); err != nil || got != 2 {
		t.Fatalf("medium+ verified/confirmed = %d, err=%v; want 2 (medium/confirmed + high/verified)", got, err)
	}
	if got, err := d.CountQualifyingFindingsForStopLoss(ctx, task.ID, SeverityHigh, true); err != nil || got != 1 {
		t.Fatalf("high+ verified/confirmed = %d, err=%v; want 1", got, err)
	}
}

func TestEvaluateAndCommitStopLossTxSerialization(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := t.Context()

	// Case 1: EvaluateTaskStopLossTx passes and permanently stamps stop_loss_checked_at.
	passCfg := StopLossConfig{Seconds: 90, MinFindings: 1, MinSeverity: SeverityLow, Action: StopLossActionStop}
	tPass, err := d.CreateTaskWithOptions("sl-pass", "goal", TaskCreateOptions{StopLoss: &passCfg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, tPass.ID)
		_ = d.DeleteTask(tPass.ID)
	})
	if err := d.SetStatus(tPass.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(tPass.ID, 0, "xss", "xss", SeverityMedium, "s", "e", "w1", nil); err != nil {
		t.Fatal(err)
	}
	res, err := d.EvaluateTaskStopLossTx(ctx, tPass.ID, passCfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed || res.QualifyingCount != 1 || res.CheckedAt == nil {
		t.Fatalf("unexpected pass result: %+v", res)
	}
	resAgain, err := d.EvaluateTaskStopLossTx(ctx, tPass.ID, passCfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if !resAgain.AlreadyChecked {
		t.Fatalf("second evaluate should report AlreadyChecked=true, got %+v", resAgain)
	}

	// Case 2: CommitStopLossTerminal with action="stop" -> status=timeout, end_reason=no_result.
	tStop, err := d.CreateTaskWithOptions("sl-stop", "goal", TaskCreateOptions{StopLoss: &passCfg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tStop.ID) })
	if err := d.SetStatus(tStop.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.StampFirstRun(tStop.ID, 0); err != nil {
		t.Fatal(err)
	}
	won, rescued, count, checkedAt, err := d.CommitStopLossTerminal(ctx, tStop.ID, passCfg, "time")
	if err != nil {
		t.Fatal(err)
	}
	if !won || rescued || count != 0 || checkedAt.IsZero() {
		t.Fatalf("CommitStopLossTerminal stop = won=%v rescued=%v count=%d checkedAt=%v", won, rescued, count, checkedAt)
	}
	gotStop, err := d.GetTask(tStop.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotStop.Status != "timeout" || gotStop.EndReason != EndReasonNoResult || gotStop.StopLossTriggerMetric != "time" || gotStop.RunSegmentStartedAt != nil {
		t.Fatalf("unexpected task after stop-loss stop: status=%q end_reason=%q metric=%q seg=%v", gotStop.Status, gotStop.EndReason, gotStop.StopLossTriggerMetric, gotStop.RunSegmentStartedAt)
	}

	// Case 3: CommitStopLossTerminal with action="pause" -> paused=true, end_reason=no_result_paused.
	pauseCfg := StopLossConfig{Tokens: 60000, MinFindings: 1, Action: StopLossActionPause}
	tPause, err := d.CreateTaskWithOptions("sl-pause", "goal", TaskCreateOptions{StopLoss: &pauseCfg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tPause.ID) })
	if err := d.SetStatus(tPause.ID, "running"); err != nil {
		t.Fatal(err)
	}
	won, rescued, _, _, err = d.CommitStopLossTerminal(ctx, tPause.ID, pauseCfg, "tokens")
	if err != nil {
		t.Fatal(err)
	}
	if !won || rescued {
		t.Fatalf("CommitStopLossTerminal pause = won=%v rescued=%v", won, rescued)
	}
	gotPause, err := d.GetTask(tPause.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !gotPause.Paused || gotPause.EndReason != EndReasonNoResultPaused || gotPause.StopLossTriggerMetric != "tokens" {
		t.Fatalf("unexpected task after stop-loss pause: paused=%v end_reason=%q metric=%q", gotPause.Paused, gotPause.EndReason, gotPause.StopLossTriggerMetric)
	}

	// Case 4: Mid-drain rescue when a qualifying finding lands before CommitStopLossTerminal.
	tRescue, err := d.CreateTaskWithOptions("sl-rescue", "goal", TaskCreateOptions{StopLoss: &passCfg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, tRescue.ID)
		_ = d.DeleteTask(tRescue.ID)
	})
	if err := d.SetStatus(tRescue.ID, "running"); err != nil {
		t.Fatal(err)
	}
	resPre, err := d.EvaluateTaskStopLossTx(ctx, tRescue.ID, passCfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if resPre.Passed {
		t.Fatalf("expected initial evaluate Passed=false before finding arrives")
	}
	if _, err := d.AddFinding(tRescue.ID, 0, "ssrf", "ssrf", SeverityHigh, "s", "e", "w1", nil); err != nil {
		t.Fatal(err)
	}
	won, rescued, count, checkedAt, err = d.CommitStopLossTerminal(ctx, tRescue.ID, passCfg, "time")
	if err != nil {
		t.Fatal(err)
	}
	if won || !rescued || count != 1 || checkedAt.IsZero() {
		t.Fatalf("expected mid-drain rescue: won=%v rescued=%v count=%d checkedAt=%v", won, rescued, count, checkedAt)
	}
	gotRescue, err := d.GetTask(tRescue.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotRescue.Status != "running" || gotRescue.EndReason != "" || gotRescue.StopLossCheckedAt == nil {
		t.Fatalf("rescued task should remain running with checked_at stamped: status=%q end_reason=%q checked=%v", gotRescue.Status, gotRescue.EndReason, gotRescue.StopLossCheckedAt)
	}
}

func TestTimedOutTasksExcludesNoResultStopLoss(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()

	tNorm, err := d.CreateTaskWithOptions("normal timeout", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tBudget, err := d.CreateTaskWithOptions("budget timeout", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tStopLoss, err := d.CreateTaskWithOptions("stoploss timeout", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(tNorm.ID)
		_ = d.DeleteTask(tBudget.ID)
		_ = d.DeleteTask(tStopLoss.ID)
	})

	minID := tNorm.ID - 1
	if _, err := d.SetTerminalStatusGuarded(tNorm.ID, "timeout", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTerminalStatusGuarded(tBudget.ID, "timeout", EndReasonBudget); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTerminalStatusGuarded(tStopLoss.ID, "timeout", EndReasonNoResult); err != nil {
		t.Fatal(err)
	}

	events, err := d.TimedOutTasksSince(minID)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[int64]bool, len(events))
	for _, ev := range events {
		seen[ev.TaskID] = true
	}
	if !seen[tNorm.ID] || !seen[tBudget.ID] {
		t.Fatalf("expected normal and budget timeouts in TimedOutTasksSince(%d), got %+v", minID, events)
	}
	if seen[tStopLoss.ID] {
		t.Fatalf("TimedOutTasksSince must exclude stop-loss end_reason=%q", EndReasonNoResult)
	}

	// Ensure Updated stopped task still carries UpdateTaskStopLoss.
	updated, err := d.UpdateTaskStopLoss(tNorm.ID, StopLossConfig{Seconds: 180, MinFindings: 2, MinSeverity: SeverityHigh, RequireVerified: true, Action: StopLossActionPause}, true, 12, 3400)
	if err != nil {
		t.Fatal(err)
	}
	if updated.StopLoss.Seconds != 180 || updated.StopLoss.MinFindings != 2 || !updated.StopLoss.RequireVerified || updated.StopLossBaseSeconds != 12 || updated.StopLossBaseTokens != 3400 || updated.StopLossCheckedAt != nil {
		t.Fatalf("unexpected UpdateTaskStopLoss result: %+v", updated)
	}
	_ = context.Background()
	_ = time.Second
}
