package db

import (
	"database/sql"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

func TestSetFindingStatusTxSuppressesFalsePositiveNotificationOnly(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := t.Context()

	task, err := d.CreateTaskWithOptions("a2 status notif test", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, task.ID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	es := d.Exploration(task.ExplorationID)

	cand, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Name: "Candidate XSS", Severity: SeverityMedium,
		Summary: "cand", Evidence: "ev", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Candidate manual triage status change must still notify.
	var notified bool
	if err := withTxCtx(ctx, d, func(tx *sql.Tx) error {
		_, _, _, n, err := SetFindingStatusTx(ctx, tx, cand.FindingID, FindingInProgress)
		notified = n
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !notified {
		t.Fatal("expected manual status transition on candidate finding to emit notification")
	}

	// False positive status change must suppress notification while still updating status.
	fp, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Name: "FP XSS", Severity: SeverityLow,
		Summary: "fp", Evidence: "ev", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApplyFindingVerificationDecision(ctx, fp.FindingID, VerificationFalsePositive, 0, "disproved", nil, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	var fpStatusEvents int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE kind=$1 AND finding_id=$2`, notify.EventFindingStatusChanged, fp.FindingID).Scan(&fpStatusEvents); err != nil {
		t.Fatal(err)
	}
	if fpStatusEvents != 0 {
		t.Fatalf("false_positive discard emitted %d status_changed events, want 0", fpStatusEvents)
	}
}

func TestNewFindingsSinceEmitsOnlyOnVisibilityAndPromotion(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := t.Context()

	var watermark int64
	if err := d.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM notification_events`).Scan(&watermark); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTaskWithOptions("a3 trigger stream test", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, task.ID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	es := d.Exploration(task.ExplorationID)

	cand, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "sqli", Name: "Candidate SQLi", Severity: SeverityHigh,
		Summary: "candidate sqli", Evidence: "ev", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	evs, err := d.NewFindingsSince(watermark)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.TaskID == task.ID {
			t.Fatalf("quarantined candidate must not appear in NewFindingsSince, got %+v", ev)
		}
	}

	if _, err := d.ApplyFindingVerificationDecision(ctx, cand.FindingID, VerificationVerified, 3, "verified", nil, ""); err != nil {
		t.Fatal(err)
	}
	evs, err = d.NewFindingsSince(watermark)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	var lastID int64
	for _, ev := range evs {
		if ev.TaskID == task.ID {
			found++
			lastID = ev.NodeID
		}
	}
	if found != 1 {
		t.Fatalf("promoted finding should appear once in NewFindingsSince, got %d", found)
	}
	evs2, err := d.NewFindingsSince(lastID)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs2 {
		if ev.TaskID == task.ID {
			t.Fatalf("promoted finding must not re-fire after advancing watermark, got %+v", ev)
		}
	}
}

func TestRecordReportVerificationStateMachine(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := t.Context()

	task, err := d.CreateTaskWithOptions("a5 report verification test", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, task.ID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	es := d.Exploration(task.ExplorationID)

	rec, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "idor", Name: "Candidate IDOR", Severity: SeverityHigh,
		Summary: "cand", Evidence: "ev", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Candidate must not be downgraded to unverified.
	st, err := d.RecordReportVerification(ctx, rec.FindingID, VerificationUnverified, 1, "low poe")
	if err != nil {
		t.Fatal(err)
	}
	if st != VerificationCandidate {
		t.Fatalf("candidate downgraded to %q, want candidate", st)
	}

	// Even if triage status is closed, promotion candidate -> verified must work and emit EventFindingCreated once.
	if err := withTxCtx(ctx, d, func(tx *sql.Tx) error {
		_, _, _, _, err := SetFindingStatusTx(ctx, tx, rec.FindingID, FindingConfirmed)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	st, err = d.RecordReportVerification(ctx, rec.FindingID, VerificationVerified, 3, "receipt proven")
	if err != nil {
		t.Fatal(err)
	}
	if st != VerificationVerified {
		t.Fatalf("expected promotion to verified, got %q", st)
	}
	var createdCount int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE kind=$1 AND finding_id=$2`, notify.EventFindingCreated, rec.FindingID).Scan(&createdCount); err != nil {
		t.Fatal(err)
	}
	if createdCount != 1 {
		t.Fatalf("expected 1 EventFindingCreated after promotion, got %d", createdCount)
	}

	// Verified keeps verified and max PoE.
	st, err = d.RecordReportVerification(ctx, rec.FindingID, VerificationUnverified, 4, "overwrite attempt")
	if err != nil {
		t.Fatal(err)
	}
	if st != VerificationVerified {
		t.Fatalf("verified lost status, got %q", st)
	}
	f, _ := d.GetFinding(rec.FindingID)
	if f.PoELevel != 4 || f.VerificationNote != "receipt proven" {
		t.Fatalf("expected PoE=4 and preserved note, got poe=%d note=%q", f.PoELevel, f.VerificationNote)
	}

	// False positive is terminal.
	fp, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Name: "FP", Severity: SeverityLow,
		Summary: "fp", Evidence: "ev", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApplyFindingVerificationDecision(ctx, fp.FindingID, VerificationFalsePositive, 0, "fp", nil, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	st, err = d.RecordReportVerification(ctx, fp.FindingID, VerificationVerified, 4, "resurrect")
	if err != nil {
		t.Fatal(err)
	}
	if st != VerificationFalsePositive {
		t.Fatalf("false_positive resurrected to %q", st)
	}
}
