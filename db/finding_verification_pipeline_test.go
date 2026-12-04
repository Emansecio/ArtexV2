package db

import (
	"encoding/json"
	"testing"
)

func TestCandidateQuarantineSuppressesEarlyNotificationAndStopLoss(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := t.Context()

	task, err := d.CreateTaskWithOptions("quarantine test", "goal", TaskCreateOptions{
		StopLoss: &StopLossConfig{Seconds: 120, MinFindings: 1, Action: StopLossActionStop},
	})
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
		TaskID:                    task.ID,
		VulnClass:                 "xss",
		Name:                      "Reflected XSS",
		Severity:                  SeverityHigh,
		Summary:                   "candidate summary",
		Evidence:                  "GET /?q=<script>alert(1)</script>",
		Worker:                    "w1",
		InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}

	var notifCount int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE kind='finding_created' AND finding_id=$1`, rec.FindingID).Scan(&notifCount); err != nil {
		t.Fatal(err)
	}
	if notifCount != 0 {
		t.Fatalf("candidate finding emitted %d notification events, want 0", notifCount)
	}

	qualifying, err := d.CountQualifyingFindingsForStopLoss(ctx, task.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if qualifying != 0 {
		t.Fatalf("stop-loss qualifying count for candidate = %d, want 0", qualifying)
	}

	oracleJSON := json.RawMessage(`{"class":"xss","oracle":"xss_dom","verdict":"proven","poe_level":3,"summary":"DOM alert executed"}`)
	promoted, err := d.ApplyFindingVerificationDecision(ctx, rec.FindingID, VerificationVerified, 3, "DOM alert executed", oracleJSON, "")
	if err != nil {
		t.Fatal(err)
	}
	if !promoted {
		t.Fatal("expected promotion candidate -> verified")
	}

	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE kind='finding_created' AND finding_id=$1`, rec.FindingID).Scan(&notifCount); err != nil {
		t.Fatal(err)
	}
	if notifCount != 1 {
		t.Fatalf("promoted verified finding notification events = %d, want 1", notifCount)
	}

	qualifying, err = d.CountQualifyingFindingsForStopLoss(ctx, task.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if qualifying != 1 {
		t.Fatalf("stop-loss qualifying count after verification = %d, want 1", qualifying)
	}

	got, err := d.GetFinding(rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if got.VerificationStatus != VerificationVerified || got.PoELevel != 3 || string(got.OracleResult) == "{}" {
		t.Fatalf("unexpected finding after decision: %+v", got)
	}
}

func TestFindingRetestAutoVerifyVerdictsAndOraclePersistence(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := t.Context()

	task, err := d.CreateTaskWithOptions("auto-verify verdicts", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	fFP, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "idor", Severity: SeverityHigh, Summary: "fp candidate",
		Evidence: "GET /api/user/2 -> 200", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	fDup, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "idor", Severity: SeverityMedium, Summary: "dup candidate",
		Evidence: "GET /api/user/3 -> 200", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	fNR, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "ssrf", Severity: SeverityHigh, Summary: "nr candidate",
		Evidence: "POST /fetch url=...", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	fRep, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "sqli", Severity: SeverityCritical, Summary: "real candidate",
		Evidence: "GET /item?id=1' AND 1=1--", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id IN ($1,$2,$3,$4))`, fFP.FindingID, fDup.FindingID, fNR.FindingID, fRep.FindingID)
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id IN ($1,$2,$3,$4)`, fFP.FindingID, fDup.FindingID, fNR.FindingID, fRep.FindingID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	oracleRaw := json.RawMessage(`{"class":"sqli","oracle":"sqli_diff","verdict":"inconclusive"}`)

	// 1) false_positive verdict closes candidate automatically without notification.
	rFP, _, created, err := d.CreateAutoVerificationRun(ctx, fFP.FindingID, oracleRaw, "check idor")
	if err != nil || !created || rFP.Mode != "auto_verify" {
		t.Fatalf("CreateAutoVerificationRun fp err=%v created=%v r=%+v", err, created, rFP)
	}
	if ok, err := d.StartFindingRetest(ctx, rFP.ID); err != nil || !ok {
		t.Fatal(err, ok)
	}
	if err := d.RecordFindingRetestResult(ctx, *rFP.ConversationID, "false_positive", "soft 200 error page", "replayed with invalid id -> identical response"); err != nil {
		t.Fatal(err)
	}
	outFP, err := d.FinishFindingRetestDetailed(rFP.ID, "completed", "")
	if err != nil || outFP.PromotedToVerified {
		t.Fatalf("FinishFindingRetest fp err=%v out=%+v", err, outFP)
	}
	gotFP, _ := d.GetFinding(fFP.FindingID)
	if gotFP.VerificationStatus != VerificationFalsePositive || gotFP.Status != FindingFalsePositive {
		t.Fatalf("expected false_positive status/verif, got status=%q verif=%q", gotFP.Status, gotFP.VerificationStatus)
	}

	// 2) duplicate verdict marks duplicate.
	rDup, _, _, err := d.CreateAutoVerificationRun(ctx, fDup.FindingID, oracleRaw, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.StartFindingRetest(ctx, rDup.ID)
	_ = d.RecordFindingRetestResult(ctx, *rDup.ConversationID, "duplicate", "same root cause", "matches existing finding")
	if _, err := d.FinishFindingRetestDetailed(rDup.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	gotDup, _ := d.GetFinding(fDup.FindingID)
	if gotDup.VerificationStatus != VerificationFalsePositive || gotDup.Status != FindingDuplicate || gotDup.ReportState != FindingReportDuplicate {
		t.Fatalf("expected duplicate disposition, got status=%q report_state=%q verif=%q", gotDup.Status, gotDup.ReportState, gotDup.VerificationStatus)
	}

	// 3) needs_review keeps status pending while removing from candidate quarantine.
	rNR, _, _, err := d.CreateAutoVerificationRun(ctx, fNR.FindingID, oracleRaw, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.StartFindingRetest(ctx, rNR.ID)
	_ = d.RecordFindingRetestResult(ctx, *rNR.ConversationID, "needs_review", "requires external callback", "target filtered local OOB")
	if _, err := d.FinishFindingRetestDetailed(rNR.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	gotNR, _ := d.GetFinding(fNR.FindingID)
	if gotNR.VerificationStatus != VerificationNeedsReview || gotNR.Status != FindingPending {
		t.Fatalf("expected needs_review, got status=%q verif=%q", gotNR.Status, gotNR.VerificationStatus)
	}

	// 4) reproduced in auto_verify promotes to verified, sets PoE >= 3, and emits EventFindingCreated.
	rRep, _, _, err := d.CreateAutoVerificationRun(ctx, fRep.FindingID, oracleRaw, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.StartFindingRetest(ctx, rRep.ID)
	_ = d.RecordFindingRetestResult(ctx, *rRep.ConversationID, "reproduced", "boolean diff confirmed", "true/false queries return distinct rows")
	outRep, err := d.FinishFindingRetestDetailed(rRep.ID, "completed", "")
	if err != nil {
		t.Fatal(err)
	}
	if !outRep.PromotedToVerified || outRep.Mode != "auto_verify" {
		t.Fatalf("expected PromotedToVerified=true, got %+v", outRep)
	}
	gotRep, _ := d.GetFinding(fRep.FindingID)
	if gotRep.VerificationStatus != VerificationVerified || gotRep.PoELevel < 3 {
		t.Fatalf("expected verified PoE>=3, got verif=%q poe=%d", gotRep.VerificationStatus, gotRep.PoELevel)
	}
	var notifCount int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE kind='finding_created' AND finding_id=$1`, fRep.FindingID).Scan(&notifCount); err != nil {
		t.Fatal(err)
	}
	if notifCount != 1 {
		t.Fatalf("expected 1 finding_created notification on auto_verify promotion, got %d", notifCount)
	}
}
