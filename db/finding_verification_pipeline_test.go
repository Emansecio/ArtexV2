package db

import (
	"encoding/json"
	"strings"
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
		TaskID: task.ID, VulnClass: "idor", Severity: SeverityMedium, Summary: "fp candidate",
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

func TestFindingAutoVerifyConsensusHighSeverityRequiresTwoFPs(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := t.Context()

	task, err := d.CreateTaskWithOptions("auto-verify consensus", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	fAgree, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "logic", Severity: SeverityHigh, Summary: "high fp agree",
		Evidence: "GET /api/high1", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	fDiverge, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "logic", Severity: SeverityCritical, Summary: "crit diverge",
		Evidence: "GET /api/crit1", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	fRescued, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "sqli", Severity: SeverityHigh, Summary: "high rescued",
		Evidence: "GET /api/high2", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id IN ($1,$2,$3))`, fAgree.FindingID, fDiverge.FindingID, fRescued.FindingID)
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id IN ($1,$2,$3)`, fAgree.FindingID, fDiverge.FindingID, fRescued.FindingID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	oracleRaw := json.RawMessage(`{"class":"logic","oracle":"diagnostic_diff","verdict":"inconclusive"}`)

	// Case 1: High finding gets FP on Round 1 -> stays candidate with NeedsConsensus=true; Round 2 FP -> closes as false_positive.
	r1, _, _, err := d.CreateAutoVerificationRun(ctx, fAgree.FindingID, oracleRaw, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.StartFindingRetest(ctx, r1.ID)
	_ = d.RecordFindingRetestResult(ctx, *r1.ConversationID, "false_positive", "round 1 fp", "control matched")
	out1, err := d.FinishFindingRetestDetailed(r1.ID, "completed", "")
	if err != nil || !out1.NeedsConsensus {
		t.Fatalf("expected NeedsConsensus=true on high FP round 1, got out=%+v err=%v", out1, err)
	}
	got1, _ := d.GetFinding(fAgree.FindingID)
	if got1.VerificationStatus != VerificationCandidate || got1.Status != FindingPending {
		t.Fatalf("finding must stay candidate/pending before consensus round 2, got verif=%q status=%q", got1.VerificationStatus, got1.Status)
	}
	r2, _, _, err := d.CreateAutoVerificationRun(ctx, fAgree.FindingID, oracleRaw, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.StartFindingRetest(ctx, r2.ID)
	_ = d.RecordFindingRetestResult(ctx, *r2.ConversationID, "false_positive", "round 2 fp", "confirmed fp")
	out2, err := d.FinishFindingRetestDetailed(r2.ID, "completed", "")
	if err != nil || out2.NeedsConsensus {
		t.Fatalf("expected consensus closure on round 2, got out=%+v err=%v", out2, err)
	}
	got2, _ := d.GetFinding(fAgree.FindingID)
	if got2.VerificationStatus != VerificationFalsePositive || got2.Status != FindingFalsePositive || !strings.Contains(got2.VerificationNote, "2/2 false_positive") {
		t.Fatalf("expected 2/2 consensus false_positive, got %+v", got2)
	}

	// Case 2: Critical finding gets FP on Round 1, needs_review on Round 2 -> routes to needs_review.
	d1, _, _, _ := d.CreateAutoVerificationRun(ctx, fDiverge.FindingID, oracleRaw, "")
	_, _ = d.StartFindingRetest(ctx, d1.ID)
	_ = d.RecordFindingRetestResult(ctx, *d1.ConversationID, "false_positive", "r1 fp", "c1")
	outD1, _ := d.FinishFindingRetestDetailed(d1.ID, "completed", "")
	if !outD1.NeedsConsensus {
		t.Fatalf("expected NeedsConsensus=true for critical finding, got %+v", outD1)
	}
	d2, _, _, _ := d.CreateAutoVerificationRun(ctx, fDiverge.FindingID, oracleRaw, "")
	_, _ = d.StartFindingRetest(ctx, d2.ID)
	_ = d.RecordFindingRetestResult(ctx, *d2.ConversationID, "needs_review", "ambiguous", "needs manual check")
	_, _ = d.FinishFindingRetestDetailed(d2.ID, "completed", "")
	gotDiv, _ := d.GetFinding(fDiverge.FindingID)
	if gotDiv.VerificationStatus != VerificationNeedsReview || !strings.Contains(gotDiv.VerificationNote, "diverged") {
		t.Fatalf("expected diverged needs_review, got %+v", gotDiv)
	}

	// Case 3: High finding gets FP on Round 1, reproduced on Round 2 -> symmetric consensus divergence routes to needs_review.
	s1, _, _, _ := d.CreateAutoVerificationRun(ctx, fRescued.FindingID, oracleRaw, "")
	_, _ = d.StartFindingRetest(ctx, s1.ID)
	_ = d.RecordFindingRetestResult(ctx, *s1.ConversationID, "false_positive", "r1 fp", "c1")
	_, _ = d.FinishFindingRetestDetailed(s1.ID, "completed", "")
	s2, _, _, _ := d.CreateAutoVerificationRun(ctx, fRescued.FindingID, oracleRaw, "")
	_, _ = d.StartFindingRetest(ctx, s2.ID)
	_ = d.RecordFindingRetestResult(ctx, *s2.ConversationID, "reproduced", "r2 reproduced", "verified")
	outS2, _ := d.FinishFindingRetestDetailed(s2.ID, "completed", "")
	if outS2.PromotedToVerified {
		t.Fatalf("expected PromotedToVerified=false on round 1 FP vs round 2 reproduced divergence, got %+v", outS2)
	}
	gotRes, _ := d.GetFinding(fRescued.FindingID)
	if gotRes.VerificationStatus != VerificationNeedsReview || !strings.Contains(gotRes.VerificationNote, "diverged") {
		t.Fatalf("expected diverged needs_review, got %+v", gotRes)
	}
}

func TestApplyFindingVerificationDecisionFromGuardsTerminalStates(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := t.Context()

	task, err := d.CreateTaskWithOptions("guarded decision test", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	fNR, _ := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Severity: SeverityHigh, Summary: "needs review",
		Evidence: "GET /x", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	fIgnored, _ := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Severity: SeverityMedium, Summary: "ignored",
		Evidence: "GET /y", Worker: "w1", InitialVerificationStatus: VerificationNeedsReview,
	})
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id IN ($1,$2)`, fNR.FindingID, fIgnored.FindingID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	// Move fNR from candidate -> needs_review (0 notifications so far), then promote from needs_review -> verified.
	_, _ = d.ApplyFindingVerificationDecision(ctx, fNR.FindingID, VerificationNeedsReview, 0, "waiting traffic", nil, "")
	allowed := []string{VerificationCandidate, VerificationNeedsReview, VerificationUnverified, VerificationNotAssessed}
	promoted, err := d.ApplyFindingVerificationDecisionFrom(ctx, fNR.FindingID, allowed, VerificationVerified, 3, "verified after bind", nil, "")
	if err != nil || !promoted {
		t.Fatalf("expected needs_review -> verified promotion, got promoted=%v err=%v", promoted, err)
	}
	var notifCount int
	_ = d.QueryRow(`SELECT count(*) FROM notification_events WHERE kind='finding_created' AND finding_id=$1`, fNR.FindingID).Scan(&notifCount)
	if notifCount != 1 {
		t.Fatalf("expected 1 finding_created notification on needs_review promotion, got %d", notifCount)
	}
	// Attempting to overwrite verified with false_positive under allowedFrom must be ignored.
	promoted2, err := d.ApplyFindingVerificationDecisionFrom(ctx, fNR.FindingID, allowed, VerificationFalsePositive, 0, "should not overwrite", nil, FindingFalsePositive)
	if err != nil || promoted2 {
		t.Fatalf("unexpected change on already-verified finding: promoted=%v err=%v", promoted2, err)
	}
	gotNR, _ := d.GetFinding(fNR.FindingID)
	if gotNR.VerificationStatus != VerificationVerified {
		t.Fatalf("verified finding was overwritten: %+v", gotNR)
	}

	// Manually ignored triage status must not be auto-verified.
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fIgnored.FindingID, FindingIgnored); err != nil {
		t.Fatal(err)
	}
	promotedIgn, err := d.ApplyFindingVerificationDecisionFrom(ctx, fIgnored.FindingID, allowed, VerificationVerified, 3, "should not touch ignored", nil, "")
	if err != nil || promotedIgn {
		t.Fatalf("ignored finding should not promote, got promoted=%v err=%v", promotedIgn, err)
	}
	gotIgn, _ := d.GetFinding(fIgnored.FindingID)
	if gotIgn.VerificationStatus != VerificationNeedsReview || gotIgn.Status != FindingIgnored {
		t.Fatalf("ignored finding mutated unexpectedly: %+v", gotIgn)
	}
}

func TestFindingAutoVerifyNeedsReviewPromotionEmitsSingleNotification(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := t.Context()

	task, err := d.CreateTaskWithOptions("auto-verify needs_review notif", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	f, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "sqli", Severity: SeverityHigh, Summary: "needs_review -> verified",
		Evidence: "GET /x", Worker: "w1", InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, f.FindingID)
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, f.FindingID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	_, _ = d.ApplyFindingVerificationDecision(ctx, f.FindingID, VerificationNeedsReview, 0, "waiting", nil, "")
	r, _, _, err := d.CreateAutoVerificationRun(ctx, f.FindingID, json.RawMessage(`{}`), "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.StartFindingRetest(ctx, r.ID)
	_ = d.RecordFindingRetestResult(ctx, *r.ConversationID, "reproduced", "verified after re-run", "evidence")
	out, err := d.FinishFindingRetestDetailed(r.ID, "completed", "")
	if err != nil || !out.PromotedToVerified {
		t.Fatalf("expected promotion from needs_review, got out=%+v err=%v", out, err)
	}
	var notifCount int
	_ = d.QueryRow(`SELECT count(*) FROM notification_events WHERE kind='finding_created' AND finding_id=$1`, f.FindingID).Scan(&notifCount)
	if notifCount != 1 {
		t.Fatalf("expected 1 finding_created notification after needs_review promotion, got %d", notifCount)
	}
}
