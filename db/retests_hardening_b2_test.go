package db

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestSymmetricConsensusAndImmediateBootRecovery(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	ctx := context.Background()

	task, err := d.CreateTaskWithOptions("consensus and recovery b2", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	es := d.Exploration(task.ExplorationID)
	fDiv, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "logic", Severity: SeverityCritical,
		Summary: "Critical logic", Evidence: "GET /x", Worker: "w1",
		InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	oracleRaw := json.RawMessage(`{"class":"logic","oracle":"diagnostic_diff","verdict":"inconclusive"}`)

	// Round 1 false_positive triggers consensus; Round 2 reproduced must diverge to needs_review (not jump to verified).
	r1, _, _, err := d.CreateAutoVerificationRun(ctx, fDiv.FindingID, oracleRaw, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.StartFindingRetest(ctx, r1.ID)
	_ = d.RecordFindingRetestResult(ctx, *r1.ConversationID, "false_positive", "r1 fp", "c1")
	out1, err := d.FinishFindingRetestWithOptions(r1.ID, "completed", "", RetestFinishOptions{RequireCriticalReproducedConsensus: true})
	if err != nil || !out1.NeedsConsensus {
		t.Fatalf("expected NeedsConsensus on round 1 FP, got out=%+v err=%v", out1, err)
	}

	r2, _, _, err := d.CreateAutoVerificationRun(ctx, fDiv.FindingID, oracleRaw, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.StartFindingRetest(ctx, r2.ID)
	_ = d.RecordFindingRetestResult(ctx, *r2.ConversationID, "reproduced", "r2 reproduced", "verified")
	out2, err := d.FinishFindingRetestWithOptions(r2.ID, "completed", "", RetestFinishOptions{RequireCriticalReproducedConsensus: true})
	if err != nil {
		t.Fatal(err)
	}
	if out2.PromotedToVerified {
		t.Fatalf("asymmetric promotion: expected PromotedToVerified=false on FP vs reproduced divergence")
	}
	gotDiv, _ := d.GetFinding(fDiv.FindingID)
	if gotDiv.VerificationStatus != VerificationNeedsReview || !strings.Contains(gotDiv.VerificationNote, "diverged") {
		t.Fatalf("expected diverged needs_review, got status=%q note=%q", gotDiv.VerificationStatus, gotDiv.VerificationNote)
	}

	// RecoverFindingRetests must recover orphaned <60s candidate findings immediately.
	fFresh, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "idor", Severity: SeverityHigh,
		Summary: "Fresh candidate", Evidence: "GET /y", Worker: "w1",
		InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverFindingRetests(); err != nil {
		t.Fatal(err)
	}
	gotFresh, _ := d.GetFinding(fFresh.FindingID)
	if gotFresh.VerificationStatus != VerificationNeedsReview {
		t.Fatalf("expected <60s candidate recovered to needs_review, got %q", gotFresh.VerificationStatus)
	}
}
