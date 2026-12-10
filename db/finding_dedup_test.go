package db

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestComputeFindingFingerprintAndRecordFindingDedup(t *testing.T) {
	// 1. Unit checks for fingerprint normalization & conservatism.
	fp1 := ComputeFindingFingerprint("SQL Injection", "SQLi on user", "", "GET https://api.example.com/v1/users/123?sort=asc", nil, nil)
	fp2 := ComputeFindingFingerprint("sqli", "Another title", "", "GET https://api.example.com/v1/users/999?sort=desc", nil, nil)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("expected matching fingerprints for numeric path ID normalization: fp1=%q fp2=%q", fp1, fp2)
	}
	fpDiffClass := ComputeFindingFingerprint("xss", "XSS on user", "", "GET https://api.example.com/v1/users/123?sort=asc", nil, nil)
	if fpDiffClass == fp1 {
		t.Fatal("different vuln_class must produce different fingerprint")
	}
	fpNoAnchor := ComputeFindingFingerprint("sqli", "generic", "summary", "no url or path here", nil, nil)
	if fpNoAnchor != "" {
		t.Fatalf("expected empty fingerprint when no structural anchor exists, got %q", fpNoAnchor)
	}

	// 2. Integration check against PostgreSQL RecordFindingTx.
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("dedup finding test", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	es := d.Exploration(task.ExplorationID)

	rec1, err := es.RecordFinding(context.Background(), RecordFindingInput{
		TaskID:                    task.ID,
		VulnClass:                 "SQL Injection",
		Name:                      "SQLi in /api/orders/101",
		Severity:                  SeverityHigh,
		Summary:                   "worker-1 SQLi",
		Evidence:                  "GET https://shop.example.com/api/orders/101?id=1' -> SQL syntax error",
		Worker:                    "worker-1",
		InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil || rec1.FindingID <= 0 || rec1.MergedIntoFindingID != 0 {
		t.Fatalf("first RecordFinding = %+v err=%v", rec1, err)
	}

	rec2, err := es.RecordFinding(context.Background(), RecordFindingInput{
		TaskID:                    task.ID,
		VulnClass:                 "sqli",
		Name:                      "SQLi in /api/orders/202",
		Severity:                  SeverityHigh,
		Summary:                   "worker-2 duplicate SQLi",
		Evidence:                  "GET https://shop.example.com/api/orders/202?id=2' -> UNION SELECT proof",
		Worker:                    "worker-2",
		InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatalf("second RecordFinding err=%v", err)
	}
	if rec2.FindingID != rec1.FindingID || rec2.MergedIntoFindingID != rec1.FindingID {
		t.Fatalf("expected duplicate merged into finding #%d, got %+v", rec1.FindingID, rec2)
	}
	f, err := d.GetFinding(rec1.FindingID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if !strings.Contains(f.Evidence, "UNION SELECT proof") || f.EvidenceVersion < 1 {
		t.Fatalf("expected merged evidence and incremented evidence_version>=1, got version=%d evidence=%q", f.EvidenceVersion, f.Evidence)
	}
}
