package db

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestB3A09CollectAssetTechTagsLinkTable(t *testing.T) {
	d := openTestPG(t)
	ctx := context.Background()

	task, err := d.CreateTask("b3-a09-techtags", "collect asset tech tags", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	if _, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
		URL:          "https://b3a09.example/app",
		Technologies: []string{"nginx/1.24.0", "express@4.19.2"},
		TaskID:       task.ID,
	}); err != nil {
		t.Fatal(err)
	}

	tags, err := d.collectAssetTechTags(ctx, task.ID, nil)
	if err != nil {
		t.Fatalf("collectAssetTechTags: %v", err)
	}
	if len(tags) < 2 {
		t.Fatalf("expected non-empty tech tags from task_asset_links, got %v", tags)
	}
}

func TestB3A38PendingAndInProgressLessons(t *testing.T) {
	d := openTestPG(t)
	ctx := context.Background()

	task, err := d.CreateTask("b3-a38-lessons", "pending and in_progress lessons", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	fPending, err := d.AddFinding(task.ID, 0, "sqli", "Pending Verified SQLi", SeverityHigh, "sum", "ev", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', poe_level=3, status='pending' WHERE id=$1`, fPending); err != nil {
		t.Fatal(err)
	}
	fProgress, err := d.AddFinding(task.ID, 0, "xss", "In-Progress Verified XSS", SeverityMedium, "sum", "ev", "work#2", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', poe_level=3, status='in_progress' WHERE id=$1`, fProgress); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id IN ($1,$2))`, fPending, fProgress)
	})

	n, err := d.ExtractLessonsForTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExtractLessonsForTask: %v", err)
	}
	if n < 2 {
		t.Fatalf("expected lessons extracted for both pending and in_progress verified findings, got %d", n)
	}
}

func TestB3A33ArchiveRoundTripNewTables(t *testing.T) {
	d := openTestPG(t)
	ctx := context.Background()

	task, err := d.CreateTask("b3-a33-archive", "archive roundtrip 0035..0037", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	findingID, err := d.AddFinding(task.ID, 0, "idor", "IDOR archive test", SeverityHigh, "sum", "ev", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.RecordVerificationPipelineEvent(ctx, VerificationPipelineEvent{
		TaskID: task.ID, FindingID: findingID, Stage: "oracle", OracleName: "idor_cross",
		VulnClass: "idor", Verdict: "proven", Reason: "cross-user read", DurationMS: 42,
	}); err != nil {
		t.Fatalf("RecordVerificationPipelineEvent: %v", err)
	}

	sha := strings.Repeat("a", 64)
	if err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		_, err := AddFindingScreenshotTx(tx, findingID, ScreenshotBindingInput{
			BlobSHA256: sha,
			ByteSize:   123,
			MimeType:   "image/png",
			Caption:    "archive screenshot",
			Metadata:   map[string]any{"url": "https://archive.example"},
		})
		return err
	}); err != nil {
		t.Fatalf("AddFindingScreenshotTx: %v", err)
	}

	if _, err := d.RecordKBOutcome(ctx, KBOutcome{
		KBDocID:            "doc-42",
		SectionID:          "sec-1",
		TaskID:             &task.ID,
		FindingID:          &findingID,
		VerificationStatus: VerificationVerified,
	}); err != nil {
		t.Fatalf("RecordKBOutcome: %v", err)
	}

	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("ClaimTaskArchiveJob got=%+v err=%v", claimed, err)
	}
	var llmBuf bytes.Buffer
	snap, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmBuf)
	if err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"verification_pipeline_events", "finding_screenshot_bindings", "kb_outcomes"} {
		if snap.DataCounts[tbl] != 1 {
			t.Fatalf("expected snapshot count 1 for %s, got %d (counts=%+v)", tbl, snap.DataCounts[tbl], snap.DataCounts)
		}
	}
	if err := d.CompleteTaskArchive(archive.ID, snap, "/tmp/b3-a33.tar.zst", "sha", 100, 50); err != nil {
		t.Fatal(err)
	}

	var vpeCnt, kbCnt int
	if err := d.QueryRow(`SELECT count(*) FROM verification_pipeline_events WHERE task_id=$1`, task.ID).Scan(&vpeCnt); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM kb_outcomes WHERE task_id=$1`, task.ID).Scan(&kbCnt); err != nil {
		t.Fatal(err)
	}
	if vpeCnt != 0 || kbCnt != 0 {
		t.Fatalf("expected CompleteTaskArchive to purge hot rows, got vpe=%d kb=%d", vpeCnt, kbCnt)
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimedRestore, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimedRestore == nil {
		t.Fatalf("claim restore err=%v", err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(archive.ID, snap, int64((10 * time.Minute).Seconds()), bytes.NewReader(llmBuf.Bytes())); err != nil {
		t.Fatalf("RestoreTaskArchiveWithLLMRecords: %v", err)
	}

	if err := d.QueryRow(`SELECT count(*) FROM verification_pipeline_events WHERE task_id=$1`, task.ID).Scan(&vpeCnt); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM kb_outcomes WHERE task_id=$1`, task.ID).Scan(&kbCnt); err != nil {
		t.Fatal(err)
	}
	shots, err := d.FindingScreenshots(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if vpeCnt != 1 || kbCnt != 1 || len(shots) != 1 || shots[0].BlobSHA256 != sha {
		t.Fatalf("restore mismatch: vpe=%d kb=%d shots=%+v", vpeCnt, kbCnt, shots)
	}
}

func TestB3A34DedupUnverifiedAndTerminalStatuses(t *testing.T) {
	d := openTestPG(t)
	ctx := context.Background()

	var colExists, idxExists bool
	if err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='findings' AND column_name='dedup_key')`).Scan(&colExists); err != nil || !colExists {
		t.Fatalf("expected findings.dedup_key column (exists=%v err=%v)", colExists, err)
	}
	if err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE tablename='findings' AND indexname='idx_findings_task_dedup_key')`).Scan(&idxExists); err != nil || !idxExists {
		t.Fatalf("expected idx_findings_task_dedup_key index (exists=%v err=%v)", idxExists, err)
	}

	k1 := ComputeFindingDedupKey(
		RecordFindingInput{VulnClass: "xss", Summary: "POST https://a.example/s?b=2&a=1"},
		[]PreparedTrafficEvidence{{Snapshot: TrafficEvidenceSnapshot{Method: "POST", URL: "https://a.example/s?b=2&a=1", ReqHead: "POST /s?b=2&a=1 HTTP/1.1\r\nHost: a.example\r\n"}}},
	)
	k2 := ComputeFindingDedupKey(
		RecordFindingInput{VulnClass: "xss", Summary: "POST https://a.example/s?a=1&b=2"},
		[]PreparedTrafficEvidence{{Snapshot: TrafficEvidenceSnapshot{Method: "POST", URL: "https://a.example/s?a=1&b=2", ReqHead: "POST /s?a=1&b=2 HTTP/1.1\r\nHost: a.example\r\n"}}},
	)
	k3 := ComputeFindingDedupKey(
		RecordFindingInput{VulnClass: "xss", Summary: "POST https://a.example/s?a=1&b=2"},
		[]PreparedTrafficEvidence{{Snapshot: TrafficEvidenceSnapshot{Method: "POST", URL: "https://a.example/s?a=1&b=2", ReqHead: "POST /s?a=1&b=2 HTTP/1.1\r\nHost: a.example\r\nAuthorization: Bearer tok\r\n"}}},
	)
	if k1 == "" || k1 != k2 {
		t.Fatalf("expected parameter-order-invariant key, got k1=%q k2=%q", k1, k2)
	}
	if k1 == k3 {
		t.Fatalf("expected privilege tier difference between anon and auth requests, got same key %q", k1)
	}

	task, err := d.CreateTask("b3-a34-dedup", "dedup unverified and terminal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	var f1ID int64
	if err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		rec, rerr := RecordFindingTx(ctx, tx, RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "sqli", Name: "SQLi",
			Severity: SeverityHigh, Summary: "SQLi on https://app.example/search?id=1",
			Evidence: "GET https://app.example/search?id=1", Worker: "work#1",
			InitialVerificationStatus: VerificationUnverified,
		}, nil)
		if rerr != nil {
			return rerr
		}
		f1ID = rec.FindingID
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var rec2 *RecordedFinding
	if err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var rerr error
		rec2, rerr = RecordFindingTx(ctx, tx, RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "sqli", Name: "SQLi dup",
			Severity: SeverityHigh, Summary: "SQLi on https://app.example/search?id=2",
			Evidence: "GET https://app.example/search?id=2", Worker: "work#2",
		}, nil)
		return rerr
	}); err != nil {
		t.Fatal(err)
	}
	if rec2.MergedIntoFindingID != f1ID || rec2.FindingID != f1ID {
		t.Fatalf("expected deduplication against unverified finding %d, got %+v", f1ID, rec2)
	}

	if _, err := d.Exec(`UPDATE findings SET status='resolved' WHERE id=$1`, f1ID); err != nil {
		t.Fatal(err)
	}
	var rec3 *RecordedFinding
	if err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var rerr error
		rec3, rerr = RecordFindingTx(ctx, tx, RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "sqli", Name: "SQLi regression",
			Severity: SeverityHigh, Summary: "SQLi on https://app.example/search?id=3",
			Evidence: "GET https://app.example/search?id=3", Worker: "work#3",
		}, nil)
		return rerr
	}); err != nil {
		t.Fatal(err)
	}
	if rec3.MergedIntoFindingID != 0 || rec3.FindingID == f1ID {
		t.Fatalf("terminal status finding must NOT deduplicate new regression finding, got %+v", rec3)
	}
}

func TestB3A39FindingStatsMatchesFilters(t *testing.T) {
	d := openTestPG(t)
	task, err := d.CreateTask("b3-a39-stats", "stats parity", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	fUnv, _ := d.AddFinding(task.ID, 0, "xss", "Unv", SeverityLow, "s", "e", "w", nil)
	fNA, _ := d.AddFinding(task.ID, 0, "xss", "NotAssessed", SeverityLow, "s", "e", "w", nil)
	fFPStatus, _ := d.AddFinding(task.ID, 0, "xss", "FP status", SeverityLow, "s", "e", "w", nil)
	_, _ = d.Exec(`UPDATE findings SET verification_status='unverified' WHERE id=$1`, fUnv)
	_, _ = d.Exec(`UPDATE findings SET verification_status='not_assessed' WHERE id=$1`, fNA)
	_, _ = d.Exec(`UPDATE findings SET status='false_positive', verification_status='needs_review' WHERE id=$1`, fFPStatus)

	st, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	_, unvTotal, err := d.ListFindingsPage(FindingFilter{VerificationStatus: "unverified"}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	_, fpTotal, err := d.ListFindingsPage(FindingFilter{VerificationStatus: "false_positive"}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if st.Unverified != unvTotal {
		t.Fatalf("stats.Unverified (%d) != filtered unverified total (%d)", st.Unverified, unvTotal)
	}
	if st.FalsePositive != fpTotal {
		t.Fatalf("stats.FalsePositive (%d) != filtered false_positive total (%d)", st.FalsePositive, fpTotal)
	}
	items, _, err := d.ListFindingsPage(FindingFilter{TaskID: fmt.Sprint(task.ID), ExcludeQuarantined: true}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.ID == fFPStatus {
			t.Fatalf("ExcludeQuarantined returned status='false_positive' finding %d", fFPStatus)
		}
	}
}
