package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCompanySurfaceMemoryIsolationAndTTL(t *testing.T) {
	d := openTestPG(t)
	ctx := context.Background()

	coA, _, err := d.Companies().UpsertCompany("SurfaceCoA-"+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Companies().DeleteCompany(coA) })

	coB, _, err := d.Companies().UpsertCompany("SurfaceCoB-"+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Companies().DeleteCompany(coB) })

	// Reject unscoped company_id <= 0.
	if _, err := d.UpsertCompanySurfaceMemory(ctx, SurfaceMemoryEntry{
		CompanyID: 0,
		Host:      "api.example.com",
		Endpoint:  "/v1/users",
		Method:    "get",
	}); !errors.Is(err, ErrSurfaceMemoryCompanyRequired) {
		t.Fatalf("expected ErrSurfaceMemoryCompanyRequired, got %v", err)
	}
	if _, err := d.ListCompanySurfaceMemory(ctx, 0, time.Now(), 10); !errors.Is(err, ErrSurfaceMemoryCompanyRequired) {
		t.Fatalf("expected ErrSurfaceMemoryCompanyRequired on list, got %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	freshAt := now.Add(-2 * 24 * time.Hour)
	expiredAt := now.Add(-8 * 24 * time.Hour)

	taskA, err := d.CreateTaskWithOptions("surface task A", "goal A", TaskCreateOptions{CompanyIDs: []int64{coA}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskA.ID) })

	taskB, err := d.CreateTaskWithOptions("surface task B", "goal B", TaskCreateOptions{CompanyIDs: []int64{coB}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskB.ID) })

	taskUnscoped, err := d.CreateTask("surface task unscoped", "goal none", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskUnscoped.ID) })

	// Seed fresh + expired entries for Company A, and a fresh entry for Company B.
	e1, err := d.UpsertCompanySurfaceMemory(ctx, SurfaceMemoryEntry{
		CompanyID:  coA,
		TaskID:     &taskA.ID,
		Host:       "API.CompanyA.Example",
		Endpoint:   "/v1/orders/{id}",
		Method:     "get",
		AuthRole:   "User",
		Summary:    "Observed JSON order lookup returning owner_id",
		LastSeenAt: freshAt,
	})
	if err != nil {
		t.Fatalf("upsert fresh A: %v", err)
	}
	if e1.Host != "api.companya.example" || e1.Method != "GET" || e1.AuthRole != "user" {
		t.Fatalf("unexpected normalization: %+v", e1)
	}

	if _, err := d.UpsertCompanySurfaceMemory(ctx, SurfaceMemoryEntry{
		CompanyID:  coA,
		TaskID:     &taskA.ID,
		Host:       "api.companya.example",
		Endpoint:   "/v1/legacy",
		Method:     "POST",
		AuthRole:   "admin",
		Summary:    "Stale endpoint beyond 7d TTL",
		LastSeenAt: expiredAt,
	}); err != nil {
		t.Fatalf("upsert expired A: %v", err)
	}

	if _, err := d.UpsertCompanySurfaceMemory(ctx, SurfaceMemoryEntry{
		CompanyID:  coB,
		TaskID:     &taskB.ID,
		Host:       "api.companyb.example",
		Endpoint:   "/v2/invoices",
		Method:     "GET",
		AuthRole:   "member",
		Summary:    "Company B invoice route",
		LastSeenAt: freshAt,
	}); err != nil {
		t.Fatalf("upsert fresh B: %v", err)
	}

	// Single-company retrieval for taskA must see ONLY fresh Company A entry (never expired, never Company B).
	gotCo, entries, err := d.ListTaskCompanySurfaceMemory(ctx, taskA.ID, now, 20)
	if err != nil {
		t.Fatalf("ListTaskCompanySurfaceMemory(taskA): %v", err)
	}
	if gotCo != coA {
		t.Fatalf("resolved company = %d, want %d", gotCo, coA)
	}
	if len(entries) != 1 || entries[0].Endpoint != "/v1/orders/{id}" || entries[0].CompanyID != coA {
		t.Fatalf("unexpected taskA surface memory entries: %+v", entries)
	}

	// Unscoped task must receive empty advisory memory.
	gotCo, entries, err = d.ListTaskCompanySurfaceMemory(ctx, taskUnscoped.ID, now, 20)
	if err != nil || gotCo != 0 || len(entries) != 0 {
		t.Fatalf("unscoped task leaked memory: co=%d entries=%+v err=%v", gotCo, entries, err)
	}

	// Multi-company task (adding a second company to task_scope) must receive NO cross-company memory.
	if _, err := d.ExecContext(ctx, `INSERT INTO task_scope(task_id, kind, value, company_id, source) VALUES ($1, 'company', 'coB', $2, 'manual')`, taskA.ID, coB); err != nil {
		t.Fatalf("seed multi-company task_scope: %v", err)
	}
	gotCo, entries, err = d.ListTaskCompanySurfaceMemory(ctx, taskA.ID, now, 20)
	if err != nil || gotCo != 0 || len(entries) != 0 {
		t.Fatalf("multi-company task leaked memory: co=%d entries=%+v err=%v", gotCo, entries, err)
	}

	// Pruning removes expired (>7d) entries while retaining fresh ones.
	pruned, err := d.PruneExpiredCompanySurfaceMemory(ctx, now)
	if err != nil {
		t.Fatalf("PruneExpiredCompanySurfaceMemory: %v", err)
	}
	if pruned < 1 {
		t.Fatalf("expected at least 1 expired row pruned, got %d", pruned)
	}
	remainingA, err := d.ListCompanySurfaceMemory(ctx, coA, now, 20)
	if err != nil || len(remainingA) != 1 || remainingA[0].Endpoint != "/v1/orders/{id}" {
		t.Fatalf("unexpected remaining A rows after prune: %+v err=%v", remainingA, err)
	}
}

func TestKBOutcomesTelemetryInPostgres(t *testing.T) {
	d := openTestPG(t)
	ctx := context.Background()

	task, err := d.CreateTask("kb outcome task", "verify kb telemetry", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	es := d.Exploration(task.ExplorationID)
	intentID, err := es.AddIntent(map[string]any{"summary": "test sqli from kb"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, intentID, "sqli", "Order SQLi", "high", "summary", "evidence", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := d.RecordKBOutcome(ctx, KBOutcome{KBDocID: "   "}); !errors.Is(err, ErrKBOutcomeDocRequired) {
		t.Fatalf("expected ErrKBOutcomeDocRequired, got %v", err)
	}

	docKey := "kb-doc-sqli-" + t.Name()
	t.Cleanup(func() { _, _ = d.ExecContext(ctx, `DELETE FROM kb_outcomes WHERE kb_doc_id=$1`, docKey) })
	_, _ = d.ExecContext(ctx, `DELETE FROM kb_outcomes WHERE kb_doc_id=$1`, docKey)
	o1, err := d.RecordKBOutcome(ctx, KBOutcome{
		KBDocID:            docKey,
		SectionID:          "sec-union",
		TaskID:             &task.ID,
		IntentID:           &intentID,
		FindingID:          &findingID,
		VerificationStatus: "candidate",
	})
	if err != nil {
		t.Fatalf("RecordKBOutcome 1: %v", err)
	}
	if o1.ID <= 0 || o1.VerificationStatus != "candidate" {
		t.Fatalf("unexpected kb_outcome row: %+v", o1)
	}

	updated, err := d.UpdateKBOutcomeVerificationByFinding(ctx, findingID, "verified")
	if err != nil || updated != 1 {
		t.Fatalf("UpdateKBOutcomeVerificationByFinding: updated=%d err=%v", updated, err)
	}

	if _, err := d.RecordKBOutcome(ctx, KBOutcome{
		KBDocID:            docKey,
		SectionID:          "sec-union",
		TaskID:             &task.ID,
		IntentID:           &intentID,
		VerificationStatus: "false_positive",
	}); err != nil {
		t.Fatalf("RecordKBOutcome 2: %v", err)
	}

	rows, err := d.ListKBOutcomesByTask(ctx, task.ID, 20)
	if err != nil {
		t.Fatalf("ListKBOutcomesByTask: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 kb_outcomes rows, got %d", len(rows))
	}

	stats, err := d.SummarizeKBOutcomes(ctx, 100)
	if err != nil {
		t.Fatalf("SummarizeKBOutcomes: %v", err)
	}
	var found *KBDocOutcomeStats
	for i := range stats {
		if stats[i].KBDocID == docKey && stats[i].SectionID == "sec-union" {
			found = &stats[i]
			break
		}
	}
	if found == nil || found.Total != 2 || found.Verified != 1 || found.FalsePositive != 1 {
		t.Fatalf("unexpected KBDocOutcomeStats for %s: %+v", docKey, found)
	}
}

func TestFindingScreenshotBindingsCascadeAndIdempotency(t *testing.T) {
	d := openTestPG(t)
	ctx := context.Background()

	task, err := d.CreateTask("screenshot db test", "verify screenshot bindings", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	findingID, err := d.AddFinding(task.ID, 0, "xss", "DOM XSS", "high", "summary", "evidence", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	sha := strings.Repeat("a", 64)
	var b1, b2 *FindingScreenshotBinding
	if err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var err error
		b1, err = AddFindingScreenshotTx(tx, findingID, ScreenshotBindingInput{
			BlobSHA256: sha,
			ByteSize:   1234,
			MimeType:   "image/png",
			Caption:    "Initial browser alert",
			Metadata:   map[string]any{"url": "https://app.example/xss", "viewport": "1280x720"},
		})
		if err != nil {
			return err
		}
		// Re-binding the same SHA-256 updates caption idempotently without creating a duplicate row.
		b2, err = AddFindingScreenshotTx(tx, findingID, ScreenshotBindingInput{
			BlobSHA256: sha,
			ByteSize:   1234,
			MimeType:   "image/png",
			Caption:    "Updated caption",
		})
		return err
	}); err != nil {
		t.Fatalf("AddFindingScreenshotTx: %v", err)
	}
	if b1.ID != b2.ID || b2.Caption != "Updated caption" {
		t.Fatalf("expected idempotent upsert, got b1=%+v b2=%+v", b1, b2)
	}

	list, err := d.FindingScreenshots(ctx, findingID)
	if err != nil || len(list) != 1 || list[0].BlobSHA256 != sha {
		t.Fatalf("FindingScreenshots: list=%+v err=%v", list, err)
	}

	// Deleting the finding must cascade-delete finding_screenshot_bindings.
	if _, err := d.ExecContext(ctx, `DELETE FROM findings WHERE id=$1`, findingID); err != nil {
		t.Fatalf("delete finding: %v", err)
	}
	after, err := d.FindingScreenshots(ctx, findingID)
	if err != nil || len(after) != 0 {
		t.Fatalf("expected cascade delete of screenshot bindings, got %+v err=%v", after, err)
	}
}
