package db

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/notify"
)

// DB5-01: Retrying QueueTaskArchive after archive_failed must refresh all
// live task metadata (name, description, goal, status, category, source_task_ids,
// remaining_timeout_seconds) and reset stale warnings to [].
func TestQueueTaskArchiveRetryRefreshesMetadataAndWarnings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	cat1, err := d.CreateTaskCategory(fmt.Sprintf("db5-01-cat1-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	cat2, err := d.CreateTaskCategory(fmt.Sprintf("db5-01-cat2-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	srcTask, err := d.CreateTask("db5-01 source", "source desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("db5-01 initial", "initial desc", TaskCreateOptions{
		CategoryID:     &cat1.ID,
		TimeoutSeconds: 1800,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id IN ($1,$2)`, task.ID, srcTask.ID)
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(srcTask.ID)
		_, _ = d.Exec(`DELETE FROM task_categories WHERE id IN ($1,$2)`, cat1.ID, cat2.ID)
	})

	now := time.Now().UTC().Truncate(time.Microsecond)
	pausedAt1 := now.Add(-10 * time.Minute)
	deadlineAt1 := pausedAt1.Add(1200 * time.Second)
	if _, err := d.Exec(`UPDATE tasks SET paused=true, paused_at=$2, deadline_at=$3 WHERE id=$1`,
		task.ID, pausedAt1, deadlineAt1); err != nil {
		t.Fatal(err)
	}

	first, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2, error='disk full', warnings='["stale warning"]'::jsonb WHERE id=$1`,
		first.ID, ArchiveFailed); err != nil {
		t.Fatal(err)
	}

	// Mutate live task metadata, category, source relations, status, and remaining timeout.
	pausedAt2 := now.Add(-2 * time.Minute)
	deadlineAt2 := pausedAt2.Add(3600 * time.Second)
	if _, err := d.Exec(`UPDATE tasks SET name=$2, description=$3, goal=$4, status='done', category_id=$5, paused_at=$6, deadline_at=$7 WHERE id=$1`,
		task.ID, "db5-01 updated", "updated desc", "updated goal", cat2.ID, pausedAt2, deadlineAt2); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_relations(task_id, source_task_id) VALUES ($1,$2)`, task.ID, srcTask.ID); err != nil {
		t.Fatal(err)
	}

	retried, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if retried.State != ArchiveQueued {
		t.Fatalf("state = %q, want %q", retried.State, ArchiveQueued)
	}
	if retried.Error != "" {
		t.Fatalf("error = %q, want empty", retried.Error)
	}
	if strings.TrimSpace(string(retried.Warnings)) != "[]" {
		t.Fatalf("warnings = %s, want []", string(retried.Warnings))
	}
	if retried.TaskName != "db5-01 updated" || retried.TaskDescription != "updated desc" || retried.TaskGoal != "updated goal" {
		t.Fatalf("metadata not refreshed: name=%q desc=%q goal=%q", retried.TaskName, retried.TaskDescription, retried.TaskGoal)
	}
	if retried.OriginalStatus != "done" {
		t.Fatalf("original_status = %q, want done", retried.OriginalStatus)
	}
	if retried.CategoryIDSnapshot == nil || *retried.CategoryIDSnapshot != cat2.ID || retried.CategoryNameSnapshot != cat2.Name {
		t.Fatalf("category snapshot not refreshed: id=%v name=%q want %d/%q", retried.CategoryIDSnapshot, retried.CategoryNameSnapshot, cat2.ID, cat2.Name)
	}
	if len(retried.SourceTaskIDs) != 1 || retried.SourceTaskIDs[0] != srcTask.ID {
		t.Fatalf("source_task_ids = %v, want [%d]", retried.SourceTaskIDs, srcTask.ID)
	}
	if retried.RemainingTimeoutSeconds < 3595 || retried.RemainingTimeoutSeconds > 3605 {
		t.Fatalf("remaining_timeout_seconds = %d, want ~3600", retried.RemainingTimeoutSeconds)
	}
}

// DB5-02: restoreTaskArchive must acquire lockCompanyScopeRead before locking
// assets/exploration_anchors so concurrent DeleteCompanyWithAssets does not
// AB-BA deadlock (SQLSTATE 40P01).
func TestRestoreTaskArchiveAndDeleteCompanyNoDeadlock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	stamp := time.Now().UnixNano()
	cs := d.Companies()
	as := d.Assets()

	domain := fmt.Sprintf("db5-02-%d.invalid", stamp)
	compID, _, _, _, _, err := cs.CreateCompanyWithScope(
		fmt.Sprintf("db5-02-comp-%d", stamp),
		"",
		[]ScopeInput{{Kind: "root_domain", Value: domain}},
		"db5-02",
	)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("db5-02 restore", "test "+domain, TaskCreateOptions{
		CompanyIDs: []int64{compID},
	})
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := as.UpsertRootDomain(UpsertRootDomainReq{Domain: domain})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AttachAssetsToTask(task.ID, []int64{assetID}, "db5-02"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1`, domain)
		_, _ = cs.DeleteCompanyWithAssets(compID, false)
	})

	if _, err := d.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/db5-02.tar.zst", "sha", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var restoreErr, deleteErr error
	start := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, restoreErr = d.RestoreTaskArchive(archive.ID, snapshot, archive.RemainingTimeoutSeconds)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, deleteErr = cs.DeleteCompanyWithAssets(compID, false)
	}()
	close(start)
	wg.Wait()

	if restoreErr != nil {
		t.Fatalf("RestoreTaskArchive failed under concurrent DeleteCompanyWithAssets: %v", restoreErr)
	}
	if deleteErr != nil {
		t.Fatalf("DeleteCompanyWithAssets failed under concurrent RestoreTaskArchive: %v", deleteErr)
	}
}

// DB5-03: truncateNotifyError must strip NUL bytes and replace invalid UTF-8
// so PostgreSQL never rejects FailDeliveries/RescheduleDeliveries/DeferDeliveries
// with SQLSTATE 22021.
func TestTruncateNotifyErrorSanitizesNulAndInvalidUTF8(t *testing.T) {
	dirty := "HTTP 502: bad\x00gateway \xff\xfe" + strings.Repeat("a", 600)
	got := truncateNotifyError(dirty)
	if strings.ContainsRune(got, 0) {
		t.Fatalf("truncateNotifyError left NUL byte in %q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncateNotifyError produced invalid UTF-8: %q", got)
	}

	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	evID := addTestEvent(t, d, notify.EventFindingCreated, 9503, notify.Snapshot{Severity: "high", VulnClass: "XSS"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimRealtimeDeliveries(ctx, ch.ID, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var targetID int64
	for _, row := range claimed {
		if row.EventID == evID && row.ChannelID == ch.ID {
			targetID = row.ID
			break
		}
	}
	if targetID == 0 {
		t.Fatal("failed to claim test delivery")
	}

	badErr := "webhook HTTP 400: \x00invalid\xffbody"
	if err := d.RescheduleDeliveries(ctx, []int64{targetID}, time.Second, badErr); err != nil {
		t.Fatalf("RescheduleDeliveries rejected NUL/invalid UTF-8: %v", err)
	}
	if err := d.DeferDeliveries(ctx, []int64{targetID}, badErr); err != nil {
		t.Fatalf("DeferDeliveries rejected NUL/invalid UTF-8: %v", err)
	}
	if err := d.FailDeliveries(ctx, []int64{targetID}, badErr); err != nil {
		t.Fatalf("FailDeliveries rejected NUL/invalid UTF-8: %v", err)
	}

	var storedState, storedErr string
	if err := d.QueryRow(`SELECT state, last_error FROM notification_deliveries WHERE id=$1`, targetID).
		Scan(&storedState, &storedErr); err != nil {
		t.Fatal(err)
	}
	if storedState != "failed" {
		t.Fatalf("stored state = %q, want failed", storedState)
	}
	if strings.ContainsRune(storedErr, 0) || !utf8.ValidString(storedErr) {
		t.Fatalf("stored last_error not sanitized: %q", storedErr)
	}
}
