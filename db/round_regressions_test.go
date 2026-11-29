package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"
)

// --- merged from round4_regression_test.go ---
// DB4-01: QueueTaskArchive must compute remaining timeout relative to paused_at
// (preserving pre-archive pause time), and restoreTaskStub must rebase paused_at
// to now() when rebasing deadline_at so resuming does not double-credit cold
// archive duration.
func TestTaskArchivePauseTimeoutAccounting(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	t.Run("preserves_pre_archive_pause_and_avoids_double_credit_on_restore", func(t *testing.T) {
		task, err := d.CreateTaskWithOptions("db4-01 pause budget", "preserve exact timeout budget", TaskCreateOptions{
			TimeoutSeconds: 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
		})

		// Task was paused 20 minutes ago with 60 minutes left from paused_at
		// (deadline_at = now + 40m, paused_at = now - 20m → budget = 3600s).
		now := time.Now().UTC().Truncate(time.Microsecond)
		pausedAt := now.Add(-20 * time.Minute)
		deadlineAt := pausedAt.Add(60 * time.Minute)
		if _, err := d.Exec(`UPDATE tasks SET paused=true, paused_at=$2, deadline_at=$3 WHERE id=$1`,
			task.ID, pausedAt, deadlineAt); err != nil {
			t.Fatal(err)
		}

		archive, err := d.QueueTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		// Previously time.Until(deadlineAt) returned ~2400s, losing 20 minutes of pause time.
		if archive.RemainingTimeoutSeconds < 3595 || archive.RemainingTimeoutSeconds > 3605 {
			t.Fatalf("RemainingTimeoutSeconds=%d, want ~3600 (deadline - paused_at)", archive.RemainingTimeoutSeconds)
		}

		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}
		snapshot, err := d.SnapshotTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/db4-01.tar.zst", "sha", 1, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
			t.Fatal(err)
		}

		restoreBefore := time.Now().UTC()
		if _, err := d.RestoreTaskArchive(archive.ID, snapshot, archive.RemainingTimeoutSeconds); err != nil {
			t.Fatal(err)
		}
		restoreAfter := time.Now().UTC()

		var restoredPausedAt, restoredDeadlineAt *time.Time
		if err := d.QueryRow(`SELECT paused_at, deadline_at FROM tasks WHERE id=$1`, task.ID).
			Scan(&restoredPausedAt, &restoredDeadlineAt); err != nil {
			t.Fatal(err)
		}
		if restoredPausedAt == nil || restoredDeadlineAt == nil {
			t.Fatalf("restored timestamps nil: paused_at=%v deadline_at=%v", restoredPausedAt, restoredDeadlineAt)
		}
		// paused_at must be rebased to restore time, not kept at pausedAt (-20m).
		if restoredPausedAt.Before(restoreBefore.Add(-5*time.Second)) || restoredPausedAt.After(restoreAfter.Add(5*time.Second)) {
			t.Fatalf("restored paused_at=%v not rebased to restore window [%v, %v] (old pausedAt=%v)",
				restoredPausedAt, restoreBefore, restoreAfter, pausedAt)
		}
		// Remaining budget on resume = deadline_at - paused_at must still be ~3600s, not ~4800s.
		budget := restoredDeadlineAt.Sub(*restoredPausedAt)
		if budget < 3595*time.Second || budget > 3605*time.Second {
			t.Fatalf("restored deadline_at - paused_at = %v, want ~3600s", budget)
		}
	})

	t.Run("falls_back_to_time_until_deadline_when_paused_at_is_null", func(t *testing.T) {
		task, err := d.CreateTaskWithOptions("db4-01 legacy pause", "fallback when paused_at null", TaskCreateOptions{
			TimeoutSeconds: 1800,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
		})

		deadlineAt := time.Now().UTC().Add(15 * time.Minute)
		if _, err := d.Exec(`UPDATE tasks SET paused=true, paused_at=NULL, deadline_at=$2 WHERE id=$1`,
			task.ID, deadlineAt); err != nil {
			t.Fatal(err)
		}
		archive, err := d.QueueTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if archive.RemainingTimeoutSeconds < 890 || archive.RemainingTimeoutSeconds > 905 {
			t.Fatalf("fallback RemainingTimeoutSeconds=%d, want ~900", archive.RemainingTimeoutSeconds)
		}
	})
}

// DB4-02: All intercept_pending JSONB and text writers must sanitize NUL bytes
// (\u0000 / \x00) and invalid UTF-8 so PostgreSQL does not reject rows with
// SQLSTATE 22P05 or 22021.
func TestInterceptPendingCleansNULAndInvalidUTF8(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("db4-02 intercept nul", "verify jsonb/utf8 cleaning", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	scopeTaskStr := fmt.Sprint(task.ID)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scopeTaskStr)
		_ = d.DeleteTask(task.ID)
	})

	nulInput, _ := json.Marshal(map[string]any{"cmd": "curl\x00http://example.test", "keep": `\\u0000`})
	dirtyAgent := "worker\x00\xff"
	dirtyTool := "Bash\x00\xff"
	dirtyReason := "rule hit\x00\xff"
	makeAudit := func(runID, toolUseID string) *InterceptAudit {
		return &InterceptAudit{
			RunID:           runID,
			ToolUseID:       toolUseID,
			Correlation:     "exact",
			UserMessage:     "msg\x00with nul",
			InitialAction:   "ask",
			InitialReason:   "reason\x00nul",
			ExecutionStatus: "pending",
		}
	}

	// 1. CreateInterceptPending + ResolveInterceptBy + CompleteIntercept
	pendingID, err := d.CreateInterceptPending(0, 0, scopeTaskStr, dirtyAgent, dirtyTool, nulInput, dirtyReason, makeAudit("run-1", "tu-1"))
	if err != nil {
		t.Fatalf("CreateInterceptPending with NUL: %v", err)
	}
	ok, err := d.ResolveInterceptBy(pendingID, "allowed", "allow", "approved\x00reason", "human", "admin\x00user", "127.0.0.1\x00")
	if err != nil || !ok {
		t.Fatalf("ResolveInterceptBy with NUL: ok=%v err=%v", ok, err)
	}
	if err := d.CompleteIntercept(pendingID, "run-1", "tu-1", "succeeded", "binary\x00stdout", false); err != nil {
		t.Fatalf("CompleteIntercept with NUL: %v", err)
	}
	detail, err := d.GetInterceptDetail(pendingID)
	if err != nil || detail == nil || detail.Audit == nil {
		t.Fatalf("GetInterceptDetail: detail=%+v err=%v", detail, err)
	}
	if detail.Audit.Output != "binarystdout" || detail.Audit.DecisionReason != "approvedreason" {
		t.Fatalf("unexpected cleaned audit fields: output=%q reason=%q", detail.Audit.Output, detail.Audit.DecisionReason)
	}
	if strings.Contains(detail.AgentName, "\x00") || strings.Contains(detail.ToolName, "\x00") || strings.Contains(detail.Reason, "\x00") {
		t.Fatalf("text fields still contain NUL: agent=%q tool=%q reason=%q", detail.AgentName, detail.ToolName, detail.Reason)
	}

	// 2. CreateDecidedIntercept
	if _, err := d.CreateDecidedIntercept(0, 0, scopeTaskStr, dirtyAgent, dirtyTool, nulInput, "denied", dirtyReason, makeAudit("run-2", "tu-2")); err != nil {
		t.Fatalf("CreateDecidedIntercept with NUL: %v", err)
	}

	// 3. FindOrCreateTargetRequest + ResolveTargetRequest
	targetAudit := makeAudit("run-3", "tu-3")
	targetAudit.Targets = []InterceptTarget{{
		Host:        "example.test",
		Port:        443,
		ResolvedIPs: []string{"93.184.216.34"},
		ResolvedAt:  time.Now().UTC(),
		Outcome:     "requested",
	}}
	reqID, created, err := d.FindOrCreateTargetRequest(TargetRequest{
		Scope:     TargetScopeRef{TaskID: task.ID},
		Host:      "example.test",
		Port:      443,
		AgentName: dirtyAgent,
		ToolName:  dirtyTool,
		ToolInput: nulInput,
		Reason:    dirtyReason,
		Audit:     targetAudit,
	})
	if err != nil || !created || reqID <= 0 {
		t.Fatalf("FindOrCreateTargetRequest with NUL: id=%d created=%v err=%v", reqID, created, err)
	}
	if _, resolved, err := d.ResolveTargetRequest(reqID, false, "admin\x00", "127.0.0.1\x00"); err != nil || !resolved {
		t.Fatalf("ResolveTargetRequest with NUL: resolved=%v err=%v", resolved, err)
	}

	// 4. LogTargetDecision
	if _, err := d.LogTargetDecision(TargetDecision{
		Scope:     TargetScopeRef{TaskID: task.ID},
		AgentName: dirtyAgent,
		ToolName:  dirtyTool,
		ToolInput: nulInput,
		Status:    "denied",
		Reason:    dirtyReason,
		Audit:     makeAudit("run-4", "tu-4"),
	}); err != nil {
		t.Fatalf("LogTargetDecision with NUL: %v", err)
	}
}

// DB4-03: ipToHostCIDR must return canonical p.String() forms (handling
// IPv4-mapped IPv6 like ::ffff:192.0.2.1 -> 192.0.2.1/32), and AddAgentScope
// must store the masked network ipnet.String() (e.g. 10.0.0.5/24 -> 10.0.0.0/24)
// so PostgreSQL ::cidr casts succeed.
func TestTaskScopeCIDRNormalization(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"::ffff:192.0.2.1", "192.0.2.1/32"},
		{"192.0.2.1", "192.0.2.1/32"},
		{"2001:0db8::0001", "2001:db8::1/128"},
		{" 10.1.2.3 ", "10.1.2.3/32"},
		{"not-an-ip", ""},
	}
	for _, tc := range cases {
		if got := ipToHostCIDR(tc.in); got != tc.want {
			t.Errorf("ipToHostCIDR(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("db4-03 cidr scope", "verify canonical cidr inserts", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	as := d.Assets()

	ts1, err := as.AddAgentScope(task.ID, "ip", "::ffff:192.0.2.1", "ipv4-mapped", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope ipv4-mapped IP failed: %v", err)
	}
	if ts1.Net != "192.0.2.1/32" {
		t.Fatalf("ipv4-mapped Net = %q, want 192.0.2.1/32", ts1.Net)
	}

	ts2, err := as.AddAgentScope(task.ID, "cidr", "10.0.0.5/24", "unmasked v4 cidr", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope unmasked IPv4 CIDR failed: %v", err)
	}
	if ts2.Net != "10.0.0.0/24" {
		t.Fatalf("unmasked v4 CIDR Net = %q, want 10.0.0.0/24", ts2.Net)
	}

	ts3, err := as.AddAgentScope(task.ID, "cidr", "2001:db8::5/64", "unmasked v6 cidr", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope unmasked IPv6 CIDR failed: %v", err)
	}
	if ts3.Net != "2001:db8::/64" {
		t.Fatalf("unmasked v6 CIDR Net = %q, want 2001:db8::/64", ts3.Net)
	}

	if err := as.AddAutoScope(task.ID, "ip", "", "", "::ffff:198.51.100.7"); err != nil {
		t.Fatalf("AddAutoScope ipv4-mapped IP failed: %v", err)
	}
}

// --- merged from round5_regression_test.go ---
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

// --- merged from round6_regression_test.go ---
// DB6-01: DeleteTaskCascadePrepared (including the default deleteAssets=false,
// prepare=nil UI path) must acquire lockCompanyScopeRead before locking
// assets/exploration_anchors and tasks so concurrent DeleteCompanyWithAssets
// does not AB-BA deadlock (SQLSTATE 40P01).
func TestDeleteTaskCascadePreparedAndDeleteCompanyNoDeadlock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	cs := d.Companies()
	as := d.Assets()

	setupFixture := func(tag string) (compID, assetID int64, task *Task) {
		t.Helper()
		stamp := time.Now().UnixNano()
		domain := fmt.Sprintf("db6-01-%s-%d.invalid", tag, stamp)
		var err error
		compID, _, _, _, _, err = cs.CreateCompanyWithScope(
			fmt.Sprintf("db6-01-comp-%s-%d", tag, stamp),
			"",
			[]ScopeInput{{Kind: "root_domain", Value: domain}},
			"db6-01",
		)
		if err != nil {
			t.Fatal(err)
		}
		task, err = d.CreateTaskWithOptions("db6-01 task "+tag, "test "+domain, TaskCreateOptions{
			CompanyIDs: []int64{compID},
		})
		if err != nil {
			t.Fatal(err)
		}
		assetID, err = as.UpsertRootDomain(UpsertRootDomainReq{Domain: domain})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := as.AttachAssetsToTask(task.ID, []int64{assetID}, "db6-01"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exploration(task.ExplorationID).AddNode(
			KindFact, map[string]any{"text": "anchored fact"}, 0, "confirmed", "worker", []int64{assetID},
		); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = d.DeleteTask(task.ID)
			_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1`, domain)
			_, _ = cs.DeleteCompanyWithAssets(compID, true)
		})
		return compID, assetID, task
	}

	// Part 1: Deterministic serialization check reproducing the exact AB-BA cycle
	// between DeleteCompanyWithAssets(compID, true) and DeleteTaskCascadePrepared(taskID, false, false, false, nil).
	// Without lockCompanyScopeRead, the task deleter takes ROW EXCLUSIVE on
	// exploration_anchors + FOR UPDATE on tasks (cascading onto task_scope) while
	// txA holds lockCompanyScopeMutation + deleted assets (cascading onto
	// exploration_anchors and task_asset_links) and then runs DELETE FROM companies
	// (cascading onto task_scope) -> SQLSTATE 40P01 deadlock.
	{
		compID, _, task := setupFixture("det")
		txA, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txA.Rollback()
		if err := lockCompanyScopeMutation(txA); err != nil {
			t.Fatal(err)
		}
		if _, err := txA.Exec(`DELETE FROM assets WHERE company_id = $1`, compID); err != nil {
			t.Fatal(err)
		}

		delDone := make(chan error, 1)
		go func() {
			_, err := d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil)
			delDone <- err
		}()

		// Give DeleteTaskCascadePrepared time to reach lockCompanyScopeRead.
		// Because it blocks there BEFORE locking tasks/task_scope, txA's
		// DELETE FROM companies must succeed immediately without deadlocking.
		time.Sleep(60 * time.Millisecond)

		var lockedTaskID int64
		if err := txA.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE NOWAIT`, task.ID).Scan(&lockedTaskID); err != nil {
			t.Fatalf("tasks row was locked before lockCompanyScopeRead: %v", err)
		}
		if _, err := txA.Exec(`DELETE FROM companies WHERE id = $1`, compID); err != nil {
			t.Fatalf("DELETE FROM companies failed while DeleteTaskCascadePrepared waited: %v", err)
		}
		if err := txA.Commit(); err != nil {
			t.Fatal(err)
		}

		select {
		case err := <-delDone:
			if err != nil {
				t.Fatalf("DeleteTaskCascadePrepared failed after company deletion: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("DeleteTaskCascadePrepared timed out")
		}
	}

	// Part 2: Concurrent races covering both deleteAssets=false and deleteAssets=true.
	for i := 0; i < 4; i++ {
		delTaskAssets := i%2 == 1
		delCompAssets := !delTaskAssets
		compID, _, task := setupFixture(fmt.Sprintf("race-%d", i))

		var wg sync.WaitGroup
		var taskErr, compErr error
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, taskErr = d.DeleteTaskCascadePrepared(task.ID, delTaskAssets, false, false, nil)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, compErr = cs.DeleteCompanyWithAssets(compID, delCompAssets)
		}()
		close(start)
		wg.Wait()

		if taskErr != nil {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared failed under concurrent DeleteCompanyWithAssets: %v", i, taskErr)
		}
		if compErr != nil {
			t.Fatalf("iter %d: DeleteCompanyWithAssets failed under concurrent DeleteTaskCascadePrepared: %v", i, compErr)
		}
	}
}

// DB6-02: StartSideRequest, UpdateSideRequest, SaveSideMemory, and
// ExistingSideRequest must sanitize NUL bytes and invalid UTF-8 in TEXT and
// JSONB columns so /btw requests never get stuck permanently in status='running'
// on PostgreSQL SQLSTATE 22021 / 22P05.
func TestSideQuestionWritesSanitizeNulAndInvalidUTF8(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	ctx := t.Context()
	c, err := d.CreateConversation("mainagent", "db6-02 side sanitize", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })

	dirtyModel := sidequestion.Model{
		Name:     "prof\x00name\xff",
		Format:   "anthropic\x00",
		Model:    "claude\x00-test\xfe",
		Identity: "id\x00\xff",
	}
	snap := sidequestion.Snapshot{
		Parent:     sidequestion.Parent{ConversationID: c.ID},
		RunID:      1,
		Version:    1,
		CapturedAt: time.Now().UTC(),
		Model:      dirtyModel,
		Request:    llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello\x00world\xff")}},
	}
	if err := d.SaveSideSnapshot(ctx, snap); err != nil {
		t.Fatalf("SaveSideSnapshot failed on dirty snapshot: %v", err)
	}

	dirtyClientID := "client\x00-\xff-1"
	dirtyQuestion := "why did \x00fail with \xff\xfe bytes?"
	started, created, err := d.StartSideRequest(ctx, snap, dirtyClientID, dirtyQuestion)
	if err != nil {
		t.Fatalf("StartSideRequest rejected NUL/invalid UTF-8: %v", err)
	}
	if !created {
		t.Fatal("StartSideRequest expected created=true")
	}
	if strings.ContainsRune(started.ClientID, 0) || !utf8.ValidString(started.ClientID) {
		t.Fatalf("unsanitized client_id: %q", started.ClientID)
	}
	if strings.ContainsRune(started.Question, 0) || !utf8.ValidString(started.Question) {
		t.Fatalf("unsanitized question: %q", started.Question)
	}
	if strings.ContainsRune(started.Model.Model, 0) || !utf8.ValidString(started.Model.Model) {
		t.Fatalf("unsanitized model: %q", started.Model.Model)
	}

	// Retry idempotency and ExistingSideRequest lookup must work with the same dirty inputs.
	dedup, created, err := d.StartSideRequest(ctx, snap, dirtyClientID, dirtyQuestion)
	if err != nil || created || dedup.ID != started.ID {
		t.Fatalf("idempotent StartSideRequest retry failed: created=%v err=%v", created, err)
	}
	existing, err := d.ExistingSideRequest(ctx, snap.Parent.Key(), dirtyClientID)
	if err != nil || existing == nil || existing.ID != started.ID {
		t.Fatalf("ExistingSideRequest with dirty client_id failed: got=%v err=%v", existing, err)
	}

	// SaveSideMemory with NUL and invalid UTF-8 in JSONB payload.
	dirtyMem := sidequestion.Memory{
		History:         "summary\x00line\xff\xfe",
		Through:         started.Ordinal,
		SnapshotKey:     "key\x001",
		SnapshotSummary: "snap\x00sum\xff",
	}
	if err := d.SaveSideMemory(ctx, *started, dirtyMem); err != nil {
		t.Fatalf("SaveSideMemory rejected NUL/invalid UTF-8: %v", err)
	}
	gotMem, err := d.SideMemory(ctx, *started)
	if err != nil {
		t.Fatalf("SideMemory read failed: %v", err)
	}
	if strings.ContainsRune(gotMem.History, 0) || !utf8.ValidString(gotMem.History) {
		t.Fatalf("unsanitized memory history: %q", gotMem.History)
	}

	// UpdateSideRequest terminal transition with NUL and invalid UTF-8 in Answer, Error, and Context JSONB.
	started.Answer = "answer\x00body\xff\xfe"
	started.Error = "upstream\x00err\xff"
	started.Status = "failed"
	started.Sequence = 1
	started.Context = sidequestion.ContextInfo{Phase: "final\x00phase\xff"}
	ok, err := d.UpdateSideRequest(ctx, *started)
	if err != nil || !ok {
		t.Fatalf("UpdateSideRequest rejected NUL/invalid UTF-8: ok=%v err=%v", ok, err)
	}

	stored, err := d.SideRequest(ctx, started.ID)
	if err != nil || stored == nil {
		t.Fatalf("SideRequest read failed: got=%v err=%v", stored, err)
	}
	if stored.Status != "failed" {
		t.Fatalf("status = %q, want failed (must not remain running)", stored.Status)
	}
	for name, val := range map[string]string{
		"answer":        stored.Answer,
		"error":         stored.Error,
		"context.phase": stored.Context.Phase,
	} {
		if strings.ContainsRune(val, 0) || !utf8.ValidString(val) {
			t.Fatalf("stored %s not sanitized: %q", name, val)
		}
	}
}

// DB6-03: InsertLLMRecord must sanitize NUL bytes and invalid UTF-8 across all
// string columns so truncated HTTP bodies or upstream errors are never silently
// dropped with SQLSTATE 22021.
func TestInsertLLMRecordSanitizesNulAndInvalidUTF8(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	sessionID := fmt.Sprintf("db6-03-sess-%d", time.Now().UnixNano())
	dirtySession := sessionID + "\x00\xff"
	cleanedSession := utf8Clean(dirtySession)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_records WHERE session_id=$1`, cleanedSession) })

	rec := &LLMRecord{
		Model:        "model\x00-\xff",
		ProfileName:  "prof\x00-\xfe",
		SessionID:    dirtySession,
		TaskID:       "task\x00-99\xff",
		Worker:       "worker\x00-1\xfe",
		LatencyMs:    42,
		InputTokens:  10,
		OutputTokens: 20,
		Status:       "error\x00\xff",
		Error:        "upstream 502: \x00truncated\xff\xfe",
		RequestBody:  "{\"prompt\":\"hi\x00\xff\"}",
		ResponseBody: "raw\x00resp\xfe",
		RawRequest:   "POST /v1\x00\xff",
		RawResponse:  "data: \x00broken\xff\xfe",
	}
	if err := d.InsertLLMRecord(rec); err != nil {
		t.Fatalf("InsertLLMRecord rejected NUL/invalid UTF-8: %v", err)
	}

	rows, total, err := d.ListLLMRecords("", sessionID, "", 0, 10)
	if err != nil {
		t.Fatalf("ListLLMRecords failed: %v", err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("expected 1 stored llm_record, got total=%d len=%d", total, len(rows))
	}
	full, err := d.GetLLMRecord(rows[0].ID)
	if err != nil {
		t.Fatalf("GetLLMRecord failed: %v", err)
	}
	for name, val := range map[string]string{
		"model":         full.Model,
		"profile_name":  full.ProfileName,
		"session_id":    full.SessionID,
		"task_id":       full.TaskID,
		"worker":        full.Worker,
		"status":        full.Status,
		"error":         full.Error,
		"request_body":  full.RequestBody,
		"response_body": full.ResponseBody,
		"raw_request":   full.RawRequest,
		"raw_response":  full.RawResponse,
	} {
		if val == "" {
			t.Fatalf("stored %s unexpectedly empty", name)
		}
		if strings.ContainsRune(val, 0) || !utf8.ValidString(val) {
			t.Fatalf("stored %s not sanitized: %q", name, val)
		}
	}
}

// DB6-04: InsertLog and InsertLogsBatch must sanitize NUL bytes and invalid
// UTF-8 so a single dirty log entry never causes PostgreSQL to reject the
// entire multi-row INSERT batch with SQLSTATE 22021.
func TestInsertLogAndBatchSanitizeNulAndInvalidUTF8(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	var createdIDs []int64
	t.Cleanup(func() {
		if len(createdIDs) > 0 {
			_, _ = d.Exec(`DELETE FROM server_logs WHERE id = ANY($1::bigint[])`, createdIDs)
		}
	})

	id, err := d.InsertLog("warn\x00\xff", "tag\x00\xfe", "single\x00dirty\xff\xfelog")
	if err != nil {
		t.Fatalf("InsertLog rejected NUL/invalid UTF-8: %v", err)
	}
	createdIDs = append(createdIDs, id)

	batch := []DBLog{
		{Level: "info", Tag: "db6-04", Text: "clean first line"},
		{Level: "error\x00", Tag: "db6\xff-04", Text: "dirty\x00middle\xff\xfe line"},
		{Level: "info", Tag: "db6-04", Text: "clean third line"},
	}
	ids, err := d.InsertLogsBatch(batch)
	if err != nil {
		t.Fatalf("InsertLogsBatch rejected batch with dirty entry: %v", err)
	}
	if len(ids) != len(batch) {
		t.Fatalf("InsertLogsBatch returned %d ids, want %d", len(ids), len(batch))
	}
	createdIDs = append(createdIDs, ids...)

	for _, logID := range createdIDs {
		var lvl, tag, txt string
		if err := d.QueryRow(`SELECT level, tag, text FROM server_logs WHERE id=$1`, logID).Scan(&lvl, &tag, &txt); err != nil {
			t.Fatalf("read server_logs id=%d: %v", logID, err)
		}
		for name, val := range map[string]string{"level": lvl, "tag": tag, "text": txt} {
			if strings.ContainsRune(val, 0) || !utf8.ValidString(val) {
				t.Fatalf("server_logs id=%d %s not sanitized: %q", logID, name, val)
			}
		}
	}
}

// DB6-05: Bookkeeping-only compaction maintenance (BumpRound and ApplyStampOps)
// must not bump the process-global graphVer counter and thrash overviewCache,
// while real structural digest writes (AddDigest, SupersedeDigests) still must.
func TestBookkeepingDigestOpsDoNotBumpGraphVersion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	expID, err := d.CreateExploration("db6-05", "bookkeeping graphVer hygiene")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	s := d.Exploration(expID)

	nodeID, err := s.AddNode(KindFact, map[string]any{"text": "fact-1"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	v0 := d.GraphVersion()

	round, err := s.BumpRound()
	if err != nil {
		t.Fatalf("BumpRound failed: %v", err)
	}
	if round != 1 {
		t.Fatalf("BumpRound = %d, want 1", round)
	}
	if got := d.GraphVersion(); got != v0 {
		t.Fatalf("BumpRound bumped graphVer: %d -> %d", v0, got)
	}

	if err := s.ApplyStampOps([]StampOp{{ID: nodeID, Set: true, Round: round}}); err != nil {
		t.Fatalf("ApplyStampOps set failed: %v", err)
	}
	if got := d.GraphVersion(); got != v0 {
		t.Fatalf("ApplyStampOps(set) bumped graphVer: %d -> %d", v0, got)
	}

	if err := s.ApplyStampOps([]StampOp{{ID: nodeID, Set: false}}); err != nil {
		t.Fatalf("ApplyStampOps clear failed: %v", err)
	}
	if got := d.GraphVersion(); got != v0 {
		t.Fatalf("ApplyStampOps(clear) bumped graphVer: %d -> %d", v0, got)
	}

	// Real structural digest writes must still bump graphVer.
	digestID, err := s.AddDigest(map[string]any{"summary": "folded"}, []int64{nodeID})
	if err != nil {
		t.Fatalf("AddDigest failed: %v", err)
	}
	vAfterAdd := d.GraphVersion()
	if vAfterAdd <= v0 {
		t.Fatalf("AddDigest did not bump graphVer: %d -> %d", v0, vAfterAdd)
	}
	if err := s.SupersedeDigests([]int64{digestID}); err != nil {
		t.Fatalf("SupersedeDigests failed: %v", err)
	}
	if vAfterSup := d.GraphVersion(); vAfterSup <= vAfterAdd {
		t.Fatalf("SupersedeDigests did not bump graphVer: %d -> %d", vAfterAdd, vAfterSup)
	}
}

// --- merged from round7_regression_test.go ---
func isPGDeadlock(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "40P01" {
		return true
	}
	return strings.Contains(err.Error(), "40P01") || strings.Contains(strings.ToLower(err.Error()), "deadlock detected")
}

// DB7-01: LockTaskEvidenceTx must acquire ROW EXCLUSIVE on exploration_anchors
// BEFORE taking FOR UPDATE on tasks(id) so callers like evidence.Store.Record
// (which call LockTaskEvidenceTx before RecordFindingTx) follow the canonical
// exploration_anchors -> tasks lock order and cannot AB-BA deadlock against
// DeleteTaskCascadePrepared or CompleteTaskArchive.
func TestLockTaskEvidenceTxAcquiresAnchorLockBeforeTaskLock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	as := d.Assets()

	setupFixture := func(tag string) (*Task, int64) {
		t.Helper()
		domain := fmt.Sprintf("db7-01-%s-%d.invalid", tag, time.Now().UnixNano())
		task, err := d.CreateTaskWithOptions("db7-01 "+tag, "test "+domain, TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		assetID, err := as.UpsertRootDomain(UpsertRootDomainReq{Domain: domain})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := as.AttachAssetsToTask(task.ID, []int64{assetID}, "db7-01"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = d.DeleteTask(task.ID)
			_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1`, domain)
		})
		return task, assetID
	}

	// Part 1: Deterministic lock-order verification.
	// txDel holds SHARE ROW EXCLUSIVE on assets, exploration_anchors (like
	// DeleteTaskCascadePrepared / CompleteTaskArchive before locking tasks).
	// txRec calls LockTaskEvidenceTx(txRec, task.ID) in a goroutine; it MUST
	// block on exploration_anchors BEFORE locking tasks, so txDel can acquire
	// FOR UPDATE NOWAIT on tasks without failing or deadlocking.
	{
		task, assetID := setupFixture("det")
		txDel, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txDel.Rollback()
		if _, err := txDel.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}

		recDone := make(chan error, 1)
		go func() {
			recDone <- d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
				if err := LockTaskEvidenceTx(tx, task.ID); err != nil {
					return err
				}
				_, err := RecordFindingTx(context.Background(), tx, RecordFindingInput{
					TaskID:        task.ID,
					ExplorationID: task.ExplorationID,
					VulnClass:     "xss",
					Name:          "db7-01 finding",
					Severity:      "medium",
					Summary:       "lock order test",
					Evidence:      "poc",
					Worker:        "tester",
					AssetIDs:      []int64{assetID},
				}, nil)
				return err
			})
		}()

		time.Sleep(60 * time.Millisecond)

		var lockedTaskID int64
		if err := txDel.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE NOWAIT`, task.ID).Scan(&lockedTaskID); err != nil {
			t.Fatalf("tasks row was locked before exploration_anchors lock: %v", err)
		}
		if err := txDel.Rollback(); err != nil {
			t.Fatal(err)
		}

		select {
		case err := <-recDone:
			if err != nil {
				t.Fatalf("LockTaskEvidenceTx + RecordFindingTx failed after txDel released: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("LockTaskEvidenceTx + RecordFindingTx timed out")
		}
	}

	// Part 2: Concurrent race mirroring evidence.Store.Record vs DeleteTaskCascadePrepared.
	for i := 0; i < 6; i++ {
		task, assetID := setupFixture(fmt.Sprintf("race-%d", i))
		var wg sync.WaitGroup
		var recErr, delErr error
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			recErr = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
				if err := LockTaskEvidenceTx(tx, task.ID); err != nil {
					return err
				}
				// Simulate evidence.Store.prepare work between LockTaskEvidenceTx and RecordFindingTx.
				time.Sleep(2 * time.Millisecond)
				_, err := RecordFindingTx(context.Background(), tx, RecordFindingInput{
					TaskID:        task.ID,
					ExplorationID: task.ExplorationID,
					VulnClass:     "sqli",
					Name:          "race finding",
					Severity:      "high",
					Summary:       "race",
					Evidence:      "poc",
					Worker:        "tester",
					AssetIDs:      []int64{assetID},
				}, nil)
				return err
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, delErr = d.DeleteTaskCascadePrepared(task.ID, true, true, false, nil)
		}()
		close(start)
		wg.Wait()

		if isPGDeadlock(recErr) {
			t.Fatalf("iter %d: recorder hit deadlock: %v", i, recErr)
		}
		if isPGDeadlock(delErr) {
			t.Fatalf("iter %d: deleter hit deadlock: %v", i, delErr)
		}
		if delErr != nil {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared failed: %v", i, delErr)
		}
		if recErr != nil && !errors.Is(recErr, sql.ErrNoRows) && !errors.Is(recErr, ErrTaskArchiveState) {
			t.Fatalf("iter %d: unexpected recorder error: %v", i, recErr)
		}
	}
}

// DB7-02: DeleteTaskCascadePrepared must settle open target requests
// (intercept_pending) BEFORE revoking target_pins, matching
// ResolveTargetRequest's lock order (intercept_pending -> target_pins) so
// concurrent task deletion and approval cannot AB-BA deadlock or leave an
// orphaned status='active' pin on a deleted task.
func TestDeleteTaskCascadePreparedSettlesRequestsBeforeRevokingPins(t *testing.T) {
	d := openTargetDB(t)

	// Part 1: Deterministic lock-order & no-orphan verification.
	{
		task := targetTask(t, d, TaskCreateOptions{})
		scope := TargetScopeRef{TaskID: task.ID}
		host := fmt.Sprintf("db7-02-det-%d.invalid", time.Now().UnixNano())
		_ = approveTarget(t, d, scope, host, 443, "198.51.100.1")
		reqID, created := openTargetRequest(t, d, scope, host, 443, "198.51.100.2")
		if !created {
			t.Fatal("expected new pending re-approval request")
		}

		// txA mimics ResolveTargetRequest: lock intercept_pending FOR UPDATE first.
		txA, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txA.Rollback()
		var lockedReqID int64
		if err := txA.QueryRow(`SELECT id FROM intercept_pending WHERE id=$1 AND status='pending' AND target_key IS NOT NULL FOR UPDATE`, reqID).Scan(&lockedReqID); err != nil {
			t.Fatal(err)
		}

		delDone := make(chan error, 1)
		go func() {
			_, err := d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil)
			delDone <- err
		}()

		// Give DeleteTaskCascadePrepared time to reach settleTaskTargetRequests
		// and block on intercept_pending BEFORE touching target_pins.
		time.Sleep(60 * time.Millisecond)

		var prevPinID int64
		if err := txA.QueryRow(`SELECT id FROM target_pins WHERE task_id=$1 AND status='active' FOR UPDATE NOWAIT`, task.ID).Scan(&prevPinID); err != nil {
			t.Fatalf("target_pins was locked before intercept_pending settled: %v", err)
		}
		// Finish the approval inside txA: supersede v1, insert active v2, mark request allowed.
		if _, err := txA.Exec(`UPDATE target_pins SET status='superseded' WHERE id=$1`, prevPinID); err != nil {
			t.Fatal(err)
		}
		if _, err := txA.Exec(`INSERT INTO target_pins(task_id, host, port, version, pinned_ips, resolver, intercept_id, decided_by, decided_from)
VALUES ($1, $2, 443, 2, ARRAY['198.51.100.1','198.51.100.2']::text[], 'system', $3, 'ARTEX', '127.0.0.1')`, task.ID, host, reqID); err != nil {
			t.Fatal(err)
		}
		if _, err := txA.Exec(`UPDATE intercept_pending SET status='allowed', decided_at=NOW(), decided_by='human' WHERE id=$1`, reqID); err != nil {
			t.Fatal(err)
		}
		if err := txA.Commit(); err != nil {
			t.Fatal(err)
		}

		select {
		case err := <-delDone:
			if err != nil {
				t.Fatalf("DeleteTaskCascadePrepared failed: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("DeleteTaskCascadePrepared timed out")
		}

		// DeleteTaskCascadePrepared must have revoked the newly committed v2 pin too.
		var activePins int
		if err := d.QueryRow(`SELECT count(*) FROM target_pins WHERE task_id=$1 AND status='active'`, task.ID).Scan(&activePins); err != nil {
			t.Fatal(err)
		}
		if activePins != 0 {
			t.Fatalf("active pins left on deleted task = %d, want 0", activePins)
		}
	}

	// Part 2: Concurrent races (both re-pin with existing active pin and first-time pin).
	for i := 0; i < 6; i++ {
		task := targetTask(t, d, TaskCreateOptions{})
		scope := TargetScopeRef{TaskID: task.ID}
		host := fmt.Sprintf("db7-02-race-%d-%d.invalid", i, time.Now().UnixNano())
		if i%2 == 0 {
			_ = approveTarget(t, d, scope, host, 443, "198.51.100.10")
		}
		reqID, _ := openTargetRequest(t, d, scope, host, 443, "198.51.100.20")

		var wg sync.WaitGroup
		var delErr, resErr error
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, delErr = d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _, resErr = d.ResolveTargetRequest(reqID, true, "ARTEX", "127.0.0.1")
		}()
		close(start)
		wg.Wait()

		if isPGDeadlock(delErr) || isPGDeadlock(resErr) {
			t.Fatalf("iter %d: deadlock delErr=%v resErr=%v", i, delErr, resErr)
		}
		if delErr != nil {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared failed: %v", i, delErr)
		}
		if resErr != nil {
			t.Fatalf("iter %d: ResolveTargetRequest failed: %v", i, resErr)
		}
		var activePins int
		if err := d.QueryRow(`SELECT count(*) FROM target_pins WHERE task_id=$1 AND status='active'`, task.ID).Scan(&activePins); err != nil {
			t.Fatal(err)
		}
		if activePins != 0 {
			t.Fatalf("iter %d: orphaned active pins on deleted task = %d, want 0", i, activePins)
		}
		var pending int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND status='pending' AND target_key IS NOT NULL`, strconv.FormatInt(task.ID, 10)).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending != 0 {
			t.Fatalf("iter %d: unsettled pending target requests = %d, want 0", i, pending)
		}
	}
}

// DB7-03: DeleteConversation must execute DELETE FROM conversations (cascading
// to intercept_pending) BEFORE revokeConversationPins so lock order matches
// DeleteConversations and ResolveTargetRequest (intercept_pending -> target_pins),
// preventing AB-BA deadlocks and orphaned status='active' pins.
func TestDeleteConversationDeletesBeforeRevokingPins(t *testing.T) {
	d := openTargetDB(t)

	// Part 1: Deterministic lock-order & no-orphan verification.
	{
		conv := targetConversation(t, d)
		scope := TargetScopeRef{ConversationID: conv.ID}
		host := fmt.Sprintf("db7-03-det-%d.invalid", time.Now().UnixNano())
		_ = approveTarget(t, d, scope, host, 443, "203.0.113.1")
		reqID, created := openTargetRequest(t, d, scope, host, 443, "203.0.113.2")
		if !created {
			t.Fatal("expected new pending re-approval request")
		}

		// txA mimics ResolveTargetRequest: lock intercept_pending FOR UPDATE first.
		txA, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txA.Rollback()
		var lockedReqID int64
		if err := txA.QueryRow(`SELECT id FROM intercept_pending WHERE id=$1 AND status='pending' AND target_key IS NOT NULL FOR UPDATE`, reqID).Scan(&lockedReqID); err != nil {
			t.Fatal(err)
		}

		delDone := make(chan error, 1)
		go func() {
			delDone <- d.DeleteConversation(conv.ID)
		}()

		// Give DeleteConversation time to block on DELETE FROM conversations
		// (cascading onto intercept_pending) BEFORE touching target_pins.
		time.Sleep(60 * time.Millisecond)

		var prevPinID int64
		if err := txA.QueryRow(`SELECT id FROM target_pins WHERE conversation_id=$1 AND status='active' FOR UPDATE NOWAIT`, conv.ID).Scan(&prevPinID); err != nil {
			t.Fatalf("target_pins was locked before conversations/intercept_pending delete: %v", err)
		}
		if _, err := txA.Exec(`UPDATE target_pins SET status='superseded' WHERE id=$1`, prevPinID); err != nil {
			t.Fatal(err)
		}
		if _, err := txA.Exec(`INSERT INTO target_pins(conversation_id, host, port, version, pinned_ips, resolver, intercept_id, decided_by, decided_from)
VALUES ($1, $2, 443, 2, ARRAY['203.0.113.1','203.0.113.2']::text[], 'system', $3, 'ARTEX', '127.0.0.1')`, conv.ID, host, reqID); err != nil {
			t.Fatal(err)
		}
		if _, err := txA.Exec(`UPDATE intercept_pending SET status='allowed', decided_at=NOW(), decided_by='human' WHERE id=$1`, reqID); err != nil {
			t.Fatal(err)
		}
		if err := txA.Commit(); err != nil {
			t.Fatal(err)
		}

		select {
		case err := <-delDone:
			if err != nil {
				t.Fatalf("DeleteConversation failed: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("DeleteConversation timed out")
		}

		var activePins int
		if err := d.QueryRow(`SELECT count(*) FROM target_pins WHERE conversation_id=$1 AND status='active'`, conv.ID).Scan(&activePins); err != nil {
			t.Fatal(err)
		}
		if activePins != 0 {
			t.Fatalf("active pins left on deleted conversation = %d, want 0", activePins)
		}
	}

	// Part 2: Concurrent races (ResolveTargetRequest and DeleteConversations).
	for i := 0; i < 6; i++ {
		conv := targetConversation(t, d)
		scope := TargetScopeRef{ConversationID: conv.ID}
		host := fmt.Sprintf("db7-03-race-%d-%d.invalid", i, time.Now().UnixNano())
		if i%2 == 0 {
			_ = approveTarget(t, d, scope, host, 443, "203.0.113.10")
		}
		reqID, _ := openTargetRequest(t, d, scope, host, 443, "203.0.113.20")

		var wg sync.WaitGroup
		var delErr, resErr error
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			delErr = d.DeleteConversation(conv.ID)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _, resErr = d.ResolveTargetRequest(reqID, true, "ARTEX", "127.0.0.1")
		}()
		close(start)
		wg.Wait()

		if isPGDeadlock(delErr) || isPGDeadlock(resErr) {
			t.Fatalf("iter %d: deadlock delErr=%v resErr=%v", i, delErr, resErr)
		}
		if delErr != nil {
			t.Fatalf("iter %d: DeleteConversation failed: %v", i, delErr)
		}
		if resErr != nil {
			t.Fatalf("iter %d: ResolveTargetRequest failed: %v", i, resErr)
		}
		var activePins int
		if err := d.QueryRow(`SELECT count(*) FROM target_pins WHERE conversation_id=$1 AND status='active'`, conv.ID).Scan(&activePins); err != nil {
			t.Fatal(err)
		}
		if activePins != 0 {
			t.Fatalf("iter %d: orphaned active pins on deleted conversation = %d, want 0", i, activePins)
		}
	}
}

// --- merged from round8_regression_test.go ---
// DB8-01: CancelIntent must acquire FOR SHARE on the owning tasks row after
// locking exploration_anchors and BEFORE locking exploration_nodes FOR UPDATE
// so it serializes cleanly against DeleteTaskCascadePrepared(deleteAssets=false,
// prepare=nil) and never AB-BA deadlocks between exploration_nodes and
// findings/side_question_sessions.
func TestCancelIntentLocksTaskBeforeIntentAndNoDeadlockWithDeleteTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// Part 1: Deterministic lock-order verification.
	// txDel holds exploration_anchors ROW EXCLUSIVE + tasks FOR UPDATE (the exact
	// pre-delete lock state of DeleteTaskCascadePrepared(..., false, ..., nil)).
	// CancelIntent must wait on tasks FOR SHARE BEFORE locking exploration_nodes,
	// so txDel can acquire exploration_nodes FOR UPDATE NOWAIT immediately.
	{
		task, err := d.CreateTask("db8-01 det", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.DeleteFindingsByTask(task.ID)
			_ = d.DeleteTask(task.ID)
		})
		es := d.Exploration(task.ExplorationID)
		intentID := mustIntent(t, es, "db8-01 intent")

		txDel, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txDel.Rollback()
		if _, err := txDel.Exec(`LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		if err := txDel.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(new(int64)); err != nil {
			t.Fatal(err)
		}

		cancelDone := make(chan error, 1)
		go func() {
			_, err := es.CancelIntent(intentID)
			cancelDone <- err
		}()
		time.Sleep(80 * time.Millisecond)

		if err := txDel.QueryRow(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE NOWAIT`, intentID).Scan(new(int)); err != nil {
			t.Fatalf("exploration_nodes row was already locked before tasks FOR SHARE: %v", err)
		}
		if err := txDel.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := <-cancelDone; err != nil {
			t.Fatalf("CancelIntent after task lock release failed: %v", err)
		}
	}

	// Part 2: Concurrent stress against default DeleteTaskCascadePrepared
	// (deleteAssets=false, prepare=nil) with both a finding and a
	// side_question_sessions row owned by the intent.
	for i := range 8 {
		task, err := d.CreateTask(fmt.Sprintf("db8-01 race %d", i), "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		es := d.Exploration(task.ExplorationID)
		intentID := mustIntent(t, es, fmt.Sprintf("intent %d", i))
		if _, err := es.RecordFinding(context.Background(), RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentID,
			VulnClass: "sqli", Name: "f", Severity: "low", Summary: "s", Worker: "w",
		}); err != nil {
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}
		if err := d.SaveSideSnapshot(context.Background(), sidequestion.Snapshot{
			Parent: sidequestion.Parent{
				TaskID:        task.ID,
				ExplorationID: task.ExplorationID,
				IntentID:      intentID,
			},
			RunID:   1,
			Version: 1,
		}); err != nil {
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var cancelErr, delErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, cancelErr = es.CancelIntent(intentID)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, delErr = d.DeleteTaskCascadePrepared(task.ID, false, true, false, nil)
		}()
		close(start)
		wg.Wait()

		if isPGDeadlock(cancelErr) {
			t.Fatalf("iter %d: CancelIntent hit PG deadlock: %v", i, cancelErr)
		}
		if isPGDeadlock(delErr) {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared hit PG deadlock: %v", i, delErr)
		}
		if delErr != nil {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared failed: %v", i, delErr)
		}
	}
}

// DB8-02: SoftDeleteIntent must acquire FOR SHARE on the owning tasks row BEFORE
// locking exploration_nodes FOR UPDATE so it follows the canonical
// tasks -> exploration_nodes -> side_question_sessions lock order and never
// AB-BA deadlocks with DeleteTaskCascadePrepared or CompleteTaskArchive.
func TestSoftDeleteIntentLocksTaskBeforeIntentAndNoDeadlockWithDeleteTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// Part 1: Deterministic lock-order verification.
	{
		task, err := d.CreateTask("db8-02 det", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		es := d.Exploration(task.ExplorationID)
		intentID := mustIntent(t, es, "db8-02 intent")

		txDel, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txDel.Rollback()
		if err := txDel.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(new(int64)); err != nil {
			t.Fatal(err)
		}

		softDone := make(chan error, 1)
		go func() {
			_, err := es.SoftDeleteIntent(intentID, "no longer needed")
			softDone <- err
		}()
		time.Sleep(80 * time.Millisecond)

		if err := txDel.QueryRow(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE NOWAIT`, intentID).Scan(new(int)); err != nil {
			t.Fatalf("exploration_nodes row was already locked before tasks FOR SHARE: %v", err)
		}
		if err := txDel.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := <-softDone; err != nil {
			t.Fatalf("SoftDeleteIntent after task lock release failed: %v", err)
		}
	}

	// Part 2: Concurrent stress against DeleteTaskCascadePrepared on an intent
	// owning a side_question_sessions row.
	for i := range 8 {
		task, err := d.CreateTask(fmt.Sprintf("db8-02 race %d", i), "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		es := d.Exploration(task.ExplorationID)
		intentID := mustIntent(t, es, fmt.Sprintf("soft intent %d", i))
		if err := d.SaveSideSnapshot(context.Background(), sidequestion.Snapshot{
			Parent: sidequestion.Parent{
				TaskID:        task.ID,
				ExplorationID: task.ExplorationID,
				IntentID:      intentID,
			},
			RunID:   1,
			Version: 1,
		}); err != nil {
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var softErr, delErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, softErr = es.SoftDeleteIntent(intentID, "cleanup")
		}()
		go func() {
			defer wg.Done()
			<-start
			_, delErr = d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil)
		}()
		close(start)
		wg.Wait()

		if isPGDeadlock(softErr) {
			t.Fatalf("iter %d: SoftDeleteIntent hit PG deadlock: %v", i, softErr)
		}
		if isPGDeadlock(delErr) {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared hit PG deadlock: %v", i, delErr)
		}
		if delErr != nil {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared failed: %v", i, delErr)
		}
	}
}

// --- merged from round9_regression_test.go ---
// DB9-01: AddFindingFollowUpIntent must acquire ROW EXCLUSIVE on
// exploration_anchors and FOR SHARE on the owning tasks row BEFORE locking
// findings and exploration_nodes so it follows the canonical
// exploration_anchors -> tasks -> findings -> exploration_nodes lock order and
// cannot AB-BA deadlock against DeleteFinding or DeleteTaskCascadePrepared.
func TestAddFindingFollowUpIntentLocksTaskBeforeFindingAndNoDeadlock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// Part 1: Deterministic lock-order verification.
	// txDel holds exploration_anchors ROW EXCLUSIVE + tasks FOR UPDATE.
	// AddFindingFollowUpIntent must block on tasks FOR SHARE BEFORE locking
	// findings or exploration_nodes, so txDel can acquire FOR UPDATE NOWAIT on
	// both rows immediately.
	{
		task, err := d.CreateTask("db9-01 det", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.DeleteFindingsByTask(task.ID)
			_ = d.DeleteTask(task.ID)
		})
		es := d.Exploration(task.ExplorationID)
		fi, err := es.RecordFinding(context.Background(), RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID,
			VulnClass: "sqli", Name: "db9-01 finding", Severity: "high", Summary: "s", Worker: "w",
		})
		if err != nil {
			t.Fatal(err)
		}

		txDel, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txDel.Rollback()
		if _, err := txDel.Exec(`LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		if err := txDel.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(new(int64)); err != nil {
			t.Fatal(err)
		}

		followDone := make(chan error, 1)
		go func() {
			_, _, err := es.AddFindingFollowUpIntent(fi.FindingID, fi.NodeID, "verify fix", Activity{
				Kind:    "note",
				Summary: "follow-up intent",
			})
			followDone <- err
		}()
		time.Sleep(80 * time.Millisecond)

		if err := txDel.QueryRow(`SELECT id FROM findings WHERE id=$1 FOR UPDATE NOWAIT`, fi.FindingID).Scan(new(int64)); err != nil {
			t.Fatalf("findings row was locked before tasks FOR SHARE: %v", err)
		}
		if err := txDel.QueryRow(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE NOWAIT`, fi.NodeID).Scan(new(int)); err != nil {
			t.Fatalf("exploration_nodes row was locked before tasks FOR SHARE: %v", err)
		}
		if err := txDel.Rollback(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-followDone:
			if err != nil {
				t.Fatalf("AddFindingFollowUpIntent after task lock release failed: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("AddFindingFollowUpIntent timed out")
		}
	}

	// Part 2: Concurrent stress against DeleteFinding.
	for i := range 8 {
		task, err := d.CreateTask(fmt.Sprintf("db9-01 del-finding %d", i), "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		es := d.Exploration(task.ExplorationID)
		fi, err := es.RecordFinding(context.Background(), RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID,
			VulnClass: "xss", Name: fmt.Sprintf("f-%d", i), Severity: "medium", Summary: "s", Worker: "w",
		})
		if err != nil {
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var followErr, delErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _, followErr = es.AddFindingFollowUpIntent(fi.FindingID, fi.NodeID, "recheck", Activity{
				Kind: "note", Summary: "recheck",
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, delErr = d.DeleteFinding(fi.FindingID)
		}()
		close(start)
		wg.Wait()

		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)

		if isPGDeadlock(followErr) {
			t.Fatalf("iter %d: AddFindingFollowUpIntent hit PG deadlock against DeleteFinding: %v", i, followErr)
		}
		if isPGDeadlock(delErr) {
			t.Fatalf("iter %d: DeleteFinding hit PG deadlock against AddFindingFollowUpIntent: %v", i, delErr)
		}
		if delErr != nil {
			t.Fatalf("iter %d: DeleteFinding failed: %v", i, delErr)
		}
	}

	// Part 3: Concurrent stress against DeleteTaskCascadePrepared(deleteAssets=false, prepare=nil).
	for i := range 8 {
		task, err := d.CreateTask(fmt.Sprintf("db9-01 del-task %d", i), "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		es := d.Exploration(task.ExplorationID)
		fi, err := es.RecordFinding(context.Background(), RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID,
			VulnClass: "ssrf", Name: fmt.Sprintf("ft-%d", i), Severity: "high", Summary: "s", Worker: "w",
		})
		if err != nil {
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var followErr, delErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _, followErr = es.AddFindingFollowUpIntent(fi.FindingID, fi.NodeID, "recheck task", Activity{
				Kind: "note", Summary: "recheck task",
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, delErr = d.DeleteTaskCascadePrepared(task.ID, false, true, false, nil)
		}()
		close(start)
		wg.Wait()

		if isPGDeadlock(followErr) {
			t.Fatalf("iter %d: AddFindingFollowUpIntent hit PG deadlock against DeleteTaskCascadePrepared: %v", i, followErr)
		}
		if isPGDeadlock(delErr) {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared hit PG deadlock against AddFindingFollowUpIntent: %v", i, delErr)
		}
		if delErr != nil {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared failed: %v", i, delErr)
		}
	}
}

// DB9-02: CompleteTaskArchive, restoreTaskArchive, and DeleteTaskArchiveStub
// must lock tasks BEFORE task_archives so they follow the canonical
// tasks -> task_archives lock order shared with QueueTaskArchive and
// DeleteTaskCascadePrepared and never AB-BA deadlock.
func TestTaskArchiveLocksTaskBeforeArchiveAndNoDeadlock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	newArchivableTask := func(name string) (*Task, *TaskArchive, *TaskArchiveSnapshot) {
		t.Helper()
		task, err := d.CreateTask(name, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, task.ID); err != nil {
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}
		archive, err := d.QueueTaskArchive(task.ID)
		if err != nil {
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archive.ID, Archiving); err != nil {
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}
		snapshot, err := d.SnapshotTaskArchive(task.ID)
		if err != nil {
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}
		return task, archive, snapshot
	}

	// Part 1: Deterministic lock-order verification for CompleteTaskArchive,
	// RestoreTaskArchive, and DeleteTaskArchiveStub.
	// Holding FOR UPDATE on tasks must block each operation BEFORE it locks
	// task_archives, so the holder can lock task_archives FOR UPDATE NOWAIT.
	{
		task, archive, snapshot := newArchivableTask("db9-02 det")
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
		})

		// (a) CompleteTaskArchive
		txHold, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txHold.Rollback()
		if err := txHold.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(new(int64)); err != nil {
			t.Fatal(err)
		}
		completeDone := make(chan error, 1)
		go func() {
			completeDone <- d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/db9-02-det.tar.zst", "sha", 10, 5)
		}()
		time.Sleep(80 * time.Millisecond)
		if err := txHold.QueryRow(`SELECT id FROM task_archives WHERE id=$1 FOR UPDATE NOWAIT`, archive.ID).Scan(new(int64)); err != nil {
			t.Fatalf("CompleteTaskArchive locked task_archives before tasks: %v", err)
		}
		if err := txHold.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := <-completeDone; err != nil {
			t.Fatalf("CompleteTaskArchive after release failed: %v", err)
		}

		// (b) RestoreTaskArchive
		if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archive.ID, Restoring); err != nil {
			t.Fatal(err)
		}
		txHold2, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txHold2.Rollback()
		if err := txHold2.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(new(int64)); err != nil {
			t.Fatal(err)
		}
		restoreDone := make(chan error, 1)
		go func() {
			_, err := d.RestoreTaskArchive(archive.ID, snapshot, 0)
			restoreDone <- err
		}()
		time.Sleep(80 * time.Millisecond)
		if err := txHold2.QueryRow(`SELECT id FROM task_archives WHERE id=$1 FOR UPDATE NOWAIT`, archive.ID).Scan(new(int64)); err != nil {
			t.Fatalf("RestoreTaskArchive locked task_archives before tasks: %v", err)
		}
		if err := txHold2.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := <-restoreDone; err != nil {
			t.Fatalf("RestoreTaskArchive after release failed: %v", err)
		}
		// RestoreTaskArchive leaves the archive row in 'restoring' until
		// CompleteTaskArchiveRestore consumes it after external file restore.
		if _, err := d.QueueTaskArchive(task.ID); !errors.Is(err, ErrTaskArchiveState) {
			t.Fatalf("QueueTaskArchive while restore pending = %v, want ErrTaskArchiveState", err)
		}
		if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
			t.Fatalf("CompleteTaskArchiveRestore failed: %v", err)
		}

		// (c) Re-archive then verify DeleteTaskArchiveStub
		archive2, err := d.QueueTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archive2.ID, Archiving); err != nil {
			t.Fatal(err)
		}
		snapshot2, err := d.SnapshotTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CompleteTaskArchive(archive2.ID, snapshot2, "/tmp/db9-02-det2.tar.zst", "sha2", 10, 5); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archive2.ID, Deleting); err != nil {
			t.Fatal(err)
		}
		txHold3, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txHold3.Rollback()
		if err := txHold3.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(new(int64)); err != nil {
			t.Fatal(err)
		}
		stubDelDone := make(chan error, 1)
		go func() {
			stubDelDone <- d.DeleteTaskArchiveStub(archive2.ID)
		}()
		time.Sleep(80 * time.Millisecond)
		if err := txHold3.QueryRow(`SELECT id FROM task_archives WHERE id=$1 FOR UPDATE NOWAIT`, archive2.ID).Scan(new(int64)); err != nil {
			t.Fatalf("DeleteTaskArchiveStub locked task_archives before tasks: %v", err)
		}
		if err := txHold3.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := <-stubDelDone; err != nil {
			t.Fatalf("DeleteTaskArchiveStub after release failed: %v", err)
		}
	}

	// Part 2: Concurrent stress racing QueueTaskArchive with CompleteTaskArchive.
	for i := range 8 {
		task, archive, snapshot := newArchivableTask(fmt.Sprintf("db9-02 race-q %d", i))
		start := make(chan struct{})
		var wg sync.WaitGroup
		var queueErr, completeErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, queueErr = d.QueueTaskArchive(task.ID)
		}()
		go func() {
			defer wg.Done()
			<-start
			completeErr = d.CompleteTaskArchive(archive.ID, snapshot, fmt.Sprintf("/tmp/db9-02-q-%d.tar.zst", i), "sha", 10, 5)
		}()
		close(start)
		wg.Wait()

		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)

		if isPGDeadlock(queueErr) {
			t.Fatalf("iter %d: QueueTaskArchive hit PG deadlock: %v", i, queueErr)
		}
		if isPGDeadlock(completeErr) {
			t.Fatalf("iter %d: CompleteTaskArchive hit PG deadlock: %v", i, completeErr)
		}
		if completeErr != nil {
			t.Fatalf("iter %d: CompleteTaskArchive failed: %v", i, completeErr)
		}
	}

	// Part 3: Concurrent stress racing DeleteTaskArchiveStub with DeleteTaskCascadePrepared.
	for i := range 8 {
		task, archive, snapshot := newArchivableTask(fmt.Sprintf("db9-02 race-del %d", i))
		if err := d.CompleteTaskArchive(archive.ID, snapshot, fmt.Sprintf("/tmp/db9-02-del-%d.tar.zst", i), "sha", 10, 5); err != nil {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archive.ID, Deleting); err != nil {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			_ = d.DeleteTask(task.ID)
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var stubErr, cascadeErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			stubErr = d.DeleteTaskArchiveStub(archive.ID)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, cascadeErr = d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil)
		}()
		close(start)
		wg.Wait()

		if isPGDeadlock(stubErr) {
			t.Fatalf("iter %d: DeleteTaskArchiveStub hit PG deadlock: %v", i, stubErr)
		}
		if isPGDeadlock(cascadeErr) {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared hit PG deadlock: %v", i, cascadeErr)
		}
	}
}

// DB9-03: SetFindingStatusesWithNotify and SetFindingReportStates must lock
// owning tasks rows FOR SHARE in ascending task_id order before locking
// findings FOR UPDATE in ascending id order (preserving caller result order),
// preventing AB-BA deadlocks with DeleteTaskCascadePrepared and CompleteTaskArchive.
func TestBulkFindingUpdatesLockTasksBeforeFindingsAndNoDeadlock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()

	// Part 1: Deterministic lock-order verification + caller order preservation
	// (unsorted input with missing and duplicate IDs).
	{
		task, err := d.CreateTask("db9-03 det", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.DeleteFindingsByTask(task.ID)
			_ = d.DeleteTask(task.ID)
		})
		es := d.Exploration(task.ExplorationID)
		record := func(name string) int64 {
			fi, err := es.RecordFinding(ctx, RecordFindingInput{
				TaskID: task.ID, ExplorationID: task.ExplorationID,
				VulnClass: "idor", Name: name, Severity: "medium", Summary: "s", Worker: "w",
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fi.FindingID)
			})
			return fi.FindingID
		}
		f1, f2, f3 := record("f1"), record("f2"), record("f3")
		const missingID = int64(999999999)

		// (a) SetFindingStatusesWithNotify
		txHold, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txHold.Rollback()
		if err := txHold.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(new(int64)); err != nil {
			t.Fatal(err)
		}

		type statusOut struct {
			res []FindingStatusBatchResult
			err error
		}
		statusCh := make(chan statusOut, 1)
		inputIDs := []int64{f3, f1, missingID, f2, f3}
		go func() {
			res, err := d.SetFindingStatusesWithNotify(ctx, inputIDs, FindingConfirmed)
			statusCh <- statusOut{res: res, err: err}
		}()
		time.Sleep(80 * time.Millisecond)

		rows, err := txHold.Query(`SELECT id FROM findings WHERE id = ANY($1::bigint[]) ORDER BY id FOR UPDATE NOWAIT`, []int64{f1, f2, f3})
		if err != nil {
			t.Fatalf("SetFindingStatusesWithNotify locked findings before tasks FOR SHARE: %v", err)
		}
		rows.Close()
		if err := txHold.Rollback(); err != nil {
			t.Fatal(err)
		}

		gotStatus := <-statusCh
		if gotStatus.err != nil {
			t.Fatalf("SetFindingStatusesWithNotify failed: %v", gotStatus.err)
		}
		if len(gotStatus.res) != len(inputIDs) {
			t.Fatalf("status results len=%d, want %d", len(gotStatus.res), len(inputIDs))
		}
		for i, wantID := range inputIDs {
			if gotStatus.res[i].ID != wantID {
				t.Fatalf("status result[%d].ID=%d, want %d", i, gotStatus.res[i].ID, wantID)
			}
		}
		if !gotStatus.res[0].Found || !gotStatus.res[0].Changed || gotStatus.res[0].From != FindingPending {
			t.Fatalf("first f3 result unexpected: %+v", gotStatus.res[0])
		}
		if !gotStatus.res[1].Found || !gotStatus.res[1].Changed {
			t.Fatalf("f1 result unexpected: %+v", gotStatus.res[1])
		}
		if gotStatus.res[2].Found || gotStatus.res[2].Changed {
			t.Fatalf("missing result unexpected: %+v", gotStatus.res[2])
		}
		if !gotStatus.res[3].Found || !gotStatus.res[3].Changed {
			t.Fatalf("f2 result unexpected: %+v", gotStatus.res[3])
		}
		if !gotStatus.res[4].Found || gotStatus.res[4].Changed || gotStatus.res[4].From != FindingConfirmed {
			t.Fatalf("duplicate f3 result should be no-op: %+v", gotStatus.res[4])
		}

		// (b) SetFindingReportStates
		txHold2, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer txHold2.Rollback()
		if err := txHold2.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(new(int64)); err != nil {
			t.Fatal(err)
		}

		type reportOut struct {
			res []FindingReportStateBatchResult
			err error
		}
		reportCh := make(chan reportOut, 1)
		go func() {
			res, err := d.SetFindingReportStates(ctx, inputIDs, FindingReportSubmitted)
			reportCh <- reportOut{res: res, err: err}
		}()
		time.Sleep(80 * time.Millisecond)

		rows2, err := txHold2.Query(`SELECT id FROM findings WHERE id = ANY($1::bigint[]) ORDER BY id FOR UPDATE NOWAIT`, []int64{f1, f2, f3})
		if err != nil {
			t.Fatalf("SetFindingReportStates locked findings before tasks FOR SHARE: %v", err)
		}
		rows2.Close()
		if err := txHold2.Rollback(); err != nil {
			t.Fatal(err)
		}

		gotReport := <-reportCh
		if gotReport.err != nil {
			t.Fatalf("SetFindingReportStates failed: %v", gotReport.err)
		}
		if len(gotReport.res) != len(inputIDs) {
			t.Fatalf("report results len=%d, want %d", len(gotReport.res), len(inputIDs))
		}
		for i, wantID := range inputIDs {
			if gotReport.res[i].ID != wantID {
				t.Fatalf("report result[%d].ID=%d, want %d", i, gotReport.res[i].ID, wantID)
			}
		}
		if !gotReport.res[0].Found || !gotReport.res[0].Changed || gotReport.res[0].From != FindingReportNone {
			t.Fatalf("first f3 report result unexpected: %+v", gotReport.res[0])
		}
		if gotReport.res[2].Found || gotReport.res[2].Changed {
			t.Fatalf("missing report result unexpected: %+v", gotReport.res[2])
		}
		if !gotReport.res[4].Found || gotReport.res[4].Changed || gotReport.res[4].From != FindingReportSubmitted {
			t.Fatalf("duplicate f3 report result should be no-op: %+v", gotReport.res[4])
		}
	}

	// Part 2: Concurrent stress racing unsorted bulk updates against DeleteTaskCascadePrepared.
	for i := range 8 {
		task, err := d.CreateTask(fmt.Sprintf("db9-03 race-status %d", i), "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		es := d.Exploration(task.ExplorationID)
		var fids []int64
		for j := range 4 {
			fi, err := es.RecordFinding(ctx, RecordFindingInput{
				TaskID: task.ID, ExplorationID: task.ExplorationID,
				VulnClass: "xss", Name: fmt.Sprintf("rs-%d-%d", i, j), Severity: "low", Summary: "s", Worker: "w",
			})
			if err != nil {
				_, _ = d.DeleteFindingsByTask(task.ID)
				_ = d.DeleteTask(task.ID)
				t.Fatal(err)
			}
			fids = append(fids, fi.FindingID)
		}
		// Reverse order to intentionally oppose ascending/index scan order.
		rev := []int64{fids[3], fids[1], fids[2], fids[0]}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var bulkErr, delErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, bulkErr = d.SetFindingStatusesWithNotify(ctx, rev, FindingConfirmed)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, delErr = d.DeleteTaskCascadePrepared(task.ID, false, true, false, nil)
		}()
		close(start)
		wg.Wait()

		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id = ANY($1::bigint[])`, fids)

		if isPGDeadlock(bulkErr) {
			t.Fatalf("iter %d: SetFindingStatusesWithNotify hit PG deadlock: %v", i, bulkErr)
		}
		if isPGDeadlock(delErr) {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared hit PG deadlock: %v", i, delErr)
		}
		if delErr != nil {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared failed: %v", i, delErr)
		}
	}

	for i := range 8 {
		task, err := d.CreateTask(fmt.Sprintf("db9-03 race-report %d", i), "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		es := d.Exploration(task.ExplorationID)
		var fids []int64
		for j := range 4 {
			fi, err := es.RecordFinding(ctx, RecordFindingInput{
				TaskID: task.ID, ExplorationID: task.ExplorationID,
				VulnClass: "xss", Name: fmt.Sprintf("rr-%d-%d", i, j), Severity: "low", Summary: "s", Worker: "w",
			})
			if err != nil {
				_, _ = d.DeleteFindingsByTask(task.ID)
				_ = d.DeleteTask(task.ID)
				t.Fatal(err)
			}
			fids = append(fids, fi.FindingID)
		}
		rev := []int64{fids[3], fids[1], fids[2], fids[0]}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var bulkErr, delErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, bulkErr = d.SetFindingReportStates(ctx, rev, FindingReportAccepted)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, delErr = d.DeleteTaskCascadePrepared(task.ID, false, true, false, nil)
		}()
		close(start)
		wg.Wait()

		if isPGDeadlock(bulkErr) {
			t.Fatalf("iter %d: SetFindingReportStates hit PG deadlock: %v", i, bulkErr)
		}
		if isPGDeadlock(delErr) {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared hit PG deadlock: %v", i, delErr)
		}
		if delErr != nil {
			t.Fatalf("iter %d: DeleteTaskCascadePrepared failed: %v", i, delErr)
		}
	}
}
