package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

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
