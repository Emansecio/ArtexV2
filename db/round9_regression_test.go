package db

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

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
