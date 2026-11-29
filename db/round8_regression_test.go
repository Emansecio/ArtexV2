package db

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sidequestion"
)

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
