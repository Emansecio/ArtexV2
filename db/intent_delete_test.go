package db

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// mustIntent / mustNode / mustLink are terse builders for the delete-cascade tests.
func mustIntent(t *testing.T, es *ExplorationStore, summary string) int64 {
	t.Helper()
	id, err := es.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustNode(t *testing.T, es *ExplorationStore, kind, summary string) int64 {
	t.Helper()
	id, err := es.AddNode(kind, map[string]any{"summary": summary}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustLink(t *testing.T, es *ExplorationStore, from int64, rel string, to int64) {
	t.Helper()
	if err := es.Link(from, rel, to); err != nil {
		t.Fatal(err)
	}
}

func gone(t *testing.T, es *ExplorationStore, id int64) bool {
	t.Helper()
	n, err := es.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	return n == nil
}

// TestSoftDeleteIntent: soft deletion sets deleted + delete_reason and keeps the node.
func TestSoftDeleteIntent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("soft delete", "soft delete")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	intent := mustIntent(t, es, "intent to delete")
	if err := es.SetIntentState(intent, "paused"); err != nil {
		t.Fatal(err)
	}
	summary, err := es.SoftDeleteIntent(intent, "wrong direction call")
	if err != nil {
		t.Fatal(err)
	}
	if summary != "intent to delete" {
		t.Fatalf("summary=%q, want intent to delete", summary)
	}
	n, err := es.GetNode(intent)
	if err != nil || n == nil {
		t.Fatalf("intent removed by soft delete: n=%+v err=%v", n, err)
	}
	if n.State != StateIntentDeleted || n.DeleteReason != "wrong direction call" {
		t.Fatalf("state=%q delete_reason=%q, want deleted/wrong direction call", n.State, n.DeleteReason)
	}
	// Open intents may also be soft-deleted.
	openIntent := mustIntent(t, es, "open intent")
	if _, err := es.SoftDeleteIntent(openIntent, "direction no longer needed"); err != nil {
		t.Fatalf("soft delete open intent: %v", err)
	}
	if n, err := es.GetNode(openIntent); err != nil || n == nil || n.State != StateIntentDeleted {
		t.Fatalf("open intent not soft-deleted: n=%+v err=%v", n, err)
	}

	// Already-deleted and other states cannot be soft-deleted again.
	if _, err := es.SoftDeleteIntent(intent, "delete again"); err == nil {
		t.Fatal("soft-deleting an already-deleted intent unexpectedly succeeded")
	}
}

// TestHardDeleteCascadesExclusiveDescendants: hard deletion cascades along the
// chain, removing exclusively-owned descendants down to the leaves.
func TestHardDeleteCascadesExclusiveDescendants(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("hard cascade", "cascade delete")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	// intent1 --yields--> fact1 --derived_from--> intent2 --yields--> fact2 (leaf)
	intent1 := mustIntent(t, es, "root intent")
	fact1 := mustNode(t, es, KindFact, "fact1")
	mustLink(t, es, intent1, RelYields, fact1)
	intent2 := mustIntent(t, es, "derived intent")
	mustLink(t, es, fact1, RelDerivedFrom, intent2)
	fact2 := mustNode(t, es, KindFact, "fact2")
	mustLink(t, es, intent2, RelYields, fact2)

	cleanup, err := es.CancelIntent(intent1)
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Intents != 2 || cleanup.Facts != 2 {
		t.Fatalf("cleanup=%+v, want 2 intents / 2 facts", cleanup)
	}
	for _, id := range []int64{intent1, fact1, intent2, fact2} {
		if !gone(t, es, id) {
			t.Fatalf("node %d survived cascade", id)
		}
	}
}

// TestHardDeletePreservesSharedAndGoal: hard deletion keeps shared descendants
// (those with other parents) and goals.
func TestHardDeletePreservesSharedAndGoal(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("hard preserve", "keep shared/goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goal, err := es.AddGoal(map[string]any{"text": "take the backend"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	// intent1 exclusively owns finding (proves goal); intent1 and intentX share
	// fact1 (fact1 derives intent2).
	intent1 := mustIntent(t, es, "intent to delete")
	intentX := mustIntent(t, es, "bypass intent")
	finding := mustNode(t, es, KindFinding, "vulnerability")
	mustLink(t, es, intent1, RelYields, finding)
	mustLink(t, es, finding, RelProves, goal)
	shared := mustNode(t, es, KindFact, "shared fact")
	mustLink(t, es, intent1, RelYields, shared)
	mustLink(t, es, intentX, RelYields, shared)
	intent2 := mustIntent(t, es, "derived from the shared fact")
	mustLink(t, es, shared, RelDerivedFrom, intent2)

	cleanup, err := es.CancelIntent(intent1)
	if err != nil {
		t.Fatal(err)
	}
	// Only intent1 and its exclusively-owned finding are deleted; shared (with
	// intentX as a parent), its downstream intent2, and the goal are all kept.
	if cleanup.Intents != 1 || cleanup.Findings != 1 || cleanup.Facts != 0 {
		t.Fatalf("cleanup=%+v, want 1 intent / 1 finding / 0 fact", cleanup)
	}
	if !gone(t, es, intent1) || !gone(t, es, finding) {
		t.Fatal("intent1/finding should be removed")
	}
	for _, id := range []int64{goal, intentX, shared, intent2} {
		if gone(t, es, id) {
			t.Fatalf("node %d was wrongly cascaded", id)
		}
	}
}

// TestCancelIntentEvidenceLockAndAnchorLockOrder verifies DB-002:
//  1. CancelIntent runs inside WithEvidenceTx so finding deletion serializes
//     with concurrent evidence transactions.
//  2. CancelIntent acquires LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE
//     before row-locking exploration_nodes, avoiding AB-BA deadlocks with
//     DeleteTaskCascadePrepared / CompleteTaskArchive.
func TestCancelIntentEvidenceLockAndAnchorLockOrder(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("cancel lock order", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	es := d.Exploration(task.ExplorationID)

	// Part 1: Verify CancelIntent waits for an active WithEvidenceTx holder.
	intent1 := mustIntent(t, es, "evidence serialized intent")
	recorded, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intent1,
		VulnClass: "xss", Name: "f1", Severity: "low", Summary: "s", Worker: "w",
	})
	if err != nil {
		t.Fatal(err)
	}

	evHeld := make(chan struct{})
	evRelease := make(chan struct{})
	evDone := make(chan error, 1)
	go func() {
		evDone <- d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
			close(evHeld)
			<-evRelease
			return nil
		})
	}()
	<-evHeld

	cancelDone := make(chan error, 1)
	go func() {
		_, err := es.CancelIntent(intent1)
		cancelDone <- err
	}()
	select {
	case err := <-cancelDone:
		t.Fatalf("CancelIntent did not wait for WithEvidenceTx (err=%v)", err)
	case <-time.After(120 * time.Millisecond):
	}
	close(evRelease)
	if err := <-evDone; err != nil {
		t.Fatal(err)
	}
	if err := <-cancelDone; err != nil {
		t.Fatalf("CancelIntent after WithEvidenceTx release failed: %v", err)
	}
	if f, err := d.GetFinding(recorded.FindingID); err != nil || f != nil {
		t.Fatalf("finding %d should be deleted: f=%+v err=%v", recorded.FindingID, f, err)
	}

	// Part 2: Verify CancelIntent blocks on exploration_anchors BEFORE row-locking
	// exploration_nodes (matching DeleteTaskCascadePrepared / CompleteTaskArchive).
	intent2 := mustIntent(t, es, "anchor lock order intent")
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	cancelDone2 := make(chan error, 1)
	go func() {
		_, err := es.CancelIntent(intent2)
		cancelDone2 <- err
	}()
	// Give CancelIntent time to reach LOCK TABLE exploration_anchors.
	time.Sleep(120 * time.Millisecond)

	// If CancelIntent had locked exploration_nodes FOR UPDATE first, this
	// FOR UPDATE NOWAIT would fail (or deadlock without NOWAIT). Because
	// CancelIntent waits on exploration_anchors first, this succeeds immediately.
	if err := tx.QueryRow(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE NOWAIT`, intent2).Scan(new(int)); err != nil {
		t.Fatalf("exploration_nodes row was already locked before exploration_anchors: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-cancelDone2; err != nil {
		t.Fatalf("CancelIntent after anchor lock release failed: %v", err)
	}
	if !gone(t, es, intent2) {
		t.Fatal("intent2 survived CancelIntent")
	}
}
