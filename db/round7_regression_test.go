package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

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
