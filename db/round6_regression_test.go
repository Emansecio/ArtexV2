package db

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
)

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
