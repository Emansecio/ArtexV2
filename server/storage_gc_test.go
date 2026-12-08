package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func mustWriteTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestStorageGCRescuesArtifactsAndPrunesScratchOnly(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Now()

	doneOld := &Task{ID: "10", ExpID: 10, Status: "done", CompletedAt: now.Add(-48 * time.Hour).Unix()}
	doneFresh := &Task{ID: "11", ExpID: 11, Status: "done", CompletedAt: now.Add(-2 * time.Hour).Unix()}
	pausedTask := &Task{ID: "12", ExpID: 12, Status: "paused", Paused: true}
	runningTask := &Task{ID: "13", ExpID: 13, Status: "running"}

	m := &Manager{
		dir: dataDir,
		tasks: map[string]*Task{
			"10": doneOld,
			"11": doneFresh,
			"12": pausedTask,
			"13": runningTask,
		},
	}
	s := &Server{
		m:        m,
		chatBusy: map[string]bool{},
	}

	// Done-old task: has uploads/, main/, artifacts/, evidence/, plus i100/decomp scratch and i100/artifacts + i101/evidence.
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "10", "uploads", "target.apk"), "apk")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "10", "main", "notes.txt"), "main-notes")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "10", "artifacts", "existing.txt"), "existing")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "10", "evidence", "snap.bin"), "snap")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "10", "i100", "decomp", "Classes.java"), "huge-decomp")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "10", "i100", "artifacts", "poc.png"), "png-bytes")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "10", "i101", "evidence", "proof.txt"), "proof-bytes")
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks", "10", "i101", "artifacts"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Done-fresh, paused, running tasks must NOT be touched by default GC.
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "11", "i200", "decomp", "x.txt"), "fresh")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "12", "i300", "decomp", "y.txt"), "paused")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", "13", "i400", "decomp", "z.txt"), "running")

	res, err := s.RunStorageGC(context.Background(), StorageGCOptions{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("RunStorageGC: %v", err)
	}
	if res.TaskScratchDirsRemoved != 2 {
		t.Fatalf("TaskScratchDirsRemoved=%d, want 2", res.TaskScratchDirsRemoved)
	}
	if res.RescuedArtifacts != 2 {
		t.Fatalf("RescuedArtifacts=%d, want 2", res.RescuedArtifacts)
	}

	// Protected + rescued paths on task 10 remain intact.
	for _, kept := range []string{
		filepath.Join(dataDir, "tasks", "10", "uploads", "target.apk"),
		filepath.Join(dataDir, "tasks", "10", "main", "notes.txt"),
		filepath.Join(dataDir, "tasks", "10", "artifacts", "existing.txt"),
		filepath.Join(dataDir, "tasks", "10", "evidence", "snap.bin"),
		filepath.Join(dataDir, "tasks", "10", "artifacts", "i100", "poc.png"),
		filepath.Join(dataDir, "tasks", "10", "artifacts", "i101", "evidence", "proof.txt"),
	} {
		assertPathExists(t, kept)
	}
	// Scratch dirs on task 10 are gone.
	assertPathMissing(t, filepath.Join(dataDir, "tasks", "10", "i100"))
	assertPathMissing(t, filepath.Join(dataDir, "tasks", "10", "i101"))

	// Done-fresh, paused, and running tasks are untouched by default GC.
	assertPathExists(t, filepath.Join(dataDir, "tasks", "11", "i200", "decomp", "x.txt"))
	assertPathExists(t, filepath.Join(dataDir, "tasks", "12", "i300", "decomp", "y.txt"))
	assertPathExists(t, filepath.Join(dataDir, "tasks", "13", "i400", "decomp", "z.txt"))

	// Force=true ignores DoneTaskGrace for done tasks, still leaves paused and running untouched.
	resForce, err := s.RunStorageGC(context.Background(), StorageGCOptions{Force: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("RunStorageGC force: %v", err)
	}
	if resForce.TaskScratchDirsRemoved != 1 {
		t.Fatalf("force TaskScratchDirsRemoved=%d, want 1", resForce.TaskScratchDirsRemoved)
	}
	assertPathMissing(t, filepath.Join(dataDir, "tasks", "11", "i200"))
	assertPathExists(t, filepath.Join(dataDir, "tasks", "12", "i300", "decomp", "y.txt"))
	assertPathExists(t, filepath.Join(dataDir, "tasks", "13", "i400", "decomp", "z.txt"))

	// IncludeAllInactive cleans paused task scratch while still sparing running tasks.
	resInact, err := s.RunStorageGC(context.Background(), StorageGCOptions{
		Force:              true,
		IncludeAllInactive: true,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("RunStorageGC IncludeAllInactive: %v", err)
	}
	if resInact.TaskScratchDirsRemoved != 1 {
		t.Fatalf("IncludeAllInactive TaskScratchDirsRemoved=%d, want 1", resInact.TaskScratchDirsRemoved)
	}
	assertPathMissing(t, filepath.Join(dataDir, "tasks", "12", "i300"))
	assertPathExists(t, filepath.Join(dataDir, "tasks", "13", "i400", "decomp", "z.txt"))
}

func TestStorageGCCompressesIdleTranscriptsZstd(t *testing.T) {
	dataDir := t.TempDir()
	m := &Manager{
		dir: dataDir,
		tasks: map[string]*Task{
			"1": {ID: "1", ExpID: 1, Status: "done", CompletedAt: time.Now().Add(-48 * time.Hour).Unix()},
			"2": {ID: "2", ExpID: 2, Status: "running"},
		},
	}
	s := &Server{
		m:        m,
		chatBusy: map[string]bool{"conv-9": true},
	}
	t.Cleanup(func() { s.closeTranscriptStore() })

	tx := s.sharedTranscriptStore()
	for _, sid := range []string{"exp1-main", "exp2-main", "conv-9", "conv-10"} {
		w := tx.NewWriter(sid, "")
		w.RecordMessage(llm.UserText(strings.Repeat("transcript payload ", 40)), llm.Usage{InputTokens: 5})
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	// Close and re-create store so handles aren't in the 15s open-handle map,
	// simulating idle files on disk from closed turns.
	s.closeTranscriptStore()

	old := time.Now().Add(-2 * time.Hour)
	for _, sid := range []string{"exp1-main", "exp2-main", "conv-9", "conv-10"} {
		p := filepath.Join(dataDir, "transcripts", sid+".jsonl")
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}

	res, err := s.RunStorageGC(context.Background(), StorageGCOptions{})
	if err != nil {
		t.Fatalf("RunStorageGC: %v", err)
	}
	if res.TranscriptsCompressed != 2 {
		t.Fatalf("TranscriptsCompressed=%d, want 2 (exp1-main & conv-10)", res.TranscriptsCompressed)
	}
	if res.TranscriptBytesSaved <= 0 {
		t.Fatalf("TranscriptBytesSaved=%d, want >0", res.TranscriptBytesSaved)
	}

	// Done task & idle conv compressed to .jsonl.zst and transparently loadable.
	for _, sid := range []string{"exp1-main", "conv-10"} {
		raw := filepath.Join(dataDir, "transcripts", sid+".jsonl")
		assertPathMissing(t, raw)
		assertPathExists(t, raw+".zst")
		recs, err := s.sharedTranscriptStore().Load(raw)
		if err != nil || len(recs) != 1 {
			t.Fatalf("Load %s after zstd compression: len=%d err=%v", sid, len(recs), err)
		}
	}
	// Running task & busy conversation remain uncompressed.
	for _, sid := range []string{"exp2-main", "conv-9"} {
		raw := filepath.Join(dataDir, "transcripts", sid+".jsonl")
		assertPathExists(t, raw)
		assertPathMissing(t, raw+".zst")
	}
}

func TestStorageGCPrunesStaleSpillAndToolboxExtracts(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{m: &Manager{dir: dataDir}, chatBusy: map[string]bool{}}

	oldSpill := filepath.Join(dataDir, "spill", "tasks", "99", "old.txt")
	freshSpill := filepath.Join(dataDir, "spill", "tasks", "99", "fresh.txt")
	mustWriteTestFile(t, oldSpill, "old-spill")
	mustWriteTestFile(t, freshSpill, "fresh-spill")

	staleExtract := filepath.Join(dataDir, "toolbox", ".extract-stale")
	freshExtract := filepath.Join(dataDir, "toolbox", ".extract-fresh")
	for _, dir := range []string{staleExtract, freshExtract} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	eightDaysAgo := time.Now().Add(-8 * 24 * time.Hour)
	twoHoursAgo := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(oldSpill, eightDaysAgo, eightDaysAgo); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(staleExtract, twoHoursAgo, twoHoursAgo); err != nil {
		t.Fatal(err)
	}

	res, err := s.RunStorageGC(context.Background(), StorageGCOptions{})
	if err != nil {
		t.Fatalf("RunStorageGC: %v", err)
	}
	if res.SpillFilesRemoved != 1 {
		t.Fatalf("SpillFilesRemoved=%d, want 1", res.SpillFilesRemoved)
	}
	if res.ToolboxExtractsRemoved != 1 {
		t.Fatalf("ToolboxExtractsRemoved=%d, want 1", res.ToolboxExtractsRemoved)
	}
	if res.Removed != 2 {
		t.Fatalf("Removed=%d, want 2", res.Removed)
	}
	assertPathMissing(t, oldSpill)
	assertPathExists(t, freshSpill)
	assertPathMissing(t, staleExtract)
	assertPathExists(t, freshExtract)
}

func TestStageTaskFilesAndArchiveMatchZst(t *testing.T) {
	dataDir := t.TempDir()
	mustWriteTestFile(t, filepath.Join(dataDir, "transcripts", "exp73-main.jsonl.zst"), "zst")
	mustWriteTestFile(t, filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl"), "raw")
	mustWriteTestFile(t, filepath.Join(dataDir, "transcripts", "exp73-main.jsonl.bak"), "keep-bak")
	mustWriteTestFile(t, filepath.Join(dataDir, "transcripts", "exp74-main.jsonl.zst"), "keep-other")

	stage, err := stageTaskArchiveFiles(dataDir, 1, "73", 73)
	if err != nil {
		t.Fatal(err)
	}
	assertPathMissing(t, filepath.Join(dataDir, "transcripts", "exp73-main.jsonl.zst"))
	assertPathMissing(t, filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl"))
	assertPathExists(t, filepath.Join(dataDir, "transcripts", "exp73-main.jsonl.bak"))
	assertPathExists(t, filepath.Join(dataDir, "transcripts", "exp74-main.jsonl.zst"))
	if err := stage.rollback(); err != nil {
		t.Fatal(err)
	}
	assertPathExists(t, filepath.Join(dataDir, "transcripts", "exp73-main.jsonl.zst"))
	assertPathExists(t, filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl"))

	deleted, err := deleteTaskFiles(dataDir, "73", 73)
	if err != nil || !deleted {
		t.Fatalf("deleteTaskFiles deleted=%v err=%v", deleted, err)
	}
	assertPathMissing(t, filepath.Join(dataDir, "transcripts", "exp73-main.jsonl.zst"))
	assertPathMissing(t, filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl"))
	assertPathExists(t, filepath.Join(dataDir, "transcripts", "exp73-main.jsonl.bak"))
	assertPathExists(t, filepath.Join(dataDir, "transcripts", "exp74-main.jsonl.zst"))
}

func TestPostGCEndpointAndOrphanSpillAndDoneAsyncCompress(t *testing.T) {
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		pgdb.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })

	taskDone, err := m.CreateTask("gc done task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskPaused, err := m.CreateTask("gc paused task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(taskDone.ID, DeleteTaskOptions{DeleteFiles: true})
		_, _ = m.DeleteTask(taskPaused.ID, DeleteTaskOptions{DeleteFiles: true})
	})

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), dataDir, t.TempDir())
	defer stopTestServer(t, s, cancel)

	// Write a transcript for taskDone, then mark taskDone as "done" -> should async compress!
	tx := s.sharedTranscriptStore()
	doneTxPath := tx.MainPath(fmt.Sprintf("exp%d-main", taskDone.ExpID))
	w := tx.NewWriter(fmt.Sprintf("exp%d-main", taskDone.ExpID), "")
	w.RecordMessage(llm.UserText(strings.Repeat("done task log ", 40)), llm.Usage{})
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(taskDone.ID, "done"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, zstErr := os.Stat(doneTxPath + ".zst")
		_, rawErr := os.Stat(doneTxPath)
		if zstErr == nil && os.IsNotExist(rawErr) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	assertPathExists(t, doneTxPath+".zst")
	assertPathMissing(t, doneTxPath)

	// Pause taskPaused so default GC leaves it untouched.
	if err := m.SetTaskStatus(taskPaused.ID, "paused"); err != nil {
		t.Fatal(err)
	}

	// Create scratch + rescued artifacts on taskDone, scratch on taskPaused, and an orphan spill dir.
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", taskDone.ID, "uploads", "u.txt"), "keep")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", taskDone.ID, "i1", "decomp", "tmp.bin"), "scratch")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", taskDone.ID, "i1", "artifacts", "report.png"), "png")
	mustWriteTestFile(t, filepath.Join(dataDir, "tasks", taskPaused.ID, "i2", "decomp", "keep.bin"), "paused-scratch")
	mustWriteTestFile(t, filepath.Join(dataDir, "spill", "tasks", "999999", "orphan.txt"), "orphan")

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	postGC := func(query string) StorageGCResult {
		req := httptest.NewRequest(http.MethodPost, "/api/gc"+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/gc%s status=%d body=%s", query, rec.Code, rec.Body.String())
		}
		var out StorageGCResult
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode /api/gc response: %v (%s)", err, rec.Body.String())
		}
		return out
	}

	// Without ?force=1, done task is within 24h grace, so only orphan spill dir is removed.
	r1 := postGC("")
	if r1.SpillDirsRemoved != 1 || r1.TaskScratchDirsRemoved != 0 || r1.Removed != 1 {
		t.Fatalf("default /api/gc unexpected result: %+v", r1)
	}
	assertPathMissing(t, filepath.Join(dataDir, "spill", "tasks", "999999"))
	assertPathExists(t, filepath.Join(dataDir, "tasks", taskDone.ID, "i1", "decomp", "tmp.bin"))

	// With ?force=1, taskDone scratch is pruned & artifacts rescued; taskPaused stays untouched.
	r2 := postGC("?force=1")
	if r2.TaskScratchDirsRemoved != 1 || r2.RescuedArtifacts != 1 || r2.Removed != 1 {
		t.Fatalf("force /api/gc unexpected result: %+v", r2)
	}
	assertPathMissing(t, filepath.Join(dataDir, "tasks", taskDone.ID, "i1"))
	assertPathExists(t, filepath.Join(dataDir, "tasks", taskDone.ID, "uploads", "u.txt"))
	assertPathExists(t, filepath.Join(dataDir, "tasks", taskDone.ID, "artifacts", "i1", "report.png"))
	assertPathExists(t, filepath.Join(dataDir, "tasks", taskPaused.ID, "i2", "decomp", "keep.bin"))
}

func TestDeleteConversationCleansSessionDirAndTranscripts(t *testing.T) {
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		pgdb.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })

	conv, err := m.pg.CreateConversation("assistant", "gc delete test", nil)
	if err != nil {
		t.Fatal(err)
	}
	otherConv, err := m.pg.CreateConversation("assistant", "gc keep other", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.DeleteConversation(conv.ID)
		_ = m.pg.DeleteConversation(otherConv.ID)
	})

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), dataDir, t.TempDir())
	defer stopTestServer(t, s, cancel)

	busyKey := s.convBusyKey(conv.ID)
	otherKey := s.convBusyKey(otherConv.ID)

	mustWriteTestFile(t, filepath.Join(dataDir, "sessions", busyKey, "notes.txt"), "note")
	mustWriteTestFile(t, filepath.Join(agent.SessionSpillDir(dataDir, busyKey), "out.txt"), "spill")
	mustWriteTestFile(t, filepath.Join(dataDir, "transcripts", busyKey+".jsonl"), "{}\n")
	mustWriteTestFile(t, filepath.Join(dataDir, "transcripts", busyKey+".jsonl.zst"), "zst")
	mustWriteTestFile(t, filepath.Join(dataDir, "transcripts", busyKey, "subagents", "agent-1.jsonl"), "{}\n")

	mustWriteTestFile(t, filepath.Join(dataDir, "sessions", otherKey, "notes.txt"), "keep")
	mustWriteTestFile(t, filepath.Join(dataDir, "transcripts", otherKey+".jsonl"), "{}\n")

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/conversations/"+strconv.FormatInt(conv.ID, 10), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/conversations/%d status=%d body=%s", conv.ID, rec.Code, rec.Body.String())
	}

	assertPathMissing(t, filepath.Join(dataDir, "sessions", busyKey))
	assertPathMissing(t, agent.SessionSpillDir(dataDir, busyKey))
	assertPathMissing(t, filepath.Join(dataDir, "transcripts", busyKey+".jsonl"))
	assertPathMissing(t, filepath.Join(dataDir, "transcripts", busyKey+".jsonl.zst"))
	assertPathMissing(t, filepath.Join(dataDir, "transcripts", busyKey))

	assertPathExists(t, filepath.Join(dataDir, "sessions", otherKey, "notes.txt"))
	assertPathExists(t, filepath.Join(dataDir, "transcripts", otherKey+".jsonl"))
}
