package server

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
)

func TestTaskArchivePackageFilesRoundTrip(t *testing.T) {
	dataDir := t.TempDir()
	taskID := "42"
	explorationID := int64(73)
	// The task directory packs whole: the main agent's run directory and a worker's.
	taskFile := filepath.Join(dataDir, "tasks", taskID, "main", "uploads", "evidence.txt")
	workerFile := filepath.Join(dataDir, "tasks", taskID, "i7", "notes.txt")
	// The task's command-output spills are packed with it, and those of another task stay.
	spillFile := filepath.Join(agent.TaskSpillDir(dataDir, taskID), "output-1-1.txt")
	unrelatedSpill := filepath.Join(agent.TaskSpillDir(dataDir, "43"), "output-1-2.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker-1.jsonl")
	unrelatedTranscript := filepath.Join(dataDir, "transcripts", "exp74-worker-1.jsonl")
	for path, body := range map[string]string{
		taskFile:            "task evidence",
		workerFile:          "worker notes",
		spillFile:           "spilled output",
		unrelatedSpill:      "leave me hot",
		transcriptFile:      "transcript",
		unrelatedTranscript: "leave me hot",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, explorationID)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{taskFile, workerFile, spillFile, filepath.Dir(spillFile)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("task file %s still hot after staging: %v", path, err)
		}
	}
	if _, err := os.Stat(unrelatedSpill); err != nil {
		t.Fatalf("the spill of another task was staged: %v", err)
	}
	if _, err := os.Stat(transcriptFile); !os.IsNotExist(err) {
		t.Fatalf("task transcript still hot after staging: %v", err)
	}
	if _, err := os.Stat(unrelatedTranscript); err != nil {
		t.Fatalf("unrelated transcript was staged: %v", err)
	}

	archivePath := taskArchivePath(dataDir, 1, taskID)
	streamPath := filepath.Join(stage.payload, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))
	if err := os.MkdirAll(filepath.Dir(streamPath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	streamBody := []byte("{\"id\":1,\"raw_request\":\"large\"}\n")
	if err := os.WriteFile(streamPath, streamBody, archiveFileMode); err != nil {
		t.Fatal(err)
	}
	snapshot := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42, ExplorationID: explorationID,
		StreamedTables: map[string]string{"llm_records": pgdb.TaskArchiveLLMRecordsPath},
	}
	original, compressed, checksum, err := writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if original == 0 || compressed == 0 || checksum == "" {
		t.Fatalf("invalid package metrics original=%d compressed=%d checksum=%q", original, compressed, checksum)
	}
	if err := stage.commit(); err != nil {
		t.Fatal(err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(extracted, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))); err != nil || !bytes.Equal(got, streamBody) {
		t.Fatalf("streamed LLM archive payload=%q err=%v", got, err)
	}
	// The package holds the run directories under files/tasks/<id>/.
	for _, rel := range []string{filepath.Join("main", "uploads", "evidence.txt"), filepath.Join("i7", "notes.txt")} {
		if _, err := os.Stat(filepath.Join(extracted, "files", "tasks", taskID, rel)); err != nil {
			t.Fatalf("package entry files/tasks/%s/%s: %v", taskID, rel, err)
		}
	}
	installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 1, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	if err := installed.commit(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{taskFile: "task evidence", workerFile: "worker notes", spillFile: "spilled output", transcriptFile: "transcript"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("restored %s = %q, %v; want %q", path, got, err, want)
		}
	}
	if err := extractTaskArchivePackage(archivePath, "deadbeef", filepath.Join(dataDir, "bad-checksum")); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
}

func TestTaskArchivePackageSkipsSymlink(t *testing.T) {
	dataDir := t.TempDir()
	payload := filepath.Join(dataDir, "payload")
	if err := os.MkdirAll(payload, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(payload, "keep.txt")
	if err := os.WriteFile(regular, []byte("keep me"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	// A symlink appearing in the working directory should be skipped instead of failing the whole archive.
	if err := os.Symlink(regular, filepath.Join(payload, "link.txt")); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}

	archivePath := filepath.Join(dataDir, "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	_, _, checksum, err := writeTaskArchivePackage(archivePath, payload, snapshot)
	if err != nil {
		t.Fatalf("archive should skip symlink, not fail: %v", err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(extracted, "keep.txt")); err != nil || string(got) != "keep me" {
		t.Fatalf("regular file not archived: got=%q err=%v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(extracted, "link.txt")); !os.IsNotExist(err) {
		t.Fatalf("symlink should have been skipped, but link.txt exists: %v", err)
	}
}

func TestTaskArchiveStageJournalRollsBackInterruptedMoves(t *testing.T) {
	dataDir := t.TempDir()
	taskFile := filepath.Join(dataDir, "tasks", "42", "main", "evidence.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl")
	for _, path := range []string{taskFile, transcriptFile} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := stageTaskArchiveFiles(dataDir, 9, "42", 73)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(stage.root, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveStageJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if len(journal.Moves) != 2 {
		t.Fatalf("journal moves=%d, want 2", len(journal.Moves))
	}
	recovered := &taskArchiveFileStage{root: stage.root, payload: stage.payload, journal: journal}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{taskFile, transcriptFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("interrupted archive did not restore %s: %v", path, err)
		}
	}
}

func TestTaskArchiveRestoreJournalRollsBackInterruptedInstall(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "11-test")
	source := filepath.Join(extracted, "files", "tasks", "42", "main", "evidence.txt")
	if err := os.MkdirAll(filepath.Dir(source), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := installTaskArchiveFiles(dataDir, extracted, "42", 11, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dataDir, "tasks", "42", "main", "evidence.txt")
	if _, err := os.Stat(destination); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(extracted, "restore-journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveRestoreJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if journal.ArchiveID != 11 || len(journal.Moves) != 1 {
		t.Fatalf("unexpected restore journal: %+v", journal)
	}
	recovered := &taskArchiveRestoreFiles{extracted: extracted, moves: journal.Moves}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatalf("hot destination remains after restore rollback: %v", err)
	}
	if got, err := os.ReadFile(source); err != nil || string(got) != "evidence" {
		t.Fatalf("restore source=%q err=%v", got, err)
	}
}

func TestTaskArchiveDeletePackageCanResumeFromStagedPath(t *testing.T) {
	dataDir := t.TempDir()
	archivePath := taskArchivePath(dataDir, 21, "42")
	if err := os.MkdirAll(filepath.Dir(archivePath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	staged := archivePath + ".deleting-21"
	if err := os.WriteFile(staged, []byte("archive"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	got, moved, err := stageTaskArchivePackageDelete(archivePath, 21)
	if err != nil || !moved || got != staged {
		t.Fatalf("resume staged package path=%q moved=%v err=%v", got, moved, err)
	}
}

func TestTaskArchivePackageRejectsTraversal(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	content := []byte("escape")
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "malicious.tar.zst")
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := extractTaskArchivePackage(path, "", root); err == nil {
		t.Fatal("path traversal archive was accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("traversal wrote outside destination: %v", err)
	}
}

func TestTaskArchiveExcludesReferenceDirsAndWarnsOnMissingRestore(t *testing.T) {
	dataDir := t.TempDir()
	refDir := t.TempDir()
	refSecret := filepath.Join(refDir, "local-source.go")
	if err := os.WriteFile(refSecret, []byte("package local"), 0o600); err != nil {
		t.Fatal(err)
	}

	taskID := "88"
	taskFile := filepath.Join(dataDir, "tasks", taskID, "main", "notes.txt")
	if err := os.MkdirAll(filepath.Dir(taskFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(taskFile, []byte("task notes"), 0o600); err != nil {
		t.Fatal(err)
	}

	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, 99)
	if err != nil {
		t.Fatal(err)
	}
	archivePath := taskArchivePath(dataDir, 1, taskID)
	snapshot := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion,
		TaskID:        88,
		ExplorationID: 99,
	}
	_, _, checksum, err := writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.commit(); err != nil {
		t.Fatal(err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(extracted, "files", "local-source.go")); !os.IsNotExist(err) {
		t.Fatalf("reference dir file should not be packaged: %v", err)
	}
	if _, err := os.Stat(refSecret); err != nil {
		t.Fatalf("reference dir original file must remain untouched: %v", err)
	}

	missingDir := filepath.Join(t.TempDir(), "removed-repo")
	warnings := missingReferenceDirWarnings([]pgdb.ReferenceDir{
		{Alias: "present", HostPath: refDir, RealPath: refDir, ReadOnly: true},
		{Alias: "gone", HostPath: missingDir, RealPath: missingDir, ReadOnly: true},
	})
	if len(warnings) != 1 || !os.IsNotExist(func() error { _, err := os.Stat(missingDir); return err }()) {
		t.Fatalf("expected 1 warning for missing ref dir, got %v", warnings)
	}
}

func TestTaskArchiveStageJournalConfinementRejectsTampering(t *testing.T) {
	dataDir := t.TempDir()
	realDataDir, err := resolveRealRoot(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "host-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("HOST_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherTaskFile := filepath.Join(realDataDir, "tasks", "99", "main", "notes.txt")
	if err := os.MkdirAll(filepath.Dir(otherTaskFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherTaskFile, []byte("OTHER_TASK"), 0o600); err != nil {
		t.Fatal(err)
	}

	writeTamperedJournal := func(t *testing.T, archiveID int64, journal archiveStageJournal) (string, string) {
		t.Helper()
		stageRoot := filepath.Join(taskArchiveRoot(realDataDir), ".staging", "100")
		if archiveID != 100 {
			stageRoot = filepath.Join(taskArchiveRoot(realDataDir), ".staging", "101")
		}
		payload := filepath.Join(stageRoot, "payload")
		if err := os.MkdirAll(filepath.Join(payload, "files"), archiveDirMode); err != nil {
			t.Fatal(err)
		}
		if err := writeArchiveJournal(filepath.Join(stageRoot, "journal.json"), journal); err != nil {
			t.Fatal(err)
		}
		return stageRoot, payload
	}

	t.Run("rejects mismatched archive_id and task_id in journal.json", func(t *testing.T) {
		writeTamperedJournal(t, 100, archiveStageJournal{
			ArchiveID: 999,
			TaskID:    "42",
			Moves:     []archiveFileMove{{Source: filepath.Join(realDataDir, "tasks", "42"), Relative: filepath.Join("files", "tasks", "42")}},
		})
		if _, err := stageTaskArchiveFiles(dataDir, 100, "42", 73); err == nil {
			t.Fatal("expected mismatched archive_id journal to be rejected")
		}
		writeTamperedJournal(t, 100, archiveStageJournal{
			ArchiveID: 100,
			TaskID:    "99",
			Moves:     []archiveFileMove{{Source: filepath.Join(realDataDir, "tasks", "99"), Relative: filepath.Join("files", "tasks", "99")}},
		})
		if _, err := stageTaskArchiveFiles(dataDir, 100, "42", 73); err == nil {
			t.Fatal("expected mismatched task_id journal to be rejected")
		}
		if _, err := os.Stat(otherTaskFile); err != nil {
			t.Fatalf("other task file was moved or deleted: %v", err)
		}
	})

	t.Run("rejects arbitrary host source in applyMoves and rollbackFiles", func(t *testing.T) {
		stageRoot, payload := writeTamperedJournal(t, 101, archiveStageJournal{
			ArchiveID: 101,
			TaskID:    "42",
			Moves:     []archiveFileMove{{Source: outsideFile, Relative: filepath.Join("files", "tasks", "42")}},
		})
		if _, err := stageTaskArchiveFiles(dataDir, 101, "42", 73); err == nil {
			t.Fatal("expected arbitrary host source in journal.json to be rejected")
		}
		if got, err := os.ReadFile(outsideFile); err != nil || string(got) != "HOST_SECRET" {
			t.Fatalf("outside host file touched: %q err=%v", got, err)
		}
		stagedDummy := filepath.Join(payload, "files", "tasks", "42")
		if err := os.MkdirAll(filepath.Dir(stagedDummy), archiveDirMode); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stagedDummy, []byte("POISON"), 0o600); err != nil {
			t.Fatal(err)
		}
		stage := &taskArchiveFileStage{
			dataDir:   realDataDir,
			archiveID: 101,
			taskID:    "42",
			root:      stageRoot,
			payload:   payload,
			journal: archiveStageJournal{
				ArchiveID: 101,
				TaskID:    "42",
				Moves:     []archiveFileMove{{Source: filepath.Join(outsideDir, "dropped.txt"), Relative: filepath.Join("files", "tasks", "42")}},
			},
		}
		if err := stage.rollbackFiles(); err == nil {
			t.Fatal("expected rollbackFiles to reject outside host source")
		}
		if _, err := os.Stat(filepath.Join(outsideDir, "dropped.txt")); !os.IsNotExist(err) {
			t.Fatalf("rollbackFiles wrote outside dataDir: %v", err)
		}
	})

	t.Run("rejects traversal and non-files relative paths", func(t *testing.T) {
		for _, rel := range []string{
			"../escape",
			"files/../../escape",
			"other/tasks/42",
			"/abs/path",
		} {
			stage := &taskArchiveFileStage{
				dataDir:   realDataDir,
				archiveID: 102,
				taskID:    "42",
				root:      filepath.Join(taskArchiveRoot(realDataDir), ".staging", "102"),
				payload:   filepath.Join(taskArchiveRoot(realDataDir), ".staging", "102", "payload"),
				journal: archiveStageJournal{
					ArchiveID: 102,
					TaskID:    "42",
					Moves:     []archiveFileMove{{Source: filepath.Join(realDataDir, "tasks", "42"), Relative: rel}},
				},
			}
			if err := stage.applyMoves(); err == nil {
				t.Fatalf("applyMoves accepted unsafe relative path %q", rel)
			}
			if err := stage.rollbackFiles(); err == nil {
				t.Fatalf("rollbackFiles accepted unsafe relative path %q", rel)
			}
		}
	})

	t.Run("rejects unexpected transcript prefix or symlink source", func(t *testing.T) {
		otherTranscript := filepath.Join(realDataDir, "transcripts", "exp999-worker.jsonl")
		if err := os.MkdirAll(filepath.Dir(otherTranscript), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(otherTranscript, []byte("unrelated"), 0o600); err != nil {
			t.Fatal(err)
		}
		stage := &taskArchiveFileStage{
			dataDir:       realDataDir,
			archiveID:     103,
			taskID:        "42",
			explorationID: 73,
			root:          filepath.Join(taskArchiveRoot(realDataDir), ".staging", "103"),
			payload:       filepath.Join(taskArchiveRoot(realDataDir), ".staging", "103", "payload"),
			journal: archiveStageJournal{
				ArchiveID: 103,
				TaskID:    "42",
				Moves:     []archiveFileMove{{Source: otherTranscript, Relative: filepath.Join("files", "transcripts", "exp999-worker.jsonl")}},
			},
		}
		if err := stage.applyMoves(); err == nil {
			t.Fatal("applyMoves accepted transcript from another exploration")
		}

		symTask := filepath.Join(realDataDir, "tasks", "42")
		if err := os.Symlink(outsideDir, symTask); err == nil {
			if _, err := stageTaskArchiveFiles(dataDir, 104, "42", 73); err == nil {
				t.Fatal("stageTaskArchiveFiles accepted symlinked task directory")
			}
		}
	})
}

func TestTaskArchiveRestoreJournalConfinementRejectsTampering(t *testing.T) {
	dataDir := t.TempDir()
	realDataDir, err := resolveRealRoot(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	outsideSrc := filepath.Join(outsideDir, "host-src.txt")
	if err := os.WriteFile(outsideSrc, []byte("HOST_DATA"), 0o600); err != nil {
		t.Fatal(err)
	}

	extracted := filepath.Join(taskArchiveRoot(realDataDir), ".restore", "200-test")
	if err := os.MkdirAll(filepath.Join(extracted, "files", "tasks"), archiveDirMode); err != nil {
		t.Fatal(err)
	}

	t.Run("rollback rejects arbitrary source and destination outside confined roots", func(t *testing.T) {
		outsideTarget := filepath.Join(outsideDir, "moved.txt")
		stage := &taskArchiveRestoreFiles{
			dataDir:   realDataDir,
			archiveID: 200,
			taskID:    42,
			extracted: extracted,
			moves: []restoredArchivePath{
				{Source: outsideTarget, Destination: outsideSrc},
			},
		}
		if err := stage.rollback(); err == nil {
			t.Fatal("expected restore rollback to reject outside paths")
		}
		if _, err := os.Stat(outsideTarget); !os.IsNotExist(err) {
			t.Fatalf("restore rollback created outside target: %v", err)
		}
		if got, err := os.ReadFile(outsideSrc); err != nil || string(got) != "HOST_DATA" {
			t.Fatalf("outside source was modified: %q err=%v", got, err)
		}
	})

	t.Run("rollback rejects mismatched task destination and symlinked parent", func(t *testing.T) {
		otherTaskDir := filepath.Join(realDataDir, "tasks", "99")
		if err := os.MkdirAll(otherTaskDir, 0o755); err != nil {
			t.Fatal(err)
		}
		stage := &taskArchiveRestoreFiles{
			dataDir:   realDataDir,
			archiveID: 200,
			taskID:    42,
			extracted: extracted,
			moves: []restoredArchivePath{
				{Source: filepath.Join(extracted, "files", "tasks", "42"), Destination: otherTaskDir},
			},
		}
		if err := stage.rollback(); err == nil {
			t.Fatal("expected restore rollback to reject cross-task move")
		}
		if _, err := os.Stat(otherTaskDir); err != nil {
			t.Fatalf("other task dir was removed: %v", err)
		}

		symParent := filepath.Join(realDataDir, "tasks", "42")
		if err := os.Symlink(outsideDir, symParent); err == nil {
			symStage := &taskArchiveRestoreFiles{
				dataDir:   realDataDir,
				archiveID: 200,
				taskID:    42,
				extracted: extracted,
				moves: []restoredArchivePath{
					{Source: filepath.Join(extracted, "files", "tasks", "42"), Destination: symParent},
				},
			}
			if err := symStage.rollback(); err == nil {
				t.Fatal("expected restore rollback to reject symlink destination")
			}
		}
	})

	t.Run("recoverTaskArchiveRestoreStages rejects invalid identity symlink journal and tampered moves without PG", func(t *testing.T) {
		badIDDir := filepath.Join(taskArchiveRoot(realDataDir), ".restore", "201-bad-id")
		if err := os.MkdirAll(badIDDir, archiveDirMode); err != nil {
			t.Fatal(err)
		}
		if err := writeArchiveJournal(filepath.Join(badIDDir, "restore-journal.json"), archiveRestoreJournal{
			ArchiveID: 0,
			TaskID:    42,
			Moves:     []restoredArchivePath{{Source: filepath.Join(outsideDir, "drop"), Destination: outsideSrc}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := recoverTaskArchiveRestoreStages(dataDir, nil); err == nil {
			t.Fatal("expected recoverTaskArchiveRestoreStages to reject non-positive archive_id")
		}
		if err := os.RemoveAll(badIDDir); err != nil {
			t.Fatal(err)
		}

		badMoveDir := filepath.Join(taskArchiveRoot(realDataDir), ".restore", "202-bad-move")
		if err := os.MkdirAll(badMoveDir, archiveDirMode); err != nil {
			t.Fatal(err)
		}
		if err := writeArchiveJournal(filepath.Join(badMoveDir, "restore-journal.json"), archiveRestoreJournal{
			ArchiveID: 202,
			TaskID:    42,
			Moves:     []restoredArchivePath{{Source: filepath.Join(outsideDir, "drop"), Destination: outsideSrc}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := recoverTaskArchiveRestoreStages(dataDir, nil); err == nil {
			t.Fatal("expected recoverTaskArchiveRestoreStages to reject tampered move before PG")
		}
		if err := os.RemoveAll(badMoveDir); err != nil {
			t.Fatal(err)
		}

		symJournalDir := filepath.Join(taskArchiveRoot(realDataDir), ".restore", "203-sym-journal")
		if err := os.MkdirAll(symJournalDir, archiveDirMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideSrc, filepath.Join(symJournalDir, "restore-journal.json")); err == nil {
			if err := recoverTaskArchiveRestoreStages(dataDir, nil); err == nil {
				t.Fatal("expected recoverTaskArchiveRestoreStages to reject symlinked restore-journal.json")
			}
		}
	})
}
