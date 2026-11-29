package server

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPromoteDraftUploadsMovesRewritesAndCleans(t *testing.T) {
	workDir := t.TempDir()
	draftID := "f78a5010-0573-4874-a0f0-bc7b9d921d81"
	draftUploads := filepath.Join(workDir, "drafts", draftID, "uploads")
	if err := os.MkdirAll(draftUploads, 0o755); err != nil {
		t.Fatal(err)
	}

	f1 := filepath.Join(draftUploads, "00-LEIA-PRIMEIRO.md")
	f2 := filepath.Join(draftUploads, "01 escopo (v2).md")
	if err := os.WriteFile(f1, []byte("# Briefing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte("# Scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Plant an external secret + symlink inside draft uploads; must NOT be promoted.
	secretFile := filepath.Join(workDir, "jwt.key")
	if err := os.WriteFile(secretFile, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	symLink := filepath.Join(draftUploads, "evil.md")
	if runtime.GOOS != "windows" {
		if err := os.Symlink(secretFile, symLink); err != nil {
			t.Fatal(err)
		}
	}

	// Repeat f1 twice (matching Task 1's repeated paths) plus reference the symlink.
	desc := "Audit target"
	goal := "Read attached docs:\n- " + f1 + " (3.9 KB)\n- " + f2 + " (1.0 KB)\nAgain: " + f1 + "\nLink: " + symLink

	got, changed, err := promoteDraftUploads(workDir, 42, desc, goal)
	if err != nil {
		t.Fatalf("promoteDraftUploads: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}

	wantF1 := filepath.Join(workDir, "tasks", "42", "uploads", "00-LEIA-PRIMEIRO.md")
	wantF2 := filepath.Join(workDir, "tasks", "42", "uploads", "01 escopo (v2).md")

	if got[0] != desc {
		t.Errorf("desc unexpectedly changed: %q", got[0])
	}
	if strings.Contains(got[1], f1) || strings.Contains(got[1], f2) {
		t.Errorf("goal still contains old draft paths: %s", got[1])
	}
	if strings.Count(got[1], wantF1) != 2 {
		t.Errorf("expected both occurrences of f1 rewritten to %s, got: %s", wantF1, got[1])
	}
	if !strings.Contains(got[1], wantF2) {
		t.Errorf("expected f2 rewritten to %s, got: %s", wantF2, got[1])
	}
	if runtime.GOOS != "windows" {
		if _, err := os.Stat(filepath.Join(workDir, "tasks", "42", "uploads", "evil.md")); !os.IsNotExist(err) {
			t.Fatalf("symlink upload should not have been promoted")
		}
		if !strings.Contains(got[1], symLink) {
			t.Errorf("symlink path should not have been rewritten")
		}
	}

	if b, err := os.ReadFile(wantF1); err != nil || string(b) != "# Briefing\n" {
		t.Fatalf("promoted f1 mismatch: %q %v", b, err)
	}
	if b, err := os.ReadFile(wantF2); err != nil || string(b) != "# Scope\n" {
		t.Fatalf("promoted f2 mismatch: %q %v", b, err)
	}
	if _, err := os.Stat(f1); !os.IsNotExist(err) {
		t.Errorf("old draft f1 still exists after promotion")
	}

	// Idempotent second call must be a no-op.
	got2, changed2, err := promoteDraftUploads(workDir, 42, got[0], got[1])
	if err != nil || changed2 || got2[1] != got[1] {
		t.Fatalf("second promoteDraftUploads should be no-op: changed=%v err=%v", changed2, err)
	}
}

func TestPromoteDraftUploadsEmptyDirCleanedAutomatically(t *testing.T) {
	workDir := t.TempDir()
	draftID := "98abcd06-49c3-47c4-99ae-c5df4ce1a566"
	draftUploads := filepath.Join(workDir, "drafts", draftID, "uploads")
	if err := os.MkdirAll(draftUploads, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(draftUploads, "notes.md")
	if err := os.WriteFile(f, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, changed, err := promoteDraftUploads(workDir, 7, "desc", "see "+f)
	if err != nil || !changed {
		t.Fatalf("promoteDraftUploads: changed=%v err=%v", changed, err)
	}
	if _, err := os.Stat(filepath.Join(workDir, "drafts", draftID)); !os.IsNotExist(err) {
		t.Errorf("empty draft directory should be removed after promoting all files")
	}
	want := filepath.Join(workDir, "tasks", "7", "uploads", "notes.md")
	if got[1] != "see "+want {
		t.Fatalf("got %q, want %q", got[1], "see "+want)
	}
}

func TestPromoteDraftUploadsOnCreateTaskWithOptions(t *testing.T) {
	workDir := t.TempDir()
	m, err := NewManager(workDir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	draftID := "create-task-draft-test"
	draftUploads := filepath.Join(workDir, "drafts", draftID, "uploads")
	if err := os.MkdirAll(draftUploads, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(draftUploads, "00-LEIA-PRIMEIRO.md")
	if err := os.WriteFile(src, []byte("briefing content"), 0o644); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTaskWithOptions("draft promote integration", "Read "+src, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	want := filepath.Join(workDir, "tasks", task.ID, "uploads", "00-LEIA-PRIMEIRO.md")
	if task.Goal != "Read "+want {
		t.Fatalf("in-memory task.Goal = %q, want %q", task.Goal, "Read "+want)
	}
	if b, err := os.ReadFile(want); err != nil || string(b) != "briefing content" {
		t.Fatalf("promoted file mismatch: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(workDir, "drafts", draftID)); !os.IsNotExist(err) {
		t.Errorf("empty draft dir was not cleaned up")
	}
}
