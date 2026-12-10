package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestChatUploadRootConfinementRejectsCrossTaskAndLocalSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires unix symlinks")
	}

	t.Run("uploads symlink pointing to another task inside workDir rejected", func(t *testing.T) {
		workDir := t.TempDir()
		otherUploads := filepath.Join(workDir, "tasks", "99", "main", "uploads")
		if err := os.MkdirAll(otherUploads, 0o755); err != nil {
			t.Fatal(err)
		}
		draftDir := filepath.Join(workDir, "drafts", "draft-cross")
		if err := os.MkdirAll(draftDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(otherUploads, filepath.Join(draftDir, "uploads")); err != nil {
			t.Fatal(err)
		}

		s := &Server{m: &Manager{dir: workDir}}
		rec := httptest.NewRecorder()
		s.chatUpload(rec, multipartUploadRequest(t, "/api/chat/upload?scope=staging&id=draft-cross", "cross.txt", "secret"))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid upload path") {
			t.Fatalf("status=%d body=%q, want 400 invalid upload path", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(otherUploads, "cross.txt")); !os.IsNotExist(err) {
			t.Fatalf("upload followed symlink into another task: %v", err)
		}
	})

	t.Run("task scope uploads symlink pointing to another task rejected", func(t *testing.T) {
		workDir := t.TempDir()
		task7Main := filepath.Join(workDir, "tasks", "7", "main")
		otherUploads := filepath.Join(workDir, "tasks", "8", "main", "uploads")
		if err := os.MkdirAll(task7Main, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(otherUploads, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(otherUploads, filepath.Join(task7Main, "uploads")); err != nil {
			t.Fatal(err)
		}

		m := &Manager{dir: workDir, tasks: map[string]*Task{"7": {ID: "7"}}}
		s := &Server{m: m, engine: NewEngine(m)}
		rec := httptest.NewRecorder()
		s.chatUpload(rec, multipartUploadRequest(t, "/api/chat/upload?scope=task&id=7", "pwn.txt", "payload"))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid upload path") {
			t.Fatalf("status=%d body=%q, want 400 invalid upload path", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(otherUploads, "pwn.txt")); !os.IsNotExist(err) {
			t.Fatalf("task upload escaped into task 8: %v", err)
		}
	})

	t.Run("base dir symlink pointing to another task rejected", func(t *testing.T) {
		workDir := t.TempDir()
		otherTask := filepath.Join(workDir, "tasks", "55", "main")
		if err := os.MkdirAll(otherTask, 0o755); err != nil {
			t.Fatal(err)
		}
		draftsRoot := filepath.Join(workDir, "drafts")
		if err := os.MkdirAll(draftsRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(otherTask, filepath.Join(draftsRoot, "draft-base-link")); err != nil {
			t.Fatal(err)
		}

		s := &Server{m: &Manager{dir: workDir}}
		rec := httptest.NewRecorder()
		s.chatUpload(rec, multipartUploadRequest(t, "/api/chat/upload?scope=staging&id=draft-base-link", "note.txt", "payload"))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid upload path") {
			t.Fatalf("status=%d body=%q, want 400 invalid upload path", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(otherTask, "uploads", "note.txt")); !os.IsNotExist(err) {
			t.Fatalf("upload followed base symlink into other task: %v", err)
		}
	})

	t.Run("saveUploadExclusiveInRoot refuses symlink target file", func(t *testing.T) {
		workDir := t.TempDir()
		realWork, err := resolveRealRoot(workDir)
		if err != nil {
			t.Fatal(err)
		}
		uploadsDir := filepath.Join(realWork, "drafts", "d1", "uploads")
		otherFile := filepath.Join(realWork, "tasks", "99", "main", "target.txt")
		if err := os.MkdirAll(uploadsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(otherFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(otherFile, []byte("ORIGINAL"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(otherFile, filepath.Join(uploadsDir, "evil.txt")); err != nil {
			t.Fatal(err)
		}
		uploadsRoot, err := os.OpenRoot(uploadsDir)
		if err != nil {
			t.Fatal(err)
		}
		defer uploadsRoot.Close()

		req := multipartUploadRequest(t, "/api/chat/upload?scope=staging&id=d1", "evil.txt", "OVERWRITTEN")
		if err := req.ParseMultipartForm(1 << 20); err != nil {
			t.Fatal(err)
		}
		defer req.MultipartForm.RemoveAll()
		hdr := req.MultipartForm.File["file"][0]

		if err := saveUploadExclusiveInRoot(uploadsRoot, "evil.txt", hdr); err == nil {
			t.Fatal("expected saveUploadExclusiveInRoot to refuse symlink target")
		}
		got, err := os.ReadFile(otherFile)
		if err != nil || string(got) != "ORIGINAL" {
			t.Fatalf("target file modified=%q err=%v", got, err)
		}
	})

	t.Run("valid session upload writes 0600 file inside uploads", func(t *testing.T) {
		workDir := t.TempDir()
		realWork, err := resolveRealRoot(workDir)
		if err != nil {
			t.Fatal(err)
		}
		s := &Server{m: &Manager{dir: workDir}}
		rec := httptest.NewRecorder()
		s.chatUpload(rec, multipartUploadRequest(t, "/api/chat/upload?scope=session&id=sess1", "evidence.txt", "clean-data"))
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		saved := filepath.Join(realWork, "sessions", "sess1", "uploads", "evidence.txt")
		fi, err := os.Stat(saved)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode=%v, want 0600", fi.Mode().Perm())
		}
		if got, err := os.ReadFile(saved); err != nil || string(got) != "clean-data" {
			t.Fatalf("content=%q err=%v", got, err)
		}
	})

	t.Run("symlinked tasks or sessions parent does not create outside directory before rejection", func(t *testing.T) {
		workDir := t.TempDir()
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(workDir, "tasks")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(workDir, "sessions")); err != nil {
			t.Fatal(err)
		}
		m := &Manager{dir: workDir, tasks: map[string]*Task{"7": {ID: "7"}}}
		s := &Server{m: m, engine: NewEngine(m)}

		rec := httptest.NewRecorder()
		s.chatUpload(rec, multipartUploadRequest(t, "/api/chat/upload?scope=task&id=7", "evil.txt", "payload"))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid upload path") {
			t.Fatalf("task status=%d body=%q, want 400 invalid upload path", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(outside, "7")); !os.IsNotExist(err) {
			t.Fatalf("chatUpload created outside task dir through tasks symlink: %v", err)
		}

		rec2 := httptest.NewRecorder()
		s.chatUpload(rec2, multipartUploadRequest(t, "/api/chat/upload?scope=session&id=sess-escape", "evil.txt", "payload"))
		if rec2.Code != http.StatusBadRequest || !strings.Contains(rec2.Body.String(), "invalid upload path") {
			t.Fatalf("session status=%d body=%q, want 400 invalid upload path", rec2.Code, rec2.Body.String())
		}
		if _, err := os.Stat(filepath.Join(outside, "sess-escape")); !os.IsNotExist(err) {
			t.Fatalf("chatUpload created outside session dir through sessions symlink: %v", err)
		}
	})
}
