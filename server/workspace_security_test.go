package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWorkspaceDeniesArchivesSubtreeAndUsesRootConfinement(t *testing.T) {
	rawDir := t.TempDir()
	realDir, err := resolveRealRoot(rawDir)
	if err != nil {
		t.Fatal(err)
	}
	// Exercise both symlinked workspace roots (like macOS /var -> /private/var) and nested archives.
	stagingPayload := filepath.Join(realDir, "archives", "tasks", ".staging", "1", "payload", "files")
	if err := os.MkdirAll(stagingPayload, 0o755); err != nil {
		t.Fatal(err)
	}
	stagedSecret := filepath.Join(stagingPayload, "secret.txt")
	if err := os.WriteFile(stagedSecret, []byte("ARCHIVE_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	archiveBundle := filepath.Join(realDir, "archives", "tasks", "task-1-1.tar.zst")
	if err := os.WriteFile(archiveBundle, []byte("BUNDLE"), 0o600); err != nil {
		t.Fatal(err)
	}
	allowedSibling := filepath.Join(realDir, "archivesX")
	if err := os.MkdirAll(allowedSibling, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(allowedSibling, "notes.txt"), []byte("OK"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: rawDir}}

	deniedPaths := []string{
		"archives",
		"archives/tasks",
		"archives/tasks/.staging",
		"archives/tasks/.staging/1/payload/files/secret.txt",
		"archives/tasks/task-1-1.tar.zst",
		"ARCHIVES/tasks/task-1-1.tar.zst",
		"archives.",
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(realDir, "archives"), filepath.Join(realDir, "archive-alias")); err == nil {
			deniedPaths = append(deniedPaths, "archive-alias", "archive-alias/tasks/task-1-1.tar.zst")
		}
	}

	for _, p := range deniedPaths {
		t.Run("deny_"+p, func(t *testing.T) {
			if _, ok := s.wsResolveConfined(p); ok {
				t.Fatalf("wsResolveConfined(%q) succeeded, want refusal", p)
			}
			rr := httptest.NewRecorder()
			s.wsRead(rr, httptest.NewRequest(http.MethodGet, "/api/workspace/read?path="+url.QueryEscape(p), nil))
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("wsRead(%q) status=%d want 400", p, rr.Code)
			}
			rr = httptest.NewRecorder()
			s.wsDownload(rr, httptest.NewRequest(http.MethodGet, "/api/workspace/download?path="+url.QueryEscape(p), nil))
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("wsDownload(%q) status=%d want 400", p, rr.Code)
			}
			rr = doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": p, "content": "x"}, s.wsWrite)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("wsWrite(%q) status=%d want 400", p, rr.Code)
			}
			rr = doJSONReq(t, http.MethodPost, "/api/workspace/mkdir", map[string]string{"path": p}, s.wsMkdir)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("wsMkdir(%q) status=%d want 400", p, rr.Code)
			}
			rr = httptest.NewRecorder()
			s.wsDelete(rr, httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape(p), nil))
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("wsDelete(%q) status=%d want 400", p, rr.Code)
			}
			rr = doUploadReq(t, s, p, "evil.txt", "data")
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("wsUpload(%q) status=%d want 400", p, rr.Code)
			}
		})
	}

	t.Run("wsList hides archives and archive symlink", func(t *testing.T) {
		rr := httptest.NewRecorder()
		s.wsList(rr, httptest.NewRequest(http.MethodGet, "/api/workspace/list", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("wsList root status=%d body=%s", rr.Code, rr.Body.String())
		}
		var body struct {
			Entries []wsEntry `json:"entries"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		foundSibling := false
		for _, e := range body.Entries {
			if e.Name == "archives" || e.Name == "archive-alias" {
				t.Fatalf("wsList exposed denied entry %q", e.Name)
			}
			if e.Name == "archivesX" {
				foundSibling = true
			}
		}
		if !foundSibling {
			t.Fatalf("expected non-denied sibling archivesX in wsList, got %+v", body.Entries)
		}
	})

	t.Run("root operations succeed via os.Root", func(t *testing.T) {
		rr := doJSONReq(t, http.MethodPost, "/api/workspace/mkdir", map[string]string{"path": "proj/nested"}, s.wsMkdir)
		if rr.Code != http.StatusOK {
			t.Fatalf("wsMkdir status=%d body=%s", rr.Code, rr.Body.String())
		}
		rr = doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": "proj/nested/hello.txt", "content": "hello root"}, s.wsWrite)
		if rr.Code != http.StatusOK {
			t.Fatalf("wsWrite status=%d body=%s", rr.Code, rr.Body.String())
		}
		rr = httptest.NewRecorder()
		s.wsRead(rr, httptest.NewRequest(http.MethodGet, "/api/workspace/read?path=proj/nested/hello.txt", nil))
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "hello root") {
			t.Fatalf("wsRead status=%d body=%s", rr.Code, rr.Body.String())
		}
		rr = httptest.NewRecorder()
		s.wsDownload(rr, httptest.NewRequest(http.MethodGet, "/api/workspace/download?path=proj/nested/hello.txt", nil))
		if rr.Code != http.StatusOK || rr.Body.String() != "hello root" {
			t.Fatalf("wsDownload status=%d body=%q", rr.Code, rr.Body.String())
		}
		rr = doUploadReq(t, s, "proj/nested", "up.txt", "uploaded")
		if rr.Code != http.StatusOK {
			t.Fatalf("wsUpload status=%d body=%s", rr.Code, rr.Body.String())
		}
		if got, err := os.ReadFile(filepath.Join(realDir, "proj", "nested", "up.txt")); err != nil || string(got) != "uploaded" {
			t.Fatalf("uploaded file=%q err=%v", got, err)
		}
		rr = httptest.NewRecorder()
		s.wsDelete(rr, httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path=proj/nested/up.txt", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("wsDelete status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Stat(filepath.Join(realDir, "proj", "nested", "up.txt")); !os.IsNotExist(err) {
			t.Fatalf("deleted file still exists: %v", err)
		}
	})

	t.Run("mkdirAllInRoot rejects symlink segment", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink test requires unix symlinks")
		}
		if err := os.MkdirAll(filepath.Join(realDir, "target"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(realDir, "target"), filepath.Join(realDir, "symdir")); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(realDir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		if err := mkdirAllInRoot(root, "symdir/child", 0o755); err == nil {
			t.Fatal("expected mkdirAllInRoot to reject symlink segment")
		}
	})

	t.Run("wsUpload rejects backslash path traversal in filename", func(t *testing.T) {
		if err := os.MkdirAll(filepath.Join(realDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		rr := doUploadReq(t, s, "", `sub\evil.txt`, "pwn")
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("wsUpload backslash filename status=%d body=%s, want 400", rr.Code, rr.Body.String())
		}
		if _, err := os.Stat(filepath.Join(realDir, "sub", "evil.txt")); !os.IsNotExist(err) {
			t.Fatalf("wsUpload wrote sub/evil.txt via backslash filename: %v", err)
		}
	})
}
