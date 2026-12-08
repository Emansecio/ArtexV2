package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestReferenceDirAdmissionAndDenyList(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	workspace := filepath.Join(home, "workspace")
	dataDir := filepath.Join(workspace, "data")
	keyDir := filepath.Join(home, "projects", "artex-dev")
	validAppA := filepath.Join(home, "projects", "a", "app")
	validAppB := filepath.Join(home, "projects", "b", "app")
	regularFile := filepath.Join(home, "projects", "note.txt")

	for _, dir := range []string{
		dataDir,
		keyDir,
		validAppA,
		validAppB,
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".gnupg"),
		filepath.Join(home, "Library", "Keychains"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(regularFile, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}

	validLink := filepath.Join(home, "projects", "app-link")
	if err := os.Symlink(validAppA, validLink); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	evilLink := filepath.Join(home, "projects", "ssh-link")
	if err := os.Symlink(filepath.Join(home, ".ssh"), evilLink); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", home)
	t.Setenv("ARTEX_REFERENCE_DIR_ROOTS", "")
	t.Setenv("ARTEX_JWT_KEY_DIR", "")

	s := &Server{dataDir: dataDir, keyDir: keyDir}

	// Valid folder, symlink to valid folder (deduped), and collision alias suffix.
	dirs, err := s.validateReferenceDirs([]string{validAppA, validLink, validAppB}, true)
	if err != nil {
		t.Fatalf("validateReferenceDirs valid failed: %v", err)
	}
	if len(dirs) != 2 {
		t.Fatalf("expected 2 deduped dirs, got %d: %+v", len(dirs), dirs)
	}
	if dirs[0].Alias != "app" || dirs[1].Alias != "app-2" || !dirs[0].ReadOnly || !dirs[1].ReadOnly {
		t.Fatalf("unexpected aliases/read_only: %+v", dirs)
	}

	// Dev repo holding fallback keyDir is allowed as a folder, while secret files are explicitly listed.
	if _, err := s.validateReferenceDirs([]string{keyDir}, true); err != nil {
		t.Fatalf("expected fallback keyDir project folder to be admissible in dev mode, got: %v", err)
	}
	secrets := sensitiveArtexSecretFiles(keyDir, filepath.Join(keyDir, "config.json"))
	joinedSecrets := strings.Join(secrets, "\n")
	for _, wantName := range []string{"jwt.key", "secret.key", "config.json"} {
		if !strings.Contains(joinedSecrets, wantName) {
			t.Fatalf("sensitiveArtexSecretFiles missing %s: %v", wantName, secrets)
		}
	}

	// Deny-list checks.
	rejected := []string{
		"/",
		home,
		"~",
		"~/.ssh",
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".gnupg"),
		filepath.Join(home, "Library", "Keychains"),
		dataDir,
		workspace, // ancestor containing dataDir
		evilLink,  // symlink resolving to ~/.ssh
		"/etc",
		"/var",
		regularFile,
		filepath.Join(home, "does-not-exist"),
		"",
		"relative/path",
		validAppA + "\x00bad",
	}
	for _, bad := range rejected {
		if got, err := s.validateReferenceDirs([]string{bad}, true); err == nil {
			t.Errorf("expected rejection for %q, got %+v", bad, got)
		}
	}

	// Over MaxTaskReferenceDirs rejected.
	var tooMany []string
	for i := 0; i <= db.MaxTaskReferenceDirs; i++ {
		p := filepath.Join(home, "projects", fmt.Sprintf("p%d", i))
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		tooMany = append(tooMany, p)
	}
	if _, err := s.validateReferenceDirs(tooMany, true); err == nil {
		t.Fatal("expected rejection when exceeding MaxTaskReferenceDirs")
	}

	// Explicit ARTEX_JWT_KEY_DIR is denied.
	explicitKeyDir := filepath.Join(home, "explicit-keys")
	if err := os.MkdirAll(explicitKeyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_JWT_KEY_DIR", explicitKeyDir)
	if _, err := s.validateReferenceDirs([]string{explicitKeyDir}, true); err == nil {
		t.Fatal("expected explicit ARTEX_JWT_KEY_DIR to be denied")
	}
	t.Setenv("ARTEX_JWT_KEY_DIR", "")

	// Non-loopback requests require ARTEX_REFERENCE_DIR_ROOTS.
	if _, err := s.validateReferenceDirs([]string{validAppA}, false); err == nil {
		t.Fatal("expected non-loopback request without ARTEX_REFERENCE_DIR_ROOTS to fail")
	}
	t.Setenv("ARTEX_REFERENCE_DIR_ROOTS", filepath.Join(home, "projects", "a"))
	if _, err := s.validateReferenceDirs([]string{validAppA}, false); err != nil {
		t.Fatalf("expected non-loopback within ARTEX_REFERENCE_DIR_ROOTS to succeed: %v", err)
	}
	if _, err := s.validateReferenceDirs([]string{validAppB}, false); err == nil {
		t.Fatal("expected path outside ARTEX_REFERENCE_DIR_ROOTS to fail")
	}
}

func TestFSCompleteEndpoint(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	base := t.TempDir()
	home := filepath.Join(base, "home")
	projDir := filepath.Join(home, "projects")
	appDir := filepath.Join(projDir, "alpha-app")
	apiDir := filepath.Join(projDir, "alpha-api")
	sshDir := filepath.Join(home, ".ssh")
	for _, d := range []string{appDir, apiDir, sshDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("HOME", home)
	t.Setenv("ARTEX_REFERENCE_DIR_ROOTS", "")
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(host, remoteAddr, target string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.Host = host
		r.RemoteAddr = remoteAddr
		r.Header.Set("Authorization", "Bearer "+token)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}

	// Direct loopback returns matching allowed subdirectories.
	rec := doReq("127.0.0.1:8797", "127.0.0.1:51234", "/api/fs/complete?q=~/projects/alpha", nil)
	if rec.Code != 200 {
		t.Fatalf("loopback fs/complete status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp fsCompleteResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Enabled || len(resp.Items) != 2 {
		t.Fatalf("unexpected fs/complete response: %+v", resp)
	}

	// Sensitive directories are filtered out even when directly matched.
	rec = doReq("127.0.0.1:8797", "127.0.0.1:51234", "/api/fs/complete?q=~/.s", nil)
	if rec.Code != 200 {
		t.Fatalf("status=%d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 0 {
		t.Fatalf("expected .ssh to be filtered from fs/complete, got %+v", resp.Items)
	}

	// Cross-site, proxied, and remote requests are blocked with 403 when ARTEX_REFERENCE_DIR_ROOTS is unset.
	for name, tc := range map[string]struct {
		host   string
		remote string
		hdr    map[string]string
	}{
		"cross-site": {"127.0.0.1:8797", "127.0.0.1:51234", map[string]string{"Sec-Fetch-Site": "cross-site"}},
		"proxy":      {"127.0.0.1:8797", "127.0.0.1:51234", map[string]string{"X-Forwarded-For": "8.8.8.8"}},
		"remote":     {"artex.example.com", "203.0.113.10:4444", nil},
	} {
		rec := doReq(tc.host, tc.remote, "/api/fs/complete?q=~/projects/", tc.hdr)
		if rec.Code != 403 {
			t.Errorf("%s: got status %d, want 403 (body=%s)", name, rec.Code, rec.Body.String())
		}
	}

	// With ARTEX_REFERENCE_DIR_ROOTS configured, remote request succeeds scoped to allowlist.
	t.Setenv("ARTEX_REFERENCE_DIR_ROOTS", projDir)
	rec = doReq("artex.example.com", "203.0.113.10:4444", "/api/fs/complete?q=", nil)
	if rec.Code != 200 {
		t.Fatalf("remote with ARTEX_REFERENCE_DIR_ROOTS status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 1 || !strings.HasSuffix(resp.Items[0].Path, "projects") {
		t.Fatalf("expected allowed root item, got %+v", resp.Items)
	}
}
