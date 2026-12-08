package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestCloneReferenceDirTool(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "5", "i1")
	refDir := filepath.Join(t.TempDir(), "sample-repo")
	outsideDir := t.TempDir()
	for _, d := range []string{runDir, filepath.Join(refDir, "services", "api"), filepath.Join(refDir, "node_modules", "pkg"), outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(refDir, "root.txt"), []byte("root-orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(refDir, "services", "api", "app.go"), []byte("package api\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(refDir, "node_modules", "pkg", "index.js"), []byte("heavy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	jwtFile := filepath.Join(refDir, "jwt.key")
	if err := os.WriteFile(jwtFile, []byte("SECRET_JWT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(outsideFile, filepath.Join(refDir, "escape-link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDir, filepath.Join(refDir, "escape-dir")); err != nil {
			t.Fatal(err)
		}
	}

	realRef, err := filepath.EvalSymlinks(refDir)
	if err != nil {
		t.Fatal(err)
	}
	mounts := ToReferenceMounts([]db.ReferenceDir{{
		Alias:    "sample-repo",
		HostPath: refDir,
		RealPath: realRef,
		ReadOnly: true,
	}})
	ctx := WithReferenceMounts(context.Background(), mounts, []string{jwtFile})
	tsx := &ToolSet{workBase: base}
	cloneTool := tsx.cloneReferenceDir()
	tc := &actool.ToolContext{WorkingDir: runDir}

	callClone := func(in map[string]any) actool.Result {
		t.Helper()
		raw, _ := json.Marshal(in)
		res, err := cloneTool.Call(ctx, raw, tc)
		if err != nil {
			t.Fatalf("clone_reference_dir(%v): %v", in, err)
		}
		return res
	}

	// 1. Full clone to <runDir>/refs-work/sample-repo.
	res := callClone(map[string]any{"alias": "sample-repo"})
	if res.IsError {
		t.Fatalf("full clone failed: %s", res.Flatten())
	}
	var out1 struct {
		Path   string `json:"path"`
		Method string `json:"method"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out1); err != nil {
		t.Fatalf("parse clone result: %v (%q)", err, res.Flatten())
	}
	wantPath := filepath.Join(runDir, "refs-work", "sample-repo")
	if out1.Path != wantPath {
		t.Fatalf("clone path = %q, want %q", out1.Path, wantPath)
	}
	if runtime.GOOS == "darwin" && out1.Method != "apfs_cow" {
		t.Fatalf("expected apfs_cow on darwin, got %q", out1.Method)
	}
	// Escaping symlinks and denyFiles must have been stripped from the clone.
	if runtime.GOOS != "windows" {
		if _, err := os.Lstat(filepath.Join(wantPath, "escape-link")); err == nil {
			t.Fatal("escaping symlink was not stripped from clone")
		}
	}
	if _, err := os.Lstat(filepath.Join(wantPath, "jwt.key")); err == nil {
		t.Fatal("denyFile jwt.key was not stripped from CoW clone")
	}

	// Pure-Go fallback copy (exclude_heavy: true) must also exclude denyFiles.
	rPure := callClone(map[string]any{
		"alias":         "sample-repo",
		"dest_name":     "pure-copy",
		"exclude_heavy": true,
	})
	if rPure.IsError {
		t.Fatalf("pure-Go clone failed: %s", rPure.Flatten())
	}
	if _, err := os.Lstat(filepath.Join(runDir, "refs-work", "pure-copy", "jwt.key")); err == nil {
		t.Fatal("denyFile jwt.key was copied by pure-Go clone")
	}
	// Mutating the clone does not affect original.
	if err := os.WriteFile(filepath.Join(wantPath, "root.txt"), []byte("MUTATED\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if orig, err := os.ReadFile(filepath.Join(realRef, "root.txt")); err != nil || string(orig) != "root-orig\n" {
		t.Fatalf("original reference dir mutated: %q %v", orig, err)
	}

	// 2. Duplicate without reuse_existing fails; with reuse_existing succeeds.
	if r := callClone(map[string]any{"alias": "sample-repo"}); !r.IsError {
		t.Fatalf("expected error on existing clone without reuse_existing: %q", r.Flatten())
	}
	if r := callClone(map[string]any{"alias": "sample-repo", "reuse_existing": true}); r.IsError || !strings.Contains(r.Flatten(), `"existing"`) {
		t.Fatalf("expected reuse_existing to succeed: err=%v %q", r.IsError, r.Flatten())
	}

	// 3. Subdir clone + exclude_heavy.
	rSub := callClone(map[string]any{
		"alias":         "@ref/sample-repo",
		"subdir":        "services/api",
		"dest_name":     "api-only",
		"exclude_heavy": true,
	})
	if rSub.IsError || !strings.Contains(rSub.Flatten(), "api-only") {
		t.Fatalf("subdir clone failed: err=%v %q", rSub.IsError, rSub.Flatten())
	}
	if _, err := os.Stat(filepath.Join(runDir, "refs-work", "api-only", "app.go")); err != nil {
		t.Fatalf("expected app.go in subdir clone: %v", err)
	}

	// 4. Reject traversal in subdir / escaping symlink subdir / bad dest_name.
	for _, bad := range []map[string]any{
		{"alias": "sample-repo", "subdir": "../outside", "dest_name": "bad1"},
		{"alias": "sample-repo", "subdir": "escape-dir", "dest_name": "bad2"},
		{"alias": "sample-repo", "dest_name": "../evil"},
	} {
		if bad["subdir"] == "escape-dir" && runtime.GOOS == "windows" {
			continue
		}
		if r := callClone(bad); !r.IsError {
			t.Fatalf("expected %v to be rejected, got %q", bad, r.Flatten())
		}
	}
}
