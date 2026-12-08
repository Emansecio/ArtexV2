package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestFileToolsReferenceMountsReadOnlyAndIsolation(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "42", "i7")
	refDir := filepath.Join(t.TempDir(), "my-app")
	outsideDir := t.TempDir()
	for _, d := range []string{runDir, filepath.Join(refDir, "src"), filepath.Join(refDir, "dist"), outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Normal files inside reference dir.
	if err := os.WriteFile(filepath.Join(refDir, "README.md"), []byte("hello reference\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(refDir, "src", "main.go"), []byte("package main\n// FINDME_TOKEN\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Heavy skipped dir file should be ignored by Glob/Grep.
	if err := os.WriteFile(filepath.Join(refDir, "dist", "bundle.js"), []byte("FINDME_TOKEN\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Secret denyFile inside refDir (simulated dev local repo containing jwt.key).
	jwtFile := filepath.Join(refDir, "jwt.key")
	if err := os.WriteFile(jwtFile, []byte("JWT_SECRET_DATA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Outside secret + escaping symlink inside refDir.
	outsideSecret := filepath.Join(outsideDir, "outside.txt")
	if err := os.WriteFile(outsideSecret, []byte("OUTSIDE_SECRET_DATA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(outsideSecret, filepath.Join(refDir, "escape.txt")); err != nil {
			t.Fatal(err)
		}
	}

	// Hardlink test: allowed in non-root reference_dir, refused in runDir.
	hardTarget := filepath.Join(outsideDir, "shared.txt")
	if err := os.WriteFile(hardTarget, []byte("HARDLINK_REF_OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hardTarget, filepath.Join(refDir, "linked.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hardTarget, filepath.Join(runDir, "run_linked.txt")); err != nil {
		t.Fatal(err)
	}

	realRef, err := filepath.EvalSymlinks(refDir)
	if err != nil {
		t.Fatal(err)
	}
	mounts := ToReferenceMounts([]db.ReferenceDir{{
		Alias:    "my-app",
		HostPath: refDir,
		RealPath: realRef,
		ReadOnly: true,
	}})
	ctx := WithReferenceMounts(context.Background(), mounts, []string{jwtFile})

	tools := map[string]actool.CoreTool{}
	for _, tl := range defaultToolsExcept(base, "MultiEdit") {
		tools[tl.Name()] = tl
	}
	tc := &actool.ToolContext{WorkingDir: runDir}

	call := func(name string, in map[string]any) actool.Result {
		t.Helper()
		raw, _ := json.Marshal(in)
		res, err := tools[name].Call(ctx, raw, tc)
		if err != nil {
			t.Fatalf("%s(%v): %v", name, in, err)
		}
		return res
	}

	// Verify Glob and Grep are re-enabled for workers.
	if tools["Glob"] == nil || tools["Grep"] == nil {
		t.Fatal("expected Glob and Grep to be enabled by defaultToolsExcept(base, \"MultiEdit\")")
	}

	// 1. Read via @ref/<alias>/... and via real path.
	for _, p := range []string{"@ref/my-app/README.md", filepath.Join(realRef, "README.md")} {
		res := call("Read", map[string]any{"file_path": p})
		if res.IsError || !strings.Contains(res.Flatten(), "hello reference") {
			t.Fatalf("Read(%q) = err:%v %q", p, res.IsError, res.Flatten())
		}
	}

	// 2. LS via @ref/<alias>.
	if res := call("LS", map[string]any{"path": "@ref/my-app"}); res.IsError || !strings.Contains(res.Flatten(), "README.md") {
		t.Fatalf("LS(@ref/my-app) failed: err:%v %q", res.IsError, res.Flatten())
	}

	// 3. Glob skips dist/ and finds src/main.go.
	if res := call("Glob", map[string]any{"pattern": "**/*", "path": "@ref/my-app"}); res.IsError || !strings.Contains(res.Flatten(), "main.go") || strings.Contains(res.Flatten(), "bundle.js") {
		t.Fatalf("Glob(@ref/my-app) unexpected: err:%v %q", res.IsError, res.Flatten())
	}

	// 4. Grep finds FINDME_TOKEN in src/main.go, skips dist/, and never leaks jwt.key or escape.txt.
	if res := call("Grep", map[string]any{"pattern": "FINDME_TOKEN", "path": "@ref/my-app", "output_mode": "content"}); res.IsError || !strings.Contains(res.Flatten(), "main.go") || strings.Contains(res.Flatten(), "bundle.js") {
		t.Fatalf("Grep(@ref/my-app) unexpected: err:%v %q", res.IsError, res.Flatten())
	}
	if res := call("Grep", map[string]any{"pattern": "JWT_SECRET_DATA|OUTSIDE_SECRET_DATA", "path": "@ref/my-app", "output_mode": "content"}); strings.Contains(res.Flatten(), "JWT_SECRET_DATA") || strings.Contains(res.Flatten(), "OUTSIDE_SECRET_DATA") {
		t.Fatalf("Grep leaked secret/escaped file: %q", res.Flatten())
	}

	// 5. Write / Edit / MultiEdit refused on reference dir (both @ref and absolute path).
	for _, tcCase := range []struct {
		tool string
		in   map[string]any
	}{
		{"Write", map[string]any{"file_path": "@ref/my-app/pwn.txt", "content": "x"}},
		{"Write", map[string]any{"file_path": filepath.Join(realRef, "pwn.txt"), "content": "x"}},
		{"Edit", map[string]any{"file_path": filepath.Join(realRef, "README.md"), "old_string": "hello", "new_string": "pwn"}},
	} {
		res := call(tcCase.tool, tcCase.in)
		if !res.IsError {
			t.Fatalf("%s(%v) should be refused on read-only reference dir", tcCase.tool, tcCase.in)
		}
	}
	if b, err := os.ReadFile(filepath.Join(realRef, "README.md")); err != nil || string(b) != "hello reference\n" {
		t.Fatalf("reference file modified unexpectedly: %q %v", b, err)
	}

	// 6. Symlink escaping reference dir is blocked.
	if runtime.GOOS != "windows" {
		if res := call("Read", map[string]any{"file_path": "@ref/my-app/escape.txt"}); !res.IsError || strings.Contains(res.Flatten(), "OUTSIDE_SECRET_DATA") {
			t.Fatalf("Read(escape.txt) must be blocked: err:%v %q", res.IsError, res.Flatten())
		}
	}

	// 7. denyFiles blocked even inside reference dir.
	if res := call("Read", map[string]any{"file_path": "@ref/my-app/jwt.key"}); !res.IsError || strings.Contains(res.Flatten(), "JWT_SECRET_DATA") {
		t.Fatalf("Read(jwt.key) must be blocked: err:%v %q", res.IsError, res.Flatten())
	}

	// 8. extraHardLinks: allowed in non-root reference_dir, refused in runDir.
	if os.Geteuid() != 0 {
		if res := call("Read", map[string]any{"file_path": "@ref/my-app/linked.txt"}); res.IsError || !strings.Contains(res.Flatten(), "HARDLINK_REF_OK") {
			t.Fatalf("Read(linked.txt in refDir) expected allowed for non-root: err:%v %q", res.IsError, res.Flatten())
		}
	}
	if res := call("Read", map[string]any{"file_path": "run_linked.txt"}); !res.IsError {
		t.Fatalf("Read(run_linked.txt in runDir) must still reject extra hard links: %q", res.Flatten())
	}

	// 9. Refuse message lists mounted refs and does not tell the model to use Bash.
	refuseRes := call("Read", map[string]any{"file_path": "/etc/passwd"})
	if !refuseRes.IsError || !strings.Contains(refuseRes.Flatten(), "@ref/my-app") || strings.Contains(refuseRes.Flatten(), "use Bash") {
		t.Fatalf("unexpected refuse message: %q", refuseRes.Flatten())
	}
}

func TestFileToolsWalkCapTruncation(t *testing.T) {
	if confinedMaxWalkEntries != 10_000 {
		t.Fatalf("unexpected default confinedMaxWalkEntries: %d", confinedMaxWalkEntries)
	}
	origMaxWalk := confinedMaxWalkEntries
	confinedMaxWalkEntries = 40
	t.Cleanup(func() { confinedMaxWalkEntries = origMaxWalk })

	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "9", "main")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(runDir, "many")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= confinedMaxWalkEntries+5; i++ {
		name := filepath.Join(sub, fmt.Sprintf("f%05d.txt", i))
		if err := os.WriteFile(name, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tools := map[string]actool.CoreTool{}
	for _, tl := range defaultTools(base) {
		tools[tl.Name()] = tl
	}
	raw, _ := json.Marshal(map[string]any{"pattern": "*.txt", "path": "many"})
	res, err := tools["Glob"].Call(context.Background(), raw, &actool.ToolContext{WorkingDir: runDir})
	if err != nil || res.IsError {
		t.Fatalf("Glob failed: err=%v isErr=%v out=%q", err, res.IsError, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "truncated") {
		t.Fatalf("expected truncation notice after %d entries, got len=%d", confinedMaxWalkEntries, len(res.Flatten()))
	}
}
