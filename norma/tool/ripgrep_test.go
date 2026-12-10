package tool

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRipgrepPathDisabled(t *testing.T) {
	t.Setenv("NORMA_DISABLE_RIPGREP", "1")
	if RipgrepPath() != "" {
		t.Fatal("NORMA_DISABLE_RIPGREP should force the Go implementation")
	}
}

func TestGrepViaRipgrepIfAvailable(t *testing.T) {
	if _, err := exec.LookPath("rg"); err != nil {
		t.Skip("rg not installed — skipping the ripgrep-backed path")
	}
	// Use the existing rg.
	os.Unsetenv("NORMA_DISABLE_RIPGREP")

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x.go"), []byte("package main\nfunc Zed(){}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "y.txt"), []byte("nothing here\n"), 0o644)

	res := run(t, NewGrep(), dir, map[string]any{"pattern": "Zed", "output_mode": "files_with_matches"})
	if !strings.Contains(res.Flatten(), "x.go") || strings.Contains(res.Flatten(), "y.txt") {
		t.Fatalf("ripgrep-backed grep: %q", res.Flatten())
	}
}

func TestRunWithRipgrepContextCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test requires POSIX sh")
	}
	dir := t.TempDir()
	fakeRG := filepath.Join(dir, "fake-rg")
	script := "#!/bin/sh\nexec sleep 30\n"
	if err := os.WriteFile(fakeRG, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err, ok := runWithRipgrep(ctx, fakeRG, ripgrepReq{
		pattern: "needle",
		mode:    "content",
		root:    dir,
	}, &ToolContext{WorkingDir: dir})
	elapsed := time.Since(start)
	if !ok {
		t.Fatalf("expected ok=true on context cancellation (must not fall back to Go walk)")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("cancellation took %v, expected prompt termination", elapsed)
	}
}

func TestRunWithRipgrepOutputCap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test requires POSIX sh")
	}
	dir := t.TempDir()
	fakeRG := filepath.Join(dir, "fake-rg")
	// Emit ~20 KiB of match lines.
	script := "#!/bin/sh\ni=0\nwhile [ $i -lt 500 ]; do\n  echo \"file.txt:$i:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n  i=$((i+1))\ndone\n"
	if err := os.WriteFile(fakeRG, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	prevCap := maxRipgrepOutputBytes
	maxRipgrepOutputBytes = 512
	t.Cleanup(func() { maxRipgrepOutputBytes = prevCap })

	zero := 0
	res, err, ok := runWithRipgrep(context.Background(), fakeRG, ripgrepReq{
		pattern:   "a",
		mode:      "content",
		root:      dir,
		headLimit: &zero,
	}, &ToolContext{WorkingDir: dir})
	if !ok || err != nil {
		t.Fatalf("runWithRipgrep: ok=%v err=%v", ok, err)
	}
	out := res.Flatten()
	if !strings.Contains(out, "ripgrep output capped at 512 bytes") {
		t.Fatalf("expected output cap notice, got: %q", out)
	}
	if len(out) > 1024 {
		t.Fatalf("output not bounded by cap: len=%d", len(out))
	}
}

func TestResolveRipgrepNeverSpawnsNpm(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test requires POSIX sh")
	}
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "npm-was-invoked")
	fakeNpm := filepath.Join(binDir, "npm")
	script := "#!/bin/sh\ntouch " + marker + "\nexit 0\n"
	if err := os.WriteFile(fakeNpm, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	if got := resolveRipgrep(); got != "" {
		t.Fatalf("expected empty ripgrep path without rg on PATH, got %q", got)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("resolveRipgrep must never invoke npm (marker exists or stat err=%v)", err)
	}
}
