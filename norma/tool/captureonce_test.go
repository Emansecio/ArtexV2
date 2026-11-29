package tool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// First pass spills oversized output; a second pass over that result must not
// spill again or change it — the marker makes CaptureOnce idempotent, which is
// what lets a global post-tool net coexist with tools that Capture themselves.
func TestCaptureOnceSpillIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	tc := &ToolContext{WorkingDir: dir, OutputDir: dir, MaxOutputChars: 100}
	long := strings.Repeat("x", 5000)

	first := CaptureOnce(tc, long)
	if !strings.Contains(first, "<persisted-output>") {
		t.Fatalf("first CaptureOnce should spill oversized output: %q", first)
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Fatalf("expected exactly 1 spill file, got %d", len(files))
	}

	second := CaptureOnce(tc, first)
	if second != first {
		t.Fatalf("CaptureOnce not idempotent on spilled output:\n first=%q\n second=%q", first, second)
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Fatalf("second CaptureOnce spilled again: %d files", len(files))
	}
}

// Without an OutputDir, Capture falls back to head+tail truncation (a different
// marker). CaptureOnce must recognise that too and not re-truncate.
func TestCaptureOnceTruncationIsIdempotent(t *testing.T) {
	tc := &ToolContext{MaxOutputChars: 100}
	long := strings.Repeat("y", 5000)

	first := CaptureOnce(tc, long)
	if !strings.Contains(first, "characters truncated]") {
		t.Fatalf("expected truncation marker: %q", first)
	}
	if second := CaptureOnce(tc, first); second != first {
		t.Fatalf("CaptureOnce re-truncated already-truncated output")
	}
}

func TestCaptureOncePassesShortOutput(t *testing.T) {
	tc := &ToolContext{MaxOutputChars: 100}
	if got := CaptureOnce(tc, "ok"); got != "ok" {
		t.Fatalf("short output changed: %q", got)
	}
}

// Regression test for RT-06: CaptureOnce must recognize Read's truncation marker
// so harness.capOutput does not spill a duplicate copy of an already-on-disk file
// or strip its offset guidance, and readCapture must sanitize ANSI/HTML output.
func TestCaptureOnceRecognizesReadTruncationMarker(t *testing.T) {
	workDir := t.TempDir()
	spillDir := t.TempDir()
	content := "\x1b[31mline with ansi\x1b[0m\n" + strings.Repeat("padding line of some length\n", 200)
	if err := os.WriteFile(filepath.Join(workDir, "big.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	tc := &ToolContext{WorkingDir: workDir, OutputDir: spillDir, MaxOutputChars: 200}
	raw, _ := json.Marshal(map[string]any{"file_path": "big.txt"})
	res, err := NewRead().Call(context.Background(), raw, tc)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	readOut := res.Flatten()
	if strings.Contains(readOut, "\x1b[31m") {
		t.Fatalf("readCapture did not sanitize ANSI escapes: %q", readOut[:120])
	}
	capped := CaptureOnce(tc, readOut)
	if capped != readOut {
		t.Fatalf("CaptureOnce modified already-capped Read output:\n got=%q\nwant=%q", capped, readOut)
	}
	if !strings.Contains(capped, "[Read truncated to fit the output limit.") {
		t.Fatalf("Read truncation marker missing: %q", capped)
	}
	if files, _ := os.ReadDir(spillDir); len(files) != 0 {
		t.Fatalf("CaptureOnce spilled Read output to %d file(s), want 0", len(files))
	}
}
