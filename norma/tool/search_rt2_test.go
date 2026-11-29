package tool

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestScanFileMultilineLinearAndEdgeCases(t *testing.T) {
	dir := t.TempDir()

	// Edge cases: multi-line span, multiple matches on same line, empty match, trailing newline.
	edgePath := filepath.Join(dir, "edge.txt")
	content := "alpha beta alpha\nstart\nmiddle\nend\nlast line"
	if err := os.WriteFile(edgePath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	reSpan := regexp.MustCompile(`(?s)start.*?end`)
	hit := scanFile(edgePath, dir, reSpan, "content", true, true, 0, 0)
	if hit == nil || hit.count != 3 {
		t.Fatalf("multiline span hit = %+v, want count=3", hit)
	}
	wantLines := []string{"edge.txt:2:start", "edge.txt:3:middle", "edge.txt:4:end"}
	if strings.Join(hit.lines, "\n") != strings.Join(wantLines, "\n") {
		t.Fatalf("multiline span lines = %v, want %v", hit.lines, wantLines)
	}

	// Multiple matches on one line should count that line once.
	reSameLine := regexp.MustCompile(`(?s)alpha`)
	hit = scanFile(edgePath, dir, reSameLine, "content", true, true, 0, 0)
	if hit == nil || hit.count != 1 || len(hit.lines) != 1 || hit.lines[0] != "edge.txt:1:alpha beta alpha" {
		t.Fatalf("same-line multiple matches hit = %+v", hit)
	}

	// Empty match at end of non-empty lines ($).
	reEmpty := regexp.MustCompile(`(?m)$`)
	hit = scanFile(edgePath, dir, reEmpty, "count", true, true, 0, 0)
	if hit == nil || hit.count != 5 {
		t.Fatalf("empty match hit = %+v, want count=5", hit)
	}

	// Linear-time regression check: 10,000 lines with 10,000 matches must finish quickly.
	bigPath := filepath.Join(dir, "big.txt")
	var b strings.Builder
	for range 10000 {
		b.WriteString("match token here\n")
	}
	if err := os.WriteFile(bigPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	reMany := regexp.MustCompile(`(?s)token`)
	start := time.Now()
	hit = scanFile(bigPath, dir, reMany, "count", true, true, 0, 0)
	elapsed := time.Since(start)
	if hit == nil || hit.count != 10000 {
		t.Fatalf("big multiline hit = %+v, want count=10000", hit)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("multiline scanFile took %v on 10k lines/matches (quadratic regression?)", elapsed)
	}
}

func TestSearchToolsContextCancellation(t *testing.T) {
	t.Setenv("NORMA_DISABLE_RIPGREP", "1")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	tc := &ToolContext{WorkingDir: dir}
	globRaw, _ := json.Marshal(map[string]any{"pattern": "*.go"})
	if _, err := NewGlob().Call(ctx, globRaw, tc); !errors.Is(err, context.Canceled) {
		t.Fatalf("Glob on canceled ctx err = %v, want context.Canceled", err)
	}
	grepRaw, _ := json.Marshal(map[string]any{"pattern": "package"})
	if _, err := NewGrep().Call(ctx, grepRaw, tc); !errors.Is(err, context.Canceled) {
		t.Fatalf("Grep on canceled ctx err = %v, want context.Canceled", err)
	}
}
