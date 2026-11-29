package agent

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

	actool "github.com/Autumn-27/norma/tool"
)

func TestConfinedGrepMultilineLinearAndEdgeCases(t *testing.T) {
	data := []byte("alpha beta alpha\nstart\nmiddle\nend\nlast line")

	reSpan := regexp.MustCompile(`(?s)start.*?end`)
	hit := grepScan(data, "edge.txt", reSpan, "content", true, true, 0, 0)
	if hit == nil || hit.count != 3 {
		t.Fatalf("multiline span hit = %+v, want count=3", hit)
	}
	want := []string{"edge.txt:2:start", "edge.txt:3:middle", "edge.txt:4:end"}
	if strings.Join(hit.lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("multiline span lines = %v, want %v", hit.lines, want)
	}

	reSameLine := regexp.MustCompile(`(?s)alpha`)
	hit = grepScan(data, "edge.txt", reSameLine, "content", true, true, 0, 0)
	if hit == nil || hit.count != 1 || len(hit.lines) != 1 || hit.lines[0] != "edge.txt:1:alpha beta alpha" {
		t.Fatalf("same-line hit = %+v", hit)
	}

	// Empty match ($) across lines.
	reEmpty := regexp.MustCompile(`(?m)$`)
	hit = grepScan(data, "edge.txt", reEmpty, "count", true, true, 0, 0)
	if hit == nil || hit.count != 5 {
		t.Fatalf("empty match hit = %+v, want count=5", hit)
	}

	// 10,000 lines with 10,000 matches must stay O(M + L).
	var b strings.Builder
	for range 10000 {
		b.WriteString("match token here\n")
	}
	big := []byte(b.String())
	reMany := regexp.MustCompile(`(?s)token`)
	start := time.Now()
	hit = grepScan(big, "big.txt", reMany, "count", true, true, 0, 0)
	elapsed := time.Since(start)
	if hit == nil || hit.count != 10000 {
		t.Fatalf("big hit = %+v, want count=10000", hit)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("multiline grepScan took %v on 10k lines/matches (quadratic regression?)", elapsed)
	}
}

func TestConfinedFileToolsContextCancellation(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "run1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tools := defaultTools(base)
	var grepTool, globTool actool.CoreTool
	for _, tl := range tools {
		switch tl.Name() {
		case "Grep":
			grepTool = tl
		case "Glob":
			globTool = tl
		}
	}
	if grepTool == nil || globTool == nil {
		t.Fatalf("missing confined Grep/Glob tools")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	tc := &actool.ToolContext{WorkingDir: runDir}
	globRaw, _ := json.Marshal(map[string]any{"pattern": "*.go"})
	if _, err := globTool.Call(ctx, globRaw, tc); !errors.Is(err, context.Canceled) {
		t.Fatalf("confined Glob on canceled ctx err = %v, want context.Canceled", err)
	}
	grepRaw, _ := json.Marshal(map[string]any{"pattern": "package"})
	if _, err := grepTool.Call(ctx, grepRaw, tc); !errors.Is(err, context.Canceled) {
		t.Fatalf("confined Grep on canceled ctx err = %v, want context.Canceled", err)
	}
}
