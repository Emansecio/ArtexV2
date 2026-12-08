package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSanitizeToolOutput(t *testing.T) {
	t.Run("clean passthrough", func(t *testing.T) {
		in := "HTTP/1.1 200 OK\nContent-Type: application/json\n{\"ok\":true}\n"
		if got := SanitizeToolOutput(in); got != in {
			t.Fatalf("got %q, want %q", got, in)
		}
	})

	t.Run("strips ANSI CSI and OSC sequences", func(t *testing.T) {
		in := "\x1b]0;scan title\x07\x1b[32mOPEN\x1b[0m 443/tcp\x1b]8;;https://example.com\x1b\\ link\x1b]8;;\x1b\\"
		want := "OPEN 443/tcp link"
		if got := SanitizeToolOutput(in); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("collapses bare CR progress overwrites and preserves CRLF", func(t *testing.T) {
		in := "header\r\n10%\r50%\r100% done\r\nnext\rfinal"
		want := "header\r\n100% done\r\nfinal"
		if got := SanitizeToolOutput(in); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("strips style svg and script HTML blocks case-insensitively", func(t *testing.T) {
		in := "<html><HEAD><STYLE media=\"screen\">body{color:red}</style ></head>" +
			"<body><h1>Hi</h1><svg viewBox=\"0 0 10 10\"><path d=\"M0 0\"/></SVG>" +
			"<svg id=\"empty\"/><SCRIPT type=\"text/javascript\">alert(1)</script><p>keep</p></body></html>"
		want := "<html><HEAD></head><body><h1>Hi</h1><p>keep</p></body></html>"
		if got := SanitizeToolOutput(in); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("preserves unclosed style or angle bracket safely", func(t *testing.T) {
		in := "a < b && <style>unterminated"
		if got := SanitizeToolOutput(in); got != in {
			t.Fatalf("got %q, want %q", got, in)
		}
	})

	// Regression test for RT-07: repeated unclosed <script>/<style>/<svg> tags
	// (and tags without '>') must run in linear O(N) time rather than O(N^2).
	t.Run("unclosed HTML tags run in linear time and still strip self-closing tags", func(t *testing.T) {
		in := strings.Repeat("<script>", 15000) + "<svg id=\"x\"/>" + strings.Repeat("<svg>", 5000) + strings.Repeat("<style ", 5000)
		want := strings.Repeat("<script>", 15000) + strings.Repeat("<svg>", 5000) + strings.Repeat("<style ", 5000)
		start := time.Now()
		got := SanitizeToolOutput(in)
		elapsed := time.Since(start)
		if got != want {
			t.Fatalf("unexpected output length=%d, want=%d", len(got), len(want))
		}
		if elapsed > 2*time.Second {
			t.Fatalf("SanitizeToolOutput took %v on repeated unclosed tags (expected linear time)", elapsed)
		}
	})
}

func TestCollapseRepeatedLines(t *testing.T) {
	t.Run("leaves fewer than 4 identical lines unchanged", func(t *testing.T) {
		in := "alpha\n  alpha  \nalpha\nbeta\n"
		if got := CollapseRepeatedLines(in); got != in {
			t.Fatalf("got %q, want %q", got, in)
		}
	})

	t.Run("collapses 4 or more identical non-empty lines", func(t *testing.T) {
		in := "start\n  [404] /nope  \n[404] /nope\n[404] /nope\n[404] /nope\n\n\n\n\n[200] /admin\n"
		want := "start\n  [404] /nope  \n... [3 identical lines omitted]\n\n\n\n\n[200] /admin\n"
		if got := CollapseRepeatedLines(in); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("Capture uses SanitizeToolOutput to avoid spurious spill", func(t *testing.T) {
		huge := "<style>" + strings.Repeat("a{b:c}", 200) + "</style>result: ok"
		got := Capture(&ToolContext{MaxOutputChars: 100, OutputDir: t.TempDir()}, huge)
		if got != "result: ok" {
			t.Fatalf("got %q, want %q", got, "result: ok")
		}
	})

	t.Run("CompressToolOutput combines sanitize and repeat collapsing", func(t *testing.T) {
		in := "\x1b[31m403\x1b[0m\n\x1b[32m403\x1b[0m\n403\n403\n403\n"
		want := "403\n... [4 identical lines omitted]\n"
		if got := CompressToolOutput(in); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}

func TestGrepTruncatesLongMinifiedLines(t *testing.T) {
	dir := t.TempDir()
	minified := "var token='" + strings.Repeat("a", 1200) + "';"
	if err := os.WriteFile(filepath.Join(dir, "bundle.min.js"), []byte(minified+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(map[string]any{
		"pattern":     "token",
		"path":        dir,
		"output_mode": "content",
	})
	res, err := runGrep(context.Background(), in, &ToolContext{WorkingDir: dir, MaxOutputChars: 10000})
	if err != nil {
		t.Fatal(err)
	}
	got := res.Flatten()
	if !strings.Contains(got, "…[line truncated]") || len(got) > 800 {
		t.Fatalf("expected truncated grep line <=800 chars, got len=%d: %q", len(got), got)
	}
}

func TestGlobHeadLimitCapsResults(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 120; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file_%03d.txt", i)), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	in, _ := json.Marshal(map[string]any{"pattern": "*.txt", "path": dir})
	res, err := runGlob(context.Background(), in, &ToolContext{WorkingDir: dir, MaxOutputChars: 30000})
	if err != nil {
		t.Fatal(err)
	}
	got := res.Flatten()
	if !strings.Contains(got, "[showing 100 of 120 matches;") {
		t.Fatalf("expected default head_limit footer, got: %q", got)
	}
}
