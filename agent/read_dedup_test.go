package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/compaction"
	actool "github.com/Autumn-27/norma/tool"
)

func TestWrapReadDedupAndInvalidation(t *testing.T) {
	dir := t.TempDir()
	fpath := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(fpath, []byte("line1\nline2\nline3\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dedup := newReadDedup()
	cfg := &compaction.Config{}
	attachReadCompactionReset(cfg, dedup)

	tools := wrapReadDedup([]actool.CoreTool{actool.NewRead(), actool.NewEdit()}, dedup, dir)
	var readTool, editTool actool.CoreTool
	for _, tl := range tools {
		switch tl.Name() {
		case "Read":
			readTool = tl
		case "Edit":
			editTool = tl
		}
	}

	tc := &actool.ToolContext{WorkingDir: dir}
	callRead := func(offset, limit int) string {
		raw, _ := json.Marshal(map[string]any{"file_path": "sample.txt", "offset": offset, "limit": limit})
		res, err := readTool.Call(context.Background(), raw, tc)
		if err != nil {
			t.Fatalf("Read error: %v", err)
		}
		if res.IsError {
			t.Fatalf("Read failed: %v", res.Content)
		}
		return res.Content[0].Text
	}

	// First read returns file lines.
	first := callRead(1, 20)
	if !strings.Contains(first, "line1") {
		t.Fatalf("first read missing content: %q", first)
	}

	// Second identical read deduplicates.
	second := callRead(1, 20)
	if !strings.Contains(second, "Already read in active context above") {
		t.Fatalf("second identical read did not dedup: %q", second)
	}

	// Different offset/limit slice is NOT deduplicated.
	diffSlice := callRead(2, 10)
	if !strings.Contains(diffSlice, "line2") {
		t.Fatalf("different offset/limit slice should read verbatim: %q", diffSlice)
	}

	// Editing the file invalidates cached reads immediately.
	editRaw, _ := json.Marshal(map[string]any{
		"file_path":  "sample.txt",
		"old_string": "line1",
		"new_string": "LINE_ONE_EDITED",
	})
	if res, err := editTool.Call(context.Background(), editRaw, tc); err != nil || res.IsError {
		t.Fatalf("Edit failed: err=%v res=%+v", err, res)
	}
	afterEdit := callRead(1, 20)
	if !strings.Contains(afterEdit, "LINE_ONE_EDITED") {
		t.Fatalf("read after Edit should reflect updated file, got %q", afterEdit)
	}

	// Compaction resets dedup cache.
	if got := callRead(1, 20); !strings.Contains(got, "Already read") {
		t.Fatalf("expected dedup before compaction, got %q", got)
	}
	cfg.OnCompact("micro")
	if got := callRead(1, 20); !strings.Contains(got, "LINE_ONE_EDITED") {
		t.Fatalf("expected full read after compaction reset, got %q", got)
	}
}
