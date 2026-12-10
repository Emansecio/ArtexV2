package compaction

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestMicroCompactToolInputs(t *testing.T) {
	spillDir := t.TempDir()
	longWrite := strings.Repeat("a", 1200)
	longOld := strings.Repeat("b", 700)
	longNew := strings.Repeat("c", 700)
	longBash := "python3 - <<'EOF'\n" + strings.Repeat("print('probe')\n", 100) + "EOF"
	recentBash := "echo recent-ok " + strings.Repeat("x", 1200)

	makeTurn := func(id, name string, input map[string]any, result string) []llm.Message {
		raw, _ := json.Marshal(input)
		return []llm.Message{
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				{Type: llm.BlockToolUse, ID: id, Name: name, Input: raw},
			}},
			{Role: llm.RoleUser, Content: []llm.ContentBlock{
				llm.ToolResultText(id, result, false),
			}},
		}
	}

	var msgs []llm.Message
	msgs = append(msgs, makeTurn("t1", "Write", map[string]any{"file_path": "/tmp/a.py", "content": longWrite}, "ok")...)
	msgs = append(msgs, makeTurn("t2", "Edit", map[string]any{"file_path": "/tmp/b.py", "old_string": longOld, "new_string": longNew}, "ok")...)
	msgs = append(msgs, makeTurn("t3", "Bash", map[string]any{"command": longBash}, "done")...)
	msgs = append(msgs, makeTurn("t4", "Bash", map[string]any{"command": recentBash}, "recent-out")...)

	c := New(Config{
		MicroKeepRecent:    1,
		MicroBatchInterval: 1,
		MicroSpillDir:      spillDir,
		CompactToolInputs:  true,
	}, nil)

	out, changed := c.microCompact(msgs)
	if !changed {
		t.Fatal("expected microCompact to change stale inputs")
	}

	// Verify Write compacted and valid JSON
	var wIn map[string]any
	if err := json.Unmarshal(out[0].Content[0].Input, &wIn); err != nil {
		t.Fatalf("Write input invalid JSON: %v", err)
	}
	if wContent, _ := wIn["content"].(string); !strings.HasPrefix(wContent, "[written to /tmp/a.py;") {
		t.Fatalf("Write input not compacted: %q", wContent)
	}

	// Verify Edit compacted
	var eIn map[string]any
	if err := json.Unmarshal(out[2].Content[0].Input, &eIn); err != nil {
		t.Fatalf("Edit input invalid JSON: %v", err)
	}
	if eIn["old_string"] != compactEditPlaceholder {
		t.Fatalf("Edit old_string = %v, want %q", eIn["old_string"], compactEditPlaceholder)
	}

	// Verify Bash compacted and spilled losslessly to disk
	var bIn map[string]any
	if err := json.Unmarshal(out[4].Content[0].Input, &bIn); err != nil {
		t.Fatalf("Bash input invalid JSON: %v", err)
	}
	bCmd, _ := bIn["command"].(string)
	if !strings.Contains(bCmd, compactBashSpillMarker) {
		t.Fatalf("Bash command not compacted: %q", bCmd)
	}
	idx := strings.LastIndex(bCmd, "saved at ")
	if idx < 0 {
		t.Fatalf("expected spill path in Bash command: %q", bCmd)
	}
	spillPath := strings.TrimSuffix(bCmd[idx+len("saved at "):], "]")
	diskBytes, err := os.ReadFile(spillPath)
	if err != nil {
		t.Fatalf("read spill file %q: %v", spillPath, err)
	}
	if string(diskBytes) != longBash {
		t.Fatalf("spilled Bash script mismatch: got %d bytes, want %d", len(diskBytes), len(longBash))
	}

	// Verify recent Bash inside MicroKeepRecent stayed verbatim
	var rIn map[string]any
	_ = json.Unmarshal(out[6].Content[0].Input, &rIn)
	if rIn["command"] != recentBash {
		t.Fatalf("recent Bash inside keep window was modified")
	}

	// Verify idempotency
	if _, changedAgain := c.microCompact(out); changedAgain {
		t.Fatal("expected second microCompact pass to be idempotent")
	}

	// Verify CompactToolInputs=false leaves inputs untouched
	cOff := New(Config{
		MicroKeepRecent:    1,
		MicroBatchInterval: 1,
		CompactToolInputs:  false,
	}, nil)
	outOff, _ := cOff.microCompact(msgs)
	var wOff map[string]any
	_ = json.Unmarshal(outOff[0].Content[0].Input, &wOff)
	if wOff["content"] != longWrite {
		t.Fatal("expected Write input untouched when CompactToolInputs=false")
	}
}

func TestMicroCompactTTLGatedWhenCacheWarm(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	makeTurn := func(id, payload string) []llm.Message {
		raw, _ := json.Marshal(map[string]any{"file_path": "/tmp/" + id})
		return []llm.Message{
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: id, Name: "Read", Input: raw}}},
			{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText(id, payload, false)}},
		}
	}
	msgs := append(makeTurn("r1", strings.Repeat("x", 6000)), makeTurn("r2", strings.Repeat("y", 6000))...)
	msgs = append(msgs, makeTurn("r3", "recent")...)

	c := New(Config{
		ContextWindow:       96000,
		MicroThresholdRatio: 0.90,
		MicroStaleMaxChars:  4000,
		MicroKeepRecent:     1,
		MicroBatchInterval:  1,
		MicroCacheTTL:       5 * time.Minute,
	}, nil)
	c.nowFn = func() time.Time { return now }

	// Seed lastPreAt on initial clean turn.
	seed := append([]llm.Message(nil), makeTurn("r0", "small")...)
	_ = c.Pre(context.Background(), seed, 100)

	// 10s later (cache warm): eager MicroCompact must NOT mutate stale results.
	now = now.Add(10 * time.Second)
	warmOut := c.Pre(context.Background(), msgs, 0)
	if len(warmOut[1].Content[0].Content) == 0 || !strings.Contains(warmOut[1].Content[0].Content[0].Text, "xxxx") {
		t.Fatalf("warm cache should defer MicroCompact; got %+v", warmOut[1].Content[0].Content)
	}

	// 6m later (cache expired): MicroCompact fires cleanly.
	now = now.Add(6 * time.Minute)
	coldOut := c.Pre(context.Background(), msgs, 0)
	if len(coldOut[1].Content[0].Content) > 0 && strings.Contains(coldOut[1].Content[0].Content[0].Text, "xxxx") {
		t.Fatalf("expired cache should run MicroCompact; still had stale text")
	}

	// Pre-AutoCompact flush MUST still run even when cache is warm.
	c.lastPreAt = now
	now = now.Add(5 * time.Second)
	highOut := c.Pre(context.Background(), msgs, c.autoThreshold()+500)
	if len(highOut[1].Content[0].Content) > 0 && strings.Contains(highOut[1].Content[0].Content[0].Text, "xxxx") {
		t.Fatalf("pre-AutoCompact flush must run even when cache is warm")
	}
}

func TestPreSkipsStaleScanWhenCacheWarm(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := New(Config{
		ContextWindow:       96000,
		MicroThresholdRatio: 0.90,
		MicroStaleMaxChars:  1,
		MicroKeepRecent:     1,
		MicroBatchInterval:  1,
		MicroCacheTTL:       5 * time.Minute,
	}, nil)
	c.nowFn = func() time.Time { return now }

	raw, _ := json.Marshal(map[string]any{"command": strings.Repeat("echo hi;", 500)})
	msgs := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "b1", Name: "Bash", Input: raw}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("b1", strings.Repeat("out", 1000), false)}},
		llm.UserText("tail"),
	}
	// Prime warm cache window cleanly.
	_ = c.Pre(context.Background(), []llm.Message{llm.UserText("init")}, 10)
	now = now.Add(5 * time.Second)
	out := c.Pre(context.Background(), msgs, 10)
	if len(out[1].Content[0].Content) == 0 || !strings.Contains(out[1].Content[0].Content[0].Text, "out") {
		t.Fatalf("expected warm cache to skip stale compaction")
	}
}
