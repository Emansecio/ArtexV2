package compaction

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestMicroCompactRunsWhenCacheWarmAboveHalfWindow(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	c := New(Config{
		ContextWindow:       40000,
		MicroThresholdRatio: 0.35,
		MicroKeepRecent:     1,
		MicroCacheTTL:       5 * time.Minute,
	}, nil)
	c.nowFn = func() time.Time { return now }

	// Build history with 3 compactable Read results totalling ~21000 tokens (52.5% of 40K, below 27K autoThreshold).
	big := strings.Repeat("a", 28000)
	msgs := []llm.Message{
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "start"}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "u1", Name: "Read"}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("u1", big, false)}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "u2", Name: "Read"}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("u2", big, false)}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "u3", Name: "Read"}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("u3", big, false)}},
	}

	// Simulate warm cache (lastPreAt 10s ago < 5m TTL).
	c.lastPreAt = now.Add(-10 * time.Second)
	out := c.Pre(context.Background(), msgs, 0)
	if len(out) != len(msgs) {
		t.Fatalf("unexpected message count change: %d vs %d", len(out), len(msgs))
	}
	// First two old Read results must be compacted while the most recent (KeepRecent=1) stays intact.
	gotOld := out[2].Content[0].Content[0].Text
	gotRecent := out[6].Content[0].Content[0].Text
	if gotOld == big {
		t.Fatal("expected old tool result #1 to be micro-compacted despite warm cache when >=50% window")
	}
	if gotRecent != big {
		t.Fatalf("expected most recent tool result to remain intact (MicroKeepRecent=1), got len=%d", len(gotRecent))
	}
}
