package compaction

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func bigMsg(role llm.Role, n int) llm.Message {
	return llm.Message{Role: role, Content: []llm.ContentBlock{llm.TextBlock(strings.Repeat("x", n))}}
}

// smallWindow makes thresholds tiny so a few messages exceed them.
func smallWindow() Config {
	return Config{ContextWindow: 16000, MaxOutputTokens: 1000, KeepRecent: 2}
}

func TestAutoCompactIsNonDestructive(t *testing.T) {
	c := New(smallWindow(), func(_ context.Context, msgs []llm.Message) (string, error) {
		return "DIGEST", nil
	})
	var msgs []llm.Message
	for i := 0; i < 8; i++ {
		msgs = append(msgs, bigMsg(llm.RoleUser, 4000))
	}
	out, ok := c.autoCompact(context.Background(), msgs, 1234, "auto")
	if !ok {
		t.Fatal("autoCompact did not run")
	}
	// Non-destructive: full original history retained + boundary + summary.
	if len(out) != len(msgs)+2 {
		t.Fatalf("len(out)=%d, want %d (history + boundary + summary)", len(out), len(msgs)+2)
	}
	if llm.LastBoundaryIndex(out) < 0 {
		t.Fatal("no boundary marker inserted")
	}
	// API view = summary + recent tail (boundary stripped).
	api := llm.MessagesForAPI(out)
	if !strings.Contains(api[0].Text(), "DIGEST") {
		t.Fatalf("API view should start with the summary, got %q", api[0].Text())
	}
	if len(api) != 1+smallWindow().KeepRecent {
		t.Fatalf("API view = summary + %d recent, got %d", smallWindow().KeepRecent, len(api))
	}
	// Retained history (full array) far exceeds what is actually sent.
	if EstimateTokens(out) <= EstimateTokens(api) {
		t.Fatal("retained history should exceed the API view")
	}
}

func TestAutoCompactReinjectsInvokedSkills(t *testing.T) {
	c := New(smallWindow(), func(_ context.Context, msgs []llm.Message) (string, error) {
		return "DIGEST", nil
	})
	// An old skill invocation, then enough bulk to push it behind the boundary.
	skillMsg := llm.SkillInvocationMessage("deploy", "/skills/deploy", "1. build\n2. ship")
	msgs := []llm.Message{skillMsg}
	for i := 0; i < 8; i++ {
		msgs = append(msgs, bigMsg(llm.RoleUser, 4000))
	}
	out, ok := c.autoCompact(context.Background(), msgs, 1234, "auto")
	if !ok {
		t.Fatal("autoCompact did not run")
	}
	// The skill instructions must appear in the API view (post-boundary), verbatim,
	// even though the transcript copy was summarized to "DIGEST".
	api := llm.MessagesForAPI(out)
	var found bool
	for _, m := range api {
		if name, ok := llm.SkillInvocationName(m); ok && name == "deploy" && strings.Contains(m.Text(), "1. build") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("invoked skill 'deploy' was not re-injected into the post-boundary API view")
	}
}

func TestReinjectSkillsDedupesAndSkipsTail(t *testing.T) {
	// Two invocations of the same skill behind the boundary → keep only the latest.
	old := llm.SkillInvocationMessage("x", "", "OLD BODY")
	newer := llm.SkillInvocationMessage("x", "", "NEW BODY")
	// A different skill whose only invocation is in the preserved tail → not re-injected.
	tail := llm.SkillInvocationMessage("y", "", "TAIL BODY")
	msgs := []llm.Message{old, newer, bigMsg(llm.RoleUser, 10), tail}
	tailStart := 3 // msgs[3:] is the preserved tail

	got := reinjectSkills(msgs, tailStart)
	if len(got) != 1 {
		t.Fatalf("want 1 re-injected skill (latest x, y skipped), got %d", len(got))
	}
	if name, _ := llm.SkillInvocationName(got[0]); name != "x" {
		t.Fatalf("want skill x, got %q", name)
	}
	if !strings.Contains(got[0].Text(), "NEW BODY") || strings.Contains(got[0].Text(), "OLD BODY") {
		t.Fatalf("should keep the latest invocation body, got %q", got[0].Text())
	}
}

func TestReinjectSkillsTruncatesToBudget(t *testing.T) {
	huge := strings.Repeat("z", maxSkillReinjectTokens*4*3) // ~3x the per-skill char cap
	msgs := []llm.Message{
		llm.SkillInvocationMessage("big", "", huge),
		bigMsg(llm.RoleUser, 10),
	}
	got := reinjectSkills(msgs, 1)
	if len(got) != 1 {
		t.Fatalf("want 1 re-injected skill, got %d", len(got))
	}
	if EstimateTokens(got) > maxSkillReinjectTokens+50 {
		t.Fatalf("re-injected skill not truncated to per-skill budget: %d tokens", EstimateTokens(got))
	}
	if !strings.Contains(got[0].Text(), "truncated") {
		t.Fatal("truncated skill should carry a truncation note")
	}
}

func TestCircuitBreakerTrips(t *testing.T) {
	c := New(smallWindow(), func(context.Context, []llm.Message) (string, error) {
		return "", errors.New("boom")
	})
	mk := func() []llm.Message {
		var m []llm.Message
		for i := 0; i < 6; i++ {
			m = append(m, bigMsg(llm.RoleUser, 4000))
		}
		return m
	}
	for i := 0; i < 4; i++ {
		c.autoCompact(context.Background(), mk(), 1000, "auto")
	}
	if !c.tripped {
		t.Fatal("breaker should trip after 3 failures")
	}
}

// resultText returns the concatenated text of a tool_result block's content.
func resultText(b llm.ContentBlock) string {
	var s strings.Builder
	for _, cb := range b.Content {
		s.WriteString(cb.Text)
	}
	return s.String()
}

// readPair builds an assistant Read tool_use + its user tool_result.
func toolPair(name, id, body string) []llm.Message {
	return []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: id, Name: name, Input: []byte(`{}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText(id, body, false)}},
	}
}

// TestMicroCompactKeepsRecentClearsOld verifies the keep-last-N semantics: with
// microKeepRecent (5) recent compactable results and older ones beyond that, only
// the older results are cleared.
func TestMicroCompactKeepsRecentClearsOld(t *testing.T) {
	c := New(Config{ContextWindow: 16000, MaxOutputTokens: 1000}, nil)
	var msgs []llm.Message
	total := microKeepRecent + 2 // 2 older than the kept window
	for i := 0; i < total; i++ {
		msgs = append(msgs, toolPair("Read", "r"+strconv.Itoa(i), strings.Repeat("y", 500))...)
	}
	out, changed := c.microCompact(msgs)
	if !changed {
		t.Fatal("microCompact should report a change")
	}
	// The first two Read results (oldest) must be cleared; the last five kept.
	cleared := 0
	for i, m := range out {
		if len(m.Content) == 1 && m.Content[0].Type == llm.BlockToolResult {
			if strings.Contains(resultText(m.Content[0]), "cleared") {
				cleared++
			} else if i < 2*2 { // one of the two oldest result messages
				t.Fatalf("oldest result at %d should be cleared", i)
			}
		}
	}
	if cleared != 2 {
		t.Fatalf("want 2 old results cleared, got %d", cleared)
	}
}

// TestMicroCompactSkipsNonCompactableTools verifies non-compactable tool results
// are never cleared, even when older than the kept window.
func TestMicroCompactSkipsNonCompactableTools(t *testing.T) {
	c := New(Config{ContextWindow: 16000, MaxOutputTokens: 1000}, nil)
	var msgs []llm.Message
	msgs = append(msgs, toolPair("Agent", "a0", strings.Repeat("y", 5000))...) // oldest, non-compactable
	for i := 0; i < microKeepRecent+1; i++ {
		msgs = append(msgs, toolPair("Read", "r"+strconv.Itoa(i), strings.Repeat("y", 500))...)
	}
	out, _ := c.microCompact(msgs)
	if strings.Contains(resultText(out[1].Content[0]), "cleared") {
		t.Fatal("Agent (non-compactable) result should NOT be cleared")
	}
}

func TestThresholdMath(t *testing.T) {
	// reserved = min(maxOutputTokens, 20000) = 8000.
	c := New(Config{ContextWindow: 200000, MaxOutputTokens: 8000}, nil)
	if c.effectiveWindow() != 200000-8000 {
		t.Fatalf("effectiveWindow=%d, want 192000", c.effectiveWindow())
	}
	if c.buffer() != 13000 {
		t.Fatalf("buffer=%d", c.buffer())
	}
	if c.autoThreshold() != 192000-13000 {
		t.Fatalf("autoThreshold=%d, want 179000", c.autoThreshold())
	}
	// Large window → larger buffer.
	big := New(Config{ContextWindow: 1000000, MaxOutputTokens: 32000}, nil)
	if big.buffer() != 50000 || big.reservedForSummary() != 20000 {
		t.Fatalf("big: buffer=%d reserved=%d", big.buffer(), big.reservedForSummary())
	}
}

func TestIsOverflow(t *testing.T) {
	if !IsOverflow(errors.New("anthropic: status 400: prompt is too long")) {
		t.Fatal("should detect prompt too long")
	}
	if IsOverflow(errors.New("network timeout")) {
		t.Fatal("false positive")
	}
}

// RT4-04: Pre() must not skip AutoCompact, predictive compaction, or
// SpeculativePreCompact when their thresholds trigger at or below microThreshold().
func TestPreRunsAutoAndSpeculativeBelowMicroThreshold(t *testing.T) {
	makeMsgs := func() []llm.Message {
		var msgs []llm.Message
		for i := 0; i < 8; i++ {
			msgs = append(msgs, bigMsg(llm.RoleUser, 1000))
		}
		return msgs
	}

	t.Run("autoThreshold_below_microThreshold", func(t *testing.T) {
		// effectiveWindow = 50000 - 10000 = 40000
		// microThreshold  = 40000 * 0.90 = 36000
		// autoThreshold   = 40000 - 13000 = 27000
		called := false
		c := New(Config{
			ContextWindow:       50000,
			MaxOutputTokens:     10000,
			KeepRecent:          2,
			MicroThresholdRatio: 0.90,
		}, func(_ context.Context, _ []llm.Message) (string, error) {
			called = true
			return "AUTO_DIGEST", nil
		})
		out := c.Pre(context.Background(), makeMsgs(), 28000)
		if !called {
			t.Fatal("AutoCompact did not run when tok >= autoThreshold() below microThreshold()")
		}
		if llm.LastBoundaryIndex(out) < 0 {
			t.Fatal("expected compaction boundary in output")
		}
	})

	t.Run("predictiveOver_below_microThreshold", func(t *testing.T) {
		// effectiveWindow = 60000 - 20000 = 40000
		// microThreshold  = 40000 * 0.60 = 24000
		// maxTurnGrowth   = 20000 + 15000 = 35000 => predictiveOver triggers at tok > 5000
		called := false
		c := New(Config{
			ContextWindow:   60000,
			MaxOutputTokens: 20000,
			KeepRecent:      2,
		}, func(_ context.Context, _ []llm.Message) (string, error) {
			called = true
			return "PRED_DIGEST", nil
		})
		out := c.Pre(context.Background(), makeMsgs(), 6000)
		if !called {
			t.Fatal("predictive AutoCompact did not run below microThreshold()")
		}
		if llm.LastBoundaryIndex(out) < 0 {
			t.Fatal("expected compaction boundary in output")
		}
	})

	t.Run("speculative_below_microThreshold", func(t *testing.T) {
		// effectiveWindow = 50000 - 2000 = 48000
		// microThreshold  = 48000 * 0.90 = 43200
		// autoThreshold   = 48000 - 13000 = 35000
		// speculative     = 0.90 * 35000 = 31500 (note maxTurnGrowth = 2000+15000 = 17000,
		// so tok=30000 would NOT trigger predictiveOver; wait: 31500+17000=48500>48000,
		// so use ContextWindow=60000, MaxOutputTokens=1000 => effective=59000,
		// micro=53100, auto=46000, spec=41400, maxTurnGrowth=16000 => 41500+16000=57500 <= 59000).
		specStarted := make(chan struct{}, 1)
		c := New(Config{
			ContextWindow:         60000,
			MaxOutputTokens:       1000,
			KeepRecent:            2,
			MicroThresholdRatio:   0.90,
			SpeculativePreCompact: true,
		}, func(_ context.Context, _ []llm.Message) (string, error) {
			select {
			case specStarted <- struct{}{}:
			default:
			}
			return "SPEC_DIGEST", nil
		})
		defer c.CancelSpeculative()
		out := c.Pre(context.Background(), makeMsgs(), 42000)
		if llm.LastBoundaryIndex(out) >= 0 {
			t.Fatal("speculative pre-compact should not synchronously insert a boundary")
		}
		select {
		case <-specStarted:
		default:
			// Give the background goroutine a brief moment to enter summarize.
			ctx := context.Background()
			start, tail := c.workingBounds(makeMsgs())
			if sum, _, _, ok := c.tryTakeSpeculative(ctx, start, tail); !ok || sum != "SPEC_DIGEST" {
				t.Fatalf("expected speculative job to start below microThreshold: ok=%v sum=%q", ok, sum)
			}
		}
	})
}

func TestMicroCompactMCPReadOnlySpillAndAutoCompactPreFlush(t *testing.T) {
	spillDir := t.TempDir()
	var seenInSummary string
	cfg := Config{
		ContextWindow:       12000,
		MaxOutputTokens:     1000,
		KeepRecent:          2,
		MicroThresholdRatio: 0.90,
		MicroKeepRecent:     1,
		MicroSpillDir:       spillDir,
		CompactableMCPFunc: func(name string) bool {
			return name == "mcp__secrag__kb_lookup_cve" || name == "mcp__secrag__kb_search"
		},
	}
	c := New(cfg, func(_ context.Context, msgs []llm.Message) (string, error) {
		for _, m := range msgs {
			for _, b := range m.Content {
				if b.Type == llm.BlockToolResult {
					for _, inner := range b.Content {
						seenInSummary += inner.Text + "\n"
					}
				}
			}
		}
		return "DIGEST", nil
	})

	msgs := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "u_mut", Name: "mcp__browser__browser_click"}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "u_mut", Content: []llm.ContentBlock{llm.TextBlock("clicked important state")}}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "u_cve", Name: "mcp__secrag__kb_lookup_cve"}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "u_cve", Content: []llm.ContentBlock{llm.TextBlock(strings.Repeat("CVE-2025-1234 KEV ", 22))}}}}, // ~396 chars (>256, <1500)
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "u_new", Name: "mcp__secrag__kb_search"}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "u_new", Content: []llm.ContentBlock{llm.TextBlock("recent result")}}}},
	}

	out, changed := c.microCompactWithFlush(msgs, true)
	if !changed {
		t.Fatal("expected microCompactWithFlush to clear u_cve")
	}
	// Mutating MCP (browser_click) must NOT be cleared.
	if out[1].Content[0].Content[0].Text != "clicked important state" {
		t.Fatalf("mutating MCP result was unexpectedly cleared: %q", out[1].Content[0].Content[0].Text)
	}
	// Short secrag result (~396 chars) must spill to disk rather than vanish.
	clearedText := out[3].Content[0].Content[0].Text
	if !strings.Contains(clearedText, microClearedSpillPrefix) {
		t.Fatalf("expected short secrag result to spill to file, got %q", clearedText)
	}
	entries, err := os.ReadDir(spillDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected spill file in %s, err=%v", spillDir, err)
	}

	// AutoCompact fallback must pass preFlush messages (including u_cve body) to summarizer.
	hugeMsgs := append(append([]llm.Message(nil), msgs...),
		bigMsg(llm.RoleUser, 30000),
		bigMsg(llm.RoleAssistant, 500),
	)
	_ = c.Pre(context.Background(), hugeMsgs, 11000)
	if !strings.Contains(seenInSummary, "CVE-2025-1234 KEV") {
		t.Fatalf("expected AutoCompact summarizer to receive pre-flush CVE text, got:\n%s", seenInSummary)
	}
}

func TestPreReturnsFlushedMicroCompactWhenAutoCompactFails(t *testing.T) {
	cfg := Config{
		ContextWindow:       12000,
		MaxOutputTokens:     1000,
		KeepRecent:          2,
		MicroThresholdRatio: 0.90,
		MicroKeepRecent:     1,
		MicroBatchInterval:  5, // defers normal microCompact so flush path handles it
	}
	c := New(cfg, func(context.Context, []llm.Message) (string, error) {
		return "", context.DeadlineExceeded
	})
	msgs := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "u1", Name: "Read"}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "u1", Content: []llm.ContentBlock{llm.TextBlock(strings.Repeat("a", 4000))}}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "u2", Name: "Read"}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "u2", Content: []llm.ContentBlock{llm.TextBlock("recent")}}}},
		bigMsg(llm.RoleUser, 25000),
		bigMsg(llm.RoleAssistant, 500),
	}
	out := c.Pre(context.Background(), msgs, 11500)
	if out[1].Content[0].Content[0].Text != microClearedMessage {
		t.Fatalf("expected flushed microCompact result to be preserved when AutoCompact fails, got %q", out[1].Content[0].Content[0].Text)
	}
}

func TestIsOverflowExpandedPatternsAndWindowCalibration(t *testing.T) {
	for _, msg := range []string{
		"Input exceeds the model's context limit",
		"The request exceeds the maximum number of tokens allowed (200000)",
		"This model's context window is 128000 tokens",
		"prompt is too large for this endpoint",
		"prompt is too long: 210000 tokens > 200000 maximum",
	} {
		if !IsOverflow(errors.New(msg)) {
			t.Fatalf("IsOverflow(%q) = false, want true", msg)
		}
	}

	// Numeric window parsing calibrates ContextWindow and autoThreshold downward.
	c := New(Config{ContextWindow: 250000, MaxOutputTokens: 8000}, nil)
	before := c.autoThreshold()
	if !c.IsOverflow(errors.New("prompt is too long: 210000 tokens > 200000 maximum")) {
		t.Fatal("expected IsOverflow to return true")
	}
	after := c.autoThreshold()
	if after >= before {
		t.Fatalf("expected autoThreshold to recalibrate downward: before=%d after=%d", before, after)
	}
	if want := 200000 - 8000 - 13000; after != want {
		t.Fatalf("autoThreshold after calibration = %d, want %d", after, want)
	}

	// When error window equals configured ContextWindow, autoThreshold still steps down.
	cSame := New(Config{ContextWindow: 200000, MaxOutputTokens: 8000}, nil)
	beforeSame := cSame.autoThreshold()
	if !cSame.IsOverflow(errors.New("prompt is too long: 210000 tokens > 200000 maximum")) {
		t.Fatal("expected IsOverflow to return true")
	}
	if afterSame := cSame.autoThreshold(); afterSame >= beforeSame {
		t.Fatalf("expected autoThreshold to step down when overflow hits configured window: before=%d after=%d", beforeSame, afterSame)
	}
}

func TestPostCompactRestatementInjected(t *testing.T) {
	const anchor = "[Anchor] Goal=verify auth; Intent=#7; Facts=2; Sessions=admin"
	cfg := smallWindow()
	cfg.RestatementFn = func() string { return anchor }

	c := New(cfg, func(_ context.Context, _ []llm.Message) (string, error) {
		return "DIGEST", nil
	})
	var msgs []llm.Message
	for i := 0; i < 8; i++ {
		msgs = append(msgs, bigMsg(llm.RoleUser, 4000))
	}

	out, ok := c.autoCompact(context.Background(), msgs, 1234, "auto")
	if !ok {
		t.Fatal("autoCompact failed")
	}
	api := llm.MessagesForAPI(out)
	if len(api) == 0 || api[len(api)-1].Role != llm.RoleUser || api[len(api)-1].Text() != anchor {
		t.Fatalf("AutoCompact did not append restatement at tail of API view: %#v", api)
	}

	// Reactive also injects restatement.
	outReact, ok := c.Reactive(context.Background(), msgs)
	if !ok {
		t.Fatal("Reactive failed")
	}
	apiReact := llm.MessagesForAPI(outReact)
	if len(apiReact) == 0 || apiReact[len(apiReact)-1].Text() != anchor {
		t.Fatalf("Reactive did not append restatement at tail of API view: %#v", apiReact)
	}
}
