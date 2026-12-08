package harness

import (
	"context"
	"iter"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// recordingCompactor captures the lastInputTokens the loop passes to each Pre.
type recordingCompactor struct{ seen []int }

func (c *recordingCompactor) Pre(_ context.Context, msgs []llm.Message, last int) []llm.Message {
	c.seen = append(c.seen, last)
	return msgs
}
func (c *recordingCompactor) Reactive(_ context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	return msgs, false
}
func (c *recordingCompactor) IsOverflow(error) bool { return false }

func usageToolTurn(id, name, input string, in, out int) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: in}},
		{Type: llm.SEToolUseStart, ToolID: id, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: input},
		{Type: llm.SEMessageDelta, StopReason: "tool_use", Usage: llm.Usage{OutputTokens: out}},
		{Type: llm.SEMessageStop},
	}
}

func usageTextTurn(s string, in, out int) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: in}},
		{Type: llm.SETextDelta, Text: s},
		{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: out}},
		{Type: llm.SEMessageStop},
	}
}

// The loop must pass the previous response's total token size to the compactor's
// Pre: 0 on the first turn (no prior response), then input+output of the turn
// that just completed.
func TestCompactorReceivesLastInputTokens(t *testing.T) {
	m := &scriptedModel{turns: [][]llm.StreamEvent{
		usageToolTurn("c1", "Bash", `{"command":"echo hi"}`, 100, 20),
		usageTextTurn("done", 500, 30),
	}}
	rc := &recordingCompactor{}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(tool.NewBash()),
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		Compactor:      rc,
	}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	if term.Reason != ReasonCompleted {
		t.Fatalf("reason=%v", term.Reason)
	}
	if len(rc.seen) != 2 {
		t.Fatalf("want 2 Pre calls, got %d: %v", len(rc.seen), rc.seen)
	}
	if rc.seen[0] != 0 {
		t.Fatalf("first Pre should see 0 (no prior response), got %d", rc.seen[0])
	}
	if rc.seen[1] != 120 {
		t.Fatalf("second Pre should see turn-1 tokens (100+20), got %d", rc.seen[1])
	}
}

type boundaryCountRecorder struct {
	boundaries int
}

func (r *boundaryCountRecorder) RecordMessage(llm.Message, llm.Usage) {}
func (r *boundaryCountRecorder) RecordBoundary(llm.BoundaryMeta)      { r.boundaries++ }

// R7-HARNESS-01 (1): When Compactor.Pre runs AutoCompact and the immediately
// following stream triggers a mid-stream retry, l.lastInputTokens must be
// cleared so the retry does not re-trigger AutoCompact and lossily re-summarize
// the fresh summary or persist a duplicate compact boundary.
func TestCompactorPreAutoCompactResetsLastInputTokensOnMidStreamRetry(t *testing.T) {
	var summarizeCalls atomic.Int32
	comp := compaction.New(compaction.Config{
		ContextWindow:   100000,
		MaxOutputTokens: 10000,
		KeepRecent:      2,
	}, func(_ context.Context, _ []llm.Message) (string, error) {
		summarizeCalls.Add(1)
		return "Summary:\nCompact summary of prior turns.", nil
	})
	rec := &boundaryCountRecorder{}

	var modelCalls atomic.Int32
	deps := QueryDeps{
		CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			n := modelCalls.Add(1)
			return func(yield func(llm.StreamEvent, error) bool) {
				switch n {
				case 1:
					// Turn 1 reports 85k tokens (>= autoThreshold 77k for 100k/10k window).
					for _, ev := range usageToolTurn("c1", "Bash", `{"command":"echo hi"}`, 80000, 5000) {
						if !yield(ev, nil) {
							return
						}
					}
				case 2:
					// Turn 2 attempt 1 (right after Pre ran AutoCompact) drops mid-stream.
					if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking..."}, nil) {
						return
					}
					yield(llm.StreamEvent{}, &llm.HTTPStatusError{
						Prefix:     "anthropic",
						StatusCode: http.StatusGatewayTimeout,
						Body:       "stream idle timeout",
					})
				default:
					// Turn 2 retry succeeds.
					for _, ev := range usageTextTurn("done", 1200, 30) {
						if !yield(ev, nil) {
							return
						}
					}
				}
			}
		},
	}

	seed := []llm.Message{
		llm.UserText("turn 0 question"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("turn 0 answer")}},
		llm.UserText("turn 1 question"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("turn 1 answer")}},
		llm.UserText("run bash now"),
	}
	term := drain(t, QueryInput{
		Messages:              seed,
		Tools:                 tool.NewRegistry(tool.NewBash()),
		PermissionMode:        permission.ModeBypass,
		WorkingDir:            t.TempDir(),
		Compactor:             comp,
		Recorder:              rec,
		MidStreamRetries:      2,
		MidStreamRetryBackoff: time.Millisecond,
	}, deps)
	if term.Reason != ReasonCompleted || term.Text != "done" {
		t.Fatalf("got reason=%v text=%q err=%v, want completed/'done'", term.Reason, term.Text, term.Err)
	}
	if got := modelCalls.Load(); got != 3 {
		t.Fatalf("modelCalls = %d, want 3 (turn 1, failed turn 2, retried turn 2)", got)
	}
	if got := summarizeCalls.Load(); got != 1 {
		t.Fatalf("summarizeCalls = %d, want 1 (retry must not re-summarize after AutoCompact)", got)
	}
	if rec.boundaries != 1 {
		t.Fatalf("recorded boundaries = %d, want 1 (must not persist duplicate boundary)", rec.boundaries)
	}
}

// R7-HARNESS-01 (2): When lastInputTokens >= autoThreshold and MicroCompact
// clears enough stale tool results to drop below autoThreshold (skipping
// AutoCompact), a mid-stream retry must not reuse the stale pre-microcompact
// lastInputTokens and spuriously fire AutoCompact.
func TestCompactorPreMicroCompactResetsLastInputTokensOnMidStreamRetry(t *testing.T) {
	var summarizeCalls atomic.Int32
	comp := compaction.New(compaction.Config{
		ContextWindow:   100000,
		MaxOutputTokens: 10000,
		KeepRecent:      2,
		MicroKeepRecent: 1,
	}, func(_ context.Context, _ []llm.Message) (string, error) {
		summarizeCalls.Add(1)
		return "Summary:\nShould never run.", nil
	})
	rec := &boundaryCountRecorder{}

	var modelCalls atomic.Int32
	deps := QueryDeps{
		CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			n := modelCalls.Add(1)
			return func(yield func(llm.StreamEvent, error) bool) {
				switch n {
				case 1:
					// Report 80k tokens (>= autoThreshold 77k) so Turn 2 Pre runs MicroCompact.
					for _, ev := range usageToolTurn("c_live", "Bash", `{"command":"echo ok"}`, 75000, 5000) {
						if !yield(ev, nil) {
							return
						}
					}
				case 2:
					// Mid-stream transient drop right after MicroCompact cleared stale results.
					if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking..."}, nil) {
						return
					}
					yield(llm.StreamEvent{}, &llm.HTTPStatusError{
						Prefix:     "anthropic",
						StatusCode: http.StatusGatewayTimeout,
						Body:       "stream idle timeout",
					})
				default:
					for _, ev := range usageTextTurn("done", 900, 20) {
						if !yield(ev, nil) {
							return
						}
					}
				}
			}
		},
	}

	// Seed two old compactable Read tool calls whose results MicroCompact will
	// clear (since MicroKeepRecent=1 and Turn 1 adds a 3rd compactable Bash call).
	// After MicroCompact clears them, local token estimation is tiny (~100 tokens),
	// well below autoThreshold (77k).
	bigBody := strings.Repeat("x", 4000)
	seed := []llm.Message{
		llm.UserText("inspect files"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "Read", Input: []byte(`{"path":"a"}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "r1", Content: []llm.ContentBlock{llm.TextBlock(bigBody)}}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r2", Name: "Read", Input: []byte(`{"path":"b"}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "r2", Content: []llm.ContentBlock{llm.TextBlock(bigBody)}}}},
	}
	term := drain(t, QueryInput{
		Messages:              seed,
		Tools:                 tool.NewRegistry(tool.NewBash()),
		PermissionMode:        permission.ModeBypass,
		WorkingDir:            t.TempDir(),
		Compactor:             comp,
		Recorder:              rec,
		MidStreamRetries:      2,
		MidStreamRetryBackoff: time.Millisecond,
	}, deps)
	if term.Reason != ReasonCompleted || term.Text != "done" {
		t.Fatalf("got reason=%v text=%q err=%v, want completed/'done'", term.Reason, term.Text, term.Err)
	}
	if got := modelCalls.Load(); got != 3 {
		t.Fatalf("modelCalls = %d, want 3", got)
	}
	if got := summarizeCalls.Load(); got != 0 {
		t.Fatalf("summarizeCalls = %d, want 0 (AutoCompact must not fire spuriously after MicroCompact on retry)", got)
	}
	if rec.boundaries != 0 {
		t.Fatalf("recorded boundaries = %d, want 0", rec.boundaries)
	}
}

func TestDeterministicOverflowFallbackWhenCompactorTripped(t *testing.T) {
	// 1. Trip the compactor circuit breaker via 3 failed summarizer calls.
	comp := compaction.New(compaction.Config{
		ContextWindow:   40000,
		MaxOutputTokens: 4000,
		KeepRecent:      2,
	}, func(_ context.Context, _ []llm.Message) (string, error) {
		return "", context.DeadlineExceeded
	})
	hugeSeed := []llm.Message{
		llm.UserText("u0"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("a0")}},
		llm.UserText("u1"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("a1")}},
		llm.UserText("u2"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("a2")}},
		llm.UserText("u3"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("a3")}},
		llm.UserText("u4"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("a4")}},
		llm.UserText(strings.Repeat("Z", 120000)), // oversized user message > budget/4
	}
	for range 3 {
		comp.Reactive(context.Background(), hugeSeed)
	}
	if !comp.Tripped() {
		t.Fatal("expected compactor circuit breaker to be tripped")
	}

	var calls atomic.Int32
	var retryReq llm.CompletionRequest
	deps := QueryDeps{
		CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			n := calls.Add(1)
			if n == 2 {
				retryReq = req
			}
			return func(yield func(llm.StreamEvent, error) bool) {
				if n == 1 {
					yield(llm.StreamEvent{}, &llm.HTTPStatusError{
						Prefix:     "anthropic",
						StatusCode: http.StatusBadRequest,
						Body:       "prompt is too long: 45000 tokens > 40000 maximum",
					})
					return
				}
				for _, ev := range usageTextTurn("recovered", 500, 10) {
					if !yield(ev, nil) {
						return
					}
				}
			}
		},
	}

	term := drain(t, QueryInput{
		System:         []string{"SYSTEM_PROMPT_KEEP"},
		Messages:       hugeSeed,
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		Compactor:      comp,
	}, deps)
	if term.Reason != ReasonCompleted || term.Text != "recovered" {
		t.Fatalf("got reason=%v text=%q err=%v, want completed/'recovered'", term.Reason, term.Text, term.Err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
	if len(retryReq.System) != 1 || retryReq.System[0] != "SYSTEM_PROMPT_KEEP" {
		t.Fatalf("system prompt not preserved: %v", retryReq.System)
	}
	// Older turns (u0/a0) must be dropped, last turns kept, and oversized tail message capped.
	for _, m := range retryReq.Messages {
		if strings.Contains(m.Text(), "u0") || strings.Contains(m.Text(), "a0") {
			t.Fatalf("expected old head turn to be dropped, still present: %q", m.Text())
		}
		if len(m.Text()) > 40000 {
			t.Fatalf("expected oversized message to be capped under budget/4, got len=%d", len(m.Text()))
		}
	}

	// 2. If retry after deterministic fallback STILL overflows, terminate with ReasonPromptTooLong.
	var failCalls atomic.Int32
	termFail := drain(t, QueryInput{
		System:         []string{"SYS"},
		Messages:       hugeSeed,
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		Compactor:      comp,
	}, QueryDeps{
		CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			failCalls.Add(1)
			return func(yield func(llm.StreamEvent, error) bool) {
				yield(llm.StreamEvent{}, &llm.HTTPStatusError{
					Prefix:     "anthropic",
					StatusCode: http.StatusBadRequest,
					Body:       "prompt is too large",
				})
			}
		},
	})
	if termFail.Reason != ReasonPromptTooLong {
		t.Fatalf("got reason=%v, want ReasonPromptTooLong when retry after fallback still overflows", termFail.Reason)
	}
	if failCalls.Load() != 2 {
		t.Fatalf("failCalls = %d, want 2", failCalls.Load())
	}
}
