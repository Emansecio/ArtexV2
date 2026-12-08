package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// captureRun drives one agent turn-to-completion over Session.Prompt and emits coalesced Activity records.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	s := agentcore.NewSession(opts)
	defer s.Close()
	text, reason, _, err := captureRunSession(ctx, s, input, emit)
	return text, reason, err
}

func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, string, error) {
	text, reason, stopReason, _, err := captureRunSessionWithTurns(ctx, s, input, emit)
	return text, reason, stopReason, err
}

func captureRunSessionWithTurns(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, string, int, error) {
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()
	ctx = WithStopTracker(ctx)
	var reason harness.TerminalReason
	rec := func(r db.Activity) {
		if r.Kind == "text" || r.Kind == "tool_result" {
			auditTrace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
		}
		if emit != nil {
			emit(r)
		}
	}
	toolNames := map[string]string{}

	deltaSink := deltaSinkFrom(ctx)
	var deltaMu sync.Mutex
	var dbuf, tbuf strings.Builder
	var dkind, tkind string
	var tailTimer *time.Timer
	firstDelta, lastDeltaFlush := true, time.Now()
	stopTimerLocked := func() {
		if tailTimer != nil {
			tailTimer.Stop()
			tailTimer = nil
		}
	}
	flushDeltaLocked := func() {
		stopTimerLocked()
		if dbuf.Len() == 0 || deltaSink == nil {
			dbuf.Reset()
			dkind = ""
			return
		}
		ev := DeltaEvent{Kind: dkind, Text: dbuf.String()}
		dbuf.Reset()
		dkind, lastDeltaFlush = "", time.Now()
		deltaSink(ev)
	}
	flushDelta := func() { deltaMu.Lock(); flushDeltaLocked(); deltaMu.Unlock() }
	defer flushDelta()

	flush := func() {
		flushDelta()
		firstDelta = true
		if tbuf.Len() == 0 {
			return
		}
		s, k := strings.TrimSpace(tbuf.String()), tkind
		tbuf.Reset()
		tkind = ""
		if s != "" {
			rec(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
		}
	}
	discardPending := func() {
		deltaMu.Lock()
		stopTimerLocked()
		dbuf.Reset()
		dkind, firstDelta = "", true
		deltaMu.Unlock()
		tbuf.Reset()
		tkind = ""
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		if tkind != "" && tkind != kind {
			flush()
		}
		tkind = kind
		tbuf.WriteString(text)
		if deltaSink != nil {
			deltaMu.Lock()
			if dkind != "" && dkind != kind {
				flushDeltaLocked()
				firstDelta = true
			}
			dkind = kind
			dbuf.WriteString(text)
			if firstDelta || dbuf.Len() >= 256 || time.Since(lastDeltaFlush) >= 16*time.Millisecond {
				firstDelta = false
				flushDeltaLocked()
			} else if tailTimer == nil {
				tailTimer = time.AfterFunc(16*time.Millisecond, flushDelta)
			}
			deltaMu.Unlock()
		}
	}
	lastTool := &runTrace{startedAt: time.Now()}
	var lastUsage *llm.Usage
	var finalText string
	var turns int
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil {
				sum, detail := terminalText(ctx, &harness.Terminal{Reason: reason, Err: ctx.Err()}, lastTool)
				rec(activityWithUsage(db.Activity{Kind: "result", Summary: firstLine(sum, 400), Detail: detail}, lastUsage))
				return finalText, reason, LastStopReason(ctx), turns, ctx.Err()
			}
			rec(activityWithUsage(db.Activity{Kind: "result", IsError: true, Summary: "execution error: " + err.Error(), Detail: err.Error()}, lastUsage))
			return finalText, reason, LastStopReason(ctx), turns, err
		}
		switch ev.Kind {
		case harness.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			flush()
			toolNames[ev.ToolUse.ID] = ev.ToolUse.Name
			in := string(ev.ToolUse.Input)
			lastTool.start(ev.ToolUse.ID, ev.ToolUse.Name, in)
			auditTrace.Start(ev.ToolUse.ID, ev.ToolUse.Name, ev.ToolUse.Input)
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID, Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in})
		case harness.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			flush()
			out := blocksText(ev.ToolResult.Content)
			lastTool.done(ev.ToolResult.ToolUseID)
			auditTrace.Complete(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError)
			rec(db.Activity{Kind: "tool_result", Tool: toolNames[ev.ToolResult.ToolUseID], ToolUseID: ev.ToolResult.ToolUseID, IsError: ev.ToolResult.IsError, Summary: firstLine(out, 200), Detail: out})
		case harness.KindText:
			addDelta("text", ev.Text)
		case harness.KindThinking:
			addDelta("thinking", ev.Text)
		case harness.KindTurnRetry:
			discardPending()
		case harness.KindUsage:
			if ev.Usage != nil {
				u := *ev.Usage
				lastUsage = &u
				rec(activityWithUsage(db.Activity{Kind: "usage"}, &u))
			}
		case harness.KindResult:
			if ev.Terminal == nil {
				continue
			}
			if ev.Terminal.Reason != harness.ReasonAbortedStreaming {
				sidequestion.Finish(ctx, ev.Terminal.Messages)
			}
			finalText, reason, turns = ev.Terminal.Text, ev.Terminal.Reason, ev.Terminal.Turns
			if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
				tbuf.Reset()
				tkind = ""
			}
			flush()
			sum, detail := ev.Terminal.Text, ev.Terminal.Text
			if sum == "" || ev.Terminal.Reason == harness.ReasonAbortedTools || ev.Terminal.Reason == harness.ReasonAbortedStreaming {
				sum, detail = terminalText(ctx, ev.Terminal, lastTool)
			}
			u := ev.Terminal.Usage
			isErr := ev.Terminal.Err != nil && !errors.Is(context.Cause(ctx), AbortWaitingForOperator)
			rec(activityWithUsage(db.Activity{Kind: "result", IsError: isErr, Summary: firstLine(sum, 400), Detail: detail}, &u))
			if ev.Terminal.Err != nil {
				rerr = ev.Terminal.Err
			}
		}
	}
	flush()
	return finalText, reason, LastStopReason(ctx), turns, rerr
}

func activityWithUsage(activity db.Activity, usage *llm.Usage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens, activity.OutputTokens = &u.InputTokens, &u.OutputTokens
	activity.CacheReadTokens, activity.CacheWriteTokens = &u.CacheReadTokens, &u.CacheWriteTokens
	return activity
}

func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		return string([]rune(s)[:max]) + "…"
	}
	return s
}

// approvalHistory preserves visible session messages (excluding thinking blocks) for audit context.
func approvalHistory(messages []llm.Message) []db.InterceptContextEntry {
	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range message.Content {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
			default:
				continue
			}
			entries = append(entries, entry)
		}
	}
	return entries
}
