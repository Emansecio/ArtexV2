package agent

import (
	"context"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// hostHookFirer mirrors norma/agentcore's optional host-fired hook interface so
// Artex hook wrappers never swallow SessionStart / UserPromptSubmit events.
type hostHookFirer interface {
	FireSessionStart(context.Context)
	FireUserPromptSubmit(context.Context, string) string
}

func delegateSessionStart(ctx context.Context, next harness.HookRunner) {
	if hf, ok := next.(hostHookFirer); ok {
		hf.FireSessionStart(ctx)
	}
}

func delegateUserPromptSubmit(ctx context.Context, next harness.HookRunner, prompt string) string {
	if hf, ok := next.(hostHookFirer); ok {
		return hf.FireUserPromptSubmit(ctx, prompt)
	}
	return ""
}

func isWorkerProbeTool(name string) bool {
	switch name {
	case "Bash", "WebFetch", "Read", "Grep", "Glob", "LS":
		return true
	}
	return strings.HasPrefix(name, "traffic_") || strings.HasPrefix(name, "mcp__browser__")
}

// workerStopHook blocks a worker at most once when it executed >=3 investigative
// probes and attempts to finish without persisting any evidence (fact, finding,
// asset, or coverage).
type workerStopHook struct {
	next       harness.HookRunner
	writesFn   func() WriteCounts
	probeCalls atomic.Int32
	nudged     atomic.Bool
}

func newWorkerStopHook(next harness.HookRunner, ts *ToolSet) harness.HookRunner {
	if ts == nil {
		return next
	}
	return &workerStopHook{next: next, writesFn: ts.Writes}
}

func (h *workerStopHook) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.next != nil {
		return h.next.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h *workerStopHook) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if isWorkerProbeTool(name) {
		h.probeCalls.Add(1)
	}
	if h.next != nil {
		h.next.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h *workerStopHook) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var nextBlocking []string
	if h.next != nil {
		block, reasons, msg := h.next.Stop(ctx, messages)
		if block {
			return block, reasons, msg
		}
		if len(reasons) > 0 {
			nextBlocking = append(nextBlocking, reasons...)
		}
	}
	if ctx.Err() != nil || h.writesFn == nil {
		return false, nextBlocking, ""
	}
	if h.probeCalls.Load() >= 3 && h.writesFn().Total() == 0 && h.nudged.CompareAndSwap(false, true) {
		nextBlocking = append(nextBlocking, "You executed multiple investigative probes without persisting any evidence. Before finishing, call record_fact (even for a well-evidenced negative result), report_finding, or record_coverage to record what you observed.")
		return false, nextBlocking, ""
	}
	return false, nextBlocking, ""
}

func (h *workerStopHook) FireSessionStart(ctx context.Context) {
	delegateSessionStart(ctx, h.next)
}

func (h *workerStopHook) FireUserPromptSubmit(ctx context.Context, prompt string) string {
	return delegateUserPromptSubmit(ctx, h.next, prompt)
}

// plannerStopHook blocks the planner at most once when open goals remain and
// the active intent frontier is empty (0 open/running intents) without goalMet.
type plannerStopHook struct {
	next      harness.HookRunner
	hasGoal   func() (bool, error)
	hasActive func() (bool, error)
	goalMet   func() (bool, string)
	nudged    atomic.Bool
}

func newPlannerStopHook(next harness.HookRunner, ts *db.ExplorationStore, tsx *ToolSet) harness.HookRunner {
	if ts == nil || tsx == nil {
		return next
	}
	return &plannerStopHook{
		next:      next,
		hasGoal:   ts.HasOpenGoal,
		hasActive: ts.HasActiveIntent,
		goalMet:   tsx.GoalStatus,
	}
}

func (h *plannerStopHook) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.next != nil {
		return h.next.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h *plannerStopHook) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.next != nil {
		h.next.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h *plannerStopHook) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var nextBlocking []string
	if h.next != nil {
		block, reasons, msg := h.next.Stop(ctx, messages)
		if block {
			return block, reasons, msg
		}
		if len(reasons) > 0 {
			nextBlocking = append(nextBlocking, reasons...)
		}
	}
	if ctx.Err() != nil {
		return false, nextBlocking, ""
	}
	if met, _ := h.goalMet(); met {
		return false, nextBlocking, ""
	}
	openGoal, gErr := h.hasGoal()
	activeIntent, aErr := h.hasActive()
	if gErr == nil && openGoal && aErr == nil && !activeIntent && h.nudged.CompareAndSwap(false, true) {
		nextBlocking = append(nextBlocking, "Open goals remain and the active intent frontier is empty (0 open/running intents). Dispatch at least one non-duplicate intent via add_intent (or call goal_met if already proven) before stopping.")
		return false, nextBlocking, ""
	}
	return false, nextBlocking, ""
}

func (h *plannerStopHook) FireSessionStart(ctx context.Context) {
	delegateSessionStart(ctx, h.next)
}

func (h *plannerStopHook) FireUserPromptSubmit(ctx context.Context, prompt string) string {
	return delegateUserPromptSubmit(ctx, h.next, prompt)
}
