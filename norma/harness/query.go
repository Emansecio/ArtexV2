package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// QueryInput is a fully-resolved request to run the loop.
type QueryInput struct {
	Provider           llm.Provider
	System             []string
	DynamicBoundary    int
	PromptCacheKey     string
	PromptCacheTTL     string
	PromptCacheTailTTL string
	SessionID          string
	Messages           []llm.Message // conversation including the latest user turn
	// SystemReminder, when non-empty, is prepended as the first message on each
	// model call. It is not stored in conversation history — the host builds it
	// fresh per Prompt call so it never accumulates across turns.
	SystemReminder string
	Tools          *tool.Registry
	// DeferredTools names tools whose schemas are withheld from the model's tool
	// list (they stay in Tools and are invoked via ExecuteExtraTool). Empty = all
	// tool schemas sent as usual.
	DeferredTools   []string
	MaxTokens       int
	Temperature     *float64
	ReasoningEffort string
	Thinking        string
	// MaxTurns bounds tool-turns (0 = off). MaxDuration bounds wall-clock time,
	// checked at the turn boundary so a turn is never aborted mid-stream — unlike
	// cancelling ctx, which cuts an in-flight stream/tool (0 = off).
	MaxTurns       int
	MaxDuration    time.Duration
	MaxConcurrency int
	// NonStreaming makes each model call a single non-streaming request (via
	// QueryDeps.CallModelSync / Provider.Complete) instead of a token stream. The
	// loop still emits the same KindText/KindThinking/KindToolUse/KindUsage events
	// to the host — they are surfaced once, when the full response arrives, rather
	// than incrementally. Zero value = streaming (unchanged default).
	NonStreaming bool
	WorkingDir   string
	AgentID      string
	// ToolOutputDir, when set, makes oversized tool output spill to a file there
	// (full content kept) instead of being discarded; MaxToolOutputChars sets the
	// per-tool output budget (head size; 0 = default 30000). See tool.Capture.
	ToolOutputDir      string
	MaxToolOutputChars int
	// ToolOutputCaps optionally overrides MaxToolOutputChars for specific tool names.
	ToolOutputCaps map[string]int
	// UntrustedOutputBoundary, when set, frames every text tool result as
	// untrusted data between nonce-tagged markers, holds back a fixed reserve
	// from the output cap for the framing, and appends one fixed note to System
	// (once: skipped if System already carries it) telling the model that framed
	// blocks are data, never instructions, and end only at the END marker with
	// the same nonce. Off by default. Compaction summaries are not framed.
	UntrustedOutputBoundary bool

	// Tasks, when non-nil, is the background-task manager shared with the tools.
	// The loop drains its completion notifications into the conversation between
	// tool turns so the model learns when background work finishes.
	Tasks *tool.Manager

	// Todos, when non-nil, enables todo system-reminders: when the model hasn't
	// used TodoWrite for TodoReminderTurnsSinceWrite turns (and it's been at least
	// TodoReminderTurnsBetweenReminder turns since the last reminder), the current
	// list is re-surfaced as a <system-reminder> user message. Throttle turns are
	// derived by scanning the API-visible history, so it survives compaction and
	// resume. 0 thresholds default to 10/10 (mirrors claude-code).
	Todos                            *tool.TodoStore
	TodoReminderTurnsSinceWrite      int
	TodoReminderTurnsBetweenReminder int

	// BashEnv holds extra "KEY=VALUE" entries injected into Bash subprocess
	// environments (foreground + background). Empty still applies the
	// non-interactive defaults (PAGER/GIT_PAGER/SYSTEMD_PAGER/DEBIAN_FRONTEND);
	// see tool.ToolContext.Env.
	BashEnv []string

	// ConfineWorkdir rejects Bash workdir inputs that resolve outside WorkingDir.
	ConfineWorkdir bool
	// ShellWrapper optionally wraps shell invocations in Bash, Monitor, and PTY sessions.
	ShellWrapper tool.ShellCommandWrapper

	// Permission policy.
	PermissionMode     permission.Mode
	PermissionModeFunc func() permission.Mode
	Allowed            []string
	Disallowed         []string
	CanUseTool         permission.CanUseTool

	// Hooks is optional lifecycle instrumentation. Nil disables it.
	Hooks HookRunner
	// Compactor is optional context-window management. Nil disables it.
	Compactor Compactor
	// Recorder, when non-nil, is notified as the conversation grows so a host can
	// persist a transcript. It fires for genuinely new messages (births) in
	// order, and for compaction boundaries; it is never called for compaction's
	// ephemeral working-set edits (MicroCompact tool-result clearing), so the
	// recorded transcript is the raw, full-fidelity history.
	Recorder Recorder

	// TokenBudget, when > 0, enables budget-driven continuation: after a turn
	// with no tool calls, the agent is nudged to keep working until ~90% of the
	// budget (output tokens), stopping early on diminishing returns.
	TokenBudget int
	// EscalateMaxTokens, when true, first retries a max_tokens truncation with a
	// raised output cap (64k) before falling back to resume-recovery.
	EscalateMaxTokens bool

	// Settlement, when non-nil with a Prompt, runs a bounded wrap-up phase the
	// moment a budget (MaxTurns/MaxDuration) is hit: it injects Prompt as a user
	// turn and hides DisabledTools, so a budget-terminated run can checkpoint its
	// findings instead of ending abruptly. The run still finishes with the budget's
	// reason (ReasonMaxTurns/ReasonTimeout), never ReasonCompleted. Nil = off.
	Settlement *Settlement

	// MidStreamRetries bounds automatic same-turn retries when a model call fails
	// with a transient transport/stream error (e.g. 504 stream idle timeout, EOF,
	// 502/503/429) BEFORE any tool_use block was dispatched on that turn.
	// 0 disables turn-level mid-stream retries.
	MidStreamRetries int
	// MidStreamRetryBackoff is the base backoff before the first mid-stream retry
	// (0 defaults to 2s, doubling per attempt, capped at 15s).
	MidStreamRetryBackoff time.Duration
	// MidStreamRetryFixed, when true with MidStreamRetryBackoff > 0, waits the
	// fixed MidStreamRetryBackoff between mid-stream retries instead of doubling.
	MidStreamRetryFixed bool

	// DetectSoftRefusal, when true, classifies zero-tool-call prose policy
	// refusals (HTTP 200 / end_turn) and hard refusal stops, triggering pool
	// failover via ReportTurnSoftRefusal and ending with ReasonRefusal when no
	// alternate model remains. Off by default for generic SDK callers.
	DetectSoftRefusal bool
}

// Settlement configures the wrap-up phase that runs when a budget is hit.
type Settlement struct {
	Prompt        string   // wrap-up instruction injected as a user turn (empty = settlement off)
	MaxTurns      int      // turn budget for the wrap-up phase itself (0 = default 2)
	DisabledTools []string // tool names hidden from the model during wrap-up (e.g. ["Bash"])
	// PromptByReason optionally overrides Prompt based on WHY the run settled
	// (keyed by the terminal reason, e.g. ReasonTimeout / ReasonMaxTurns). When the
	// settling reason has a non-empty entry here it is used; otherwise Prompt is used.
	// Lets a caller inject a different wrap-up depending on whether a run was cut by
	// its time budget vs its step budget, without knowing which at build time.
	PromptByReason map[TerminalReason]string
}

// promptFor returns the wrap-up prompt to inject for a settling reason: the
// PromptByReason override when present and non-empty, else the base Prompt.
func (s *Settlement) promptFor(reason TerminalReason) string {
	if s.PromptByReason != nil {
		if p := s.PromptByReason[reason]; p != "" {
			return p
		}
	}
	return s.Prompt
}

// Compactor is the harness's view of the compaction system (implemented in
// package compaction). Compaction is non-destructive; the harness sends only
// llm.MessagesForAPI(messages) to the model.
type Compactor interface {
	// Pre conditions the history before a model request. lastInputTokens is the
	// total token size the previous model response reported (0 if none yet), used
	// as the initial gate count in preference to local estimation.
	Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message
	Reactive(ctx context.Context, msgs []llm.Message) ([]llm.Message, bool)
	IsOverflow(err error) bool
}

// ContextView is optionally implemented by a Compactor that builds the request
// message array itself, replacing llm.MessagesForAPI. Hosts with their own
// context manager (e.g. model-driven compression) implement it to project the
// history per request without mutating it.
//
// View MUST be pure: the returned slice is used for this request only and is
// never written back to the loop's history. Implementations that depend on
// stable message identity (content hashing, per-message refs) rely on this —
// writing back would change message bytes and invalidate that identity.
type ContextView interface {
	View(ctx context.Context, msgs []llm.Message) []llm.Message
}

// Recorder receives conversation events for durable transcript persistence
// (implemented in package transcript). RecordMessage fires once per new message
// in birth order; usage carries the token delta attributed to that turn
// (assistant messages only; zero otherwise). RecordBoundary fires when
// compaction inserts a boundary, for observability — boundaries are not part of
// the raw reconstructable history.
type Recorder interface {
	RecordMessage(m llm.Message, usage llm.Usage)
	RecordBoundary(meta llm.BoundaryMeta)
}

// HookRunner is the harness's view of the hook system (implemented in package
// hook). Stop returns two distinct outcomes: preventContinuation (hard
// terminate) and/or blockingErrors (inject + continue).
type HookRunner interface {
	PreToolUse(ctx context.Context, name string, input []byte) (block bool, message string, updated []byte)
	PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool)
	Stop(ctx context.Context, messages []llm.Message) (prevent bool, blockingErrors []string, message string)
}

// QueryDeps are injectable side-effect boundaries for testing (FR-01.6).
type QueryDeps struct {
	CallModel func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error]
	// CallModelSync is the non-streaming counterpart of CallModel, used when
	// QueryInput.NonStreaming is set. It performs a single request and returns the
	// fully assembled assistant message, the stop reason, and cumulative usage.
	CallModelSync func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
	NewID         func() string
}

func (d *QueryDeps) withDefaults(in QueryInput) {
	if d.CallModel == nil && in.Provider != nil {
		d.CallModel = in.Provider.Stream
	}
	if d.CallModelSync == nil && in.Provider != nil {
		d.CallModelSync = in.Provider.Complete
	}
	if d.NewID == nil {
		var n int64
		d.NewID = func() string { return "id_" + strconv.FormatInt(atomic.AddInt64(&n, 1), 10) }
	}
}

type promptBudgetKey struct{}

// PromptBudget carries per-Prompt budget overrides via context so a caller
// running a follow-up Prompt on an existing Session (such as a clean-slate
// checkpoint retry) can enforce remaining wall-clock and turn budgets without
// exceeding the original run's limits.
type PromptBudget struct {
	MaxDuration time.Duration
	MaxTurns    int
	Settlement  *Settlement
}

// WithPromptBudget attaches per-Prompt budget overrides to ctx for harness.Query.
func WithPromptBudget(ctx context.Context, b PromptBudget) context.Context {
	return context.WithValue(ctx, promptBudgetKey{}, b)
}

func applyPromptBudget(ctx context.Context, in *QueryInput) {
	if ctx == nil {
		return
	}
	b, ok := ctx.Value(promptBudgetKey{}).(PromptBudget)
	if !ok {
		return
	}
	if b.MaxDuration > 0 {
		in.MaxDuration = b.MaxDuration
	}
	if b.MaxTurns > 0 {
		in.MaxTurns = b.MaxTurns
	}
	if b.Settlement != nil {
		in.Settlement = b.Settlement
	}
}

// Query runs the agent loop and returns its event stream. The final event is
// always KindResult carrying a Terminal (unless the consumer stops early).
func Query(ctx context.Context, in QueryInput, deps QueryDeps) iter.Seq2[Event, error] {
	applyPromptBudget(ctx, &in)
	deps.withDefaults(in)
	if in.UntrustedOutputBoundary {
		in.System, in.DynamicBoundary = WithUntrustedNote(in.System, in.DynamicBoundary)
	}
	conc := in.MaxConcurrency
	if conc <= 0 {
		conc = 10
	}
	return func(yield func(Event, error) bool) {
		l := &loop{ctx: ctx, in: in, deps: deps, yield: yield, sem: make(chan struct{}, conc)}
		defer cancelSpeculative(l.in.Compactor)
		l.messages = append([]llm.Message(nil), in.Messages...)
		l.run()
	}
}

// budgetTracker tracks token-budget continuation state.
type budgetTracker struct {
	continuationCount    int
	lastGlobalTurnTokens int
	lastDeltaTokens      int
}

type loop struct {
	ctx context.Context
	// toolCtx bounds tool execution with the run's MaxDuration deadline, so a tool
	// that overruns the wall-clock budget is interrupted mid-flight (the model call
	// stays on ctx — streams are never cut mid-flight). Derived from ctx, so a parent
	// cancellation (pause/kill/shutdown) still cancels it. Swapped to ctx once the
	// wrap-up phase begins, so settlement tools run live, bounded only by settleMaxTurns.
	toolCtx context.Context
	in      QueryInput
	deps    QueryDeps
	yield   func(Event, error) bool
	sem     chan struct{} // bounds concurrent tool execution

	messages        []llm.Message
	usage           llm.Usage
	lastInputTokens int // total token size the previous model response reported (compaction gate)
	turnCount       int
	boundaryCount   int       // boundary markers already seen, so Recorder fires once each
	startTime       time.Time // loop start, for MaxDuration (wall-clock budget)

	// settlement (wrap-up) phase state, entered when a budget is hit
	settling     bool
	settleReason TerminalReason // the budget reason to finish with after wrap-up
	settleTurn   int

	// recovery / continuation state
	maxOutputTokensOverride      int
	maxOutputTokensRecoveryCount int
	hasAttemptedReactiveCompact  bool
	hasAttemptedOverflowFallback bool
	stopHookActive               bool
	budget                       budgetTracker
	lastContinue                 ContinueReason
}

const (
	budgetCompletionThresholdNum = 9 // 0.9
	budgetCompletionThresholdDen = 10
	budgetDiminishingThreshold   = 500
	escalatedMaxTokens           = 64000
	maxOutputTokensRecoveryLimit = 3
	// maxLoopIterations is a defensive backstop; turnCount counts only tool-turns,
	// so this only guards against a pathological recovery/continuation loop.
	maxLoopIterations = 10000
)

func (l *loop) emit(ev Event) bool { return l.yield(ev, nil) }

// record forwards a newly appended message to the transcript Recorder, if any.
func (l *loop) record(m llm.Message, u llm.Usage) {
	if l.in.Recorder != nil {
		l.in.Recorder.RecordMessage(m, u)
	}
}

// injectTaskNotifications drains completion notifications from the background-task
// manager and appends them to the conversation as a user message, so the model is
// told when background work finishes. Returns true if any were injected.
func (l *loop) injectTaskNotifications() bool {
	if l.in.Tasks == nil {
		return false
	}
	notes := l.in.Tasks.DrainNotifications()
	if len(notes) == 0 {
		return false
	}
	var b strings.Builder
	for i, n := range notes {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(n.String())
	}
	msg := llm.UserText(b.String())
	l.messages = append(l.messages, msg)
	l.record(msg, llm.Usage{})
	return true
}

// recordNewBoundary persists a boundary that compaction just inserted (detected
// by a rise in the boundary-marker count). It writes the post-boundary working
// set — the boundary marker, the summary, and the kept recent tail — as durable
// messages, so a COLD-START Resume restores the compacted view via MessagesForAPI
// instead of replaying raw history and re-summarizing. The tail is re-recorded
// after the boundary (it also exists earlier as births); only the post-boundary
// copy is sent to the model. RecordBoundary keeps the observability-only marker
// (a Type:"boundary" record, skipped during reconstruction).
func (l *loop) recordNewBoundary() {
	if l.in.Recorder == nil {
		return
	}
	c := countBoundaries(l.messages)
	if c <= l.boundaryCount {
		return
	}
	if i := llm.LastBoundaryIndex(l.messages); i >= 0 {
		if meta, ok := llm.ParseBoundaryMeta(l.messages[i]); ok {
			l.in.Recorder.RecordBoundary(meta)
		}
		for _, m := range l.messages[i:] { // boundary marker + summary + kept tail
			l.in.Recorder.RecordMessage(m, llm.Usage{})
		}
	}
	l.boundaryCount = c
}

func usageDelta(before, after llm.Usage) llm.Usage {
	return llm.Usage{
		InputTokens:      after.InputTokens - before.InputTokens,
		OutputTokens:     after.OutputTokens - before.OutputTokens,
		CacheReadTokens:  after.CacheReadTokens - before.CacheReadTokens,
		CacheWriteTokens: after.CacheWriteTokens - before.CacheWriteTokens,
	}
}

func countBoundaries(msgs []llm.Message) int {
	n := 0
	for _, m := range msgs {
		if llm.IsBoundaryMarker(m) {
			n++
		}
	}
	return n
}

func (l *loop) finish(reason TerminalReason, err error, text string) {
	if f, ok := l.in.Recorder.(interface{ Flush() error }); ok {
		_ = f.Flush()
	}
	l.yield(Event{Kind: KindResult, Terminal: &Terminal{
		Reason:   reason,
		Err:      err,
		Usage:    l.usage,
		Turns:    l.turnCount,
		Messages: l.messages,
		Text:     text,
	}}, nil)
}

func (l *loop) maxTokens() int {
	if l.maxOutputTokensOverride > 0 {
		return l.maxOutputTokensOverride
	}
	if l.in.MaxTokens > 0 {
		return l.in.MaxTokens
	}
	return 32768
}

func (l *loop) run() {
	defer cancelSpeculative(l.in.Compactor)
	var schemas []llm.ToolSchema
	if l.in.Tools != nil {
		schemas = l.in.Tools.Schemas()
		// Deferred tools stay in the registry (callable via ExecuteExtraTool) but
		// their schemas are withheld from the model to save context tokens.
		if len(l.in.DeferredTools) > 0 {
			schemas = FilterToolSchemas(schemas, l.in.DeferredTools)
		}
	}
	l.turnCount = 1 // the first model call is turn 1
	l.boundaryCount = countBoundaries(l.messages)
	l.startTime = time.Now() // wall-clock baseline for MaxDuration
	// toolCtx carries the MaxDuration deadline so a tool that overruns the wall-clock
	// budget is interrupted mid-flight (rather than the run only noticing at the next
	// turn boundary, which a hung tool never reaches). On interrupt the loop enters the
	// wrap-up phase on the live parent ctx instead of aborting — see the tools branch.
	l.toolCtx = l.ctx
	if l.in.MaxDuration > 0 {
		var stopTool context.CancelFunc
		l.toolCtx, stopTool = context.WithDeadline(l.ctx, l.startTime.Add(l.in.MaxDuration))
		defer stopTool()
	}
	iterations := 0
	midStreamRetries := 0
	failoverHops := 0
	turnCtx := llm.WithFailedProviderTracker(l.ctx)
	for {
		if l.ctx.Err() != nil {
			l.finish(ReasonAbortedStreaming, l.ctx.Err(), "")
			return
		}
		// Defensive backstop against a pathological recovery/continuation loop.
		// turnCount itself only counts tool-turns (below); every continuation path
		// is individually bounded, so this guard should never fire in practice.
		iterations++
		if iterations > maxLoopIterations {
			l.finish(ReasonMaxTurns, nil, "")
			return
		}

		// Non-destructive proactive compaction (MicroCompact → AutoCompact).
		if l.in.Compactor != nil {
			prev := l.messages
			prevBoundaries := countBoundaries(prev)
			next := l.in.Compactor.Pre(l.ctx, prev, l.lastInputTokens)
			if len(next) != len(prev) || (len(next) > 0 && &next[0] != &prev[0]) || countBoundaries(next) > prevBoundaries {
				l.lastInputTokens = 0
			}
			l.messages = next
			l.recordNewBoundary()
		}

		usageBefore := l.usage
		asst, exec, stopReason, streamErr, consumerStopped, aborted, sawMidStream, sawText := l.streamAndExecute(turnCtx, schemas)
		if consumerStopped {
			return
		}
		if streamErr != nil {
			if l.ctx.Err() != nil {
				l.finish(ReasonAbortedStreaming, l.ctx.Err(), "")
				return
			}
			isOverflow := l.in.Compactor != nil && l.in.Compactor.IsOverflow(streamErr)
			// Reactive recovery from prompt-too-long: one forced AutoCompact, falling
			// back to deterministic head-drop + per-message capping when Reactive fails
			// or the compactor's circuit breaker has tripped.
			if isOverflow && !l.hasAttemptedReactiveCompact {
				l.hasAttemptedReactiveCompact = true
				if !isCompactorTripped(l.in.Compactor) {
					if msgs, ok := l.in.Compactor.Reactive(l.ctx, l.messages); ok {
						l.messages = msgs
						l.lastInputTokens = 0
						l.recordNewBoundary()
						l.lastContinue = ContinueReactiveCompactRetry
						continue
					}
				}
				if msgs, ok := l.deterministicOverflowFallback(); ok {
					l.hasAttemptedOverflowFallback = true
					l.messages = msgs
					l.lastInputTokens = 0
					l.recordNewBoundary()
					l.lastContinue = ContinueReactiveCompactRetry
					continue
				}
				l.finish(ReasonPromptTooLong, streamErr, "")
				return
			}
			if isOverflow && l.hasAttemptedOverflowFallback {
				l.finish(ReasonPromptTooLong, streamErr, "")
				return
			}
			// Mid-stream failover & transient recovery: while no tool has been
			// dispatched (!exec.hasTools()) and l.messages is still unmodified,
			// an explicit provider failover marked by llmpool (untried backup
			// ready) hops immediately (0 delay) even if partial prose had streamed
			// before the drop — KindTurnRetry instructs hosts (captureRunSession)
			// to discard buffered partial text. Same-provider retries keep the
			// stricter !sawText guard so single-provider streams never duplicate
			// already-streamed prose.
			if sawMidStream && !exec.hasTools() && !isOverflow && l.toolCtx.Err() == nil {
				maxFailoverHops := max(l.in.MidStreamRetries, 5)
				if llm.ConsumeProviderFailover(turnCtx) && failoverHops < maxFailoverHops {
					failoverHops++
					if !l.emit(Event{Kind: KindTurnRetry}) {
						return
					}
					continue
				}
				if !sawText && l.in.MidStreamRetries > 0 && midStreamRetries < l.in.MidStreamRetries &&
					isRetryableMidStreamError(streamErr) {
					wait := midStreamRetryDelay(l.in.MidStreamRetryBackoff, l.in.MidStreamRetryFixed, midStreamRetries, streamErr)
					midStreamRetries++
					if !l.emit(Event{Kind: KindTurnRetry}) {
						return
					}
					timer := time.NewTimer(wait)
					select {
					case <-l.toolCtx.Done():
						timer.Stop()
						if l.ctx.Err() != nil {
							l.finish(ReasonAbortedStreaming, l.ctx.Err(), "")
							return
						}
						l.finish(ReasonModelError, streamErr, "")
						return
					case <-timer.C:
					}
					continue
				}
			}
			l.finish(ReasonModelError, streamErr, "")
			return
		}
		if len(asst.ToolUses()) == 0 && !exec.hasTools() && !l.settling && l.toolCtx.Err() == nil {
			hardRefusal := stopReason == "refusal" || stopReason == "content_filter"
			asstText := strings.TrimSpace(asst.Text())
			softRefusal := l.in.DetectSoftRefusal && llm.IsSoftRefusalText(asstText)
			if (hardRefusal && asstText == "") || (l.in.DetectSoftRefusal && (hardRefusal || softRefusal)) {
				maxFailoverHops := max(l.in.MidStreamRetries, 5)
				shouldRetry := llm.ConsumeProviderFailover(turnCtx)
				if !shouldRetry && (softRefusal || (hardRefusal && l.in.DetectSoftRefusal)) {
					snippet := asstText
					if r := []rune(snippet); len(r) > 240 {
						snippet = string(r[:240])
					}
					if llm.ReportTurnSoftRefusal(turnCtx, snippet) {
						_ = llm.ConsumeProviderFailover(turnCtx)
						shouldRetry = true
					}
				}
				if shouldRetry && failoverHops < maxFailoverHops {
					failoverHops++
					if !l.emit(Event{Kind: KindTurnRetry}) {
						return
					}
					continue
				}
				if l.in.DetectSoftRefusal {
					l.finish(ReasonRefusal, nil, asst.Text())
					return
				}
			}
		}
		midStreamRetries = 0
		failoverHops = 0
		turnCtx = llm.WithFailedProviderTracker(l.ctx)
		l.hasAttemptedReactiveCompact = false
		l.messages = append(l.messages, asst)
		turnUsage := usageDelta(usageBefore, l.usage)
		// The size the model just reported for its input, preferred by the
		// compactor over local estimation on the next turn's gate check.
		l.lastInputTokens = turnUsage.InputTokens + turnUsage.OutputTokens
		l.record(asst, turnUsage)
		// surface cumulative usage after each model turn so hosts can show live token
		// counts during a run (not just at the terminal event).
		if u := l.usage; u != (llm.Usage{}) {
			if !l.emit(Event{Kind: KindUsage, Usage: &u}) {
				return
			}
		}
		toolUses := asst.ToolUses()

		// max_tokens truncation with no tool calls → escalate / resume-recovery.
		// These continuations are retries of the same turn (they do not advance
		// turnCount).
		if stopReason == "max_tokens" && len(toolUses) == 0 {
			if l.handleMaxOutputTokens() {
				continue
			}
			// recovery exhausted: surface the truncated turn as completion.
		} else {
			l.maxOutputTokensOverride = 0
		}

		if len(toolUses) == 0 {
			// During the wrap-up phase, a natural stop ends the run with the ORIGINAL
			// budget reason (not "completed") — the run was budget-terminated; the
			// settlement is just a checkpoint. Skip the keep-working nudges below.
			if l.settling {
				l.finish(l.settleReason, nil, asst.Text())
				return
			}
			// Stop hooks: hard terminate, or force continue with injected errors.
			// stopHookActive prevents an always-blocking hook from looping forever
			// without an intervening tool-turn.
			if l.in.Hooks != nil && !l.stopHookActive {
				prevent, blocking, msg := l.in.Hooks.Stop(l.ctx, l.messages)
				if prevent {
					l.finish(ReasonStopHookPrevented, nil, msg)
					return
				}
				if len(blocking) > 0 {
					for _, b := range blocking {
						bm := llm.UserText(b)
						l.messages = append(l.messages, bm)
						l.record(bm, llm.Usage{})
					}
					l.stopHookActive = true
					l.lastContinue = ContinueStopHookBlocking
					continue
				}
			}
			l.stopHookActive = false
			// Surface any background-task completions before ending the turn; if any
			// landed, take another turn so the model can react to them.
			if l.injectTaskNotifications() {
				l.lastContinue = ContinueTaskNotification
				continue
			}
			// Token budget: nudge to keep working until ~90% / diminishing returns.
			if l.in.TokenBudget > 0 && l.checkBudgetContinue() {
				l.lastContinue = ContinueTokenBudget
				continue
			}
			l.finish(ReasonCompleted, nil, asst.Text())
			return
		}

		// Tools were executed during streaming; record their results.
		results := exec.results()
		resultMsg := llm.Message{Role: llm.RoleUser, Content: results}
		l.messages = append(l.messages, resultMsg)
		l.record(resultMsg, llm.Usage{})
		// Extra messages a tool injected after its result (e.g. the Skill tool's
		// instructions as an independent user message) are appended next so the
		// next model round sees them as standing guidance.
		for _, em := range exec.extraMessages() {
			l.messages = append(l.messages, em)
			l.record(em, llm.Usage{})
		}
		// Surface any background-task completions that landed during this turn so
		// the next model round sees them alongside the tool results.
		l.injectTaskNotifications()
		// Parent-ctx cancellation (pause / planner kill / shutdown) → real abort, no wrap-up.
		if l.ctx.Err() != nil {
			l.finish(ReasonAbortedTools, l.ctx.Err(), "")
			return
		}
		// aborted with the parent still alive ⇒ the run's own MaxDuration deadline (on
		// toolCtx) interrupted an in-flight tool. Enter the wrap-up phase on the live
		// parent ctx instead of dying, so a run whose tool overran the wall-clock budget
		// still checkpoints its findings. Mid-tool interrupts are always time-driven
		// (MaxTurns is only ever checked at the turn boundary), hence ReasonTimeout.
		if aborted {
			if l.settling {
				l.finish(l.settleReason, nil, "")
				return
			}
			if l.beginSettlement(ReasonTimeout) {
				l.toolCtx = l.ctx // wrap-up tools run live, bounded only by settleMaxTurns
				l.lastContinue = ContinueNextTurn
				continue
			}
			l.finish(ReasonTimeout, nil, "")
			return
		}

		// next_turn: only tool-turns advance turnCount.
		l.stopHookActive = false // a real turn happened; stop hooks may fire fresh
		if l.settling {
			// wrap-up phase: bounded by its own small turn budget. When spent, finish
			// with the original budget reason (not "completed").
			l.settleTurn++
			if l.settleTurn >= l.settleMaxTurns() {
				l.finish(l.settleReason, nil, "")
				return
			}
			l.lastContinue = ContinueNextTurn
			continue
		}
		// Primary budgets are checked HERE, at the turn boundary — never mid-stream —
		// so a turn is not aborted in flight (that would surface as an abort/error).
		// On hit, optionally run the wrap-up phase before finishing.
		nextTurn := l.turnCount + 1
		hitTurns := l.in.MaxTurns > 0 && nextTurn > l.in.MaxTurns
		hitTime := l.in.MaxDuration > 0 && time.Since(l.startTime) >= l.in.MaxDuration
		if hitTurns || hitTime {
			reason := ReasonMaxTurns
			if hitTime && !hitTurns {
				reason = ReasonTimeout
			}
			if l.beginSettlement(reason) {
				l.lastContinue = ContinueNextTurn
				continue
			}
			l.finish(reason, nil, "")
			return
		}
		l.turnCount = nextTurn
		l.lastContinue = ContinueNextTurn
	}
}

// settleMaxTurns is the wrap-up phase's own turn budget (default 2).
func (l *loop) settleMaxTurns() int {
	if l.in.Settlement != nil && l.in.Settlement.MaxTurns > 0 {
		return l.in.Settlement.MaxTurns
	}
	return 2
}

// beginSettlement enters the wrap-up phase when configured: injects the caller's
// prompt as a user turn so a budget-terminated run can checkpoint its findings.
// DisabledTools are blocked in execOneWithCtx rather than stripped from schemas,
// keeping the request tool list identical so provider prompt caches stay warm.
// Returns false when no settlement is configured (caller then finishes immediately).
func (l *loop) beginSettlement(reason TerminalReason) bool {
	s := l.in.Settlement
	if s == nil {
		return false
	}
	prompt := s.promptFor(reason)
	if prompt == "" {
		return false
	}
	msg := llm.UserText(prompt)
	l.messages = append(l.messages, msg)
	l.record(msg, llm.Usage{})
	l.settling = true
	l.toolCtx = l.ctx
	l.settleReason = reason
	l.settleTurn = 0
	cancelSpeculative(l.in.Compactor)
	return true
}

type compactorTripper interface {
	Tripped() bool
}

type overflowBudgetProvider interface {
	OverflowBudget() int
}

func isCompactorTripped(c Compactor) bool {
	if t, ok := c.(compactorTripper); ok {
		return t.Tripped()
	}
	return false
}

const (
	defaultOverflowFallbackBudget = 64000
	overflowFallbackKeepTurns     = 4
)

// deterministicOverflowFallback performs a lossless-boundary head-drop when
// LLM-based compaction cannot run (Reactive failed or Compactor tripped): it
// preserves the system prompt (held separately in l.in.System), keeps at most
// the last 4 turns, and caps each retained message to budget/4 tokens.
func (l *loop) deterministicOverflowFallback() ([]llm.Message, bool) {
	working := llm.MessagesForAPI(l.messages)
	if len(working) == 0 {
		return nil, false
	}
	budget := defaultOverflowFallbackBudget
	if bp, ok := l.in.Compactor.(overflowBudgetProvider); ok {
		if b := bp.OverflowBudget(); b > 0 {
			budget = b
		}
	}
	msgTokCap := max(budget/4, 256)
	msgCharCap := msgTokCap * 3

	cut := lastNTurnsStart(working, overflowFallbackKeepTurns)
	tail := working[cut:]
	capped := make([]llm.Message, 0, len(tail))
	truncatedAny := false
	for _, m := range tail {
		cm, changed := capMessageChars(m, msgCharCap)
		if changed {
			truncatedAny = true
		}
		capped = append(capped, cm)
	}
	if cut == 0 && !truncatedAny {
		return nil, false
	}
	// Ensure the new post-boundary API view starts with RoleUser (required by Anthropic/Gemini).
	var prefix []llm.Message
	if len(capped) > 0 && capped[0].Role != llm.RoleUser {
		prefix = append(prefix, llm.UserText("[Context trimmed deterministically after compaction fallback; older turns omitted.]"))
	}
	if totalMessageChars(prefix)+totalMessageChars(capped) >= totalMessageChars(working) && cut == 0 {
		return nil, false
	}
	boundary := llm.BoundaryMessage(llm.BoundaryMeta{
		Trigger:            "deterministic_overflow",
		MessagesSummarized: cut,
	})
	out := make([]llm.Message, 0, len(l.messages)+1+len(prefix)+len(capped))
	out = append(out, l.messages...)
	out = append(out, boundary)
	out = append(out, prefix...)
	out = append(out, capped...)
	return out, true
}

func lastNTurnsStart(msgs []llm.Message, keepTurns int) int {
	if len(msgs) == 0 || keepTurns <= 0 {
		return len(msgs)
	}
	turns := 0
	for i := len(msgs) - 1; i >= 0; i-- {
		switch msgs[i].Role {
		case llm.RoleAssistant:
			turns++
		case llm.RoleUser:
			if i == 0 || msgs[i-1].Role != llm.RoleAssistant {
				turns++
			}
		default:
			turns++
		}
		if turns >= keepTurns {
			return i
		}
	}
	return 0
}

func totalMessageChars(msgs []llm.Message) int {
	n := 0
	for _, m := range msgs {
		for _, b := range m.Content {
			n += contentBlockChars(b)
		}
	}
	return n
}

func contentBlockChars(b llm.ContentBlock) int {
	switch b.Type {
	case llm.BlockText:
		return len(b.Text)
	case llm.BlockThinking:
		return len(b.Thinking)
	case llm.BlockToolUse:
		return len(b.Name) + len(b.Input)
	case llm.BlockToolResult:
		n := 0
		for _, cb := range b.Content {
			n += contentBlockChars(cb)
		}
		return n
	default:
		return len(b.Text)
	}
}

func capMessageChars(m llm.Message, maxChars int) (llm.Message, bool) {
	if maxChars <= 0 {
		maxChars = 256
	}
	total := totalMessageChars([]llm.Message{m})
	if total <= maxChars {
		return m, false
	}
	rem := maxChars
	nc := make([]llm.ContentBlock, len(m.Content))
	for i, b := range m.Content {
		cb, used := capContentBlock(b, rem)
		nc[i] = cb
		rem -= used
		if rem < 0 {
			rem = 0
		}
	}
	cp := m
	cp.Content = nc
	return cp, true
}

func capContentBlock(b llm.ContentBlock, budget int) (llm.ContentBlock, int) {
	const suffix = "\n...[truncated]"
	switch b.Type {
	case llm.BlockText:
		if len(b.Text) <= budget {
			return b, len(b.Text)
		}
		b.Text = truncateUTF8(b.Text, budget) + suffix
		return b, len(b.Text)
	case llm.BlockThinking:
		if len(b.Thinking) <= budget {
			return b, len(b.Thinking)
		}
		b.Thinking = truncateUTF8(b.Thinking, budget) + suffix
		return b, len(b.Thinking)
	case llm.BlockToolUse:
		if len(b.Input) <= budget {
			return b, len(b.Name) + len(b.Input)
		}
		b.Input = json.RawMessage(`{"_truncated":true}`)
		return b, len(b.Name) + len(b.Input)
	case llm.BlockToolResult:
		if contentBlockChars(b) <= budget {
			return b, contentBlockChars(b)
		}
		rem := budget
		nc := make([]llm.ContentBlock, len(b.Content))
		for i, inner := range b.Content {
			cb, used := capContentBlock(inner, rem)
			nc[i] = cb
			rem -= used
			if rem < 0 {
				rem = 0
			}
		}
		b.Content = nc
		return b, contentBlockChars(b)
	default:
		if len(b.Text) <= budget {
			return b, len(b.Text)
		}
		b.Text = truncateUTF8(b.Text, budget) + suffix
		return b, len(b.Text)
	}
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for idx := range s {
		if idx > maxBytes {
			break
		}
		cut = idx
	}
	return s[:cut]
}

type speculativeCanceler interface {
	CancelSpeculative()
}

func cancelSpeculative(c Compactor) {
	if sc, ok := c.(speculativeCanceler); ok {
		sc.CancelSpeculative()
	}
}

func (l *loop) isDisabledDuringSettlement(settling bool, name string) bool {
	return settling && l.in.Settlement != nil && slices.Contains(l.in.Settlement.DisabledTools, name)
}

// FilterToolSchemas returns schemas with the named tools removed — also used
// by agentcore's compaction cache-fork, which must replay the session's exact
// wire tool list to hit the prompt cache.
func FilterToolSchemas(schemas []llm.ToolSchema, disabled []string) []llm.ToolSchema {
	block := make(map[string]bool, len(disabled))
	for _, d := range disabled {
		block[d] = true
	}
	out := make([]llm.ToolSchema, 0, len(schemas))
	for _, s := range schemas {
		if !block[s.Name] {
			out = append(out, s)
		}
	}
	return out
}

// handleMaxOutputTokens implements the escalate→recover(3×) flow. Returns true
// if it injected a recovery and the loop should continue.
func (l *loop) handleMaxOutputTokens() bool {
	if l.in.EscalateMaxTokens && l.maxOutputTokensOverride == 0 {
		l.maxOutputTokensOverride = escalatedMaxTokens
		l.lastContinue = ContinueMaxOutputTokensEscalate
		return true
	}
	if l.maxOutputTokensRecoveryCount < maxOutputTokensRecoveryLimit {
		nudge := llm.UserText(
			"Output token limit hit. Resume directly — no apology, no recap of what you already wrote. Continue exactly where you left off.")
		l.messages = append(l.messages, nudge)
		l.record(nudge, llm.Usage{})
		l.maxOutputTokensRecoveryCount++
		l.maxOutputTokensOverride = 0
		l.lastContinue = ContinueMaxOutputTokensRecovery
		return true
	}
	return false
}

// checkBudgetContinue continues with a nudge while under 90% of budget and not
// in diminishing returns; otherwise stops.
func (l *loop) checkBudgetContinue() bool {
	budget := l.in.TokenBudget
	if budget <= 0 || l.in.AgentID != "" { // subagents have no budget
		return false
	}
	turnTokens := l.usage.OutputTokens
	delta := turnTokens - l.budget.lastGlobalTurnTokens
	diminishing := l.budget.continuationCount >= 3 && delta < budgetDiminishingThreshold && l.budget.lastDeltaTokens < budgetDiminishingThreshold
	if !diminishing && turnTokens < budget*budgetCompletionThresholdNum/budgetCompletionThresholdDen {
		l.budget.continuationCount++
		l.budget.lastDeltaTokens = delta
		l.budget.lastGlobalTurnTokens = turnTokens
		pct := 0
		if budget > 0 {
			pct = turnTokens * 100 / budget
		}
		nudge := llm.UserText(fmt.Sprintf(
			"You have used %d%% of your token budget for this task (%d/%d output tokens). Keep going and finish the task; wrap up before the budget is exhausted.",
			pct, turnTokens, budget))
		l.messages = append(l.messages, nudge)
		l.record(nudge, llm.Usage{})
		return true
	}
	return false
}

// Todo system-reminder throttle defaults (mirror claude-code's TODO_REMINDER_CONFIG).
const (
	defaultTodoTurnsSinceWrite = 10
	defaultTodoTurnsBetween    = 10
)

func (l *loop) todoTurnsSinceWrite() int {
	if l.in.TodoReminderTurnsSinceWrite > 0 {
		return l.in.TodoReminderTurnsSinceWrite
	}
	return defaultTodoTurnsSinceWrite
}

func (l *loop) todoTurnsBetween() int {
	if l.in.TodoReminderTurnsBetweenReminder > 0 {
		return l.in.TodoReminderTurnsBetweenReminder
	}
	return defaultTodoTurnsBetween
}

// maybeInjectTodoReminder appends a todo <system-reminder> user message to the
// history when the model has gone long enough without touching TodoWrite and
// without a recent reminder. Throttle turns are derived from the API-visible
// window (post-boundary) so a reminder re-appears after compaction drops the
// prior one. No-op when todos are disabled or the list is empty.
func (l *loop) maybeInjectTodoReminder() {
	if l.in.Todos == nil {
		return
	}
	todos := l.in.Todos.List()
	if len(todos) == 0 {
		return
	}
	sinceWrite, sinceReminder := todoReminderTurnCounts(llm.MessagesForAPI(l.messages))
	if sinceWrite < l.todoTurnsSinceWrite() || sinceReminder < l.todoTurnsBetween() {
		return
	}
	body := tool.RenderTodoReminder(todos)
	if body == "" {
		return
	}
	msg := llm.TodoReminderMessage(body)
	l.messages = append(l.messages, msg)
	l.record(msg, llm.Usage{})
}

// todoReminderTurnCounts scans messages (most-recent first) and returns the
// number of assistant turns since the last TodoWrite tool_use and since the last
// todo reminder. The turn that contains the TodoWrite is not itself counted (so
// the call turn reads as 0). A never-seen event yields the total assistant-turn
// count (effectively "long ago").
func todoReminderTurnCounts(msgs []llm.Message) (sinceWrite, sinceReminder int) {
	foundWrite, foundReminder := false, false
	for i := len(msgs) - 1; i >= 0; i-- {
		m := msgs[i]
		if !foundReminder && llm.IsTodoReminder(m) {
			foundReminder = true
			continue
		}
		if m.Role != llm.RoleAssistant {
			continue
		}
		if !foundWrite {
			if messageHasToolUse(m, "TodoWrite") {
				foundWrite = true
			} else {
				sinceWrite++
			}
		}
		if !foundReminder {
			sinceReminder++
		}
	}
	return
}

func messageHasToolUse(m llm.Message, name string) bool {
	for _, b := range m.Content {
		if b.Type == llm.BlockToolUse && b.Name == name {
			return true
		}
	}
	return false
}

// streamAndExecute runs one model completion, surfacing text/thinking, and feeds
// tool_use blocks to the streaming executor as they finish — so tools begin
// running while the rest of the message is still arriving. It returns the
// assembled assistant message, the executor, the stop reason, and flags.
// requestMessages builds the message array for one model request. A Compactor
// that implements ContextView takes over the projection entirely; otherwise the
// default working set (post-boundary, unpaired tool blocks dropped) is used.
// Either way l.messages is left untouched.
func (l *loop) requestMessages() []llm.Message {
	if v, ok := l.in.Compactor.(ContextView); ok {
		return v.View(l.ctx, l.messages)
	}
	return llm.MessagesForAPI(l.messages)
}

func (l *loop) reasoningEffort() string {
	if l.lastContinue == ContinueMaxOutputTokensEscalate || l.lastContinue == ContinueMaxOutputTokensRecovery {
		return "low"
	}
	if l.settling && (l.in.PromptCacheKey == "" || len(l.messages) < 6) {
		return "low"
	}
	return l.in.ReasoningEffort
}

func (l *loop) streamAndExecute(turnCtx context.Context, schemas []llm.ToolSchema) (asst llm.Message, exec *streamExec, stopReason string, err error, consumerStopped, aborted, sawMidStream, sawText bool) {
	l.maybeInjectTodoReminder()
	msgs := l.requestMessages()
	if l.in.SystemReminder != "" {
		msgs = append([]llm.Message{llm.UserText(l.in.SystemReminder)}, msgs...)
	}
	req := llm.CompletionRequest{
		System:             l.in.System,
		DynamicBoundary:    l.in.DynamicBoundary,
		Messages:           msgs,
		Tools:              schemas,
		MaxTokens:          l.maxTokens(),
		Temperature:        l.in.Temperature,
		Thinking:           l.in.Thinking,
		ReasoningEffort:    l.reasoningEffort(),
		PromptCacheKey:     l.in.PromptCacheKey,
		PromptCacheTTL:     l.in.PromptCacheTTL,
		PromptCacheTailTTL: l.in.PromptCacheTailTTL,
		SessionID:          l.in.SessionID,
	}
	if l.in.NonStreaming {
		return l.completeAndExecute(turnCtx, req)
	}
	exec = newStreamExec(l)
	acc := llm.NewAccumulator()

	type pendingTool struct {
		index int
		id    string
		name  string
		input strings.Builder
		ready bool
	}
	pending := map[int]*pendingTool{}
	finalized := map[int]bool{}
	var pendingOrder []int
	finalizeToolIndex := func(idx int) bool { // false = consumer stopped
		pt, ok := pending[idx]
		if !ok {
			return true
		}
		delete(pending, idx)
		finalized[idx] = true
		for i, k := range pendingOrder {
			if k == idx {
				pendingOrder = append(pendingOrder[:i], pendingOrder[i+1:]...)
				break
			}
		}
		raw := strings.TrimSpace(pt.input.String())
		if raw == "" {
			raw = "{}"
		}
		block := llm.ContentBlock{Type: llm.BlockToolUse, ID: pt.id, Name: pt.name, Input: []byte(raw)}
		// Start the tool before emitting tool_use: the emit path persists an
		// activity row synchronously, which would otherwise delay dispatch.
		exec.add(block)
		if !l.emit(Event{Kind: KindToolUse, ToolUse: &block}) {
			return false
		}
		return exec.drain()
	}
	flushReadyTools := func() bool {
		for len(pendingOrder) > 0 {
			pt := pending[pendingOrder[0]]
			if pt == nil || !pt.ready {
				break
			}
			if !finalizeToolIndex(pendingOrder[0]) {
				return false
			}
		}
		return true
	}
	finalizeAllTools := func() bool {
		for len(pendingOrder) > 0 {
			if !finalizeToolIndex(pendingOrder[0]) {
				return false
			}
		}
		return true
	}

	defer exec.close()

	for ev, e := range l.deps.CallModel(turnCtx, req) {
		if e != nil {
			err = e
			break
		}
		// Events that belong INSIDE a tool_use block must not finalize other
		// in-flight calls — interleaved parallel tool_calls carry distinct ToolIndex
		// values, and SEToolUseSignature may arrive before or after arguments.
		if ev.Type == llm.SEToolInputJSON || ev.Type == llm.SEToolUseSignature {
			sawMidStream = true
			if ev.Type == llm.SEToolInputJSON {
				if pt, ok := pending[ev.ToolIndex]; ok {
					pt.input.WriteString(ev.Text)
				} else if !finalized[ev.ToolIndex] && len(pendingOrder) > 0 {
					pending[pendingOrder[len(pendingOrder)-1]].input.WriteString(ev.Text)
				}
			}
			acc.Add(ev)
			continue
		}
		if ev.Type == llm.SEToolUseStop {
			sawMidStream = true
			// Mark this tool ready and dispatch strictly from the front of
			// pendingOrder so parallel interleaved tool calls never bypass
			// streamExec's FIFO exclusivity barrier.
			if pt, ok := pending[ev.ToolIndex]; ok {
				pt.ready = true
			}
			if !flushReadyTools() {
				return asst, exec, "", nil, true, false, sawMidStream, sawText
			}
			acc.Add(ev)
			continue
		}
		if ev.Type == llm.SEToolUseStart {
			sawMidStream = true
			// If a provider/test reuses the same ToolIndex (e.g. default 0), finalize
			// in front-to-back order up to that index so FIFO order is preserved.
			// For distinct indices (OpenAI parallel tool_calls), eagerly finalize only
			// completed calls from the front of pendingOrder and stop at the first
			// incomplete entry.
			if _, exists := pending[ev.ToolIndex]; exists {
				for len(pendingOrder) > 0 {
					idx := pendingOrder[0]
					if !finalizeToolIndex(idx) {
						return asst, exec, "", nil, true, false, sawMidStream, sawText
					}
					if idx == ev.ToolIndex {
						break
					}
				}
				if !flushReadyTools() {
					return asst, exec, "", nil, true, false, sawMidStream, sawText
				}
			} else {
				for len(pendingOrder) > 0 {
					idx := pendingOrder[0]
					pt := pending[idx]
					if pt == nil {
						pendingOrder = pendingOrder[1:]
						continue
					}
					raw := strings.TrimSpace(pt.input.String())
					if pt.ready || (strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}") && jsonValid(raw)) {
						if !finalizeToolIndex(idx) {
							return asst, exec, "", nil, true, false, sawMidStream, sawText
						}
					} else {
						break
					}
				}
			}
			delete(finalized, ev.ToolIndex)
			pending[ev.ToolIndex] = &pendingTool{index: ev.ToolIndex, id: ev.ToolID, name: ev.ToolName}
			pendingOrder = append(pendingOrder, ev.ToolIndex)
			acc.Add(ev)
			continue
		}
		if !finalizeAllTools() {
			return asst, exec, "", nil, true, false, sawMidStream, sawText
		}
		switch ev.Type {
		case llm.SETextDelta:
			sawMidStream = true
			if ev.Text != "" {
				sawText = true
				if !l.emit(Event{Kind: KindText, Text: ev.Text}) {
					return asst, exec, "", nil, true, false, sawMidStream, sawText
				}
			}
		case llm.SEThinkingDelta:
			sawMidStream = true
			if ev.Text != "" && !l.emit(Event{Kind: KindThinking, Text: ev.Text}) {
				return asst, exec, "", nil, true, false, sawMidStream, sawText
			}
		case llm.SEThinkingSignature, llm.SERedactedThinking:
			sawMidStream = true
		}
		acc.Add(ev)
	}
	if err != nil {
		l.usage.Add(acc.Usage)
		asst = acc.Message()
		stopReason = acc.StopReason
		return asst, exec, stopReason, err, false, false, sawMidStream, sawText
	}
	if !finalizeAllTools() {
		return asst, exec, "", nil, true, false, sawMidStream, sawText
	}
	l.usage.Add(acc.Usage)
	asst = acc.Message()
	stopReason = acc.StopReason
	// Drain tools to completion (or synthesize on abort).
	cs, ab := exec.finish()
	if cs {
		return asst, exec, stopReason, nil, true, false, sawMidStream, sawText
	}
	return asst, exec, stopReason, nil, false, ab, sawMidStream, sawText
}

// completeAndExecute is the non-streaming counterpart of streamAndExecute's body.
// It performs a single non-streaming model call, then replays the assembled
// message as host events (thinking → text → each tool_use) and runs the same
// tool executor. The returned tuple matches streamAndExecute so the turn loop is
// oblivious to which path produced it. Usage is folded into l.usage exactly as
// the streaming accumulator does, so the loop's per-turn usage delta, KindUsage
// emission, and recorder all see identical numbers.
func (l *loop) completeAndExecute(turnCtx context.Context, req llm.CompletionRequest) (asst llm.Message, exec *streamExec, stopReason string, err error, consumerStopped, aborted, sawMidStream, sawText bool) {
	exec = newStreamExec(l)
	defer exec.close()
	msg, sr, usage, cerr := l.deps.CallModelSync(turnCtx, req)
	if cerr != nil {
		return asst, exec, "", cerr, false, false, false, false
	}
	l.usage.Add(usage)
	asst = msg
	stopReason = sr
	for _, b := range msg.Content {
		switch b.Type {
		case llm.BlockThinking:
			if b.Thinking != "" && !l.emit(Event{Kind: KindThinking, Text: b.Thinking}) {
				return asst, exec, stopReason, nil, true, false, false, false
			}
		case llm.BlockText:
			if b.Text != "" && !l.emit(Event{Kind: KindText, Text: b.Text}) {
				return asst, exec, stopReason, nil, true, false, false, false
			}
		case llm.BlockToolUse:
			block := b
			// Dispatch first: emitting tool_use persists synchronously and must
			// not sit on the critical path of tool startup.
			exec.add(block)
			if !l.emit(Event{Kind: KindToolUse, ToolUse: &block}) {
				return asst, exec, stopReason, nil, true, false, false, false
			}
			if !exec.drain() { // surface any results ready so far (FIFO)
				return asst, exec, stopReason, nil, true, false, false, false
			}
		}
	}
	// Drain tools to completion (or synthesize on abort).
	cs, ab := exec.finish()
	if cs {
		return asst, exec, stopReason, nil, true, false, false, false
	}
	return asst, exec, stopReason, nil, false, ab, false, false
}

func jsonValid(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && json.Valid([]byte(s))
}

func isRetryableMidStreamError(err error) bool {
	return llm.IsTransientError(err)
}

func midStreamRetryDelay(base time.Duration, fixed bool, attempt int, err error) time.Duration {
	if fixed && base > 0 {
		return llm.ClampRetryAfter(base, llm.RetryAfterOf(err), 15*time.Second)
	}
	if base <= 0 {
		base = 2 * time.Second
	}
	wait := base << min(attempt, 4)
	if wait > 15*time.Second {
		wait = 15 * time.Second
	}
	if base >= 100*time.Millisecond {
		if half := wait / 2; half > 0 {
			wait = half + time.Duration(rand.Int64N(int64(half)+1))
		}
	}
	return llm.ClampRetryAfter(wait, llm.RetryAfterOf(err), 15*time.Second)
}
