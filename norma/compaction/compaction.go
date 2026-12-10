// Package compaction keeps a conversation within a model's context window using
// three mechanisms aligned 1:1 with claude-code (see docs/COMPACTION-SPEC-3.md):
//
//   - MicroCompact — clear stale COMPACTABLE tool-result bodies (non-destructive:
//     the result can be re-read). Keeps the most recent N compactable results and
//     clears the rest.
//   - AutoCompact  — summarize the working head behind a compact boundary at the
//     token threshold (or predictively). Non-destructive: the full history is
//     retained in the message array; only messages after the last boundary are
//     sent to the model (llm.MessagesForAPI).
//   - Reactive     — on a prompt-too-long (413) error, force one AutoCompact and
//     retry. It reuses AutoCompact; it is not a separate algorithm.
//
// Snip and Context-Collapse are intentionally absent: snip's removal decision can
// only come from a model tool / user command (no automatic trigger), and
// context-collapse is disabled by default in claude-code. Thresholds are derived
// from the model's context window (minus a summary reservation and a buffer),
// with a predictive pre-request check. Token counts prefer the previous model
// response's input_tokens and otherwise fall back to a 4/3-scaled per-block
// length estimate.
package compaction

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/Autumn-27/norma/llm"
)

var microSpillSeq atomic.Int64

// Summarizer condenses messages into a digest. Injected so the host controls
// which model summarizes (and so tests can mock).
type Summarizer func(ctx context.Context, msgs []llm.Message) (string, error)

// Config tunes the compactor.
type Config struct {
	// ContextWindow is the model's total context window in tokens (default 200000).
	ContextWindow int
	// MaxOutputTokens is the model's max output capability; the summary reservation
	// is min(MaxOutputTokens, 20000) (default 8000).
	MaxOutputTokens int
	// KeepRecent is the number of recent messages AutoCompact always preserves as
	// the un-summarized tail (default 8). MicroCompact uses its own microKeepRecent.
	KeepRecent int
	// MicroThresholdRatio overrides the 0.60 effective-window ratio for MicroCompact
	// when in (0, 0.95).
	MicroThresholdRatio float64
	// MicroKeepRecent overrides the number of recent compactable tool results kept
	// verbatim by MicroCompact (<=0 uses default 5).
	MicroKeepRecent int
	// MicroBatchInterval, when > 1, defers MicroCompact mutation until at least N
	// newly clearable results accumulate, preserving prompt-cache prefixes between batches.
	MicroBatchInterval int
	// MicroStaleMaxChars, when > 0, allows MicroCompact to run even below
	// MicroThresholdRatio once clearable results outside MicroKeepRecent accumulate
	// at least this many raw characters (still respecting MicroBatchInterval).
	MicroStaleMaxChars int
	// MicroSpillDir, when non-empty, persists large (>=1500 chars) unspilled
	// tool_result bodies to disk before clearing them so the model can still
	// inspect them via Read if needed.
	MicroSpillDir string
	// OnMicroSpill is invoked once per MicroCompact pass that wrote at least one
	// spill file in MicroSpillDir (e.g. to grant executor read permissions).
	OnMicroSpill func(dir string)
	// OnCompact is invoked whenever MicroCompact ("micro") or AutoCompact
	// ("auto"/"reactive") drops or summarizes prior tool results from the active API context.
	OnCompact func(kind string)
	// ExtraCompactableTools registers additional tool names eligible for MicroCompact.
	ExtraCompactableTools []string
	// CompactableMCPFunc decides whether an MCP tool (mcp__server__tool) not listed
	// in ExtraCompactableTools is read-only / safe to clear in MicroCompact.
	CompactableMCPFunc func(name string) bool
	// CustomSummaryPrompt optionally overrides the default AutoCompact summary prompt.
	CustomSummaryPrompt string
	// SummaryMaxTokens optionally caps the summary output tokens and summary reservation.
	SummaryMaxTokens int
	// CompactToolInputs, when true, lets MicroCompact also shrink oversized stale
	// Write, Edit, and Bash tool_use inputs outside MicroKeepRecent, spilling
	// large Bash commands to MicroSpillDir when configured.
	CompactToolInputs bool
	// SpeculativePreCompact, when true, starts AutoCompact summarization in the
	// background at 80% of autoThreshold so AutoCompact splices with zero stall.
	SpeculativePreCompact bool
	// MicroCacheTTL, when > 0, gates eager MicroCompact so it only mutates
	// older history when the provider's prompt cache has likely expired
	// (>= MicroCacheTTL since the previous Pre call) or right before AutoCompact.
	MicroCacheTTL time.Duration
	// RestatementFn, when non-nil, returns a short anchoring reminder appended
	// after AutoCompact or Reactive succeeds to keep the active goal, intent,
	// recorded facts, and sessions in focus.
	RestatementFn func() string
}

func (c *Config) defaults() {
	if c.ContextWindow == 0 {
		c.ContextWindow = 200000
	}
	if c.MaxOutputTokens == 0 {
		c.MaxOutputTokens = 8000
	}
	if c.KeepRecent == 0 {
		c.KeepRecent = 8
	}
}

// compactableTools — tools whose results MicroCompact may clear. Mirrors
// claude-code COMPACTABLE_TOOLS (file read, shell, grep/glob, web, edit/write);
// deliberately excludes LS/MultiEdit/NotebookEdit.
var compactableTools = map[string]bool{
	"Read": true, "Bash": true, "Grep": true, "Glob": true,
	"WebFetch": true, "WebSearch": true, "Edit": true, "Write": true,
	// Actual wire names (the tools above use the built-in registry naming).
	"web_search": true, "SearchExtraTools": true, "shell_send": true,
}

const (
	microClearedMessage     = "[Old tool result content cleared]" // == claude-code TIME_BASED_MC_CLEARED_MESSAGE
	microClearedSpillPrefix = "[Old tool result content cleared; full output still saved at "
	microKeepRecent         = 5     // == claude-code KEEP_RECENT (compactable results kept)
	toolResultGrowthGuess   = 15000 // == claude-code TOOL_RESULT_GROWTH_ESTIMATE
	maxAutoCompactFails     = 3     // == claude-code MAX_CONSECUTIVE_AUTOCOMPACT_FAILURES
)

type speculativeJob struct {
	done     chan struct{}
	cancel   context.CancelFunc
	start    int
	tail     int
	sumCount int
	summary  string
	err      error
}

// Compactor applies the strategy. Construct with New.
type Compactor struct {
	cfg              Config
	cfgMu            sync.RWMutex
	autoThresholdCap int
	summarize        Summarizer
	compactable      map[string]bool
	failures         int
	tripped          bool
	lastPreAt        time.Time
	nowFn            func() time.Time

	specMu sync.Mutex
	spec   *speculativeJob
}

// New builds a Compactor. summarize may be nil to disable AutoCompact.
func New(cfg Config, summarize Summarizer) *Compactor {
	cfg.defaults()
	comp := make(map[string]bool, len(compactableTools)+len(cfg.ExtraCompactableTools))
	for k, v := range compactableTools {
		comp[k] = v
	}
	for _, name := range cfg.ExtraCompactableTools {
		if name != "" {
			comp[name] = true
		}
	}
	return &Compactor{cfg: cfg, summarize: summarize, compactable: comp, nowFn: time.Now}
}

func (c *Compactor) isCompactableTool(name string) bool {
	if c.compactable != nil {
		return c.compactable[name]
	}
	return compactableTools[name]
}

// resolveUseToolName returns the effective tool name for a tool_use block,
// unwrapping ExecuteExtraTool to its inner tool_name.
func resolveUseToolName(b llm.ContentBlock) string {
	if b.Name == "ExecuteExtraTool" {
		var in struct {
			ToolName string `json:"tool_name"`
		}
		if err := json.Unmarshal(b.Input, &in); err != nil || in.ToolName == "" {
			return ""
		}
		return in.ToolName
	}
	return b.Name
}

// isCompactableUse resolves whether a tool_use block's result is safe for
// MicroCompact: built-in/registered compactable tools plus MCP tools explicitly
// reported read-only by CompactableMCPFunc.
func (c *Compactor) isCompactableUse(b llm.ContentBlock) bool {
	name := resolveUseToolName(b)
	if name == "" {
		return false
	}
	if c.isCompactableTool(name) {
		return true
	}
	if strings.HasPrefix(name, "mcp__") && c.cfg.CompactableMCPFunc != nil {
		return c.cfg.CompactableMCPFunc(name)
	}
	return false
}

// --- threshold math ---

// reservedForSummary is min(model max output, 20000). MaxOutputTokens stands in
// for the model's output capability; 0 (unset) reserves the full 20000.
// When SummaryMaxTokens > 0 is explicitly configured, it overrides MaxOutputTokens
// for the summary reservation (still capped at 20000).
func (c *Compactor) reservedForSummary() int {
	r := c.cfg.MaxOutputTokens
	if c.cfg.SummaryMaxTokens > 0 {
		r = c.cfg.SummaryMaxTokens
	}
	if r > 20000 || r == 0 {
		r = 20000
	}
	return r
}
func (c *Compactor) contextWindow() int {
	c.cfgMu.RLock()
	w := c.cfg.ContextWindow
	c.cfgMu.RUnlock()
	return w
}

func (c *Compactor) effectiveWindow() int { return c.contextWindow() - c.reservedForSummary() }

// buffer tiers off the EFFECTIVE window (== claude-code getAutocompactBufferTokens).
func (c *Compactor) buffer() int {
	return bufferForEffectiveWindow(c.effectiveWindow())
}

func bufferForEffectiveWindow(ew int) int {
	switch {
	case ew >= 800000:
		return 50000
	case ew >= 400000:
		return 30000
	default:
		return 13000
	}
}

func (c *Compactor) autoThresholdLocked() int {
	ew := c.cfg.ContextWindow - c.reservedForSummary()
	thr := ew - bufferForEffectiveWindow(ew)
	if thr <= 0 {
		thr = max(ew/2, max(c.cfg.ContextWindow/2, 512))
	}
	if c.autoThresholdCap > 0 && c.autoThresholdCap < thr {
		return c.autoThresholdCap
	}
	return thr
}

func (c *Compactor) autoThreshold() int {
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.autoThresholdLocked()
}

// AutoThreshold returns the current AutoCompact token threshold.
func (c *Compactor) AutoThreshold() int { return c.autoThreshold() }

// OverflowBudget returns the active token budget used by deterministic overflow fallback.
func (c *Compactor) OverflowBudget() int { return c.autoThreshold() }

// Tripped reports whether AutoCompact's circuit breaker has tripped.
func (c *Compactor) Tripped() bool {
	c.cfgMu.RLock()
	t := c.tripped
	c.cfgMu.RUnlock()
	return t
}
func (c *Compactor) microThreshold() int {
	if c.cfg.MicroThresholdRatio > 0 && c.cfg.MicroThresholdRatio < 0.95 {
		return int(float64(c.effectiveWindow()) * c.cfg.MicroThresholdRatio)
	}
	return c.effectiveWindow() * 6 / 10
}

// maxTurnGrowth == claude-code estimateMaxTurnGrowth: min(maxOutput,20000)+15000.
func (c *Compactor) maxTurnGrowth() int { return c.reservedForSummary() + toolResultGrowthGuess }
func (c *Compactor) predictiveOver(tok int) bool {
	return tok+c.maxTurnGrowth() > c.effectiveWindow()
}

// count returns the token count of the API view (post-boundary). When
// lastInputTokens > 0 (the total token size the previous model response
// reported), it is preferred over local estimation — mirroring claude-code's
// tokenCountWithEstimation. After a working-set mutation, callers pass 0 to force
// a fresh per-block estimate.
func (c *Compactor) count(msgs []llm.Message, lastInputTokens int) int {
	if lastInputTokens > 0 {
		return lastInputTokens
	}
	return EstimateTokens(llm.MessagesForAPI(msgs)) * 4 / 3
}

// EstimateTokens approximates the token footprint of messages (~4 chars/token),
// counting each block by type (text, thinking text, tool_use name+input, and
// nested tool_result content). Mirrors claude-code roughTokenCountEstimation
// (without the 4/3 scale, which count applies).
func EstimateTokens(msgs []llm.Message) int {
	chars := 0
	for _, m := range msgs {
		for _, b := range m.Content {
			chars += blockChars(b)
		}
	}
	return chars / 4
}

// blockChars is the per-block character footprint. A Norma ContentBlock has no
// image/document type; if one is added, its fixed 2000-token cost (claude-code
// IMAGE_MAX_TOKEN_SIZE) would be added here.
func blockChars(b llm.ContentBlock) int {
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
			n += blockChars(cb)
		}
		return n
	default:
		return len(b.Text)
	}
}

func (c *Compactor) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// Pre conditions the history before a model request: MicroCompact to clear stale
// tool results, then AutoCompact at the threshold (or predictively). Both are
// non-destructive. lastInputTokens is the previous response's total token size
// (0 if none yet), used as the initial gate count.
func (c *Compactor) Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message {
	if c.contextWindow() <= 0 {
		return msgs
	}
	now := c.now()
	cacheWarm := c.cfg.MicroCacheTTL > 0 && !c.lastPreAt.IsZero() && now.Sub(c.lastPreAt) < c.cfg.MicroCacheTTL
	defer func() { c.lastPreAt = now }()

	tok := c.count(msgs, lastInputTokens)
	overRatio := tok > c.microThreshold()
	// Allow incremental MicroCompact even while cache is warm once usage reaches
	// 50% of the context window, preventing abrupt flushes during rapid turn bursts.
	warmHalfWindow := cacheWarm && tok >= c.contextWindow()/2
	needMicro := (!cacheWarm && (overRatio || (c.cfg.MicroStaleMaxChars > 0 && c.staleCompactableChars(msgs) >= c.cfg.MicroStaleMaxChars))) || warmHalfWindow
	needAuto := tok >= c.autoThreshold() || c.predictiveOver(tok)
	needSpec := !needAuto && c.cfg.SpeculativePreCompact && !c.Tripped() && c.summarize != nil && tok >= int(float64(c.autoThreshold())*0.90)
	if !needMicro && !needAuto && !needSpec {
		return msgs
	}
	preAuto := msgs
	origTok := tok
	microChanged := false
	// MicroCompact: clear old COMPACTABLE tool results (non-destructive). Only
	// re-estimate when it actually changed the array; otherwise the gate count
	// (which prefers the accurate last-response size) still holds.
	if needMicro {
		if out, changed := c.microCompactWithOptions(msgs, false, false); changed {
			msgs = out
			microChanged = true
			tok = c.count(msgs, 0)
		}
	}
	// AutoCompact: at the threshold, or predictively if the next turn would overflow.
	if tok >= c.autoThreshold() || c.predictiveOver(tok) {
		// If MicroBatchInterval deferred clearing recent batches, flush first to see if
		// clearing alone avoids an AutoCompact LLM summary call; if AutoCompact still runs,
		// summarize preAuto so concise KB/MCP payloads reach the summarizer intact while
		// retaining the micro-compacted tail so cleared tool results are not restored.
		if out, changed := c.microCompactWithOptions(msgs, true, false); changed {
			msgs = out
			microChanged = true
			tokFlush := c.count(msgs, 0)
			if tokFlush < c.autoThreshold() && !c.predictiveOver(tokFlush) {
				if c.cfg.OnCompact != nil {
					c.cfg.OnCompact("micro")
				}
				return msgs
			}
		}
		if out, ok := c.autoCompactWithTail(ctx, preAuto, msgs, origTok, "auto", c.cfg.KeepRecent); ok {
			return out
		}
		if microChanged && c.cfg.OnCompact != nil {
			c.cfg.OnCompact("micro")
		}
		return msgs
	} else if c.cfg.SpeculativePreCompact && !c.Tripped() && c.summarize != nil {
		// 0.90 (not 0.80): speculative summarization is a full-context LLM
		// call — starting it at 80% burned a mostly-discarded summary on runs
		// that finished before ever reaching autoThreshold.
		if tok >= int(float64(c.autoThreshold())*0.90) {
			c.maybeStartSpeculative(ctx, msgs)
		}
	}
	if microChanged && c.cfg.OnCompact != nil {
		c.cfg.OnCompact("micro")
	}
	return msgs
}

func (c *Compactor) maybeStartSpeculative(ctx context.Context, msgs []llm.Message) {
	start, tailStart := c.workingBounds(msgs)
	if tailStart <= start {
		return
	}
	snap := contentOnly(msgs[start:tailStart])
	if len(snap) == 0 {
		return
	}
	c.specMu.Lock()
	if c.spec != nil && c.spec.start == start {
		// Already running or ready for the current epoch.
		c.specMu.Unlock()
		return
	}
	sctx, cancel := context.WithCancel(ctx)
	job := &speculativeJob{
		done:     make(chan struct{}),
		cancel:   cancel,
		start:    start,
		tail:     tailStart,
		sumCount: len(snap),
	}
	c.spec = job
	c.specMu.Unlock()

	go func() {
		defer close(job.done)
		defer cancel()
		summary, err := c.summarize(sctx, snap)
		job.summary = summary
		job.err = err
	}()
}

// CancelSpeculative aborts any in-flight speculative pre-compaction summary
// and drops any cached speculative job.
func (c *Compactor) CancelSpeculative() {
	c.specMu.Lock()
	job := c.spec
	c.spec = nil
	c.specMu.Unlock()
	if job != nil && job.cancel != nil {
		job.cancel()
	}
}

func (c *Compactor) tryTakeSpeculative(ctx context.Context, start, tailStart int) (summary string, chosenTail, sumCount int, ok bool) {
	c.specMu.Lock()
	job := c.spec
	if job == nil || job.start != start || job.tail <= start || job.tail > tailStart || (tailStart-job.tail) > 12 {
		if job != nil {
			c.spec = nil
		}
		c.specMu.Unlock()
		if job != nil && job.cancel != nil {
			job.cancel()
		}
		return "", 0, 0, false
	}
	// Consume or await this speculative job once.
	c.spec = nil
	c.specMu.Unlock()

	select {
	case <-job.done:
		if job.err != nil || strings.TrimSpace(job.summary) == "" {
			return "", 0, 0, false
		}
		return job.summary, job.tail, job.sumCount, true
	case <-ctx.Done():
		if job.cancel != nil {
			job.cancel()
		}
		return "", 0, 0, false
	}
}

// Reactive force-compacts after a prompt-too-long error by running one
// AutoCompact (mirrors claude-code tryReactiveCompact, which only summarizes —
// no micro/collapse/snip cascade). Returns whether the API view shrank.
func (c *Compactor) Reactive(ctx context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	before := c.count(msgs, 0)
	keep := c.cfg.KeepRecent
	start, tailStart := c.workingBoundsForKeep(msgs, keep)
	if tailStart <= start {
		// If the active working set has <= KeepRecent messages (e.g. a few huge
		// non-compactable tool outputs), shrink keep adaptively so Reactive can
		// summarize older turns instead of failing immediately.
		active := 0
		for i := start; i < len(msgs); i++ {
			if !llm.IsBoundaryMarker(msgs[i]) {
				active++
			}
		}
		if active > 2 {
			keep = max(active/2, 2)
			if keep >= active {
				keep = active - 1
			}
		}
	}
	if out, ok := c.autoCompactWithTail(ctx, msgs, msgs, before, "reactive", keep); ok {
		return out, c.count(out, 0) < before
	}
	return msgs, false
}

// IsOverflow is the method form (satisfies the harness Compactor interface).
// When err reports a numeric context window limit, it dynamically recalibrates
// autoThreshold downward for this compactor instance.
func (c *Compactor) IsOverflow(err error) bool {
	if !IsOverflow(err) {
		return false
	}
	if err != nil {
		c.recalibrateOnOverflow(ParseOverflowWindow(err.Error()))
	}
	return true
}

func (c *Compactor) recalibrateOnOverflow(limit int) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	if c.cfg.ContextWindow <= 0 {
		return
	}
	if limit > 0 && limit < c.cfg.ContextWindow {
		c.cfg.ContextWindow = limit
		if c.autoThresholdCap > 0 && c.autoThresholdCap > c.autoThresholdLocked() {
			c.autoThresholdCap = 0
		}
		return
	}
	cur := c.autoThresholdLocked()
	next := max(cur*85/100, 512)
	if c.autoThresholdCap == 0 || next < c.autoThresholdCap {
		c.autoThresholdCap = next
	}
}

var overflowWindowPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)>\s*(\d{4,})\s*(?:maximum|max|tokens?)`),
	regexp.MustCompile(`(?i)tokens?\s*>\s*(\d{4,})`),
	regexp.MustCompile(`(?i)maximum context length is (\d{4,})`),
	regexp.MustCompile(`(?i)context (?:window|length) (?:of|is) (\d{4,})`),
	regexp.MustCompile(`(?i)maximum number of tokens[^0-9]{0,25}(\d{4,})`),
	regexp.MustCompile(`(?i)max(?:imum)?[ _-]?tokens?[^0-9]{0,20}(\d{4,})`),
	regexp.MustCompile(`(?i)limit(?:ed)? to (\d{4,}) tokens`),
}

// ParseOverflowWindow extracts a model's numeric token limit from an overflow error string.
func ParseOverflowWindow(msg string) int {
	for _, re := range overflowWindowPatterns {
		if m := re.FindStringSubmatch(msg); len(m) > 1 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

// IsOverflow reports whether err is a context-length / prompt-too-long failure.
func IsOverflow(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "exceeds the model") || strings.Contains(s, "maximum number of tokens") ||
		strings.Contains(s, "context window") || strings.Contains(s, "prompt is too large") ||
		strings.Contains(s, "status 413")
}

// --- working-set geometry ---

// workingBounds returns [start, tailStart): start is just after the last
// boundary marker (0 if none); tailStart is where the preserved recent tail
// begins. Messages in [start, tailStart) are eligible for summary.
func (c *Compactor) workingBounds(msgs []llm.Message) (start, tailStart int) {
	return c.workingBoundsForKeep(msgs, c.cfg.KeepRecent)
}

func (c *Compactor) workingBoundsForKeep(msgs []llm.Message, keep int) (start, tailStart int) {
	start = llm.LastBoundaryIndex(msgs) + 1
	tailStart = max(lastNNonMarkerStart(msgs, keep), start)
	// Never split a tool_use / tool_result pair across the compaction boundary:
	// if msgs[tailStart] is a RoleUser carrying BlockToolResult, either pull its
	// preceding assistant tool_use into the tail (when above start) or advance
	// past the tool_result message so both sides stay together in the summary.
	for tailStart < len(msgs) && hasToolResultBlock(msgs[tailStart]) {
		if tailStart-1 > start && msgs[tailStart-1].Role == llm.RoleAssistant && hasToolUseBlock(msgs[tailStart-1]) {
			tailStart--
			break
		}
		tailStart++
	}
	return
}

func hasToolResultBlock(m llm.Message) bool {
	if m.Role != llm.RoleUser {
		return false
	}
	for _, b := range m.Content {
		if b.Type == llm.BlockToolResult {
			return true
		}
	}
	return false
}

func hasToolUseBlock(m llm.Message) bool {
	if m.Role != llm.RoleAssistant {
		return false
	}
	for _, b := range m.Content {
		if b.Type == llm.BlockToolUse {
			return true
		}
	}
	return false
}

func lastNNonMarkerStart(msgs []llm.Message, keep int) int {
	count, i := 0, len(msgs)
	for i > 0 && count < keep {
		i--
		if !llm.IsBoundaryMarker(msgs[i]) {
			count++
		}
	}
	return i
}

// --- MicroCompact: keep the most recent N compactable results, clear the rest ---

// microCompact clears the bodies of all COMPACTABLE tool results except the most
// recent keep-window, returning the (possibly new) message slice and whether
// anything changed. It is non-destructive: a cleared result can be re-read.
func (c *Compactor) microCompact(msgs []llm.Message) ([]llm.Message, bool) {
	return c.microCompactWithFlush(msgs, false)
}

func (c *Compactor) microCompactWithFlush(msgs []llm.Message, forceFlush bool) ([]llm.Message, bool) {
	return c.microCompactWithOptions(msgs, forceFlush, true)
}

func (c *Compactor) microCompactWithOptions(msgs []llm.Message, forceFlush, emitCallback bool) ([]llm.Message, bool) {
	start := llm.LastBoundaryIndex(msgs) + 1
	// Collect compactable tool_use ids in encounter order from the active working set.
	var ids []string
	idNames := make(map[string]string)
	for _, m := range msgs[start:] {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolUse && c.isCompactableUse(b) {
				ids = append(ids, b.ID)
				idNames[b.ID] = resolveUseToolName(b)
			}
		}
	}
	keep := c.cfg.MicroKeepRecent
	if keep <= 0 {
		keep = microKeepRecent
	}
	if len(ids) <= keep {
		return msgs, false // nothing old enough to clear
	}
	clearSet := make(map[string]bool, len(ids)-keep)
	for _, id := range ids[:len(ids)-keep] {
		clearSet[id] = true
	}
	// Count newly-clearable results (and oversized stale tool_use inputs when
	// CompactToolInputs is enabled) so batching avoids breaking prompt-cache
	// prefixes every single turn while counting each tool call at most once.
	pendingNew := 0
	countedIDs := make(map[string]bool, len(clearSet))
	for i := start; i < len(msgs); i++ {
		for _, b := range msgs[i].Content {
			if b.Type == llm.BlockToolResult && clearSet[b.ToolUseID] && !isCleared(b.Content) {
				if !countedIDs[b.ToolUseID] {
					countedIDs[b.ToolUseID] = true
					pendingNew++
				}
			} else if c.cfg.CompactToolInputs && b.Type == llm.BlockToolUse && clearSet[b.ID] && isCompactableToolInput(b) {
				if !countedIDs[b.ID] {
					countedIDs[b.ID] = true
					pendingNew++
				}
			}
		}
	}
	if pendingNew == 0 {
		return msgs, false
	}
	if !forceFlush && c.cfg.MicroBatchInterval > 1 && pendingNew < c.cfg.MicroBatchInterval {
		return msgs, false
	}
	changed := false
	wroteSpill := false
	out := append([]llm.Message(nil), msgs...)
	for i := start; i < len(out); i++ {
		var nc []llm.ContentBlock
		for j, b := range out[i].Content {
			if b.Type == llm.BlockToolResult && clearSet[b.ToolUseID] && !isCleared(b.Content) {
				if nc == nil {
					nc = append([]llm.ContentBlock(nil), out[i].Content...)
				}
				replacement := microClearedMessage
				if path := extractPersistedPath(b.Content, c.cfg.MicroSpillDir); path != "" {
					replacement = microClearedSpillPrefix + path + "]"
				} else if path := c.spillClearedResultForTool(b.ToolUseID, idNames[b.ToolUseID], b.Content); path != "" {
					wroteSpill = true
					replacement = microClearedSpillPrefix + path + "]"
				}
				nc[j].Content = []llm.ContentBlock{llm.TextBlock(replacement)}
				changed = true
			} else if c.cfg.CompactToolInputs && b.Type == llm.BlockToolUse && clearSet[b.ID] {
				if compacted, ok, spilled := c.compactToolUseInput(b.ID, resolveUseToolName(b), b.Input); ok {
					if nc == nil {
						nc = append([]llm.ContentBlock(nil), out[i].Content...)
					}
					nc[j].Input = compacted
					changed = true
					wroteSpill = wroteSpill || spilled
				}
			}
		}
		if nc != nil {
			out[i].Content = nc
		}
	}
	if wroteSpill && c.cfg.OnMicroSpill != nil {
		c.cfg.OnMicroSpill(c.cfg.MicroSpillDir)
	}
	if !changed {
		return msgs, false
	}
	if emitCallback && c.cfg.OnCompact != nil {
		c.cfg.OnCompact("micro")
	}
	return out, true
}

const (
	microSpillMinChars     = 1500
	microKBSpillMinChars   = 256
	compactWriteMinChars   = 600
	compactEditMinChars    = 1000
	compactBashCmdMinChars = 1000
	compactBashHeadRunes   = 240
	compactBashSpillMarker = "[command compacted"
	compactWritePrefix     = "[written to "
	compactEditPlaceholder = "[compacted]"
)

func (c *Compactor) staleCompactableChars(msgs []llm.Message) int {
	start := llm.LastBoundaryIndex(msgs) + 1
	var ids []string
	for _, m := range msgs[start:] {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolUse && c.isCompactableUse(b) {
				ids = append(ids, b.ID)
			}
		}
	}
	keep := c.cfg.MicroKeepRecent
	if keep <= 0 {
		keep = microKeepRecent
	}
	if len(ids) <= keep {
		return 0
	}
	clearSet := make(map[string]bool, len(ids)-keep)
	for _, id := range ids[:len(ids)-keep] {
		clearSet[id] = true
	}
	total := 0
	for i := start; i < len(msgs); i++ {
		for _, b := range msgs[i].Content {
			if b.Type == llm.BlockToolResult && clearSet[b.ToolUseID] && !isCleared(b.Content) {
				total += blockChars(b)
			} else if c.cfg.CompactToolInputs && b.Type == llm.BlockToolUse && clearSet[b.ID] && isCompactableToolInput(b) {
				total += len(b.Input)
			}
		}
	}
	return total
}

func isCompactableToolInput(b llm.ContentBlock) bool {
	if b.Type != llm.BlockToolUse || len(b.Input) <= compactWriteMinChars {
		return false
	}
	switch resolveUseToolName(b) {
	case "Write":
		var in map[string]any
		if json.Unmarshal(b.Input, &in) != nil {
			return false
		}
		content, _ := in["content"].(string)
		return len(content) > compactWriteMinChars && !strings.HasPrefix(content, compactWritePrefix)
	case "Edit":
		var in map[string]any
		if json.Unmarshal(b.Input, &in) != nil {
			return false
		}
		oldS, _ := in["old_string"].(string)
		newS, _ := in["new_string"].(string)
		return len(oldS)+len(newS) > compactEditMinChars && oldS != compactEditPlaceholder
	case "Bash":
		var in map[string]any
		if json.Unmarshal(b.Input, &in) != nil {
			return false
		}
		cmd, _ := in["command"].(string)
		return len(cmd) > compactBashCmdMinChars && !strings.Contains(cmd, compactBashSpillMarker)
	default:
		return false
	}
}

func headRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	i := 0
	for idx := range s {
		if i == maxRunes {
			return s[:idx]
		}
		i++
	}
	return s
}

func (c *Compactor) compactToolUseInput(toolUseID, toolName string, raw json.RawMessage) (json.RawMessage, bool, bool) {
	if len(raw) <= compactWriteMinChars {
		return raw, false, false
	}
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil || in == nil {
		return raw, false, false
	}
	spilled := false
	switch toolName {
	case "Write":
		content, _ := in["content"].(string)
		if len(content) <= compactWriteMinChars || strings.HasPrefix(content, compactWritePrefix) {
			return raw, false, false
		}
		path, _ := in["file_path"].(string)
		if path == "" {
			path, _ = in["path"].(string)
		}
		if path == "" {
			path = "file"
		}
		in["content"] = fmt.Sprintf("%s%s; %d chars, use Read to inspect]", compactWritePrefix, path, len(content))
	case "Edit":
		oldS, _ := in["old_string"].(string)
		newS, _ := in["new_string"].(string)
		if len(oldS)+len(newS) <= compactEditMinChars || oldS == compactEditPlaceholder {
			return raw, false, false
		}
		path, _ := in["file_path"].(string)
		if path == "" {
			path, _ = in["path"].(string)
		}
		if path == "" {
			path = "file"
		}
		in["old_string"] = compactEditPlaceholder
		in["new_string"] = fmt.Sprintf("[edited %s; %d chars, use Read to inspect]", path, len(oldS)+len(newS))
	case "Bash":
		cmd, _ := in["command"].(string)
		if len(cmd) <= compactBashCmdMinChars || strings.Contains(cmd, compactBashSpillMarker) {
			return raw, false, false
		}
		head := headRunes(cmd, compactBashHeadRunes)
		if path := writeMicroSpillFile(c.cfg.MicroSpillDir, "mc-cmd", toolUseID, cmd); path != "" {
			spilled = true
			in["command"] = head + "\n... " + compactBashSpillMarker + "; full script saved at " + path + "]"
		} else {
			in["command"] = fmt.Sprintf("%s\n... %s; %d chars]", head, compactBashSpillMarker, len(cmd))
		}
	default:
		return raw, false, false
	}
	out, err := json.Marshal(in)
	if err != nil {
		return raw, false, false
	}
	return out, true, spilled
}

func writeMicroSpillFile(spillDir, namePrefix, toolUseID, body string) string {
	if spillDir == "" || body == "" {
		return ""
	}
	abs, err := filepath.Abs(spillDir)
	if err != nil {
		return ""
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return ""
	}
	name := fmt.Sprintf("%s-%s-%d-%d.txt", namePrefix, sanitizeSpillID(toolUseID), time.Now().Unix(), microSpillSeq.Add(1))
	path := filepath.Join(abs, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return ""
	}
	return path
}

func (c *Compactor) spillClearedResult(toolUseID string, blocks []llm.ContentBlock) string {
	return c.spillClearedResultForTool(toolUseID, "", blocks)
}

func (c *Compactor) spillClearedResultForTool(toolUseID, toolName string, blocks []llm.ContentBlock) string {
	if c.cfg.MicroSpillDir == "" {
		return ""
	}
	var sb strings.Builder
	for _, blk := range blocks {
		if blk.Type != llm.BlockText || blk.Text == "" {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(blk.Text)
	}
	minChars := microSpillMinChars
	if strings.HasPrefix(toolName, "mcp__secrag__") {
		minChars = microKBSpillMinChars
	}
	if sb.Len() < minChars {
		return ""
	}
	return writeMicroSpillFile(c.cfg.MicroSpillDir, "mc", toolUseID, sb.String())
}

func sanitizeSpillID(id string) string {
	var b strings.Builder
	b.Grow(len(id))
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "result"
	}
	if b.Len() > 64 {
		return b.String()[:64]
	}
	return b.String()
}

func isCleared(blocks []llm.ContentBlock) bool {
	if len(blocks) != 1 || blocks[0].Type != llm.BlockText {
		return false
	}
	t := blocks[0].Text
	return t == microClearedMessage || strings.HasPrefix(t, microClearedSpillPrefix)
}

func extractPersistedPath(blocks []llm.ContentBlock, spillDir string) string {
	const (
		openMarker    = "<persisted-output>[Output too large: "
		savedMarker   = "Full output saved to "
		endMarker     = "</persisted-output>"
		untrustedEnd  = "\n<<<END_UNTRUSTED_OUTPUT "
		untrustedTail = ">>>>"
	)
	if strings.TrimSpace(spillDir) == "" {
		return ""
	}
	absSpill, err := filepath.Abs(spillDir)
	if err != nil {
		return ""
	}
	absSpill = filepath.Clean(absSpill)
	for _, blk := range blocks {
		if blk.Type != llm.BlockText || blk.Text == "" {
			continue
		}
		text := blk.Text
		// Strip a genuine trailing UNTRUSTED_OUTPUT closing frame if present.
		if strings.HasSuffix(text, untrustedTail) {
			if idx := strings.LastIndex(text, untrustedEnd); idx >= 0 {
				nonce := text[idx+len(untrustedEnd) : len(text)-len(untrustedTail)]
				if isHexNonce(nonce) {
					text = text[:idx]
				}
			}
		}
		if !strings.HasSuffix(text, endMarker) {
			continue
		}
		body := text[:len(text)-len(endMarker)]
		openIdx := strings.LastIndex(body, openMarker)
		if openIdx < 0 {
			continue
		}
		trailer := body[openIdx+len(openMarker):]
		if strings.ContainsAny(trailer, "\r\n<>[]") {
			continue
		}
		savedIdx := strings.LastIndex(trailer, savedMarker)
		if savedIdx < 0 {
			continue
		}
		rawPath := strings.Trim(trailer[savedIdx+len(savedMarker):], " ")
		if !isSafePersistedPath(rawPath) {
			continue
		}
		clean := filepath.Clean(rawPath)
		if !filepath.IsAbs(clean) {
			continue
		}
		rel, err := filepath.Rel(absSpill, clean)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		return clean
	}
	return ""
}

func isHexNonce(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isSafePersistedPath(p string) bool {
	if p == "" {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) || r == '[' || r == ']' || r == '<' || r == '>' {
			return false
		}
	}
	return true
}

// --- AutoCompact: non-destructive boundary + summary ---

func (c *Compactor) autoCompact(ctx context.Context, msgs []llm.Message, preTok int, trigger string) ([]llm.Message, bool) {
	return c.autoCompactWithTail(ctx, msgs, msgs, preTok, trigger, c.cfg.KeepRecent)
}

func (c *Compactor) autoCompactWithTail(ctx context.Context, sumSrc, tailSrc []llm.Message, preTok int, trigger string, keep int) ([]llm.Message, bool) {
	if c.summarize == nil || c.Tripped() {
		return tailSrc, false
	}
	if len(tailSrc) != len(sumSrc) {
		tailSrc = sumSrc
	}
	start, tailStart := c.workingBoundsForKeep(sumSrc, keep)
	if tailStart <= start {
		return tailSrc, false
	}
	if toSummarize := contentOnly(sumSrc[start:tailStart]); len(toSummarize) == 0 {
		return tailSrc, false
	} else {
		var summary string
		sumCount := len(toSummarize)
		if specSum, specTail, specCount, ok := c.tryTakeSpeculative(ctx, start, tailStart); ok {
			summary = specSum
			tailStart = specTail
			sumCount = specCount
		} else {
			var err error
			summary, err = c.summarize(ctx, toSummarize)
			if err != nil || strings.TrimSpace(summary) == "" {
				// Caller context cancellation is not a summarizer fault; do not trip
				// the permanent circuit breaker on user pause/abort.
				if ctx == nil || ctx.Err() == nil {
					c.cfgMu.Lock()
					c.failures++
					if c.failures >= maxAutoCompactFails {
						c.tripped = true
					}
					c.cfgMu.Unlock()
				}
				return tailSrc, false
			}
		}
		c.cfgMu.Lock()
		c.failures = 0
		c.cfgMu.Unlock()

		reinjected := reinjectSkills(sumSrc, tailStart)
		boundary := llm.BoundaryMessage(llm.BoundaryMeta{
			Trigger:            trigger,
			PreTokens:          preTok,
			MessagesSummarized: sumCount,
			ActiveSkills:       skillNames(reinjected),
		})
		summaryMsg := llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.TextBlock(compactContinuationPreamble + summary),
		}}
		out := make([]llm.Message, 0, len(tailSrc)+3+len(reinjected))
		out = append(out, tailSrc[:tailStart]...)
		out = append(out, boundary, summaryMsg)
		out = append(out, reinjected...)
		out = append(out, tailSrc[tailStart:]...)
		if c.cfg.RestatementFn != nil {
			if restate := strings.TrimSpace(c.cfg.RestatementFn()); restate != "" {
				out = append(out, llm.UserText(restate))
			}
		}
		if c.cfg.OnCompact != nil {
			c.cfg.OnCompact(trigger)
		}
		return out, true
	}
}

// compactContinuationPreamble prefixes the inserted summary message, mirroring
// claude-code getCompactUserSummaryMessage. formatCompactSummary already prefixes
// the digest with "Summary:\n".
const compactContinuationPreamble = "This session is being continued from a previous conversation that ran out of context. The conversation is summarized below:\n\n"

// Skill re-injection budget: per-skill and total token caps for verbatim skill
// instructions re-surfaced after a compaction boundary (mirrors claude-code's
// 5K/25K policy). Most-recently-invoked skills win when the total is exceeded.
const (
	maxSkillReinjectTokens      = 5000
	maxSkillReinjectTotalTokens = 25000
)

// skillNames returns the invoked-skill names of the given re-injected messages.
func skillNames(msgs []llm.Message) []string {
	var out []string
	for _, m := range msgs {
		if name, ok := llm.SkillInvocationName(m); ok {
			out = append(out, name)
		}
	}
	return out
}

// reinjectSkills finds the latest invocation of each skill in the history behind
// the new boundary (msgs[:tailStart]) and returns copies to place after the
// summary, newest-first under budget, restored to chronological order. A skill
// whose latest invocation is already in the preserved tail (index >= tailStart)
// is skipped — it is still in the model's view.
func reinjectSkills(msgs []llm.Message, tailStart int) []llm.Message {
	type entry struct {
		msg llm.Message
		idx int
	}
	latest := map[string]*entry{}
	var order []string
	for i, m := range msgs {
		name, ok := llm.SkillInvocationName(m)
		if !ok {
			continue
		}
		if e, seen := latest[name]; seen {
			e.msg, e.idx = m, i
		} else {
			latest[name] = &entry{msg: m, idx: i}
			order = append(order, name)
		}
	}
	if len(latest) == 0 {
		return nil
	}
	// Candidates whose latest invocation fell behind the boundary, newest-first.
	var cands []*entry
	for _, name := range order {
		if e := latest[name]; e.idx < tailStart {
			cands = append(cands, e)
		}
	}
	sort.Slice(cands, func(a, b int) bool { return cands[a].idx > cands[b].idx })

	kept := make([]*entry, 0, len(cands))
	total := 0
	for _, e := range cands {
		m := llm.TruncateSkillMessage(e.msg, maxSkillReinjectTokens*4)
		t := EstimateTokens([]llm.Message{m})
		if total+t > maxSkillReinjectTotalTokens {
			continue // drop this one; a smaller, older skill may still fit
		}
		total += t
		kept = append(kept, &entry{msg: m, idx: e.idx})
	}
	if len(kept) == 0 {
		return nil
	}
	sort.Slice(kept, func(a, b int) bool { return kept[a].idx < kept[b].idx })
	out := make([]llm.Message, 0, len(kept))
	for _, e := range kept {
		out = append(out, e.msg)
	}
	return out
}

func contentOnly(msgs []llm.Message) []llm.Message {
	out := make([]llm.Message, 0, len(msgs))
	for _, m := range msgs {
		if !llm.IsBoundaryMarker(m) {
			out = append(out, m)
		}
	}
	return out
}
