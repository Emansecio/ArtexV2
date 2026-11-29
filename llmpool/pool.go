package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
)

// Member is one LLM profile in the chain, already built into a provider (wrapped
// with the recorder by the caller, so a failed attempt is still recorded under
// its own profile name).
type Member struct {
	ID       int64  // llm_profiles.id
	Name     string // profile name, for logs / UI
	Model    string
	Format   string // "anthropic" | "openai"
	Priority int    // the profile's configured priority (display only)
	Active   bool   // is_default (display only)
	// Rank is the ordering key the caller assigned: higher goes first, and members
	// sharing a Rank take turns leading (load-spreading across duplicate keys).
	// The caller encodes "active profile heads the chain" as a Rank above every
	// user-settable priority, so this type needs no policy of its own.
	Rank int
	// WindowTokens is the profile's context window in tokens. A member whose
	// window can't hold the request is skipped rather than made to fail on it.
	WindowTokens int
	// Thinking reports whether this profile defaults to thinking/reasoning mode
	// (so speculative TTFT hedging avoids double-billing reasoning latency).
	Thinking bool
	Prov     llm.Provider
}

// RankActive is the Rank the caller gives the chain head (the active profile, or
// an explicitly bound one) so it always outranks any configured priority.
const RankActive = int(^uint(0)>>1) - 1

// ErrExhausted is returned when every member of the chain failed.
var ErrExhausted = errors.New("LLM failover: all profiles unavailable")

// Pool is an llm.Provider that fails over across an ordered chain of members.
// It is safe for concurrent use: members are immutable after construction and
// all mutable state lives in the shared Registry.
type Pool struct {
	members      []*Member // in chain order (active first, then priority DESC)
	health       *Registry
	rr           atomic.Uint64 // rotates the starting point within an equal-priority group
	hedgeDelay   time.Duration // optional speculative hedge threshold (ARTEX_LLM_HEDGE_MS)
	hedgeDisable bool          // true when ARTEX_LLM_HEDGE_MS explicitly disables hedging
}

// New builds a Pool over members (already in chain order). Returns nil when the
// chain is empty. A single-member chain is still a valid Pool — it just behaves
// exactly like the bare provider.
func New(members []*Member, health *Registry) *Pool {
	if len(members) == 0 {
		return nil
	}
	if health == nil {
		health = NewRegistry(nil, nil)
	}
	delay, disabled := hedgeDelayFromEnv()
	return &Pool{
		members:      members,
		health:       health,
		hedgeDelay:   delay,
		hedgeDisable: disabled,
	}
}

// SetHedgeDelay configures speculative hedging between the top two members in
// Pool.Stream (0 disables). Only starts member 1 if member 0 yields no event
// within d, and cancels the slower stream before emitting to the caller.
func (p *Pool) SetHedgeDelay(d time.Duration) {
	p.hedgeDelay = d
	p.hedgeDisable = d <= 0
}

func hedgeDelayFromEnv() (time.Duration, bool) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_LLM_HEDGE_MS")))
	if raw == "" {
		return 0, false
	}
	if raw == "0" || raw == "off" || raw == "false" || raw == "no" {
		return 0, true
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return 0, false
	}
	return time.Duration(ms) * time.Millisecond, false
}

// effectiveHedgeDelay resolves the TTFT hedge trigger for (m0, m1):
//   - explicit ARTEX_LLM_HEDGE_MS=off/0 → disabled;
//   - explicit ARTEX_LLM_HEDGE_MS=<ms> → fixed threshold;
//   - unset → adaptive P90 (1.5× P90 clamped to [1.2s, 4s]) only when m0 and m1
//     share the same Rank (same priority / cost tier).
func (p *Pool) effectiveHedgeDelay(m0, m1 *Member) time.Duration {
	if p.hedgeDisable || m0 == nil || m1 == nil {
		return 0
	}
	if p.hedgeDelay > 0 {
		return p.hedgeDelay
	}
	if m0.Rank != m1.Rank || p.health == nil {
		return 0
	}
	p90 := p.health.P90TTFT(m0.ID)
	if p90 <= 0 {
		return 0
	}
	d := p90 * 3 / 2
	if d < 1200*time.Millisecond {
		d = 1200 * time.Millisecond
	}
	if d > 4*time.Second {
		d = 4 * time.Second
	}
	return d
}

// Members returns the chain in order (read-only).
func (p *Pool) Members() []*Member { return p.members }

// Head returns the first member of the chain.
func (p *Pool) Head() *Member { return p.members[0] }

// Stream implements llm.Provider with failover.
//
// The one hard rule: a member may only be abandoned BEFORE it has yielded any
// event. Once text or a tool_use has reached the caller, re-sending the same
// request to another model would duplicate output and corrupt the conversation
// history — so a mid-stream failure is surfaced as-is and left to the agent
// harness's resume logic. Fortunately the failures this exists for (402 no
// credit, 401 bad key, 429, 5xx) all surface during request establishment,
// before the body is read, so they always land in the safe window.
func (p *Pool) memberFitsWindow(m *Member, est int) bool {
	return m.WindowTokens == 0 || est <= m.WindowTokens
}

func (p *Pool) hasUntriedCandidate(ctx context.Context, excludeID int64, est int, match func(*Member) bool) bool {
	anyOpen := false
	anyFit := false
	for _, m := range p.members {
		if p.memberFitsWindow(m, est) {
			anyFit = true
			if p.health == nil || p.health.isUsableReadOnly(m.ID) {
				anyOpen = true
			}
		}
	}
	for _, m := range p.members {
		if m.ID == excludeID || llm.ProviderFailedOnTurn(ctx, m.ID) {
			continue
		}
		if match != nil && !match(m) {
			continue
		}
		fits := p.memberFitsWindow(m, est)
		if anyOpen {
			if fits && (p.health == nil || p.health.isUsableReadOnly(m.ID)) {
				return true
			}
			continue
		}
		if !anyFit || fits {
			return true
		}
	}
	return false
}

func (p *Pool) hasUntriedAlternate(ctx context.Context, excludeID int64, est int) bool {
	return p.hasUntriedCandidate(ctx, excludeID, est, nil)
}

func (p *Pool) hasUntriedAlternateModel(ctx context.Context, failed *Member, est int) bool {
	if failed == nil {
		return false
	}
	return p.hasUntriedCandidate(ctx, failed.ID, est, func(m *Member) bool {
		return m.Model != failed.Model || m.Format != failed.Format
	})
}

func isVisibleStreamEvent(ev llm.StreamEvent) bool {
	switch ev.Type {
	case llm.SETextDelta:
		return ev.Text != ""
	case llm.SEToolUseStart, llm.SEToolInputJSON, llm.SEToolUseStop:
		return true
	default:
		return false
	}
}

func isToolStreamEvent(ev llm.StreamEvent) bool {
	switch ev.Type {
	case llm.SEToolUseStart, llm.SEToolInputJSON, llm.SEToolUseStop:
		return true
	default:
		return false
	}
}

func isRefusalStopReason(sr string) bool {
	return sr == "refusal" || sr == "content_filter"
}

func hasDistinctModelCandidate(failed *Member, remaining []*Member) bool {
	if failed == nil || len(remaining) == 0 {
		return false
	}
	fk := safeguardModelKey(failed.Format, failed.Model)
	for _, cand := range remaining {
		if cand != nil && safeguardModelKey(cand.Format, cand.Model) != fk {
			return true
		}
	}
	return false
}

func canFailoverContextOverflow(ctx context.Context, err error, failed *Member, remaining []*Member) bool {
	if err == nil || ctx.Err() != nil || failed == nil || failed.WindowTokens <= 0 || !llm.IsContextOverflow(err) {
		return false
	}
	for _, cand := range remaining {
		if cand.WindowTokens > failed.WindowTokens {
			return true
		}
	}
	return false
}

func isProviderSpecific400(err error) bool {
	if err == nil || statusOf(err) != 400 || llm.IsContextOverflow(err) {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, marker := range []string{
		"unsupported parameter",
		"not supported",
		"does not support",
		"unrecognized request argument",
		"unknown parameter",
		"unknown field",
		"extra inputs are not permitted",
		"thinking.signature",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	if strings.Contains(low, "invalid_request_error") || strings.Contains(low, "invalid_argument") {
		for _, feature := range []string{
			"thinking", "reasoning", "cache_control", "tool_choice",
			"betas", "oneof", "anyof", "additionalproperties",
		} {
			if strings.Contains(low, feature) {
				return true
			}
		}
	}
	return false
}

// canFailoverProviderIncompatible reports whether err is a gateway/model-specific
// rejection (HTTP 422, or a feature/schema-specific HTTP 400) with a distinct
// known provider format or model still remaining that can succeed without
// tripping the failing member's circuit breaker.
func canFailoverProviderIncompatible(ctx context.Context, err error, failed *Member, remaining []*Member) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if failed == nil || failed.Format == "" || len(remaining) == 0 || llm.IsContextOverflow(err) {
		return false
	}
	code := statusOf(err)
	if code != 422 && !(code == 400 && isProviderSpecific400(err)) {
		return false
	}
	for _, cand := range remaining {
		if cand != nil && cand.Format != "" && (cand.Format != failed.Format || cand.Model != failed.Model) {
			return true
		}
	}
	return false
}

// canFailoverSafeguardRefusal reports whether err is an upstream safety/cyber
// safeguard block (such as Anthropic's HTTP 400 real-time cyber safeguards
// classifier) and a remaining member runs a different model or provider format
// that can handle the authorized request without tripping the failing member's
// circuit breaker.
func canFailoverSafeguardRefusal(ctx context.Context, err error, failed *Member, remaining []*Member) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if failed == nil || len(remaining) == 0 || !llm.IsSafeguardRefusal(err) {
		return false
	}
	for _, cand := range remaining {
		if cand != nil && (cand.Model != failed.Model || cand.Format != failed.Format) {
			return true
		}
	}
	return false
}

func safeguardSessionKey(req llm.CompletionRequest) string {
	if s := strings.TrimSpace(req.SessionID); s != "" {
		return "sid:" + s
	}
	if k := strings.TrimSpace(req.PromptCacheKey); k != "" {
		return "pck:" + k
	}
	return ""
}

// demoteSafeguardRefused stably partitions members into three tiers:
// (1) models outside refused families, (2) distinct models inside a refused
// family, and (3) exact models already refused on this session. Never drops
// members so failover stays fail-open if all preferred backups are down.
func demoteSafeguardRefused(in []*Member, refusedModels, refusedFamilies map[string]bool) []*Member {
	if len(in) <= 1 || (len(refusedModels) == 0 && len(refusedFamilies) == 0) {
		return in
	}
	var clean, sameFamily, refusedExact []*Member
	for _, m := range in {
		mk := safeguardModelKey(m.Format, m.Model)
		if refusedModels[mk] {
			refusedExact = append(refusedExact, m)
			continue
		}
		if refusedFamilies[safeguardModelFamily(m.Format, m.Model)] {
			sameFamily = append(sameFamily, m)
			continue
		}
		clean = append(clean, m)
	}
	if len(sameFamily) == 0 && len(refusedExact) == 0 {
		return in
	}
	out := make([]*Member, 0, len(in))
	out = append(out, clean...)
	out = append(out, sameFamily...)
	out = append(out, refusedExact...)
	return out
}

// prioritizeOtherFamiliesInPlace stably moves members outside refusedFamilies
// ahead of sibling models in the same refused family for the remaining attempts.
func prioritizeOtherFamiliesInPlace(rest []*Member, refusedFamilies map[string]bool) {
	if len(rest) <= 1 || len(refusedFamilies) == 0 {
		return
	}
	var other, same []*Member
	for _, m := range rest {
		if refusedFamilies[safeguardModelFamily(m.Format, m.Model)] {
			same = append(same, m)
		} else {
			other = append(other, m)
		}
	}
	if len(other) == 0 || len(same) == 0 {
		return
	}
	copy(rest, other)
	copy(rest[len(other):], same)
}

func (p *Pool) bindSoftRefusalHandler(ctx context.Context, m *Member, sessionKey string, est int) {
	if p == nil || m == nil {
		return
	}
	llm.RegisterTurnSoftRefusalHandler(ctx, func(snippet string) bool {
		msg := "soft refusal"
		if s := strings.TrimSpace(snippet); s != "" {
			msg += ": " + s
		}
		p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, msg)
		hasAlt := p.hasUntriedAlternateModel(ctx, m, est)
		llm.MarkProviderFailover(ctx, m.ID, hasAlt)
		return hasAlt
	})
}

func eligibleRemainingMembers(rest []*Member, minWindow int, refusedModels map[string]bool) []*Member {
	if len(rest) == 0 {
		return nil
	}
	if minWindow <= 0 && len(refusedModels) == 0 {
		return rest
	}
	var out []*Member
	for _, cand := range rest {
		if minWindow > 0 && cand.WindowTokens <= minWindow {
			continue
		}
		if refusedModels[safeguardModelKey(cand.Format, cand.Model)] {
			continue
		}
		out = append(out, cand)
	}
	return out
}

func (p *Pool) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		est := estimateTokens(req)
		order, allFallback := p.order(ctx, req)
		sessionKey := safeguardSessionKey(req)
		var lastErr error
		var attempts []string
		var refusedModels map[string]bool
		var refusedFamilies map[string]bool
		startIdx := 0
		minWindow := 0
		triedAny := false
		thinking := (req.Thinking != "" && req.Thinking != "disabled") || (req.Thinking == "" && len(order) > 0 && (order[0].Thinking || (req.ReasoningEffort != "" && req.ReasoningEffort != "none")))
		if !thinking && len(order) >= 2 {
			if hedgeWait := p.effectiveHedgeDelay(order[0], order[1]); hedgeWait > 0 {
				done, hedgeTried, hedgeMinWindow, hedgeAttempts, hedgeRefModels, hedgeRefFamilies, err := p.streamHedgedFirstTwo(ctx, req, order[0], order[1], order[2:], allFallback, hedgeWait, yield)
				if done {
					return
				}
				if hedgeTried {
					triedAny = true
				}
				if hedgeMinWindow > minWindow {
					minWindow = hedgeMinWindow
				}
				attempts = append(attempts, hedgeAttempts...)
				if len(hedgeRefModels) > 0 {
					refusedModels = hedgeRefModels
				}
				if len(hedgeRefFamilies) > 0 {
					refusedFamilies = hedgeRefFamilies
					prioritizeOtherFamiliesInPlace(order[2:], refusedFamilies)
				}
				if err != nil {
					lastErr = err
				}
				startIdx = 2
			}
		}
		for i := startIdx; i < len(order); i++ {
			m := order[i]
			if minWindow > 0 && m.WindowTokens <= minWindow {
				continue
			}
			if refusedModels[safeguardModelKey(m.Format, m.Model)] {
				continue
			}
			eligibleRest := eligibleRemainingMembers(order[i+1:], minWindow, refusedModels)
			hasNext := len(eligibleRest) > 0
			var probeToken uint64
			if !allFallback {
				var usable bool
				usable, probeToken = p.health.acquireUsableToken(m.ID)
				if !usable && (hasNext || triedAny) {
					continue
				}
			}
			triedAny = true
			if func() bool {
				defer p.health.releaseProbeToken(m.ID, probeToken)
				attemptCtx := memberAttemptContext(ctx, i, hasNext, req.PromptCacheKey)
				startAt := time.Now()
				firstTTFT := false
				emitted := false
				sawVisible := false
				sawToolUse := false
				overflowSkip := false
				incompatSkip := false
				safeguardSkip := false
				refusedFailover := false
				var buffered []llm.StreamEvent
				var failed error
				for ev, err := range m.Prov.Stream(attemptCtx, req) {
					if err != nil && !emitted {
						if shouldFailover(ctx, err) {
							failed = err
							break // safe window: nothing committing reached the caller yet
						}
						if canFailoverContextOverflow(ctx, err, m, eligibleRest) {
							failed = err
							overflowSkip = true
							break
						}
						if canFailoverSafeguardRefusal(ctx, err, m, eligibleRest) {
							failed = err
							safeguardSkip = true
							break
						}
						if canFailoverProviderIncompatible(ctx, err, m, eligibleRest) {
							failed = err
							incompatSkip = true
							break
						}
					}
					if err == nil && !emitted && ev.Type == llm.SEMessageStart {
						buffered = append(buffered, ev)
						continue
					}
					if err == nil && !sawVisible && ev.Type == llm.SEMessageDelta && isRefusalStopReason(ev.StopReason) {
						if !emitted && hasDistinctModelCandidate(m, eligibleRest) {
							refusedFailover = true
							break
						}
						p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, "refusal")
						if emitted && p.hasUntriedAlternateModel(ctx, m, est) {
							llm.MarkProviderFailover(ctx, m.ID, true)
						}
					}
					if !firstTTFT && err == nil {
						firstTTFT = true
						p.health.RecordTTFT(m.ID, time.Since(startAt))
					}
					if !emitted && len(buffered) > 0 {
						for _, bev := range buffered {
							if !yield(bev, nil) {
								return true
							}
						}
						buffered = nil
					}
					emitted = true
					if err == nil && isVisibleStreamEvent(ev) {
						sawVisible = true
					}
					if err == nil && isToolStreamEvent(ev) {
						sawToolUse = true
					}
					if err != nil && llm.IsSafeguardRefusal(err) {
						p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, trimErr(err))
					}
					if err != nil && !sawToolUse && (shouldFailover(ctx, err) || (llm.IsSafeguardRefusal(err) && p.hasUntriedAlternateModel(ctx, m, est))) {
						// Stream dropped (or hit an upstream safeguard refusal) before any
						// tool call (during thinking or partial prose). Mark this profile
						// failed for the turn so the harness can discard the un-committed
						// draft and fail over cleanly to an untried backup member without
						// duplicating tool side effects. Only record breaker health when no
						// visible text was committed and the error is not a content refusal.
						hasAlt := p.hasUntriedAlternate(ctx, m.ID, est)
						if llm.IsSafeguardRefusal(err) {
							hasAlt = p.hasUntriedAlternateModel(ctx, m, est)
						}
						llm.MarkProviderFailover(ctx, m.ID, hasAlt)
						if !sawVisible && !llm.IsSafeguardRefusal(err) {
							if tripped, msg := p.health.RecordCall(ctx, m.ID, true, false, err); tripped {
								log.Printf("[llmpool] profile %q(%s) breaker tripped after pre-text stream drop: %s", m.Name, m.Model, msg)
							}
						}
					}
					if !yield(ev, err) {
						return true // caller stopped consuming (cancel / early exit)
					}
					if err != nil {
						return true // terminal error already handed to the caller
					}
				}
				if refusedFailover {
					if refusedModels == nil {
						refusedModels = map[string]bool{}
					}
					if refusedFamilies == nil {
						refusedFamilies = map[string]bool{}
					}
					refusedModels[safeguardModelKey(m.Format, m.Model)] = true
					refusedFamilies[safeguardModelFamily(m.Format, m.Model)] = true
					p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, "refusal")
					prioritizeOtherFamiliesInPlace(order[i+1:], refusedFamilies)
					attempts = append(attempts, formatMemberFailure(m, nil, "refusal"))
					if nextRest := eligibleRemainingMembers(order[i+1:], minWindow, refusedModels); len(nextRest) > 0 {
						n := nextRest[0]
						log.Printf("[llmpool] provider refusal on %q(%s), failing over to %q(%s)", m.Name, m.Model, n.Name, n.Model)
					}
					return false
				}
				if failed == nil && !emitted && len(buffered) > 0 {
					for _, bev := range buffered {
						if !yield(bev, nil) {
							return true
						}
					}
					emitted = true
				}
				if failed == nil && !emitted {
					if ctx.Err() != nil {
						yield(llm.StreamEvent{}, ctx.Err())
						return true
					}
					if shouldFailover(ctx, ErrExhausted) {
						failed = ErrExhausted
					} else {
						yield(llm.StreamEvent{}, ErrExhausted)
						return true
					}
				}
				if failed == nil {
					if !sawToolUse {
						p.bindSoftRefusalHandler(ctx, m, sessionKey, est)
					}
					p.health.RecordCall(ctx, m.ID, true, false, nil) // completed: Pass
					return true
				}
				lastErr = failed
				if overflowSkip {
					attempts = append(attempts, formatMemberFailure(m, failed, "context overflow"))
					if m.WindowTokens > minWindow {
						minWindow = m.WindowTokens
					}
					log.Printf("[llmpool] context overflow on %q(%s) (window=%d), failing over to larger-window member: %s",
						m.Name, m.Model, m.WindowTokens, trimErr(failed))
					return false
				}
				if safeguardSkip {
					if refusedModels == nil {
						refusedModels = map[string]bool{}
					}
					if refusedFamilies == nil {
						refusedFamilies = map[string]bool{}
					}
					refusedModels[safeguardModelKey(m.Format, m.Model)] = true
					refusedFamilies[safeguardModelFamily(m.Format, m.Model)] = true
					p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, trimErr(failed))
					prioritizeOtherFamiliesInPlace(order[i+1:], refusedFamilies)
					attempts = append(attempts, formatMemberFailure(m, failed, "safeguard refusal"))
					log.Printf("[llmpool] safeguard refusal on %q(%s), failing over without tripping breaker: %s",
						m.Name, m.Model, trimErr(failed))
					return false
				}
				if incompatSkip {
					attempts = append(attempts, formatMemberFailure(m, failed, ""))
					log.Printf("[llmpool] provider-incompatible HTTP %d on %q(%s), failing over without tripping breaker: %s",
						statusOf(failed), m.Name, m.Model, trimErr(failed))
					return false
				}
				attempts = append(attempts, formatMemberFailure(m, failed, ""))
				if tripped, msg := p.health.RecordCall(ctx, m.ID, true, false, failed); tripped {
					log.Printf("[llmpool] profile %q(%s) breaker tripped: %s", m.Name, m.Model, msg)
				}
				if hasNext {
					n := eligibleRest[0]
					log.Printf("[llmpool] LLM failover: %q(%s) → %q(%s), reason: %s",
						m.Name, m.Model, n.Name, n.Model, trimErr(failed))
				}
				return false
			}() {
				return
			}
		}
		if lastErr == nil {
			lastErr = ErrExhausted
		}
		log.Printf("[llmpool] failover chain exhausted (all %d profiles failed), last error: %s", len(order), trimErr(lastErr))
		yield(llm.StreamEvent{}, formatExhaustedErr(attempts, lastErr))
	}
}

type hedgeResult struct {
	buffered   []llm.StreamEvent // leading SEMessageStart frames flushed when the member commits, finishes cleanly, or fails without failover
	ev         llm.StreamEvent
	hasEv      bool
	preRefusal bool // uncommitted SEMessageDelta with refusal/content_filter stop_reason before any visible event
	err        error
}

// streamHedgedFirstTwo races m0 against a delayed speculative m1 when m0 has
// yielded no committing event within p.hedgeDelay. Leading SEMessageStart frames
// are buffered per candidate so a bare SEMessageStart followed by a 504/EOF still
// lands in the safe failover window. Whichever yields its first committing event
// wins; the other is cancelled before anything reaches yield.
// Returns (true, ...) if the stream finished or handed off to a winner;
// returns (false, ...) only if both failed inside the safe pre-emit window.
func (p *Pool) streamHedgedFirstTwo(
	ctx context.Context,
	req llm.CompletionRequest,
	m0, m1 *Member,
	rest []*Member,
	allFallback bool,
	hedgeWait time.Duration,
	yield func(llm.StreamEvent, error) bool,
) (bool, bool, int, []string, map[string]bool, map[string]bool, error) {
	est := estimateTokens(req)
	sessionKey := safeguardSessionKey(req)
	var minWindow int
	var attempts []string
	var refusedModels map[string]bool
	var refusedFamilies map[string]bool
	triedAny := false
	runMember := func(mctx context.Context, m *Member, out chan<- hedgeResult) {
		defer close(out)
		var buffered []llm.StreamEvent
		committed := false
		for ev, err := range m.Prov.Stream(mctx, req) {
			if err != nil {
				res := hedgeResult{err: err}
				if !committed {
					res.buffered = buffered
					buffered = nil
				}
				select {
				case out <- res:
				case <-mctx.Done():
				}
				return
			}
			if !committed && ev.Type == llm.SEMessageStart {
				buffered = append(buffered, ev)
				continue
			}
			if !committed && ev.Type == llm.SEMessageDelta && isRefusalStopReason(ev.StopReason) {
				res := hedgeResult{
					buffered:   buffered,
					ev:         ev,
					hasEv:      true,
					preRefusal: true,
				}
				buffered = nil
				committed = true
				select {
				case out <- res:
				case <-mctx.Done():
					return
				}
				continue
			}
			res := hedgeResult{ev: ev, hasEv: true}
			if !committed {
				res.buffered = buffered
				buffered = nil
				committed = true
			}
			select {
			case out <- res:
			case <-mctx.Done():
				return
			}
		}
		if !committed && len(buffered) > 0 {
			select {
			case out <- hedgeResult{buffered: buffered}:
			case <-mctx.Done():
			}
		}
	}

	var (
		ctx0      context.Context
		cancel0   context.CancelFunc
		ch0       chan hedgeResult
		start0    time.Time
		tok0      uint64
		m0Dead    bool
		ctx1      context.Context
		cancel1   context.CancelFunc
		ch1       chan hedgeResult
		start1    time.Time
		tok1      uint64
		m1Started bool
		m1Dead    bool
		lastErr   error
	)
	releaseM0 := func() {
		if tok0 != 0 {
			p.health.releaseProbeToken(m0.ID, tok0)
			tok0 = 0
		}
	}
	releaseM1 := func() {
		if tok1 != 0 && m1 != nil {
			p.health.releaseProbeToken(m1.ID, tok1)
			tok1 = 0
		}
	}
	defer releaseM0()
	defer releaseM1()

	m0Usable := true
	if !allFallback {
		m0Usable, tok0 = p.health.acquireUsableToken(m0.ID)
	}
	if m0Usable {
		ctx0, cancel0 = context.WithCancel(memberAttemptContext(ctx, 0, true, req.PromptCacheKey))
		defer cancel0()
		ch0 = make(chan hedgeResult, 16)
		start0 = time.Now()
		triedAny = true
		go runMember(ctx0, m0, ch0)
	} else {
		m0Dead = true
	}

	drainWinner := func(m *Member, start time.Time, first hedgeResult, ch <-chan hedgeResult, cancelLoser context.CancelFunc, releaseLoser func()) (bool, bool, int, []string, map[string]bool, map[string]bool, error) {
		if cancelLoser != nil {
			cancelLoser()
		}
		if releaseLoser != nil {
			releaseLoser()
		}
		p.health.RecordTTFT(m.ID, time.Since(start))
		sawVisible := false
		sawToolUse := false
		for _, bev := range first.buffered {
			if !yield(bev, nil) {
				return true, triedAny, minWindow, attempts, nil, nil, nil
			}
		}
		if first.hasEv {
			if isVisibleStreamEvent(first.ev) {
				sawVisible = true
			}
			if isToolStreamEvent(first.ev) {
				sawToolUse = true
			}
			if !sawVisible && first.ev.Type == llm.SEMessageDelta && isRefusalStopReason(first.ev.StopReason) {
				p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, "refusal")
				if p.hasUntriedAlternateModel(ctx, m, est) {
					llm.MarkProviderFailover(ctx, m.ID, true)
				}
			}
			if !yield(first.ev, nil) {
				return true, triedAny, minWindow, attempts, nil, nil, nil
			}
		}
		for res := range ch {
			if res.err == nil && isVisibleStreamEvent(res.ev) {
				sawVisible = true
			}
			if res.err == nil && isToolStreamEvent(res.ev) {
				sawToolUse = true
			}
			if res.err == nil && !sawVisible && res.ev.Type == llm.SEMessageDelta && isRefusalStopReason(res.ev.StopReason) {
				p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, "refusal")
				if p.hasUntriedAlternateModel(ctx, m, est) {
					llm.MarkProviderFailover(ctx, m.ID, true)
				}
			}
			if res.err != nil && llm.IsSafeguardRefusal(res.err) {
				p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, trimErr(res.err))
			}
			if res.err != nil && !sawToolUse && (shouldFailover(ctx, res.err) || (llm.IsSafeguardRefusal(res.err) && p.hasUntriedAlternateModel(ctx, m, est))) {
				hasAlt := p.hasUntriedAlternate(ctx, m.ID, est)
				if llm.IsSafeguardRefusal(res.err) {
					hasAlt = p.hasUntriedAlternateModel(ctx, m, est)
				}
				llm.MarkProviderFailover(ctx, m.ID, hasAlt)
				if !sawVisible && !llm.IsSafeguardRefusal(res.err) {
					if tripped, msg := p.health.RecordCall(ctx, m.ID, true, false, res.err); tripped {
						log.Printf("[llmpool] profile %q(%s) breaker tripped after pre-text stream drop: %s", m.Name, m.Model, msg)
					}
				}
			}
			if !yield(res.ev, res.err) {
				return true, triedAny, minWindow, attempts, nil, nil, nil
			}
			if res.err != nil {
				return true, triedAny, minWindow, attempts, nil, nil, nil
			}
		}
		if err := ctx.Err(); err != nil {
			yield(llm.StreamEvent{}, err)
			return true, triedAny, minWindow, attempts, nil, nil, nil
		}
		if !sawToolUse {
			p.bindSoftRefusalHandler(ctx, m, sessionKey, est)
		}
		p.health.RecordCall(ctx, m.ID, true, false, nil)
		return true, triedAny, minWindow, attempts, nil, nil, nil
	}

	failMember := func(m *Member, err error) {
		lastErr = err
		attempts = append(attempts, formatMemberFailure(m, err, ""))
		if tripped, msg := p.health.RecordCall(ctx, m.ID, true, false, err); tripped {
			log.Printf("[llmpool] profile %q(%s) breaker tripped: %s", m.Name, m.Model, msg)
		}
	}

	emitNonFailover := func(res hedgeResult, cancelLoser context.CancelFunc, releaseLoser func()) {
		if cancelLoser != nil {
			cancelLoser()
		}
		if releaseLoser != nil {
			releaseLoser()
		}
		for _, bev := range res.buffered {
			if !yield(bev, nil) {
				return
			}
		}
		yield(llm.StreamEvent{}, res.err)
	}

	remainingFor := func(otherAlive *Member) []*Member {
		eligible := eligibleRemainingMembers(rest, minWindow, refusedModels)
		if otherAlive == nil {
			return eligible
		}
		if (minWindow > 0 && otherAlive.WindowTokens <= minWindow) || refusedModels[safeguardModelKey(otherAlive.Format, otherAlive.Model)] {
			return eligible
		}
		rem := make([]*Member, 0, 1+len(eligible))
		rem = append(rem, otherAlive)
		rem = append(rem, eligible...)
		return rem
	}

	handlePreRefusal := func(m *Member, otherAlive *Member, cancelSelf context.CancelFunc, releaseSelf func()) bool {
		rem := remainingFor(otherAlive)
		if !hasDistinctModelCandidate(m, rem) {
			return false
		}
		if cancelSelf != nil {
			cancelSelf()
		}
		if releaseSelf != nil {
			releaseSelf()
		}
		if refusedModels == nil {
			refusedModels = map[string]bool{}
		}
		if refusedFamilies == nil {
			refusedFamilies = map[string]bool{}
		}
		refusedModels[safeguardModelKey(m.Format, m.Model)] = true
		refusedFamilies[safeguardModelFamily(m.Format, m.Model)] = true
		p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, "refusal")
		prioritizeOtherFamiliesInPlace(rest, refusedFamilies)
		attempts = append(attempts, formatMemberFailure(m, nil, "refusal"))
		if nextRem := remainingFor(otherAlive); len(nextRem) > 0 {
			n := nextRem[0]
			log.Printf("[llmpool] provider refusal on %q(%s), failing over to %q(%s)", m.Name, m.Model, n.Name, n.Model)
		}
		return true
	}

	// handleHedgeErr processes a pre-commit failure on m. Returns true when the
	// error is non-failover and was already emitted to the caller.
	handleHedgeErr := func(m *Member, otherAlive *Member, res hedgeResult, cancelLoser context.CancelFunc, releaseLoser func()) bool {
		if shouldFailover(ctx, res.err) {
			failMember(m, res.err)
			return false
		}
		rem := remainingFor(otherAlive)
		if canFailoverContextOverflow(ctx, res.err, m, rem) {
			if m.WindowTokens > minWindow {
				minWindow = m.WindowTokens
			}
			lastErr = res.err
			attempts = append(attempts, formatMemberFailure(m, res.err, "context overflow"))
			log.Printf("[llmpool] context overflow on %q(%s) (window=%d), failing over to larger-window member: %s",
				m.Name, m.Model, m.WindowTokens, trimErr(res.err))
			return false
		}
		if canFailoverSafeguardRefusal(ctx, res.err, m, rem) {
			if refusedModels == nil {
				refusedModels = map[string]bool{}
			}
			if refusedFamilies == nil {
				refusedFamilies = map[string]bool{}
			}
			refusedModels[safeguardModelKey(m.Format, m.Model)] = true
			refusedFamilies[safeguardModelFamily(m.Format, m.Model)] = true
			p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, trimErr(res.err))
			lastErr = res.err
			attempts = append(attempts, formatMemberFailure(m, res.err, "safeguard refusal"))
			log.Printf("[llmpool] safeguard refusal on %q(%s), failing over without tripping breaker: %s",
				m.Name, m.Model, trimErr(res.err))
			return false
		}
		if canFailoverProviderIncompatible(ctx, res.err, m, rem) {
			lastErr = res.err
			attempts = append(attempts, formatMemberFailure(m, res.err, ""))
			log.Printf("[llmpool] provider-incompatible HTTP %d on %q(%s), failing over without tripping breaker: %s",
				statusOf(res.err), m.Name, m.Model, trimErr(res.err))
			return false
		}
		if llm.IsSafeguardRefusal(res.err) {
			p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, trimErr(res.err))
		}
		emitNonFailover(res, cancelLoser, releaseLoser)
		return true
	}

	// Fast path: wait up to hedgeWait for m0 before hedging m1.
	if !m0Dead {
		timer := time.NewTimer(hedgeWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			yield(llm.StreamEvent{}, ctx.Err())
			return true, triedAny, minWindow, attempts, nil, nil, nil
		case res, ok := <-ch0:
			timer.Stop()
			if !ok {
				if err := ctx.Err(); err != nil {
					yield(llm.StreamEvent{}, err)
					return true, triedAny, minWindow, attempts, nil, nil, nil
				}
				res.err = ErrExhausted
			}
			if res.err == nil && res.preRefusal && handlePreRefusal(m0, m1, cancel0, releaseM0) {
				m0Dead = true
			} else if res.err == nil {
				return drainWinner(m0, start0, res, ch0, nil, nil)
			} else {
				if handleHedgeErr(m0, m1, res, nil, nil) {
					return true, triedAny, minWindow, attempts, nil, nil, nil
				}
				releaseM0()
				m0Dead = true
			}
		case <-timer.C:
			if err := ctx.Err(); err != nil {
				yield(llm.StreamEvent{}, err)
				return true, triedAny, minWindow, attempts, nil, nil, nil
			}
		}
	}

	// Launch speculative backup m1 immediately (either m0 timed out on TTFT or m0 failed fast),
	// skipping m1 if m0 already proved its context window too small or refused its exact model.
	if m1 != nil && (minWindow == 0 || m1.WindowTokens > minWindow) && !refusedModels[safeguardModelKey(m1.Format, m1.Model)] {
		eligibleRest := eligibleRemainingMembers(rest, minWindow, refusedModels)
		m1Usable := true
		if !allFallback {
			m1Usable, tok1 = p.health.acquireUsableToken(m1.ID)
			if !m1Usable && !triedAny && m0Dead && len(eligibleRest) == 0 {
				m1Usable = true
			}
		}
		if m1Usable {
			bctx := ctx
			if len(eligibleRest) > 0 || !m0Dead {
				bctx = llm.WithMaxRetries(ctx, 0)
			}
			ctx1, cancel1 = context.WithCancel(bctx)
			defer cancel1()
			ch1 = make(chan hedgeResult, 16)
			start1 = time.Now()
			m1Started = true
			triedAny = true
			go runMember(ctx1, m1, ch1)
			if !m0Dead {
				log.Printf("[llmpool] speculative hedge: racing %q(%s) alongside slow %q(%s) after %v",
					m1.Name, m1.Model, m0.Name, m0.Model, hedgeWait)
			} else if lastErr != nil {
				log.Printf("[llmpool] LLM failover: %q(%s) → %q(%s), reason: %s",
					m0.Name, m0.Model, m1.Name, m1.Model, trimErr(lastErr))
			}
		}
	}

	for !(m0Dead && (!m1Started || m1Dead)) {
		var c0 <-chan hedgeResult
		var c1 <-chan hedgeResult
		if !m0Dead {
			c0 = ch0
		}
		if m1Started && !m1Dead {
			c1 = ch1
		}
		select {
		case <-ctx.Done():
			yield(llm.StreamEvent{}, ctx.Err())
			return true, triedAny, minWindow, attempts, nil, nil, nil
		case res, ok := <-c0:
			if !ok {
				if err := ctx.Err(); err != nil {
					yield(llm.StreamEvent{}, err)
					return true, triedAny, minWindow, attempts, nil, nil, nil
				}
				res.err = ErrExhausted
			}
			var other *Member
			if m1Started && !m1Dead {
				other = m1
			}
			if res.err == nil && res.preRefusal && handlePreRefusal(m0, other, cancel0, releaseM0) {
				m0Dead = true
				continue
			}
			if res.err == nil {
				return drainWinner(m0, start0, res, ch0, cancel1, releaseM1)
			}
			if handleHedgeErr(m0, other, res, cancel1, releaseM1) {
				return true, triedAny, minWindow, attempts, nil, nil, nil
			}
			releaseM0()
			m0Dead = true
		case res, ok := <-c1:
			if !ok {
				if err := ctx.Err(); err != nil {
					yield(llm.StreamEvent{}, err)
					return true, triedAny, minWindow, attempts, nil, nil, nil
				}
				res.err = ErrExhausted
			}
			var other *Member
			if !m0Dead {
				other = m0
			}
			if res.err == nil && res.preRefusal && handlePreRefusal(m1, other, cancel1, releaseM1) {
				m1Dead = true
				continue
			}
			if res.err == nil {
				return drainWinner(m1, start1, res, ch1, cancel0, releaseM0)
			}
			if handleHedgeErr(m1, other, res, cancel0, releaseM0) {
				return true, triedAny, minWindow, attempts, nil, nil, nil
			}
			releaseM1()
			m1Dead = true
		}
	}
	return false, triedAny, minWindow, attempts, refusedModels, refusedFamilies, lastErr
}

// Complete implements llm.Provider with failover for non-streaming calls. A
// non-streaming request is atomic — it never delivers partial output — so every
// failover-eligible failure lands in the safe window and the next member can be
// tried without risk of duplicated output. Mirrors Stream's health-tripping and
// chain-exhaustion behavior.
func (p *Pool) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	est := estimateTokens(req)
	order, allFallback := p.order(ctx, req)
	sessionKey := safeguardSessionKey(req)
	var lastErr error
	var attempts []string
	var refusedModels map[string]bool
	var refusedFamilies map[string]bool
	minWindow := 0
	triedAny := false
	for i, m := range order {
		if minWindow > 0 && m.WindowTokens <= minWindow {
			continue
		}
		if refusedModels[safeguardModelKey(m.Format, m.Model)] {
			continue
		}
		eligibleRest := eligibleRemainingMembers(order[i+1:], minWindow, refusedModels)
		hasNext := len(eligibleRest) > 0
		var probeToken uint64
		if !allFallback {
			var usable bool
			usable, probeToken = p.health.acquireUsableToken(m.ID)
			if !usable && (hasNext || triedAny) {
				continue
			}
		}
		triedAny = true
		var (
			doneMsg   llm.Message
			doneSR    string
			doneUsage llm.Usage
			doneErr   error
			done      bool
		)
		func() {
			defer p.health.releaseProbeToken(m.ID, probeToken)
			attemptCtx := memberAttemptContext(ctx, i, hasNext, req.PromptCacheKey)
			msg, sr, usage, err := m.Prov.Complete(attemptCtx, req)
			if err == nil {
				if isRefusalStopReason(sr) && strings.TrimSpace(msg.Text()) == "" && len(msg.ToolUses()) == 0 {
					p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, "refusal")
					if hasDistinctModelCandidate(m, eligibleRest) {
						if refusedModels == nil {
							refusedModels = map[string]bool{}
						}
						if refusedFamilies == nil {
							refusedFamilies = map[string]bool{}
						}
						refusedModels[safeguardModelKey(m.Format, m.Model)] = true
						refusedFamilies[safeguardModelFamily(m.Format, m.Model)] = true
						prioritizeOtherFamiliesInPlace(order[i+1:], refusedFamilies)
						attempts = append(attempts, formatMemberFailure(m, nil, "refusal"))
						if nextRest := eligibleRemainingMembers(order[i+1:], minWindow, refusedModels); len(nextRest) > 0 {
							n := nextRest[0]
							log.Printf("[llmpool] provider refusal on %q(%s), failing over to %q(%s)", m.Name, m.Model, n.Name, n.Model)
						}
						return
					}
				}
				if len(msg.ToolUses()) == 0 {
					p.bindSoftRefusalHandler(ctx, m, sessionKey, est)
				}
				p.health.RecordCall(ctx, m.ID, false, false, nil) // Pass
				doneMsg, doneSR, doneUsage, done = msg, sr, usage, true
				return
			}
			if !shouldFailover(ctx, err) {
				if canFailoverContextOverflow(ctx, err, m, eligibleRest) {
					attempts = append(attempts, formatMemberFailure(m, err, "context overflow"))
					if m.WindowTokens > minWindow {
						minWindow = m.WindowTokens
					}
					lastErr = err
					log.Printf("[llmpool] context overflow on %q(%s) (window=%d), failing over to larger-window member: %s",
						m.Name, m.Model, m.WindowTokens, trimErr(err))
					return
				}
				if canFailoverSafeguardRefusal(ctx, err, m, eligibleRest) {
					if refusedModels == nil {
						refusedModels = map[string]bool{}
					}
					if refusedFamilies == nil {
						refusedFamilies = map[string]bool{}
					}
					refusedModels[safeguardModelKey(m.Format, m.Model)] = true
					refusedFamilies[safeguardModelFamily(m.Format, m.Model)] = true
					p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, trimErr(err))
					prioritizeOtherFamiliesInPlace(order[i+1:], refusedFamilies)
					attempts = append(attempts, formatMemberFailure(m, err, "safeguard refusal"))
					lastErr = err
					log.Printf("[llmpool] safeguard refusal on %q(%s), failing over without tripping breaker: %s",
						m.Name, m.Model, trimErr(err))
					return
				}
				if canFailoverProviderIncompatible(ctx, err, m, eligibleRest) {
					attempts = append(attempts, formatMemberFailure(m, err, ""))
					lastErr = err
					log.Printf("[llmpool] provider-incompatible HTTP %d on %q(%s), failing over without tripping breaker: %s",
						statusOf(err), m.Name, m.Model, trimErr(err))
					return
				}
				// Non-failover error (e.g. ctx cancel, deterministic 4xx): surface as-is
				// without tripping health. RecordCall clears the state on an atomic
				// call, matching the historical Pass here.
				p.health.RecordCall(ctx, m.ID, false, false, err)
				if llm.IsSafeguardRefusal(err) {
					p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, trimErr(err))
				}
				doneErr, done = err, true
				return
			}
			lastErr = err
			attempts = append(attempts, formatMemberFailure(m, err, ""))
			if tripped, msg := p.health.RecordCall(ctx, m.ID, false, false, err); tripped {
				log.Printf("[llmpool] profile %q(%s) breaker tripped: %s", m.Name, m.Model, msg)
			}
			if hasNext {
				n := eligibleRest[0]
				log.Printf("[llmpool] LLM failover: %q(%s) → %q(%s), reason: %s",
					m.Name, m.Model, n.Name, n.Model, trimErr(err))
			}
		}()
		if done {
			return doneMsg, doneSR, doneUsage, doneErr
		}
	}
	if lastErr == nil {
		lastErr = ErrExhausted
	}
	log.Printf("[llmpool] failover chain exhausted (all %d profiles failed), last error: %s", len(order), trimErr(lastErr))
	return llm.Message{}, "", llm.Usage{}, formatExhaustedErr(attempts, lastErr)
}

func formatMemberFailure(m *Member, err error, explicitReason string) string {
	name := ""
	if m != nil {
		name = strings.TrimSpace(m.Name)
		if name == "" {
			name = strings.TrimSpace(m.Model)
		}
	}
	if name == "" {
		name = "profile"
	}
	reason := explicitReason
	if reason == "" {
		if code := statusOf(err); code > 0 {
			reason = fmt.Sprintf("HTTP %d", code)
		} else if errors.Is(err, llm.ErrStreamIdleTimeout) {
			reason = "timeout"
		} else if err != nil {
			reason = "error"
		}
	}
	if reason == "" {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, reason)
}

func formatExhaustedErr(attempts []string, lastErr error) error {
	if lastErr == nil {
		lastErr = ErrExhausted
	}
	if len(attempts) <= 1 {
		return fmt.Errorf("%w: %w", ErrExhausted, lastErr)
	}
	return fmt.Errorf("%w [tried: %s]: %w", ErrExhausted, strings.Join(attempts, " → "), lastErr)
}

// order picks the members to try, in order: skip those in a cooling-off window
// (or already undergoing a single-flight half-open probe) and those whose context
// window can't hold this request, then rotate within each equal-priority group
// while preferring dramatically faster (>500ms TTFT) profiles.
// order is read-only with respect to half-open probe tokens; callers claim and
// release probe tokens lazily around each member's actual attempt.
func (p *Pool) order(ctx context.Context, req llm.CompletionRequest) ([]*Member, bool) {
	est := estimateTokens(req)
	var open []*Member
	for _, m := range p.members {
		if !p.health.isUsableReadOnly(m.ID) {
			continue
		}
		if m.WindowTokens > 0 && est > m.WindowTokens {
			continue // would 400 on length — not a useful failover target
		}
		open = append(open, m)
	}
	if len(open) == 0 {
		// All breakers are currently open (or probing). Instead of probing only
		// a single dead head, walk all window-fitting members ordered by:
		//   1. untried on this turn before already-failed on this turn;
		//   2. earliest OpenUntil first (members within 1s keep chain order so
		//      simultaneously-tripped pools still probe the head first).
		fallback := make([]*Member, 0, len(p.members))
		for _, m := range p.members {
			if m.WindowTokens == 0 || est <= m.WindowTokens {
				fallback = append(fallback, m)
			}
		}
		if len(fallback) == 0 {
			fallback = append(fallback, p.members...)
		}
		if sk := safeguardSessionKey(req); sk != "" {
			if rm, rf := p.health.SafeguardSessionMarks(sk); len(rm) > 0 || len(rf) > 0 {
				fallback = demoteSafeguardRefused(fallback, rm, rf)
			}
		}
		openUntil := make(map[int64]time.Time, len(fallback))
		var minOpen time.Time
		for _, m := range fallback {
			t := p.health.Get(m.ID).OpenUntil
			openUntil[m.ID] = t
			if !t.IsZero() && (minOpen.IsZero() || t.Before(minOpen)) {
				minOpen = t
			}
		}
		openBucket := func(id int64) int64 {
			t := openUntil[id]
			if t.IsZero() {
				return -1
			}
			return int64(t.Sub(minOpen) / time.Second)
		}
		sort.SliceStable(fallback, func(i, j int) bool {
			fi := llm.ProviderFailedOnTurn(ctx, fallback[i].ID)
			fj := llm.ProviderFailedOnTurn(ctx, fallback[j].ID)
			if fi != fj {
				return !fi
			}
			return openBucket(fallback[i].ID) < openBucket(fallback[j].ID)
		})
		return fallback, true
	}
	var ordered []*Member
	if req.PromptCacheKey != "" {
		ordered = orderGroups(open, req.PromptCacheKey, 0, p.health)
	} else {
		ordered = orderGroups(open, "", p.rr.Add(1)-1, p.health)
	}
	if sk := safeguardSessionKey(req); sk != "" {
		if rm, rf := p.health.SafeguardSessionMarks(sk); len(rm) > 0 || len(rf) > 0 {
			ordered = demoteSafeguardRefused(ordered, rm, rf)
		}
	}
	// Move any member that already failed mid-stream on this turn to the back so
	// harness MidStreamRetry immediately tries the next healthy fallback profile.
	var fresh, failed []*Member
	for _, m := range ordered {
		if llm.ProviderFailedOnTurn(ctx, m.ID) {
			failed = append(failed, m)
		} else {
			fresh = append(fresh, m)
		}
	}
	if len(failed) == 0 || len(fresh) == 0 {
		return ordered, false
	}
	return append(fresh, failed...), false
}

// orderGroups orders each run of equal-ranked members. When cacheKey is set it
// pins the head deterministically via rendezvous hashing so repeated turns hit
// provider prompt caches instead of ping-ponging. Otherwise it rotates round-robin
// by n and promotes clearly faster (>500ms lower EWMA TTFT) members.
func orderGroups(in []*Member, cacheKey string, n uint64, health *Registry) []*Member {
	sticky := cacheKey != ""
	var keyHash uint64
	if sticky {
		keyHash = fnv1aString(cacheKey)
	}
	out := make([]*Member, 0, len(in))
	for i := 0; i < len(in); {
		j := i + 1
		for j < len(in) && in[j].Rank == in[i].Rank {
			j++
		}
		g := in[i:j]
		if len(g) > 1 {
			rotated := make([]*Member, len(g))
			var off int
			if sticky {
				off = stickyStartOffset(g, keyHash)
			} else {
				off = int(n % uint64(len(g)))
			}
			for k := range g {
				rotated[k] = g[(k+off)%len(g)]
			}
			if !sticky && health != nil {
				bestIdx := -1
				var bestTTFT time.Duration
				allMeasured := true
				for k, m := range rotated {
					d := health.TTFT(m.ID)
					if d <= 0 {
						allMeasured = false
						break
					}
					if bestIdx == -1 || d < bestTTFT {
						bestTTFT = d
						bestIdx = k
					}
				}
				if allMeasured && bestIdx > 0 {
					headTTFT := health.TTFT(rotated[0].ID)
					if headTTFT-bestTTFT > 500*time.Millisecond {
						rotated[0], rotated[bestIdx] = rotated[bestIdx], rotated[0]
					}
				}
			}
			out = append(out, rotated...)
		} else {
			out = append(out, g...)
		}
		i = j
	}
	return out
}

func fnv1aString(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func stickyStartOffset(g []*Member, keyHash uint64) int {
	bestIdx := 0
	var bestScore uint64
	for k, m := range g {
		score := keyHash ^ (uint64(m.ID)*0x9e3779b97f4a7c15 + 0x517cc1b727220a95)
		score ^= score >> 30
		score *= 0xbf58476d1ce4e5b9
		score ^= score >> 27
		if k == 0 || score > bestScore {
			bestScore = score
			bestIdx = k
		}
	}
	return bestIdx
}

// memberAttemptContext bounds connect-phase retries per pool member:
//   - primary member (index 0) with a backup and PromptCacheKey gets 1 fast
//     retry (<=500ms) on transient 5xx/network errors to preserve warm prompt
//     caches while failing over immediately on 401/402/403/404/429;
//   - other non-final members fail over immediately (0 connect retries);
//   - the last member retains the caller's full retry context.
func memberAttemptContext(ctx context.Context, idx int, hasNext bool, promptCacheKey string) context.Context {
	if !hasNext {
		return ctx
	}
	if idx == 0 && strings.TrimSpace(promptCacheKey) != "" {
		return llm.WithRetryBudget(ctx, llm.RetryBudget{
			MaxRetries: 1,
			MaxWait:    500 * time.Millisecond,
			Skip429:    true,
		})
	}
	return llm.WithMaxRetries(ctx, 0)
}

// statusOf returns the HTTP status carried by err, or 0 if it isn't one.
func statusOf(err error) int {
	return llm.StatusCodeOf(err)
}

// shouldFailover reports whether err justifies trying the next profile.
//
// Never fails over on context cancellation — that's the user stopping a task or a
// task-level timeout, and burning a backup key on it would both waste credit and
// pollute the run's termination diagnosis. Never on ordinary 400 either (a
// malformed or over-long request fails identically everywhere), except when the
// error body explicitly signals exhausted account credits/quota (e.g. Anthropic's
// HTTP 400 "Your credit balance is too low").
func shouldFailover(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if llm.IsQuotaExhausted(err) {
		return true
	}
	switch code := statusOf(err); {
	case code == 0:
		return true // no status → transport-level failure (reset / DNS / timeout)
	case code == 400:
		return false // bad or over-long request: identical everywhere
	case code == 401, code == 402, code == 403, code == 404, code == 408, code == 429:
		return true
	case code >= 500:
		return true
	}
	return false
}

// isHardFailure reports whether the failure is deterministic (the profile will
// keep failing until a human fixes it) rather than transient. Hard failures open
// the breaker on the first occurrence.
func isHardFailure(err error) bool {
	if llm.IsQuotaExhausted(err) {
		return true
	}
	switch statusOf(err) {
	case 401, 402, 403, 404:
		return true
	}
	return false
}

// trimErr shortens an error for logs/UI — provider bodies can be long.
func trimErr(err error) string {
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if len(s) > 300 {
		cut := 300
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

// estimateTokens roughly sizes a request so members whose context window clearly
// can't hold it are skipped. Deliberately crude (~3.5 chars/token) and biased to
// over-estimate slightly; it only needs to tell "fits" from "nowhere near".
func estimateTokens(req llm.CompletionRequest) int {
	n := 0
	for _, s := range req.System {
		n += len(s)
	}
	for _, m := range req.Messages {
		n += blocksLen(m.Content)
	}
	for _, t := range req.Tools {
		// InputSchema is a decoded map, so its serialized size isn't available
		// cheaply — charge a flat ~120 chars per top-level property instead.
		n += len(t.Name) + len(t.Description) + len(t.InputSchema)*120
	}
	return n * 2 / 7 // ≈ len/3.5
}

func blocksLen(bs []llm.ContentBlock) int {
	n := 0
	for _, b := range bs {
		n += len(b.Text) + len(b.Thinking) + len(b.Input) + len(b.Name)
		if len(b.Content) > 0 {
			n += blocksLen(b.Content)
		}
	}
	return n
}
