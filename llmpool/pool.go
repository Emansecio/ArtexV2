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

// ErrEmptyModelResponse is returned when a provider completes a stream without
// emitting any visible text or tool calls (silent empty completion).
var ErrEmptyModelResponse = errors.New("LLM failover: provider returned empty response")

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

type failoverTrack struct {
	sessionKey      string
	minWindow       int
	attempts        []string
	refusedModels   map[string]bool
	refusedFamilies map[string]bool
	lastErr         error
}

func (ft *failoverTrack) skipMember(m *Member) bool {
	return (ft.minWindow > 0 && m.WindowTokens <= ft.minWindow) ||
		ft.refusedModels[safeguardModelKey(m.Format, m.Model)]
}

func (ft *failoverTrack) markRefused(p *Pool, m *Member, reason string, rest []*Member) {
	if ft.refusedModels == nil {
		ft.refusedModels = map[string]bool{}
	}
	if ft.refusedFamilies == nil {
		ft.refusedFamilies = map[string]bool{}
	}
	ft.refusedModels[safeguardModelKey(m.Format, m.Model)] = true
	ft.refusedFamilies[safeguardModelFamily(m.Format, m.Model)] = true
	p.health.RecordSafeguardRefusal(m.ID, ft.sessionKey, m.Format, m.Model, reason)
	prioritizeOtherFamiliesInPlace(rest, ft.refusedFamilies)
}

func (ft *failoverTrack) recordPreCommitFailover(ctx context.Context, p *Pool, m *Member, rem []*Member, err error, rest []*Member, streaming bool, token uint64) (handled bool) {
	if shouldFailover(ctx, err) {
		ft.lastErr = err
		ft.attempts = append(ft.attempts, formatMemberFailure(m, err, ""))
		if tripped, msg := p.health.recordCallWithToken(ctx, m.ID, streaming, false, err, token); tripped {
			log.Printf("[llmpool] profile %q(%s) breaker tripped: %s", m.Name, m.Model, msg)
		}
		if len(rem) > 0 && rest != nil {
			log.Printf("[llmpool] LLM failover: %q(%s) → %q(%s), reason: %s", m.Name, m.Model, rem[0].Name, rem[0].Model, trimErr(err))
		}
		return true
	}
	if canFailoverContextOverflow(ctx, err, m, rem) {
		if m.WindowTokens > ft.minWindow {
			ft.minWindow = m.WindowTokens
		}
		ft.lastErr = err
		ft.attempts = append(ft.attempts, formatMemberFailure(m, err, "context overflow"))
		log.Printf("[llmpool] context overflow on %q(%s) (window=%d), failing over to larger-window member: %s", m.Name, m.Model, m.WindowTokens, trimErr(err))
		return true
	}
	if canFailoverSafeguardRefusal(ctx, err, m, rem) {
		ft.markRefused(p, m, trimErr(err), rest)
		ft.lastErr = err
		ft.attempts = append(ft.attempts, formatMemberFailure(m, err, "safeguard refusal"))
		log.Printf("[llmpool] safeguard refusal on %q(%s), failing over without tripping breaker: %s", m.Name, m.Model, trimErr(err))
		return true
	}
	if canFailoverProviderIncompatible(ctx, err, m, rem) {
		ft.lastErr = err
		ft.attempts = append(ft.attempts, formatMemberFailure(m, err, ""))
		log.Printf("[llmpool] provider-incompatible HTTP %d on %q(%s), failing over without tripping breaker: %s", statusOf(err), m.Name, m.Model, trimErr(err))
		return true
	}
	return false
}

func (p *Pool) handleMidStreamErr(ctx context.Context, m *Member, est int, sessionKey string, sawVisible, sawToolUse bool, err error, tok *uint64) {
	if err == nil {
		return
	}
	isRefusal := llm.IsSafeguardRefusal(err)
	if isRefusal {
		p.health.RecordSafeguardRefusal(m.ID, sessionKey, m.Format, m.Model, trimErr(err))
	}
	if !sawToolUse && (shouldFailover(ctx, err) || (isRefusal && p.hasUntriedAlternateModel(ctx, m, est))) {
		hasAlt := p.hasUntriedAlternate(ctx, m.ID, est)
		if isRefusal {
			hasAlt = p.hasUntriedAlternateModel(ctx, m, est)
		}
		llm.MarkProviderFailover(ctx, m.ID, hasAlt)
		if !sawVisible && !isRefusal {
			var t uint64
			if tok != nil {
				t, *tok = *tok, 0
			}
			if tripped, msg := p.health.recordCallWithToken(ctx, m.ID, true, false, err, t); tripped {
				log.Printf("[llmpool] profile %q(%s) breaker tripped after pre-text stream drop: %s", m.Name, m.Model, msg)
			}
		}
	}
}

func (p *Pool) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		est := estimateTokens(req)
		order, allFallback := p.orderWithTokens(ctx, req, est)
		ft := failoverTrack{sessionKey: safeguardSessionKey(req)}
		startIdx := 0
		thinking := (req.Thinking != "" && req.Thinking != "disabled") || (req.Thinking == "" && len(order) > 0 && (order[0].Thinking || (req.ReasoningEffort != "" && req.ReasoningEffort != "none")))
		if !thinking && len(order) >= 2 {
			if hedgeWait := p.effectiveHedgeDelay(order[0], order[1]); hedgeWait > 0 {
				if p.streamHedgedFirstTwo(ctx, req, order[0], order[1], order[2:], allFallback, hedgeWait, &ft, yield) {
					return
				}
				if len(ft.refusedFamilies) > 0 {
					prioritizeOtherFamiliesInPlace(order[2:], ft.refusedFamilies)
				}
				startIdx = 2
			}
		}
		for i := startIdx; i < len(order); i++ {
			m := order[i]
			if ft.skipMember(m) {
				continue
			}
			eligibleRest := eligibleRemainingMembers(order[i+1:], ft.minWindow, ft.refusedModels)
			usable, probeToken := p.health.tryAcquireForAttempt(m.ID, allFallback)
			if !usable {
				continue
			}
			if func() bool {
				defer func() { p.health.releaseProbeToken(m.ID, probeToken) }()
				attemptCtx := memberAttemptContext(ctx, i, len(eligibleRest) > 0, req.PromptCacheKey)
				startAt := time.Now()
				firstTTFT, emitted, sawVisible, sawToolUse, refusedFailover, sawRefusalStop := false, false, false, false, false, false
				var buffered []llm.StreamEvent
				var failed error
				for ev, err := range m.Prov.Stream(attemptCtx, req) {
					if err != nil && !emitted && (shouldFailover(ctx, err) || canFailoverContextOverflow(ctx, err, m, eligibleRest) || canFailoverSafeguardRefusal(ctx, err, m, eligibleRest) || canFailoverProviderIncompatible(ctx, err, m, eligibleRest)) {
						failed = err
						break
					}
					if err == nil && !emitted && ev.Type == llm.SEMessageStart {
						buffered = append(buffered, ev)
						continue
					}
					if err == nil && !sawVisible && ev.Type == llm.SEMessageDelta && isRefusalStopReason(ev.StopReason) {
						sawRefusalStop = true
						if !emitted && hasDistinctModelCandidate(m, eligibleRest) {
							refusedFailover = true
							break
						}
						p.health.RecordSafeguardRefusal(m.ID, ft.sessionKey, m.Format, m.Model, "refusal")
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
					if err == nil {
						sawVisible = sawVisible || isVisibleStreamEvent(ev)
						sawToolUse = sawToolUse || isToolStreamEvent(ev)
					} else {
						p.handleMidStreamErr(ctx, m, est, ft.sessionKey, sawVisible, sawToolUse, err, &probeToken)
					}
					if !yield(ev, err) || err != nil {
						return true
					}
				}
				if refusedFailover {
					ft.markRefused(p, m, "refusal", order[i+1:])
					ft.attempts = append(ft.attempts, formatMemberFailure(m, nil, "refusal"))
					if nextRest := eligibleRemainingMembers(order[i+1:], ft.minWindow, ft.refusedModels); len(nextRest) > 0 {
						log.Printf("[llmpool] provider refusal on %q(%s), failing over to %q(%s)", m.Name, m.Model, nextRest[0].Name, nextRest[0].Model)
					}
					return false
				}
				if failed == nil && !emitted && len(buffered) > 0 {
					// A stream that only sent SEMessageStart (zero visible text, zero tool
					// calls) is a silent empty completion: fail over immediately when an
					// alternate member exists instead of surfacing an empty turn.
					if ctx.Err() == nil && len(eligibleRest) > 0 {
						buffered = nil
						failed = ErrEmptyModelResponse
					} else {
						for _, bev := range buffered {
							if !yield(bev, nil) {
								return true
							}
						}
						emitted = true
					}
				}
				if failed == nil && !emitted {
					if ctx.Err() != nil {
						yield(llm.StreamEvent{}, ctx.Err())
						return true
					}
					if len(eligibleRest) > 0 && shouldFailover(ctx, ErrEmptyModelResponse) {
						failed = ErrEmptyModelResponse
					} else if shouldFailover(ctx, ErrExhausted) {
						failed = ErrExhausted
					} else {
						yield(llm.StreamEvent{}, ErrExhausted)
						return true
					}
				}
				if failed == nil {
					if !sawToolUse {
						p.bindSoftRefusalHandler(ctx, m, ft.sessionKey, est)
					}
					if !sawVisible && !sawToolUse && !sawRefusalStop && ctx.Err() == nil && p.hasUntriedAlternate(ctx, m.ID, est) {
						// Stream emitted only non-visible metadata/thinking with zero body or
						// tools; record an empty-response failure and mark failover so the next
						// turn (e.g. idle-turn nudge) routes to a healthy alternate member.
						p.health.recordCallWithToken(ctx, m.ID, true, false, ErrEmptyModelResponse, probeToken)
						llm.MarkProviderFailover(ctx, m.ID, true)
						probeToken = 0
						return true
					}
					p.health.recordCallWithToken(ctx, m.ID, true, false, nil, probeToken)
					probeToken = 0
					return true
				}
				ft.recordPreCommitFailover(ctx, p, m, eligibleRest, failed, order[i+1:], true, probeToken)
				probeToken = 0
				return false
			}() {
				return
			}
		}
		if ft.lastErr == nil {
			ft.lastErr = ErrExhausted
		}
		log.Printf("[llmpool] failover chain exhausted (all %d profiles failed), last error: %s", len(order), trimErr(ft.lastErr))
		yield(llm.StreamEvent{}, formatExhaustedErr(ft.attempts, ft.lastErr))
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
	ft *failoverTrack,
	yield func(llm.StreamEvent, error) bool,
) bool {
	est := estimateTokens(req)
	runMember := func(mctx context.Context, m *Member, out chan<- hedgeResult) {
		defer close(out)
		var buffered []llm.StreamEvent
		committed := false
		send := func(res hedgeResult) bool {
			select {
			case out <- res:
				return true
			case <-mctx.Done():
				return false
			}
		}
		for ev, err := range m.Prov.Stream(mctx, req) {
			if err != nil {
				res := hedgeResult{err: err}
				if !committed {
					res.buffered, buffered = buffered, nil
				}
				send(res)
				return
			}
			if !committed && ev.Type == llm.SEMessageStart {
				buffered = append(buffered, ev)
				continue
			}
			res := hedgeResult{ev: ev, hasEv: true}
			if !committed {
				res.buffered, buffered, committed = buffered, nil, true
				if ev.Type == llm.SEMessageDelta && isRefusalStopReason(ev.StopReason) {
					res.preRefusal = true
				}
			}
			if !send(res) {
				return
			}
		}
		if !committed && len(buffered) > 0 {
			send(hedgeResult{buffered: buffered})
		}
	}

	type hedgeSlot struct {
		m       *Member
		ctx     context.Context
		cancel  context.CancelFunc
		ch      chan hedgeResult
		start   time.Time
		tok     uint64
		started bool
		dead    bool
	}
	releaseSlot := func(s *hedgeSlot) {
		if s.tok != 0 && s.m != nil {
			p.health.releaseProbeToken(s.m.ID, s.tok)
			s.tok = 0
		}
	}
	s0, s1 := hedgeSlot{m: m0}, hedgeSlot{m: m1}
	defer func() {
		releaseSlot(&s0)
		releaseSlot(&s1)
		if s0.cancel != nil {
			s0.cancel()
		}
		if s1.cancel != nil {
			s1.cancel()
		}
	}()

	if usable, tok := p.health.tryAcquireForAttempt(m0.ID, allFallback); usable {
		s0.tok, s0.started, s0.start = tok, true, time.Now()
		s0.ctx, s0.cancel = context.WithCancel(memberAttemptContext(ctx, 0, true, req.PromptCacheKey))
		s0.ch = make(chan hedgeResult, 16)
		go runMember(s0.ctx, m0, s0.ch)
	} else {
		s0.dead = true
	}

	drainWinner := func(win, lose *hedgeSlot, first hedgeResult) bool {
		if lose.cancel != nil {
			lose.cancel()
		}
		releaseSlot(lose)
		p.health.RecordTTFT(win.m.ID, time.Since(win.start))
		sawVisible, sawToolUse := false, false
		for _, bev := range first.buffered {
			if !yield(bev, nil) {
				return true
			}
		}
		emitEv := func(ev llm.StreamEvent, err error) bool {
			if err == nil {
				sawVisible = sawVisible || isVisibleStreamEvent(ev)
				sawToolUse = sawToolUse || isToolStreamEvent(ev)
				if !sawVisible && ev.Type == llm.SEMessageDelta && isRefusalStopReason(ev.StopReason) {
					p.health.RecordSafeguardRefusal(win.m.ID, ft.sessionKey, win.m.Format, win.m.Model, "refusal")
					if p.hasUntriedAlternateModel(ctx, win.m, est) {
						llm.MarkProviderFailover(ctx, win.m.ID, true)
					}
				}
			} else {
				p.handleMidStreamErr(ctx, win.m, est, ft.sessionKey, sawVisible, sawToolUse, err, &win.tok)
			}
			return yield(ev, err) && err == nil
		}
		if first.hasEv && !emitEv(first.ev, nil) {
			return true
		}
		for res := range win.ch {
			if !emitEv(res.ev, res.err) {
				return true
			}
		}
		if err := ctx.Err(); err != nil {
			yield(llm.StreamEvent{}, err)
			return true
		}
		if !sawToolUse {
			p.bindSoftRefusalHandler(ctx, win.m, ft.sessionKey, est)
		}
		tok := win.tok
		win.tok = 0
		p.health.recordCallWithToken(ctx, win.m.ID, true, false, nil, tok)
		return true
	}

	remainingFor := func(other *Member) []*Member {
		eligible := eligibleRemainingMembers(rest, ft.minWindow, ft.refusedModels)
		if other == nil || ft.skipMember(other) {
			return eligible
		}
		return append([]*Member{other}, eligible...)
	}

	handleOutcome := func(cur, other *hedgeSlot, otherPreStart *Member, res hedgeResult, ok bool) (done bool) {
		if !ok {
			if err := ctx.Err(); err != nil {
				yield(llm.StreamEvent{}, err)
				return true
			}
			res.err = ErrExhausted
		}
		otherAlive := otherPreStart
		if otherAlive == nil && other.started && !other.dead {
			otherAlive = other.m
		}
		if res.err == nil && res.preRefusal {
			if hasDistinctModelCandidate(cur.m, remainingFor(otherAlive)) {
				if cur.cancel != nil {
					cur.cancel()
				}
				releaseSlot(cur)
				ft.markRefused(p, cur.m, "refusal", rest)
				ft.attempts = append(ft.attempts, formatMemberFailure(cur.m, nil, "refusal"))
				if nextRem := remainingFor(otherAlive); len(nextRem) > 0 {
					log.Printf("[llmpool] provider refusal on %q(%s), failing over to %q(%s)", cur.m.Name, cur.m.Model, nextRem[0].Name, nextRem[0].Model)
				}
				cur.dead = true
				return false
			}
		}
		if res.err == nil {
			return drainWinner(cur, other, res)
		}
		tok := cur.tok
		cur.tok = 0
		if ft.recordPreCommitFailover(ctx, p, cur.m, remainingFor(otherAlive), res.err, nil, true, tok) {
			releaseSlot(cur)
			cur.dead = true
			return false
		}
		if llm.IsSafeguardRefusal(res.err) {
			p.health.RecordSafeguardRefusal(cur.m.ID, ft.sessionKey, cur.m.Format, cur.m.Model, trimErr(res.err))
		}
		if other.cancel != nil {
			other.cancel()
		}
		releaseSlot(other)
		for _, bev := range res.buffered {
			if !yield(bev, nil) {
				return true
			}
		}
		yield(llm.StreamEvent{}, res.err)
		return true
	}

	if !s0.dead {
		timer := time.NewTimer(hedgeWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			yield(llm.StreamEvent{}, ctx.Err())
			return true
		case res, ok := <-s0.ch:
			timer.Stop()
			if handleOutcome(&s0, &s1, m1, res, ok) {
				return true
			}
		case <-timer.C:
			if err := ctx.Err(); err != nil {
				yield(llm.StreamEvent{}, err)
				return true
			}
		}
	}

	if m1 != nil && !ft.skipMember(m1) {
		eligibleRest := eligibleRemainingMembers(rest, ft.minWindow, ft.refusedModels)
		if usable, tok := p.health.tryAcquireForAttempt(m1.ID, allFallback); usable {
			bctx := ctx
			if len(eligibleRest) > 0 || !s0.dead {
				bctx = llm.WithMaxRetries(ctx, 0)
			}
			s1.tok, s1.started, s1.start = tok, true, time.Now()
			s1.ctx, s1.cancel = context.WithCancel(bctx)
			s1.ch = make(chan hedgeResult, 16)
			go runMember(s1.ctx, m1, s1.ch)
			if !s0.dead {
				log.Printf("[llmpool] speculative hedge: racing %q(%s) alongside slow %q(%s) after %v", m1.Name, m1.Model, m0.Name, m0.Model, hedgeWait)
			} else if ft.lastErr != nil {
				log.Printf("[llmpool] LLM failover: %q(%s) → %q(%s), reason: %s", m0.Name, m0.Model, m1.Name, m1.Model, trimErr(ft.lastErr))
			}
		}
	}

	for !(s0.dead && (!s1.started || s1.dead)) {
		var c0, c1 <-chan hedgeResult
		if !s0.dead {
			c0 = s0.ch
		}
		if s1.started && !s1.dead {
			c1 = s1.ch
		}
		select {
		case <-ctx.Done():
			yield(llm.StreamEvent{}, ctx.Err())
			return true
		case res, ok := <-c0:
			if handleOutcome(&s0, &s1, nil, res, ok) {
				return true
			}
		case res, ok := <-c1:
			if handleOutcome(&s1, &s0, nil, res, ok) {
				return true
			}
		}
	}
	return false
}

func (p *Pool) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	est := estimateTokens(req)
	order, allFallback := p.orderWithTokens(ctx, req, est)
	ft := failoverTrack{sessionKey: safeguardSessionKey(req)}
	for i, m := range order {
		if ft.skipMember(m) {
			continue
		}
		eligibleRest := eligibleRemainingMembers(order[i+1:], ft.minWindow, ft.refusedModels)
		usable, probeToken := p.health.tryAcquireForAttempt(m.ID, allFallback)
		if !usable {
			continue
		}
		var (
			doneMsg   llm.Message
			doneSR    string
			doneUsage llm.Usage
			doneErr   error
			done      bool
		)
		func() {
			defer func() { p.health.releaseProbeToken(m.ID, probeToken) }()
			attemptCtx := memberAttemptContext(ctx, i, len(eligibleRest) > 0, req.PromptCacheKey)
			msg, sr, usage, err := m.Prov.Complete(attemptCtx, req)
			if err == nil {
				if isRefusalStopReason(sr) && strings.TrimSpace(msg.Text()) == "" && len(msg.ToolUses()) == 0 {
					if hasDistinctModelCandidate(m, eligibleRest) {
						ft.markRefused(p, m, "refusal", order[i+1:])
						ft.attempts = append(ft.attempts, formatMemberFailure(m, nil, "refusal"))
						if nextRest := eligibleRemainingMembers(order[i+1:], ft.minWindow, ft.refusedModels); len(nextRest) > 0 {
							log.Printf("[llmpool] provider refusal on %q(%s), failing over to %q(%s)", m.Name, m.Model, nextRest[0].Name, nextRest[0].Model)
						}
						return
					}
					p.health.RecordSafeguardRefusal(m.ID, ft.sessionKey, m.Format, m.Model, "refusal")
				}
				if len(msg.ToolUses()) == 0 {
					p.bindSoftRefusalHandler(ctx, m, ft.sessionKey, est)
				}
				p.health.recordCallWithToken(ctx, m.ID, false, false, nil, probeToken)
				probeToken = 0
				doneMsg, doneSR, doneUsage, done = msg, sr, usage, true
				return
			}
			tok := probeToken
			probeToken = 0
			if ft.recordPreCommitFailover(ctx, p, m, eligibleRest, err, order[i+1:], false, tok) {
				return
			}
			p.health.recordCallWithToken(ctx, m.ID, false, false, err, tok)
			if llm.IsSafeguardRefusal(err) {
				p.health.RecordSafeguardRefusal(m.ID, ft.sessionKey, m.Format, m.Model, trimErr(err))
			}
			doneErr, done = err, true
		}()
		if done {
			return doneMsg, doneSR, doneUsage, doneErr
		}
	}
	if ft.lastErr == nil {
		ft.lastErr = ErrExhausted
	}
	log.Printf("[llmpool] failover chain exhausted (all %d profiles failed), last error: %s", len(order), trimErr(ft.lastErr))
	return llm.Message{}, "", llm.Usage{}, formatExhaustedErr(ft.attempts, ft.lastErr)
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
	return p.orderWithTokens(ctx, req, estimateTokens(req))
}

func (p *Pool) orderWithTokens(ctx context.Context, req llm.CompletionRequest, est int) ([]*Member, bool) {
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
	if llm.IsQuotaExhausted(err) || errors.Is(err, ErrEmptyModelResponse) {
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
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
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
