// Package llmpool implements LLM failover ("round-robin"): a Provider decorator that
// walks an ordered chain of LLM profiles and moves to the next one when the
// current one can't serve the request — out of credit, revoked key, rate-limited
// past the SDK's own retries, or down.
//
// The chain is built by the server from llm_profiles (active profile first, then
// by priority), so the whole process shares ONE chain and ONE circuit-breaker
// registry: when a task discovers a profile is out of credit, every other task
// skips it immediately.
package llmpool

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// backoff is the cooling-off ladder, indexed by trip count: the 1st trip cools
// for a minute, the 2nd for five, everything after that for half an hour. A
// profile that is merely rate-limited recovers quickly; one that keeps failing
// stops being probed every round.
var backoff = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute}

// State is one profile's circuit-breaker state.
type State struct {
	Fails             int           // consecutive failures; reset by a success
	Trips             int           // total trips, indexes the backoff ladder
	OpenUntil         time.Time     // zero / past = closed (usable)
	retryAfterOpen    bool          // true when OpenUntil came solely from a soft Retry-After (not a ladder trip)
	TTFT              time.Duration // EWMA time-to-first-token (0 = unmeasured)
	ttftRing          [32]time.Duration
	ttftCount         int
	ttftIdx           int
	LastError         string
	LastAt            time.Time
	SafeguardRefusals int       // in-memory count of upstream safeguard/cyber refusals (does not trip breaker)
	LastSafeguardErr  string    // shortened last safeguard refusal message
	LastSafeguardAt   time.Time // timestamp of the most recent safeguard refusal
}

const (
	defaultSafeguardSessionTTL = 30 * time.Minute
	maxSafeguardSessions       = 512
)

type safeguardSessionMark struct {
	profileID int64
	modelKey  string
	family    string
	expiresAt time.Time
}

type safeguardSessionState struct {
	marks   []safeguardSessionMark
	touched time.Time
}

// Open reports whether the breaker is currently open (profile should be skipped).
func (s State) Open() bool { return time.Now().Before(s.OpenUntil) }

// softTripAfter is the DEFAULT number of consecutive TRANSIENT failures (429 /
// 5xx / network) that trip the breaker. Deterministic failures (no credit, bad
// key) trip on the first regardless. Overridable via Registry.SetPolicy.
const softTripAfter = 3

// Registry holds the circuit-breaker state of every profile, keyed by profile id.
// It is process-wide and outlives any single Pool instance, so rebuilding the pool
// (saving an unrelated profile, toggling a setting) never clears what we've learned
// about which backends are broken.
type Registry struct {
	mu                sync.Mutex
	m                 map[int64]*State
	probing           map[int64]uint64 // non-zero probe token while one single-flight half-open probe is active
	nextProbe         uint64
	safeguardSessions map[string]*safeguardSessionState
	safeguardTTL      time.Duration

	// persist / forget mirror state to the DB so a cooling-off window survives a
	// restart. Both may be nil (no DB). Both run while r.mu is held, so a later
	// change to the same profile cannot enqueue ahead of this one. They must not
	// call back into the registry or wait on database I/O.
	persist func(id int64, st State)
	forget  func(id int64)

	// onRecover, when set, is called outside r.mu whenever Pass transitions a
	// previously tripped profile (Trips > 0 or OpenUntil non-zero) back to healthy.
	onRecover func(id int64)

	// softTrip / cooldown are the operator-set overrides (0 = use the built-in
	// default / ladder). They live here rather than being read per failure because
	// Trip runs on the failure path of every request.
	softTrip int
	cooldown time.Duration
}

// SetOnRecover installs a callback invoked (outside the registry lock) when a
// previously tripped profile succeeds again, letting callers wake parked work
// immediately instead of waiting out the next polling interval.
func (r *Registry) SetOnRecover(fn func(id int64)) {
	r.mu.Lock()
	r.onRecover = fn
	r.mu.Unlock()
}

// SetPolicy overrides the breaker's two knobs. softTrip: how many consecutive
// transient failures trip it (0 = default softTripAfter; negative = transient
// failures never trip it, leaving only the deterministic ones). cooldown: a fixed
// cooling-off window (0 = the 1min/5min/30min ladder). Safe to call at any time.
func (r *Registry) SetPolicy(softTrip int, cooldown time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.softTrip, r.cooldown = softTrip, cooldown
}

// tripAfter is the effective consecutive-transient-failure threshold. Callers
// hold r.mu. A negative override yields 0, which Trip reads as "never soft-trip".
func (r *Registry) tripAfter() int {
	if r.softTrip == 0 {
		return softTripAfter
	}
	return max(r.softTrip, 0)
}

// coolFor is the cooling-off window for the trips-th trip (1-based): the fixed
// override when set, else the ladder (last rung repeats). Callers hold r.mu.
func (r *Registry) coolFor(trips int) time.Duration {
	if r.cooldown > 0 {
		return r.cooldown
	}
	if trips-1 < len(backoff) {
		return backoff[trips-1]
	}
	return backoff[len(backoff)-1]
}

// NewRegistry builds an empty registry. persist/forget may be nil.
func NewRegistry(persist func(id int64, st State), forget func(id int64)) *Registry {
	return &Registry{
		m:                 map[int64]*State{},
		probing:           map[int64]uint64{},
		safeguardSessions: map[string]*safeguardSessionState{},
		persist:           persist,
		forget:            forget,
	}
}

// Restore seeds state loaded from the DB at startup (bypasses persistence).
func (r *Registry) Restore(id int64, st State) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := st
	r.m[id] = &cp
}

// Get returns a copy of one profile's state.
func (r *Registry) Get(id int64) State {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.m[id]; st != nil {
		return *st
	}
	return State{}
}

// IsOpen reports whether a profile is in its cooling-off window.
func (r *Registry) IsOpen(id int64) bool { return r.Get(id).Open() }

// isUsableReadOnly reports whether profile id is currently usable (not cooling
// off and not already undergoing an active half-open probe) without claiming a
// probe token.
func (r *Registry) isUsableReadOnly(id int64) bool {
	if id == 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.m[id]
	if st == nil {
		return true
	}
	if time.Now().Before(st.OpenUntil) {
		return false
	}
	if st.Trips > 0 || !st.OpenUntil.IsZero() {
		return r.probing[id] == 0
	}
	return true
}

// AcquireUsable reports whether profile id is currently usable for a request and,
// if it just exited a cooling-off window (Trips > 0 with expired OpenUntil),
// admits only ONE concurrent half-open probe caller to avoid a thundering herd.
// Returns (usable, isProbe). When isProbe is true, caller should ReleaseProbe(id)
// if it returns without calling RecordCall (e.g. consumer broke early).
func (r *Registry) AcquireUsable(id int64) (usable bool, isProbe bool) {
	usable, tok := r.acquireUsableToken(id)
	return usable, tok != 0
}

func (r *Registry) acquireUsableToken(id int64) (usable bool, probeToken uint64) {
	return r.tryAcquireForAttempt(id, false)
}

// tryAcquireForAttempt decides whether a caller may send a request to profile id.
//   - Closed/healthy profile: returns (true, 0).
//   - Open (cooling-off) profile: returns (false, 0) unless allowOpenFallback is
//     true and no half-open probe is active, in which case it returns (true, 0).
//   - Half-open (expired cooldown with Trips > 0 or non-zero OpenUntil): enforces
//     single-flight probing even when allowOpenFallback is true — only ONE caller
//     receives (true, non-zero token); concurrent callers receive (false, 0).
func (r *Registry) tryAcquireForAttempt(id int64, allowOpenFallback bool) (usable bool, probeToken uint64) {
	if id == 0 {
		return true, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.m[id]
	if st == nil {
		return true, 0
	}
	if time.Now().Before(st.OpenUntil) {
		if allowOpenFallback && r.probing[id] == 0 {
			return true, 0
		}
		return false, 0
	}
	// Expired breaker window (or half-open state): allow only a single probe in flight.
	if st.Trips > 0 || !st.OpenUntil.IsZero() {
		if r.probing[id] != 0 {
			return false, 0
		}
		r.nextProbe++
		tok := r.nextProbe
		r.probing[id] = tok
		return true, tok
	}
	return true, 0
}

// ReleaseProbe clears an active half-open probe slot without changing breaker state.
func (r *Registry) ReleaseProbe(id int64) {
	if id == 0 {
		return
	}
	r.mu.Lock()
	delete(r.probing, id)
	r.mu.Unlock()
}

// releaseProbeToken clears an active half-open probe slot only if it is still
// owned by token, preventing a stale deferred release from evicting a newer probe.
func (r *Registry) releaseProbeToken(id int64, token uint64) {
	if id == 0 || token == 0 {
		return
	}
	r.mu.Lock()
	if r.probing[id] == token {
		delete(r.probing, id)
	}
	r.mu.Unlock()
}

// RecordTTFT updates the EWMA time-to-first-token latency for profile id.
func (r *Registry) RecordTTFT(id int64, d time.Duration) {
	if id == 0 || d <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.m[id]
	if st == nil {
		st = &State{}
		r.m[id] = st
	}
	if st.TTFT <= 0 {
		st.TTFT = d
	} else {
		// EWMA alpha = 0.25
		st.TTFT = (st.TTFT*3 + d) / 4
	}
	st.ttftRing[st.ttftIdx] = d
	st.ttftIdx = (st.ttftIdx + 1) % len(st.ttftRing)
	if st.ttftCount < len(st.ttftRing) {
		st.ttftCount++
	}
}

// P90TTFT returns the 90th-percentile time-to-first-token over the last 32
// samples for profile id (0 if fewer than 4 samples have been observed).
func (r *Registry) P90TTFT(id int64) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.m[id]
	if st == nil || st.ttftCount < 4 {
		return 0
	}
	var buf [32]time.Duration
	n := st.ttftCount
	copy(buf[:n], st.ttftRing[:n])
	slices.Sort(buf[:n])
	idx := (n*9 - 1) / 10
	if idx >= n {
		idx = n - 1
	}
	return buf[idx]
}

// TTFT returns the tracked EWMA time-to-first-token for profile id (0 if unmeasured).
func (r *Registry) TTFT(id int64) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.m[id]; st != nil {
		return st.TTFT
	}
	return 0
}

// Pass records a successful call: clears the failure counters so a profile that
// recovers is fully trusted again (and drops the persisted row).
func (r *Registry) Pass(id int64) {
	r.passWithToken(id, 0)
}

func (r *Registry) passWithToken(id int64, token uint64) {
	r.mu.Lock()
	if token != 0 && r.probing[id] == token {
		delete(r.probing, id)
	}
	st := r.m[id]
	if st == nil || (st.Fails == 0 && st.Trips == 0 && st.OpenUntil.IsZero()) {
		r.mu.Unlock()
		return // already clean; nothing to write
	}
	recovered := st.Trips > 0 || !st.OpenUntil.IsZero()
	cb := r.onRecover
	if st.TTFT > 0 || st.SafeguardRefusals > 0 {
		// Preserve EWMA TTFT and safeguard counters across Pass while clearing failure/trip counters.
		st.Fails = 0
		st.Trips = 0
		st.OpenUntil = time.Time{}
		st.retryAfterOpen = false
		st.LastError = ""
		if r.forget != nil {
			r.forget(id)
		}
		r.mu.Unlock()
		if recovered && cb != nil {
			cb(id)
		}
		return
	}
	delete(r.m, id)
	if r.forget != nil {
		r.forget(id)
	}
	r.mu.Unlock()
	if recovered && cb != nil {
		cb(id)
	}
}

// Trip records a failed call. hard=true marks a deterministic failure (no credit,
// invalid key, missing model) which opens the breaker immediately; hard=false is a
// transient one (429 / 5xx / network) that needs softTripAfter in a row. Returns
// true when this call is what opened the breaker, so the caller can log it once.
func (r *Registry) Trip(id int64, errMsg string, hard bool) (tripped bool) {
	return r.TripWithCooldown(id, errMsg, hard, 0)
}

// TripWithCooldown behaves like Trip, and when minCooldown > 0 (e.g. from an
// upstream Retry-After header) opens the breaker immediately for at least
// minCooldown even on a single transient failure, without prematurely promoting
// Trips onto the 1m/5m/30m ladder.
func (r *Registry) TripWithCooldown(id int64, errMsg string, hard bool, minCooldown time.Duration) (tripped bool) {
	return r.tripWithCooldownToken(id, errMsg, hard, minCooldown, 0)
}

func (r *Registry) tripWithCooldownToken(id int64, errMsg string, hard bool, minCooldown time.Duration, token uint64) (tripped bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	st := r.m[id]
	if st == nil {
		st = &State{}
		r.m[id] = st
	}
	ownedProbe := token != 0 && r.probing[id] == token
	if ownedProbe {
		delete(r.probing, id)
	}
	wasLadderHalfOpen := st.Trips > 0 && !st.retryAfterOpen && (ownedProbe || (!st.OpenUntil.IsZero() && !now.Before(st.OpenUntil)))
	st.Fails++
	st.LastError = errMsg
	st.LastAt = now
	softTrip := r.tripAfter()
	if hard {
		st.Trips++
		cool := r.coolFor(st.Trips)
		if minCooldown > cool {
			cool = minCooldown
		}
		st.OpenUntil = now.Add(cool)
		st.retryAfterOpen = false
		st.Fails = 0 // counted into this trip; start fresh for the half-open probe
		tripped = true
	} else if softTrip > 0 {
		if wasLadderHalfOpen || st.Fails >= softTrip {
			st.Trips++
			cool := r.coolFor(st.Trips)
			if minCooldown > cool {
				cool = minCooldown
			}
			st.OpenUntil = now.Add(cool)
			st.retryAfterOpen = false
			st.Fails = 0 // counted into this trip; start fresh for the half-open probe
			tripped = true
		} else if minCooldown > 0 {
			// Respect Retry-After directly without promoting Trips onto the
			// 1m/5m/30m ladder; st.Fails keeps accumulating so softTrip
			// consecutive failures still graduate to ladder rung 1 (1m).
			until := now.Add(minCooldown)
			if until.After(st.OpenUntil) {
				st.OpenUntil = until
			}
			st.retryAfterOpen = true
			tripped = true
		} else if r.probing[id] == 0 && st.retryAfterOpen && !now.Before(st.OpenUntil) {
			// Expired Retry-After window followed by a non-tripping transient
			// failure (with no other active probe in flight): clear the stale
			// OpenUntil so subsequent callers do not stay in half-open
			// single-flight mode while Fails < softTrip.
			st.OpenUntil = time.Time{}
			st.retryAfterOpen = false
		}
	}
	if r.persist != nil {
		r.persist(id, *st)
	}
	return tripped
}

// RecordCall applies the failover health policy to one provider call. The Pool
// calls it for every member attempt, and a caller that runs a provider directly
// (a task whose selection bypasses the Pool) calls it too, so a profile's state
// does not depend on which path the request took.
//
// stream tells a streaming call from an atomic one; committed says whether any
// event already reached the caller (streaming only). The rules are the ones the
// Pool applies:
//
//   - a completed call (err == nil) clears the state with Pass;
//   - a failure that does not trigger failover (context cancellation, a
//     deterministic 4xx) is ignored on a stream, and clears the state on an
//     atomic call, matching Complete's non-failover path;
//   - a failover-eligible stream failure trips only before the first event:
//     after that the caller already has output and the state is left alone;
//   - a failover-eligible atomic failure trips.
//
// id 0 is a no-op (no profile to key, e.g. an environment-only configuration).
// It returns whether this call opened the breaker, and the shortened error
// stored with it.
const maxRetryAfterCooldown = 30 * time.Minute

func (r *Registry) RecordCall(ctx context.Context, id int64, stream, committed bool, err error) (tripped bool, errMsg string) {
	return r.recordCallWithToken(ctx, id, stream, committed, err, 0)
}

func (r *Registry) recordCallWithToken(ctx context.Context, id int64, stream, committed bool, err error, token uint64) (tripped bool, errMsg string) {
	if id == 0 {
		return false, ""
	}
	if err == nil {
		r.passWithToken(id, token)
		return false, ""
	}
	if !shouldFailover(ctx, err) {
		if !stream && ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			r.passWithToken(id, token)
		}
		return false, ""
	}
	if stream && committed {
		return false, ""
	}
	msg := trimErr(err)
	minCool := llm.RetryAfterOf(err)
	if minCool > maxRetryAfterCooldown {
		minCool = maxRetryAfterCooldown
	}
	return r.tripWithCooldownToken(id, msg, isHardFailure(err), minCool, token), msg
}

// Reset clears one profile's state — the UI's "Recover now" action.
func (r *Registry) Reset(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, id)
	delete(r.probing, id)
	for sk, ss := range r.safeguardSessions {
		kept := ss.marks[:0]
		for _, mk := range ss.marks {
			if mk.profileID != id {
				kept = append(kept, mk)
			}
		}
		if len(kept) == 0 {
			delete(r.safeguardSessions, sk)
		} else {
			ss.marks = kept
		}
	}
	if r.forget != nil {
		r.forget(id)
	}
}

// SetSafeguardSessionTTL overrides the per-session safeguard demotion TTL (0 = default 30m).
func (r *Registry) SetSafeguardSessionTTL(d time.Duration) {
	r.mu.Lock()
	r.safeguardTTL = d
	r.mu.Unlock()
}

func (r *Registry) safeguardSessionTTLLocked() time.Duration {
	if r.safeguardTTL > 0 {
		return r.safeguardTTL
	}
	return defaultSafeguardSessionTTL
}

func safeguardModelKey(format, model string) string {
	return format + "\x00" + model
}

// ModelFamily returns a normalized model-family key for format and model,
// grouping provider tiers consistently (e.g. "claude-opus", "claude-sonnet",
// "claude-haiku") or falling back to "format\x00model".
func ModelFamily(format, model string) string {
	return safeguardModelFamily(format, model)
}

// safeguardModelFamily returns a normalized model-family key used to jump to a
// distinct model tier/provider first when an upstream safety/cyber safeguard
// refuses a request (e.g. claude-opus-4-7 -> claude-sonnet-4-6 before trying
// sibling claude-opus-4-8 / claude-opus-4-6).
func safeguardModelFamily(format, model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	f := strings.ToLower(strings.TrimSpace(format))
	if m == "opus" || strings.Contains(m, "claude-opus") || strings.Contains(m, "/opus") {
		return "claude-opus"
	}
	if m == "sonnet" || strings.Contains(m, "claude-sonnet") || strings.Contains(m, "/sonnet") {
		return "claude-sonnet"
	}
	if m == "haiku" || strings.Contains(m, "claude-haiku") || strings.Contains(m, "/haiku") {
		return "claude-haiku"
	}
	if m == "fable" || strings.Contains(m, "claude-fable") || strings.Contains(m, "/fable") {
		return "claude-fable"
	}
	if m == "" {
		return f
	}
	return f + "\x00" + m
}

// RecordSafeguardRefusal records an in-memory upstream safeguard/cyber refusal
// for profile id (without tripping its circuit breaker or persisting to DB) and,
// when sessionKey is non-empty, marks that model/family for demotion on
// subsequent turns of the same session until TTL expires or Reset is called.
func (r *Registry) RecordSafeguardRefusal(id int64, sessionKey, format, model, errMsg string) {
	if r == nil {
		return
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if id > 0 {
		st := r.m[id]
		if st == nil {
			st = &State{}
			r.m[id] = st
		}
		st.SafeguardRefusals++
		st.LastSafeguardErr = errMsg
		st.LastSafeguardAt = now
	}
	if sessionKey == "" {
		return
	}
	if r.safeguardSessions == nil {
		r.safeguardSessions = map[string]*safeguardSessionState{}
	}
	mk := safeguardModelKey(format, model)
	fam := safeguardModelFamily(format, model)
	exp := now.Add(r.safeguardSessionTTLLocked())
	ss := r.safeguardSessions[sessionKey]
	if ss == nil {
		ss = &safeguardSessionState{}
		r.safeguardSessions[sessionKey] = ss
	}
	kept := ss.marks[:0]
	updated := false
	for _, existing := range ss.marks {
		if !existing.expiresAt.After(now) {
			continue
		}
		if existing.profileID == id && existing.modelKey == mk {
			existing.family = fam
			existing.expiresAt = exp
			updated = true
		}
		kept = append(kept, existing)
	}
	if !updated {
		kept = append(kept, safeguardSessionMark{
			profileID: id,
			modelKey:  mk,
			family:    fam,
			expiresAt: exp,
		})
	}
	ss.marks = kept
	ss.touched = now

	if len(r.safeguardSessions) > maxSafeguardSessions {
		for k, s := range r.safeguardSessions {
			if k == sessionKey {
				continue
			}
			active := s.marks[:0]
			for _, m := range s.marks {
				if m.expiresAt.After(now) {
					active = append(active, m)
				}
			}
			if len(active) == 0 {
				delete(r.safeguardSessions, k)
			} else {
				s.marks = active
			}
		}
		for len(r.safeguardSessions) > maxSafeguardSessions {
			var oldestKey string
			var oldestTime time.Time
			for k, s := range r.safeguardSessions {
				if k == sessionKey {
					continue
				}
				if oldestKey == "" || s.touched.Before(oldestTime) {
					oldestKey = k
					oldestTime = s.touched
				}
			}
			if oldestKey == "" {
				break
			}
			delete(r.safeguardSessions, oldestKey)
		}
	}
}

// SafeguardSessionMarks returns the active (non-expired) refused model keys and
// families for sessionKey. Returns (nil, nil) with zero allocations when empty.
func (r *Registry) SafeguardSessionMarks(sessionKey string) (refusedModels map[string]bool, refusedFamilies map[string]bool) {
	if r == nil || sessionKey == "" {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ss := r.safeguardSessions[sessionKey]
	if ss == nil {
		return nil, nil
	}
	now := time.Now()
	kept := ss.marks[:0]
	for _, m := range ss.marks {
		if m.expiresAt.After(now) {
			kept = append(kept, m)
		}
	}
	if len(kept) == 0 {
		delete(r.safeguardSessions, sessionKey)
		return nil, nil
	}
	ss.marks = kept
	ss.touched = now
	refusedModels = make(map[string]bool, len(kept))
	refusedFamilies = make(map[string]bool, len(kept))
	for _, m := range kept {
		refusedModels[m.modelKey] = true
		if m.family != "" {
			refusedFamilies[m.family] = true
		}
	}
	return refusedModels, refusedFamilies
}

// Snapshot returns a copy of all tracked state, for the status API.
func (r *Registry) Snapshot() map[int64]State {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[int64]State, len(r.m))
	for id, st := range r.m {
		out[id] = *st
	}
	return out
}

// EarliestReopen returns the shortest remaining cooldown duration among open
// breakers (scoped to ids when non-empty, or across all tracked profiles), or 0
// if none are currently open.
func (r *Registry) EarliestReopen(ids []int64) time.Duration {
	if r == nil {
		return 0
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	var best time.Duration
	check := func(st *State) {
		if st == nil || !st.OpenUntil.After(now) {
			return
		}
		d := st.OpenUntil.Sub(now)
		if best == 0 || d < best {
			best = d
		}
	}
	if len(ids) > 0 {
		for _, id := range ids {
			check(r.m[id])
		}
		return best
	}
	for _, st := range r.m {
		check(st)
	}
	return best
}

// AllOpen reports whether every profile in ids (or all tracked profiles when
// ids is empty) currently has an open breaker, along with the shortest
// remaining cooldown among them.
func (r *Registry) AllOpen(ids []int64) (bool, time.Duration) {
	if r == nil {
		return false, 0
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	var earliest time.Duration
	if len(ids) == 0 {
		if len(r.m) == 0 {
			return false, 0
		}
		for _, st := range r.m {
			if st == nil || !st.OpenUntil.After(now) {
				return false, 0
			}
			d := st.OpenUntil.Sub(now)
			if earliest == 0 || d < earliest {
				earliest = d
			}
		}
		return earliest > 0, earliest
	}
	for _, id := range ids {
		st := r.m[id]
		if st == nil || !st.OpenUntil.After(now) {
			return false, 0
		}
		d := st.OpenUntil.Sub(now)
		if earliest == 0 || d < earliest {
			earliest = d
		}
	}
	return earliest > 0, earliest
}
