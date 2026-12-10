package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LanePriority orders egress requests so high-value verification and session
// recovery never starve behind bulk fuzzing or passive enrichment.
type LanePriority int

const (
	LaneVerify LanePriority = iota
	LaneSession
	LaneActive
	LaneFuzz
	LaneEnrich
)

// String returns the canonical lane name.
func (l LanePriority) String() string {
	switch l {
	case LaneVerify:
		return "verify"
	case LaneSession:
		return "session"
	case LaneActive:
		return "active"
	case LaneFuzz:
		return "fuzz"
	case LaneEnrich:
		return "enrich"
	default:
		return "active"
	}
}

func normalizeLane(l LanePriority) LanePriority {
	if l < LaneVerify {
		return LaneVerify
	}
	if l > LaneEnrich {
		return LaneEnrich
	}
	return l
}

// AdmitReq describes a single request seeking admission from the Governor.
type AdmitReq struct {
	Host          string
	TaskID        int64
	Lane          LanePriority
	AuthKey       string // e.g. "login:/api/auth/login"
	IsAuthAttempt bool
}

var (
	// ErrAuthAttemptBudgetExceeded is returned when consecutive auth attempts
	// for (taskID, host, authKey) reach ARTEX_AUTH_MAX_ATTEMPTS in the active window.
	ErrAuthAttemptBudgetExceeded = errors.New("egress: auth attempt budget exceeded")

	// ErrHostQuarantined is returned when a host is currently quarantined.
	ErrHostQuarantined = errors.New("egress: host quarantined")
)

const (
	defaultOffHostLimit            = 16
	defaultAuthMaxAttempts         = 5
	authAttemptWindow              = 15 * time.Minute
	aimdHalveCooldown              = time.Second
	aimdTimeoutBurstThreshold      = 3
	autoQuarantineWAFThreshold     = 5
	autoQuarantineTimeoutThreshold = 6
	defaultAutoQuarantineDuration  = 30 * time.Second
)

type authAttemptKey struct {
	taskID  int64
	host    string
	authKey string
}

type laneWaiter struct {
	h     *hostState
	lane  LanePriority
	seq   uint64
	ready chan struct{}
	done  bool
}

// AdaptiveEnabled reports whether ARTEX_EGRESS_ADAPTIVE is enabled (default true).
func AdaptiveEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_EGRESS_ADAPTIVE")))
	switch v {
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

func (g *Governor) adaptiveEnabled() bool {
	return AdaptiveEnabled()
}

func (g *Governor) authMaxAttemptsForTaskLocked(taskID int64) int {
	if taskID > 0 && g.taskAuthMax != nil {
		if n := g.taskAuthMax[taskID]; n > 0 {
			return n
		}
	}
	return g.authMaxAttempts()
}

// SetTaskAuthMaxAttempts overrides the per-window auth attempt cap for taskID.
// Passing maxAttempts <= 0 clears the task override and falls back to the default.
func (g *Governor) SetTaskAuthMaxAttempts(taskID int64, maxAttempts int) {
	if g == nil || taskID <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if maxAttempts <= 0 {
		delete(g.taskAuthMax, taskID)
		return
	}
	if g.taskAuthMax == nil {
		g.taskAuthMax = map[int64]int{}
	}
	g.taskAuthMax[taskID] = maxAttempts
}

// SetOnQuarantine registers a callback invoked (outside g.mu) whenever a host
// transitions into quarantine. Passing nil clears the callback.
func (g *Governor) SetOnQuarantine(fn func(host, reason string)) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.onQuarantine = fn
	g.mu.Unlock()
}

func (g *Governor) authMaxAttempts() int {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_AUTH_MAX_ATTEMPTS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return defaultAuthMaxAttempts
}

func (g *Governor) hostCeiling() int {
	if g.p.MaxPerHost > 0 {
		return g.p.MaxPerHost
	}
	return defaultOffHostLimit
}

func (g *Governor) globalCapEnabled() bool {
	return g.p.MaxGlobal > 0
}

func (g *Governor) maxGlobal() int {
	return g.p.MaxGlobal
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			return HostKey(u)
		}
	}
	return strings.ToLower(host)
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Admit admits a request in 6 steps:
//  1. Check AttemptBudget (when IsAuthAttempt) and host quarantine.
//  2. Wait on host rate limit / backoff before taking any concurrency slot.
//  3. Acquire per-host slot (reserving 1 slot for LaneVerify/LaneSession when limit > 1)
//     and global cap via priority ordering.
//  4. Re-check and debit AttemptBudget if IsAuthAttempt.
//  5. Record inflight/sent telemetry.
//  6. Return an idempotent release function.
func (g *Governor) Admit(ctx context.Context, req AdmitReq) (release func(), err error) {
	if g == nil {
		return func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	host := normalizeHost(req.Host)
	lane := normalizeLane(req.Lane)
	authKey := strings.TrimSpace(req.AuthKey)

	// Step 1: check quarantine and auth attempt budget before waiting.
	now := g.now()
	g.mu.Lock()
	if h := g.hosts[host]; h != nil && h.quarantineUntil.After(now) {
		g.mu.Unlock()
		return nil, ErrHostQuarantined
	}
	if req.IsAuthAttempt && !g.authBudgetAvailableLocked(req.TaskID, host, authKey, now) {
		g.mu.Unlock()
		return nil, ErrAuthAttemptBudgetExceeded
	}
	g.mu.Unlock()

	// Step 2: wait on rate limit / backoff before acquiring a per-host slot.
	if !g.off() {
		h := g.host(host)
		if err := g.sleep(ctx, g.reserve(h)+g.jitter()); err != nil {
			return nil, err
		}
	} else if g.adaptiveEnabled() {
		g.mu.Lock()
		var notBefore time.Time
		if h := g.hosts[host]; h != nil {
			notBefore = h.notBefore
		}
		g.mu.Unlock()
		if wait := notBefore.Sub(g.now()); wait > 0 {
			if err := g.sleep(ctx, wait); err != nil {
				return nil, err
			}
		}
	}

	// Step 3: acquire per-host slot (with reserved capacity) and global cap.
	h, err := g.acquireSlot(ctx, host, lane)
	if err != nil {
		return nil, err
	}

	// Step 4 & 5: debit auth attempt (re-checked atomically) and record sent telemetry.
	g.mu.Lock()
	now = g.now()
	if h.quarantineUntil.After(now) {
		g.releaseSlotLocked(h)
		g.mu.Unlock()
		return nil, ErrHostQuarantined
	}
	if req.IsAuthAttempt {
		if !g.authBudgetAvailableLocked(req.TaskID, host, authKey, now) {
			g.releaseSlotLocked(h)
			g.mu.Unlock()
			return nil, ErrAuthAttemptBudgetExceeded
		}
		g.debitAuthAttemptLocked(req.TaskID, host, authKey, now)
	}
	h.sent++
	h.peakInflight = max(h.peakInflight, h.inflight)
	h.touched = now
	g.mu.Unlock()

	// Step 6: return idempotent release callback.
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.releaseSlotLocked(h)
			g.mu.Unlock()
		})
	}, nil
}

func (g *Governor) acquireSlot(ctx context.Context, host string, lane LanePriority) (*hostState, error) {
	g.mu.Lock()
	now := g.now()
	h := g.hostLocked(host, now)

	canFastPath := (!g.globalCapEnabled() || g.globalInflight < g.maxGlobal()) &&
		g.canAdmitHostSlotLocked(h, lane) &&
		!g.hasQueuedPriorityAheadLocked(h, lane)

	if canFastPath {
		h.inflight++
		if g.globalCapEnabled() {
			g.globalInflight++
		}
		g.mu.Unlock()
		return h, nil
	}

	g.waitSeq++
	w := &laneWaiter{
		h:     h,
		lane:  lane,
		seq:   g.waitSeq,
		ready: make(chan struct{}),
	}
	h.waiting++
	g.insertWaiterLocked(w)
	g.mu.Unlock()

	select {
	case <-w.ready:
		return h, nil
	case <-ctx.Done():
		g.mu.Lock()
		if !w.done {
			w.done = true
			h.waiting--
			g.removeWaiterLocked(w)
			g.mu.Unlock()
			return nil, ctx.Err()
		}
		// Granted concurrently with ctx cancellation; release slot cleanly.
		g.releaseSlotLocked(h)
		g.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (g *Governor) canAdmitHostSlotLocked(h *hostState, lane LanePriority) bool {
	if g.off() && !g.adaptiveEnabled() {
		return true
	}
	limit := max(h.curLimit, 1)
	if h.inflight >= limit {
		return false
	}
	// Reserve 1 slot for LaneVerify/LaneSession whenever dynamic host limit > 1.
	if limit > 1 && lane > LaneSession && h.inflight >= limit-1 {
		return false
	}
	return true
}

func (g *Governor) hasQueuedPriorityAheadLocked(h *hostState, lane LanePriority) bool {
	for _, w := range g.waiters {
		if w.done {
			continue
		}
		if w.h == h && w.lane <= lane {
			return true
		}
		if g.globalCapEnabled() && w.lane < lane {
			return true
		}
	}
	return false
}

func (g *Governor) insertWaiterLocked(w *laneWaiter) {
	idx := len(g.waiters)
	for i, cur := range g.waiters {
		if w.lane < cur.lane || (w.lane == cur.lane && w.seq < cur.seq) {
			idx = i
			break
		}
	}
	g.waiters = append(g.waiters, nil)
	copy(g.waiters[idx+1:], g.waiters[idx:])
	g.waiters[idx] = w
}

func (g *Governor) removeWaiterLocked(target *laneWaiter) {
	for i, w := range g.waiters {
		if w == target {
			copy(g.waiters[i:], g.waiters[i+1:])
			g.waiters[len(g.waiters)-1] = nil
			g.waiters = g.waiters[:len(g.waiters)-1]
			return
		}
	}
}

func (g *Governor) releaseSlotLocked(h *hostState) {
	if h.inflight > 0 {
		h.inflight--
	}
	if g.globalCapEnabled() && g.globalInflight > 0 {
		g.globalInflight--
	}
	g.dispatchWaitersLocked()
}

func (g *Governor) dispatchWaitersLocked() {
	if len(g.waiters) == 0 {
		return
	}
	kept := g.waiters[:0]
	for _, w := range g.waiters {
		if w.done {
			continue
		}
		if g.globalCapEnabled() && g.globalInflight >= g.maxGlobal() {
			kept = append(kept, w)
			continue
		}
		if g.canAdmitHostSlotLocked(w.h, w.lane) {
			w.done = true
			w.h.waiting--
			w.h.inflight++
			if g.globalCapEnabled() {
				g.globalInflight++
			}
			close(w.ready)
			continue
		}
		kept = append(kept, w)
	}
	for i := len(kept); i < len(g.waiters); i++ {
		g.waiters[i] = nil
	}
	g.waiters = kept
}

func (g *Governor) autoQuarantineDuration() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_QUARANTINE_SEC")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return defaultAutoQuarantineDuration
}

func (g *Governor) quarantineLocked(h *hostState, now time.Time, d time.Duration, reason string) bool {
	if d <= 0 {
		h.quarantineUntil = time.Time{}
		h.quarantineReason = ""
		h.wafBurstStreak = 0
		h.connFailStreak = 0
		return false
	}
	wasQuarantined := h.quarantineUntil.After(now)
	until := now.Add(d)
	if until.After(h.quarantineUntil) {
		h.quarantineUntil = until
		h.quarantineReason = reason
	}
	return !wasQuarantined
}

// ObserveResponse applies AIMD concurrency adjustments and automatic host
// quarantine cooldowns for host based on HTTP status, WAF challenge bursts,
// and consecutive timeout/connection failures when ARTEX_EGRESS_ADAPTIVE is
// enabled.
const wafBodyPreviewMaxBytes = 4096

func isWAFInspectableStatus(status int) bool {
	return status == http.StatusForbidden ||
		status == http.StatusNotAcceptable ||
		status == http.StatusTooManyRequests ||
		status == http.StatusServiceUnavailable
}

func (g *Governor) ObserveResponse(host string, status int, hdr http.Header, elapsed time.Duration, timedOut bool) {
	g.ObserveResponseWithBody(host, status, hdr, nil, elapsed, timedOut)
}

// ObserveResponseWithBody updates adaptive egress state using status, headers,
// and an optional bounded body preview (up to 4 KiB) for WAF challenge detection.
func (g *Governor) ObserveResponseWithBody(host string, status int, hdr http.Header, bodyPreview []byte, _ time.Duration, timedOut bool) {
	if g == nil || !g.adaptiveEnabled() {
		return
	}
	host = normalizeHost(host)
	if host == "" {
		return
	}

	wafChallenge, wafVendor := detectWAFChallenge(status, hdr, bodyPreview)
	distress := status == http.StatusTooManyRequests ||
		status == http.StatusServiceUnavailable ||
		wafChallenge
	var notifyFn func(string, string)
	var notifyReason string

	g.mu.Lock()
	now := g.now()
	h := g.hostLocked(host, now)
	if status > 0 {
		h.totalResponses++
		if status == http.StatusForbidden {
			h.status403Count++
		} else if status == http.StatusTooManyRequests {
			h.status429Count++
		}
	}
	if wafVendor != "" {
		h.wafVendor = wafVendor
	}

	switch {
	case distress:
		h.healthyStreak = 0
		h.timeoutStreak = 0
		h.connFailStreak = 0
		g.halveLimitLocked(h, now)
		if wafChallenge {
			h.wafBurstStreak++
			if h.wafBurstStreak >= autoQuarantineWAFThreshold {
				h.wafBurstStreak = 0
				if g.quarantineLocked(h, now, g.autoQuarantineDuration(), "waf_challenge_burst") && g.onQuarantine != nil {
					notifyFn, notifyReason = g.onQuarantine, "waf_challenge_burst"
				}
			}
		} else {
			h.wafBurstStreak = 0
		}
	case timedOut || status == 0:
		h.healthyStreak = 0
		h.wafBurstStreak = 0
		if timedOut {
			h.timeoutStreak++
			if h.timeoutStreak >= aimdTimeoutBurstThreshold {
				h.timeoutStreak = 0
				g.halveLimitLocked(h, now)
			}
		}
		h.connFailStreak++
		if h.connFailStreak >= autoQuarantineTimeoutThreshold {
			h.connFailStreak = 0
			if g.quarantineLocked(h, now, g.autoQuarantineDuration(), "timeout_burst") && g.onQuarantine != nil {
				notifyFn, notifyReason = g.onQuarantine, "timeout_burst"
			}
		}
	case status >= 100 && status < 500:
		h.timeoutStreak = 0
		h.wafBurstStreak = 0
		h.connFailStreak = 0
		if h.curLimit < h.maxLimit {
			h.healthyStreak++
			if h.healthyStreak >= 4*h.curLimit {
				h.curLimit++
				h.healthyStreak = 0
				g.dispatchWaitersLocked()
			}
		}
	default:
		h.healthyStreak = 0
		h.timeoutStreak = 0
		h.wafBurstStreak = 0
		h.connFailStreak = 0
	}
	g.mu.Unlock()
	if notifyFn != nil {
		notifyFn(host, notifyReason)
	}
}

// SetAIMDCooldownForTest overrides the per-host AIMD halving cooldown for tests.
// Passing <= 0 restores aimdHalveCooldown.
func (g *Governor) SetAIMDCooldownForTest(d time.Duration) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.aimdCooldown = d
	g.mu.Unlock()
}

func (g *Governor) halveLimitLocked(h *hostState, now time.Time) {
	cooldown := g.aimdCooldown
	if cooldown <= 0 {
		cooldown = aimdHalveCooldown
	}
	if !h.lastHalved.IsZero() && now.Sub(h.lastHalved) < cooldown {
		return
	}
	h.curLimit = max(1, h.curLimit/2)
	h.lastHalved = now
	h.healthyStreak = 0
}

func headerGetCI(hdr http.Header, key string) string {
	if v := hdr.Get(key); v != "" {
		return v
	}
	for k, vs := range hdr {
		if strings.EqualFold(k, key) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

func headerValuesCI(hdr http.Header, key string) []string {
	if vs := hdr.Values(key); len(vs) > 0 {
		return vs
	}
	for k, vs := range hdr {
		if strings.EqualFold(k, key) && len(vs) > 0 {
			return vs
		}
	}
	return nil
}

func detectWAFChallenge(status int, hdr http.Header, bodyPreview []byte) (bool, string) {
	if hdr != nil {
		if strings.Contains(strings.ToLower(headerGetCI(hdr, "cf-mitigated")), "challenge") {
			return true, "cloudflare"
		}
		for _, kv := range []struct {
			key    string
			vendor string
		}{
			{"X-Akamai-Challenge", "akamai"},
			{"Akamai-Challenge", "akamai"},
			{"X-Akamai-Bot-Challenge", "akamai"},
			{"X-Akamai-Captcha", "akamai"},
			{"X-Imperva-Challenge", "imperva"},
			{"X-Incapsula-Challenge", "imperva"},
			{"X-Incap-Challenge", "imperva"},
			{"X-WAF-Challenge", "waf"},
			{"X-Bot-Challenge", "waf"},
			{"X-Captcha-Challenge", "waf"},
		} {
			if strings.TrimSpace(headerGetCI(hdr, kv.key)) != "" {
				return true, kv.vendor
			}
		}
		if isWAFInspectableStatus(status) {
			for _, kv := range []struct {
				key    string
				vendor string
			}{
				{"X-Akamai-Bot-Action", "akamai"},
				{"Akamai-Bot-Action", "akamai"},
				{"X-WAF-Action", "waf"},
				{"X-Mitigated", "waf"},
			} {
				v := strings.ToLower(headerGetCI(hdr, kv.key))
				if strings.Contains(v, "challenge") || strings.Contains(v, "captcha") || strings.Contains(v, "deny") || strings.Contains(v, "tarpit") {
					return true, kv.vendor
				}
			}
			if strings.TrimSpace(headerGetCI(hdr, "X-Akamai-Reference-Error")) != "" {
				return true, "akamai"
			}
			for _, c := range headerValuesCI(hdr, "Set-Cookie") {
				if strings.Contains(strings.ToLower(c), "reese84=") {
					return true, "imperva"
				}
			}
		}
	}
	if isWAFInspectableStatus(status) && len(bodyPreview) > 0 {
		if len(bodyPreview) > wafBodyPreviewMaxBytes {
			bodyPreview = bodyPreview[:wafBodyPreviewMaxBytes]
		}
		low := strings.ToLower(string(bodyPreview))
		switch {
		case strings.Contains(low, "cf-browser-verification"),
			strings.Contains(low, "attention required! | cloudflare"),
			strings.Contains(low, "error 1020") && strings.Contains(low, "cloudflare"),
			strings.Contains(low, "just a moment...") && strings.Contains(low, "cloudflare"):
			return true, "cloudflare"
		case strings.Contains(low, "awswaf"),
			strings.Contains(low, "request blocked") && strings.Contains(low, "cloudfront"),
			strings.Contains(low, "x-amzn-errortype") && strings.Contains(low, "waf"):
			return true, "aws_waf"
		case strings.Contains(low, "mod_security"),
			strings.Contains(low, "modsecurity"):
			return true, "modsecurity"
		case strings.Contains(low, "incapsula incident id"),
			strings.Contains(low, "_incapsula_resource"),
			strings.Contains(low, "powered by imperva"):
			return true, "imperva"
		case strings.Contains(low, "access denied") && strings.Contains(low, "reference #") && (strings.Contains(low, "edgesuite") || strings.Contains(low, "akamai")):
			return true, "akamai"
		case strings.Contains(low, "datadome"):
			return true, "datadome"
		case strings.Contains(low, "sucuri website firewall"):
			return true, "sucuri"
		}
	}
	return false, ""
}

// PreArm proactively lowers initial concurrency for hosts behind a detected CDN/WAF vendor.
func (g *Governor) PreArm(host, vendor string) {
	if g == nil || !g.adaptiveEnabled() {
		return
	}
	host = normalizeHost(host)
	vendor = strings.ToLower(strings.TrimSpace(vendor))
	if host == "" || vendor == "" {
		return
	}
	ceiling := g.hostCeiling()
	target := preArmLimitForVendor(vendor, ceiling)
	if target <= 0 {
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	h := g.hostLocked(host, g.now())
	if h.wafVendor == "" {
		h.wafVendor = vendor
	}
	if h.preArmed {
		return
	}
	h.preArmed = true
	if target < h.curLimit {
		h.curLimit = target
	}
}

func preArmLimitForVendor(vendor string, ceiling int) int {
	for _, waf := range []string{
		"cloudflare", "akamai", "imperva", "incapsula", "datadome",
		"perimeterx", "kasada", "sucuri", "aws waf", "awswaf",
		"radware", "reblaze", "fortiweb", "barracuda", "modsecurity",
		"big-ip", "waf",
	} {
		if strings.Contains(vendor, waf) {
			return max(1, min(ceiling, 2))
		}
	}
	for _, cdn := range []string{
		"cloudfront", "fastly", "stackpath", "edgecast",
		"front door", "frontdoor", "vercel", "netlify", "bunny", "cdn",
	} {
		if strings.Contains(vendor, cdn) {
			return max(1, min(ceiling, max(2, min(4, ceiling/2))))
		}
	}
	return 0
}

// RecordAuthSuccess clears the failed/pending auth attempt window for
// (taskID, host, authKey) after a successful login/refresh.
func (g *Governor) RecordAuthSuccess(taskID int64, host, authKey string) {
	if g == nil {
		return
	}
	host = normalizeHost(host)
	authKey = strings.TrimSpace(authKey)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.authAttempts == nil {
		return
	}
	if authKey != "" {
		delete(g.authAttempts, authAttemptKey{taskID: taskID, host: host, authKey: authKey})
		return
	}
	for k := range g.authAttempts {
		if k.taskID == taskID && k.host == host {
			delete(g.authAttempts, k)
		}
	}
}

func (g *Governor) authBudgetAvailableLocked(taskID int64, host, authKey string, now time.Time) bool {
	if g.authAttempts == nil {
		return true
	}
	k := authAttemptKey{taskID: taskID, host: host, authKey: authKey}
	kept := pruneAuthAttempts(g.authAttempts[k], now)
	if len(kept) == 0 {
		delete(g.authAttempts, k)
	} else {
		g.authAttempts[k] = kept
	}
	return len(kept) < g.authMaxAttemptsForTaskLocked(taskID)
}

func (g *Governor) debitAuthAttemptLocked(taskID int64, host, authKey string, now time.Time) {
	if g.authAttempts == nil {
		g.authAttempts = map[authAttemptKey][]time.Time{}
	}
	k := authAttemptKey{taskID: taskID, host: host, authKey: authKey}
	kept := pruneAuthAttempts(g.authAttempts[k], now)
	g.authAttempts[k] = append(kept, now)
}

func pruneAuthAttempts(ts []time.Time, now time.Time) []time.Time {
	if len(ts) == 0 {
		return nil
	}
	cutoff := now.Add(-authAttemptWindow)
	out := ts[:0]
	for _, t := range ts {
		if !t.Before(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

// QuarantineHost blocks new admissions to host for duration d (0 clears quarantine).
func (g *Governor) QuarantineHost(host string, d time.Duration) {
	if g == nil {
		return
	}
	host = normalizeHost(host)
	if host == "" {
		return
	}
	var notifyFn func(string, string)
	g.mu.Lock()
	now := g.now()
	if d <= 0 {
		if h := g.hosts[host]; h != nil {
			g.quarantineLocked(h, now, 0, "")
		}
		g.mu.Unlock()
		return
	}
	h := g.hostLocked(host, now)
	if g.quarantineLocked(h, now, d, "manual") && g.onQuarantine != nil {
		notifyFn = g.onQuarantine
	}
	g.mu.Unlock()
	if notifyFn != nil {
		notifyFn(host, "manual")
	}
}

// HostLimit returns the current dynamic concurrency limit for host, or 0 if
// concurrency is unlimited (static off profile with adaptive pacing disabled).
func (g *Governor) HostLimit(host string) int {
	if g == nil {
		return 0
	}
	if g.off() && !g.adaptiveEnabled() {
		return 0
	}
	host = normalizeHost(host)
	g.mu.Lock()
	defer g.mu.Unlock()
	if h := g.hosts[host]; h != nil {
		return h.curLimit
	}
	return g.hostCeiling()
}
