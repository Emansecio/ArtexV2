// Package egress is the governor the platform-owned HTTP requests to a target
// pass through (WebFetch, the http custom tools, the enrich probe). A noise
// profile (the noise_profile setting, else ARTEX_NOISE_PROFILE; SetProfile
// changes it at runtime) sets every lever: a token bucket, a jitter and a
// concurrency cap per host, a global concurrency cap, backoff on 429/503, and,
// for the GET requests of one task, coalescing and a short cache. The default
// profile, off, is a strict passthrough: requests and timing are unchanged.
package egress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/intercept"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// Profile is one noise level. The zero Profile is off. Later levers (scanner
// flags, proxy throttle) are new fields here.
type Profile struct {
	Name       string
	RPS        float64       // token refill per host, requests per second; 0 = off
	Burst      int           // bucket size per host
	MaxPerHost int           // requests in flight per host
	MaxGlobal  int           // requests in flight across all hosts
	Jitter     float64       // each send waits a uniform [0, min(Jitter/RPS, MaxJitter)]
	CacheTTL   time.Duration // per-task cache of identical GETs; 0 = coalescing only
	MaxRetries int           // retries after a 429/503 (bodiless GET/HEAD/OPTIONS only)
	BaseDelay  time.Duration // backoff without Retry-After, doubled per retry
	MaxDelay   time.Duration // cap of one backoff; a longer Retry-After is not retried
	UserAgent  string        // ARTEX_TARGET_USER_AGENT, set on requests that have none; "" = unchanged
}

// MaxJitter caps the jitter of one send.
const MaxJitter = 250 * time.Millisecond

// Profiles are the values of ARTEX_NOISE_PROFILE besides off (the default).
var Profiles = map[string]Profile{
	"quiet":      {Name: "quiet", RPS: 2, Burst: 4, MaxPerHost: 1, MaxGlobal: 8, Jitter: 0.5, CacheTTL: time.Minute, MaxRetries: 3, BaseDelay: 2 * time.Second, MaxDelay: time.Minute},
	"balanced":   {Name: "balanced", RPS: 5, Burst: 10, MaxPerHost: 2, MaxGlobal: 16, Jitter: 0.2, CacheTTL: 30 * time.Second, MaxRetries: 3, BaseDelay: time.Second, MaxDelay: 30 * time.Second},
	"aggressive": {Name: "aggressive", RPS: 20, Burst: 40, MaxPerHost: 4, MaxGlobal: 32, Jitter: 0.1, CacheTTL: 10 * time.Second, MaxRetries: 2, BaseDelay: 500 * time.Millisecond, MaxDelay: 10 * time.Second},
}

// ProfileByName returns the profile name names (off, quiet, balanced or
// aggressive, any case); ok is false for any other name, "" included. A profile
// other than off carries ARTEX_TARGET_USER_AGENT; off stays a strict passthrough.
func ProfileByName(name string) (p Profile, ok bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "off" {
		return Profile{Name: "off"}, true
	}
	if p, ok = Profiles[name]; !ok {
		return Profile{Name: "off"}, false
	}
	if ua := strings.TrimSpace(os.Getenv("ARTEX_TARGET_USER_AGENT")); strings.ContainsFunc(ua, unicode.IsControl) {
		log.Printf("[egress] ARTEX_TARGET_USER_AGENT contains a control character; ignored")
	} else {
		p.UserAgent = ua
	}
	return p, true
}

// ProfileFromEnv returns the profile ARTEX_NOISE_PROFILE names; unset, "off" or
// unknown is off.
func ProfileFromEnv() Profile {
	name := strings.TrimSpace(os.Getenv("ARTEX_NOISE_PROFILE"))
	p, ok := ProfileByName(name)
	if !ok && name != "" {
		log.Printf("[egress] ARTEX_NOISE_PROFILE=%q is not off, quiet, balanced or aggressive; using off", name)
	}
	return p
}

// current is the governor new requests use. SetProfile replaces it; a request
// already in flight keeps the governor it started on, so its slots are
// released where they were taken.
var (
	current      atomic.Pointer[Governor]
	initCurrent  sync.Once
	reporterOnce sync.Once
	profileMu    sync.Mutex
)

// Current returns the governor of the process: the one SetProfile published
// last, or, before any SetProfile, one built from the environment on first use.
// WebFetch, the http custom tools and the enrich probe resolve it per request.
func Current() *Governor {
	if g := current.Load(); g != nil {
		return g
	}
	initCurrent.Do(func() {
		g := New(ProfileFromEnv())
		if current.CompareAndSwap(nil, g) {
			log.Printf("[egress] noise profile: %s", g.p.Name)
		}
		startReporter()
	})
	return current.Load()
}

// CurrentProfile is the profile of Current.
func CurrentProfile() Profile { return Current().p }

// SetProfile builds a governor for p and publishes it: new requests use it,
// requests in flight finish on the previous one. Noise counters start afresh,
// while registered quarantine listeners, per-task auth caps, active host
// quarantines/backoffs, and active anti-lockout auth attempt windows are
// carried over so profile step-downs never drop WAF quarantines or reset
// lockout budgets.
func SetProfile(p Profile) *Governor {
	profileMu.Lock()
	defer profileMu.Unlock()
	return setProfileLocked(p)
}

func setProfileLocked(p Profile) *Governor {
	g := New(p)
	if prev := current.Load(); prev != nil {
		prev.mu.Lock()
		now := prev.now()
		g.onQuarantine = prev.onQuarantine
		if len(prev.taskAuthMax) > 0 {
			g.taskAuthMax = make(map[int64]int, len(prev.taskAuthMax))
			for k, v := range prev.taskAuthMax {
				g.taskAuthMax[k] = v
			}
		}
		cutoff := now.Add(-authAttemptWindow)
		for k, times := range prev.authAttempts {
			var active []time.Time
			for _, ts := range times {
				if ts.After(cutoff) {
					active = append(active, ts)
				}
			}
			if len(active) > 0 {
				g.authAttempts[k] = active
			}
		}
		if !g.off() {
			ceil := g.hostCeiling()
			for k, ph := range prev.hosts {
				quarantined := ph.quarantineUntil.After(now)
				backedOff := ph.notBefore.After(now)
				if !quarantined && !backedOff {
					continue
				}
				nh := &hostState{
					touched:  now,
					curLimit: ceil,
					maxLimit: ceil,
				}
				if quarantined {
					nh.quarantineUntil = ph.quarantineUntil
					nh.quarantineReason = ph.quarantineReason
				}
				if backedOff {
					nh.notBefore = ph.notBefore
				}
				g.hosts[k] = nh
			}
		}
		prev.mu.Unlock()
	}
	current.Store(g)
	log.Printf("[egress] noise profile: %s", g.p.Name)
	startReporter()
	return g
}

// StepDownProfile lowers the active noise profile by one tier for adaptive
// stealth: aggressive -> balanced -> quiet. Profiles "quiet" and "off" stay unchanged.
func StepDownProfile() (oldName, newName string, changed bool) {
	profileMu.Lock()
	defer profileMu.Unlock()
	cur := CurrentProfile()
	oldName = cur.Name
	switch strings.ToLower(strings.TrimSpace(oldName)) {
	case "aggressive":
		next, ok := ProfileByName("balanced")
		if ok {
			setProfileLocked(next)
			return oldName, next.Name, true
		}
	case "balanced":
		next, ok := ProfileByName("quiet")
		if ok {
			setProfileLocked(next)
			return oldName, next.Name, true
		}
	}
	return oldName, oldName, false
}

// startReporter starts the one package-level ticker that logs, once a minute,
// the noise counter of each host of the current governor. SetProfile never
// starts another.
func startReporter() {
	reporterOnce.Do(func() {
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for range t.C {
				for _, l := range Current().report() {
					log.Print(l)
				}
			}
		}()
	})
}

const (
	defaultMaxCachedFlights = 256
	defaultMaxCachedBytes   = 32 << 20
	defaultMaxTrackedHosts  = 4096
)

// Governor holds the per-host state and the per-task response cache.
type Governor struct {
	p                Profile
	mu               sync.Mutex
	hosts            map[string]*hostState
	flights          map[string]*flight
	globalInflight   int
	waiters          []*laneWaiter
	waitSeq          uint64
	authAttempts     map[authAttemptKey][]time.Time
	taskAuthMax      map[int64]int
	onQuarantine     func(host, reason string)
	cachedEntries    int
	cachedBytes      int
	maxCachedEntries int
	maxCachedBytes   int
	maxTrackedHosts  int
	aimdCooldown     time.Duration
	nowFn            func() time.Time
	sleepFn          func(context.Context, time.Duration) error
}

func (g *Governor) now() time.Time {
	if g != nil && g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

func (g *Governor) sleep(ctx context.Context, d time.Duration) error {
	if g != nil && g.sleepFn != nil {
		return g.sleepFn(ctx, d)
	}
	return sleep(ctx, d)
}

type hostState struct {
	tokens           float64
	last             time.Time
	touched          time.Time
	notBefore        time.Time // end of a 429/503 backoff
	quarantineUntil  time.Time
	quarantineReason string
	curLimit         int
	maxLimit         int
	waiting          int
	healthyStreak    int
	timeoutStreak    int
	wafBurstStreak   int
	connFailStreak   int
	lastHalved       time.Time
	preArmed         bool
	wafVendor        string
	totalResponses   int64
	status403Count   int64
	status429Count   int64
	// noise counter of the current minute, and the peak per minute so far
	sent, dupes, inflight, peakInflight, peakRPM int
}

type flight struct {
	done  chan struct{}
	val   any
	err   error
	exp   time.Time // zero until cached
	bytes int       // cached payload size when exp is non-zero
}

// New builds a Governor for p.
func New(p Profile) *Governor {
	return &Governor{
		p:            p,
		hosts:        map[string]*hostState{},
		flights:      map[string]*flight{},
		authAttempts: map[authAttemptKey][]time.Time{},
	}
}

func (g *Governor) off() bool { return g.p.RPS <= 0 }

// Profile is the profile g was built for.
func (g *Governor) Profile() Profile { return g.p }

// HostKey is the lowercased host, with the port when it is not the default.
func HostKey(u *url.URL) string {
	h, p := strings.ToLower(u.Hostname()), u.Port()
	if p == "" || (u.Scheme == "http" && p == "80") || (u.Scheme == "https" && p == "443") {
		return h
	}
	return net.JoinHostPort(h, p)
}

func (g *Governor) jitterBound() time.Duration {
	return min(time.Duration(g.p.Jitter/g.p.RPS*float64(time.Second)), MaxJitter)
}

func (g *Governor) jitter() time.Duration { return rand.N(g.jitterBound() + 1) }

func (g *Governor) maxHosts() int {
	if g.maxTrackedHosts > 0 {
		return g.maxTrackedHosts
	}
	return defaultMaxTrackedHosts
}

// evictIdleHostsLocked bounds g.hosts growth by evicting the least-recently-used
// idle hosts when adding a new host would exceed maxHosts(). Hosts with active
// inflight requests or occupied slots are never evicted.
func (g *Governor) evictIdleHostsLocked(now time.Time) {
	limit := g.maxHosts()
	if len(g.hosts) < limit {
		return
	}
	toEvict := max(len(g.hosts)-limit+1, max(1, limit/8))
	type candidate struct {
		key     string
		touched time.Time
	}
	evictFrom := func(allowBackoff bool) {
		var cands []candidate
		for k, h := range g.hosts {
			if h.inflight > 0 || h.waiting > 0 || h.quarantineUntil.After(now) {
				continue
			}
			if !allowBackoff && (h.notBefore.After(now) || h.curLimit < h.maxLimit) {
				continue
			}
			cands = append(cands, candidate{key: k, touched: h.touched})
		}
		if len(cands) == 0 {
			return
		}
		sort.Slice(cands, func(i, j int) bool {
			if !cands[i].touched.Equal(cands[j].touched) {
				return cands[i].touched.Before(cands[j].touched)
			}
			return cands[i].key < cands[j].key
		})
		for i := 0; i < len(cands) && toEvict > 0; i++ {
			delete(g.hosts, cands[i].key)
			toEvict--
		}
	}
	evictFrom(false)
	if len(g.hosts) >= limit && toEvict > 0 {
		evictFrom(true)
	}
}

func (g *Governor) hostLocked(key string, now time.Time) *hostState {
	h := g.hosts[key]
	if h == nil {
		g.evictIdleHostsLocked(now)
		ceiling := g.hostCeiling()
		h = &hostState{
			tokens:   float64(g.p.Burst),
			last:     now,
			touched:  now,
			curLimit: ceiling,
			maxLimit: ceiling,
		}
		g.hosts[key] = h
	} else {
		h.touched = now
	}
	return h
}

func (g *Governor) host(key string) *hostState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.hostLocked(key, g.now())
}

// acquire admits one active-lane request via the unified governor gate.
func (g *Governor) acquire(ctx context.Context, key string) (release func(), err error) {
	return g.Admit(ctx, AdmitReq{Host: key, Lane: LaneActive})
}

// reserve takes a token from h and returns how long to wait for it.
// During an active notBefore backoff window, token debiting is anchored at
// notBefore so concurrent waiters serialize at 1/RPS after backoff ends instead
// of releasing simultaneously in a thundering herd.
func (g *Governor) reserve(h *hostState) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	base := now
	if h.notBefore.After(base) {
		base = h.notBefore
	}
	if base.After(h.last) {
		h.tokens = min(float64(g.p.Burst), h.tokens+base.Sub(h.last).Seconds()*g.p.RPS)
		h.last = base
	}
	h.tokens -= 1
	wait := base.Sub(now)
	if h.tokens < 0 {
		wait += time.Duration(-h.tokens / g.p.RPS * float64(time.Second))
	}
	if wait < 0 {
		return 0
	}
	return wait
}

// backoff is the wait after a 429/503: Retry-After (seconds or HTTP date), else
// BaseDelay doubled per retry, capped at MaxDelay. ok is false when Retry-After
// asks for more than MaxDelay.
func (g *Governor) backoff(h http.Header, attempt int) (d time.Duration, ok bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
		maxSec := int64(g.p.MaxDelay / time.Second)
		if maxSec < 0 {
			maxSec = 0
		}
		if n > maxSec {
			return 0, false
		}
		return time.Duration(n) * time.Second, true
	} else if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(v, "-") {
		return 0, false
	}
	if t, err := http.ParseTime(v); err == nil {
		until := t.Sub(g.now())
		if until > g.p.MaxDelay {
			return 0, false
		}
		return max(until, 0), true
	}
	if g.p.BaseDelay <= 0 || g.p.MaxDelay <= 0 {
		return max(g.p.MaxDelay, 0), true
	}
	d = g.p.BaseDelay
	for i := 0; i < attempt && d < g.p.MaxDelay; i++ {
		if d > g.p.MaxDelay/2 {
			d = g.p.MaxDelay
			break
		}
		d *= 2
	}
	if d > g.p.MaxDelay {
		d = g.p.MaxDelay
	}
	return d, true
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// report returns one noise line per active host, starts a new minute, and
// sweeps expired response-cache entries so idle governors release memory.
func (g *Governor) report() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepExpiredFlightsLocked(g.now())
	var out []string
	for key, h := range g.hosts {
		if h.sent == 0 && h.dupes == 0 {
			continue
		}
		h.peakRPM = max(h.peakRPM, h.sent)
		out = append(out, fmt.Sprintf("[egress] noise profile=%s host=%s rpm=%d peak_rpm=%d peak_inflight=%d duplicates_avoided=%d",
			g.p.Name, key, h.sent, h.peakRPM, h.peakInflight, h.dupes))
		h.sent, h.dupes, h.peakInflight = 0, 0, h.inflight
	}
	sort.Strings(out)
	return out
}

// HostNoise is the noise counter and adaptive egress state of one host:
// the current minute (RPM, DuplicatesAvoided, PeakInflight), the peak per
// minute so far, current inflight count, dynamic concurrency limit, and any
// active backoff or quarantine window.
type HostNoise struct {
	Host              string  `json:"host"`
	RPM               int     `json:"rpm"`
	PeakRPM           int     `json:"peak_rpm"`
	PeakInflight      int     `json:"peak_inflight"`
	Inflight          int     `json:"inflight"`
	DuplicatesAvoided int     `json:"duplicates_avoided"`
	CurLimit          int     `json:"cur_limit"`
	MaxLimit          int     `json:"max_limit"`
	BackoffUntil      string  `json:"backoff_until,omitempty"`
	Quarantined       bool    `json:"quarantined,omitempty"`
	QuarantineUntil   string  `json:"quarantine_until,omitempty"`
	QuarantineReason  string  `json:"quarantine_reason,omitempty"`
	WAFVendor         string  `json:"waf_vendor,omitempty"`
	Rate403           float64 `json:"rate_403,omitempty"`
	Rate429           float64 `json:"rate_429,omitempty"`
}

// Snapshot returns the counter and adaptive egress state of every active,
// throttled, backed-off, or quarantined host, sorted by host. Unlike report it
// starts no new minute.
func (g *Governor) Snapshot() []HostNoise {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	out := []HostNoise{}
	for key, h := range g.hosts {
		quarantined := h.quarantineUntil.After(now)
		backedOff := h.notBefore.After(now)
		throttled := h.curLimit < h.maxLimit
		if h.sent == 0 && h.dupes == 0 && h.inflight == 0 && h.peakRPM == 0 && !quarantined && !backedOff && !throttled {
			continue
		}
		entry := HostNoise{
			Host:              key,
			RPM:               h.sent,
			PeakRPM:           max(h.peakRPM, h.sent),
			PeakInflight:      h.peakInflight,
			Inflight:          h.inflight,
			DuplicatesAvoided: h.dupes,
			CurLimit:          h.curLimit,
			MaxLimit:          h.maxLimit,
		}
		if h.wafVendor != "" {
			entry.WAFVendor = h.wafVendor
		}
		if h.totalResponses > 0 {
			if h.status403Count > 0 {
				r403 := float64(h.status403Count) / float64(h.totalResponses)
				entry.Rate403 = float64(int64(r403*1000+0.5)) / 1000
			}
			if h.status429Count > 0 {
				r429 := float64(h.status429Count) / float64(h.totalResponses)
				entry.Rate429 = float64(int64(r429*1000+0.5)) / 1000
			}
		}
		if backedOff {
			entry.BackoffUntil = h.notBefore.UTC().Format(time.RFC3339)
		}
		if quarantined {
			entry.Quarantined = true
			entry.QuarantineUntil = h.quarantineUntil.UTC().Format(time.RFC3339)
			entry.QuarantineReason = h.quarantineReason
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

var (
	errNotShared      = errors.New("egress: response not shared")
	errFlightPanicked = errors.New("egress: shared flight panicked")
)

func (g *Governor) cacheLimits() (int, int) {
	entries := g.maxCachedEntries
	if entries <= 0 {
		entries = defaultMaxCachedFlights
	}
	maxBytes := g.maxCachedBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxCachedBytes
	}
	return entries, maxBytes
}

func cachedValueSize(v any) int {
	switch x := v.(type) {
	case *stored:
		if x != nil {
			return len(x.body)
		}
	case []byte:
		return len(x)
	case string:
		return len(x)
	}
	return 0
}

func (g *Governor) deleteFlightLocked(k string, f *flight) {
	delete(g.flights, k)
	if f != nil && !f.exp.IsZero() {
		g.cachedEntries--
		g.cachedBytes -= f.bytes
	}
}

func (g *Governor) sweepExpiredFlightsLocked(now time.Time) {
	for k, o := range g.flights {
		if !o.exp.IsZero() && now.After(o.exp) {
			g.deleteFlightLocked(k, o)
		}
	}
}

func (g *Governor) evictOldestCachedLocked() bool {
	var oldestKey string
	var oldest *flight
	for k, o := range g.flights {
		if o.exp.IsZero() {
			continue
		}
		if oldest == nil || o.exp.Before(oldest.exp) {
			oldestKey = k
			oldest = o
		}
	}
	if oldest == nil {
		return false
	}
	g.deleteFlightLocked(oldestKey, oldest)
	return true
}

// share runs fn once for the concurrent callers of key and keeps its value for
// the ttl fn returns. A caller that waited on a flight that failed for a reason
// of the leader's own (its context, a response too large to share) runs fn
// itself, uncached; fn paces its own send (transport.send goes through
// acquire), so that request is paced like any other.
func (g *Governor) share(ctx context.Context, host, key string, fn func() (any, time.Duration, error)) (any, error) {
	now := g.now()
	g.mu.Lock()
	f := g.flights[key]
	if f != nil && !f.exp.IsZero() && now.After(f.exp) {
		g.deleteFlightLocked(key, f)
		f = nil
	}
	if f != nil {
		g.mu.Unlock()
		select {
		case <-f.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if errors.Is(f.err, errFlightPanicked) {
			return nil, f.err
		}
		if errors.Is(f.err, errNotShared) || errors.Is(f.err, context.Canceled) || errors.Is(f.err, context.DeadlineExceeded) {
			v, _, err := fn()
			return v, err
		}
		h := g.host(host)
		g.mu.Lock()
		h.dupes++
		g.mu.Unlock()
		return f.val, f.err
	}
	f = &flight{done: make(chan struct{})}
	g.sweepExpiredFlightsLocked(now)
	g.flights[key] = f
	g.mu.Unlock()
	completed := false
	defer func() {
		if completed {
			return
		}
		// fn panicked: record sentinel error, evict the in-flight entry, and close
		// f.done so waiting followers unblock immediately while the panic propagates
		// in the leader.
		f.err = errFlightPanicked
		g.mu.Lock()
		if g.flights[key] == f {
			delete(g.flights, key)
		}
		close(f.done)
		g.mu.Unlock()
	}()
	v, ttl, err := fn()
	f.val, f.err = v, err
	g.mu.Lock()
	if err == nil && ttl > 0 && g.flights[key] == f {
		doneAt := g.now()
		g.sweepExpiredFlightsLocked(doneAt)
		maxEntries, maxBytes := g.cacheLimits()
		sz := cachedValueSize(v)
		if sz <= maxBytes {
			for (g.cachedEntries >= maxEntries || g.cachedBytes+sz > maxBytes) && g.evictOldestCachedLocked() {
			}
			if g.cachedEntries < maxEntries && g.cachedBytes+sz <= maxBytes {
				f.exp = doneAt.Add(ttl)
				f.bytes = sz
				g.cachedEntries++
				g.cachedBytes += sz
			} else {
				delete(g.flights, key)
			}
		} else {
			delete(g.flights, key)
		}
	} else if g.flights[key] == f {
		delete(g.flights, key)
	}
	close(f.done)
	completed = true
	g.mu.Unlock()
	return v, err
}

// taskKey identifies the task (or conversation) of ctx; "" when there is none,
// and then nothing is coalesced or cached.
func taskKey(ctx context.Context) string {
	s, _ := intercept.TargetScopeFromContext(ctx)
	if s.TaskID != "" {
		return "task:" + s.TaskID
	}
	if s.ConversationID != 0 {
		return "conv:" + strconv.FormatInt(s.ConversationID, 10)
	}
	return ""
}

// Do runs fn as one send to u for a caller whose HTTP client is not ours
// (WebFetch): only the rate, jitter and concurrency of u's host. Nothing is
// coalesced or cached: each WebFetch call carries its own proxy and its own
// redirect and dial gate, which a shared key would have to fingerprint
// completely; running every call keeps every gate decision, at the cost of a
// duplicate request now and then. fn hides the response, so a 429/503 is not
// retried here. Off, fn just runs.
func Do[T any](g *Governor, ctx context.Context, u *url.URL, fn func() (T, error)) (T, error) {
	if g.off() && !g.adaptiveEnabled() {
		return fn()
	}
	release, err := g.acquire(ctx, HostKey(u))
	if err != nil {
		var zero T
		return zero, err
	}
	defer release()
	return fn()
}

// Transport returns base (nil: http.DefaultTransport) governed by g; when both
// the noise profile and adaptive egress are off, base itself is returned.
// namespace names the client (a custom tool's key, "enrich"): it is part of the
// cache key, so clients with other proxies, gates or pins never share a response.
func (g *Governor) Transport(namespace string, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if g.off() && !g.adaptiveEnabled() {
		return base
	}
	return &transport{g, namespace, base}
}

type transport struct {
	g         *Governor
	namespace string
	base      http.RoundTripper
}

// Dynamic returns base (nil: http.DefaultTransport) governed by the governor
// current at each request, for a client built once and kept: a later
// SetProfile applies to its next request. Off, the request goes to base as is.
func Dynamic(namespace string, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return dynamicTransport{namespace, base}
}

type dynamicTransport struct {
	namespace string
	base      http.RoundTripper
}

func (d dynamicTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return Current().Transport(d.namespace, d.base).RoundTrip(req)
}

const maxSharedBody = 2 << 20 // a larger response is neither coalesced nor cached

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if ua := t.g.p.UserAgent; ua != "" && req.Header.Get("User-Agent") == "" {
		req = req.Clone(req.Context())
		req.Header.Set("User-Agent", ua)
	}
	task := taskKey(req.Context())
	if t.g.off() || task == "" || req.Method != http.MethodGet || (req.Body != nil && req.Body != http.NoBody) {
		return t.send(req)
	}
	// The key holds the headers: a request with other credentials is its own.
	var hdr bytes.Buffer
	_ = req.Header.Write(&hdr)
	var own *http.Response // the leader's response when too large to share
	key := t.namespace + "\x00" + task + "\x00GET " + req.URL.String() + "\x00" + req.Host + "\x00" + hdr.String()
	v, err := t.g.share(req.Context(), HostKey(req.URL), key, func() (any, time.Duration, error) {
		resp, err := t.send(req)
		if err != nil {
			return nil, 0, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxSharedBody+1))
		if err != nil || len(body) > maxSharedBody {
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(body), resp.Body), resp.Body}
			own = resp
			return nil, 0, errNotShared
		}
		resp.Body.Close()
		ttl := t.g.p.CacheTTL
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			ttl = 0 // coalesced, never cached
		}
		return &stored{resp, body}, ttl, nil
	})
	if own != nil {
		return own, nil // too large to share: this caller's own response
	}
	if err != nil {
		return nil, err
	}
	s := v.(*stored)
	r := *s.resp
	r.Header, r.Body, r.ContentLength, r.Request = s.resp.Header.Clone(), io.NopCloser(bytes.NewReader(s.body)), int64(len(s.body)), req
	return &r, nil
}

// stored is a shared response; each caller gets a copy.
type stored struct {
	resp *http.Response
	body []byte
}

// DecodeWAFBodyPreview returns a bounded (up to wafBodyPreviewMaxBytes) preview
// of raw, decompressing single-layer gzip, deflate, br, or zstd Content-Encoding
// when present so WAF signature matching inspects plaintext bytes.
func DecodeWAFBodyPreview(hdr http.Header, raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	clip := func() []byte {
		if len(raw) > wafBodyPreviewMaxBytes {
			return raw[:wafBodyPreviewMaxBytes]
		}
		return raw
	}
	if hdr == nil {
		return clip()
	}
	enc := strings.ToLower(strings.TrimSpace(hdr.Get("Content-Encoding")))
	if enc == "" || enc == "identity" {
		return clip()
	}
	var r io.Reader = bytes.NewReader(raw)
	switch {
	case strings.Contains(enc, "gzip"):
		gr, err := gzip.NewReader(r)
		if err != nil {
			return clip()
		}
		defer gr.Close()
		r = gr
	case strings.Contains(enc, "deflate"):
		if len(raw) >= 2 && raw[0]&0x0f == 8 && raw[0]>>4 <= 7 && (uint(raw[0])<<8|uint(raw[1]))%31 == 0 {
			zr, err := zlib.NewReader(r)
			if err != nil {
				return clip()
			}
			defer zr.Close()
			r = zr
		} else {
			fr := flate.NewReader(r)
			defer fr.Close()
			r = fr
		}
	case strings.Contains(enc, "br"):
		r = brotli.NewReader(r)
	case strings.Contains(enc, "zstd"):
		zr, err := zstd.NewReader(r)
		if err != nil {
			return clip()
		}
		defer zr.Close()
		r = zr
	default:
		return clip()
	}
	out, err := io.ReadAll(io.LimitReader(r, wafBodyPreviewMaxBytes))
	if (err == nil || len(out) > 0) && len(out) > 0 {
		return out
	}
	return clip()
}

// send makes one request within the host's limits. A 429/503 pauses the host
// and, for a bodiless GET/HEAD/OPTIONS, is retried up to MaxRetries times; a
// request that may change state is never retried. The slots are held until
// the response body is closed.
func (t *transport) send(req *http.Request) (*http.Response, error) {
	host := HostKey(req.URL)
	lane := LaneActive
	if t.namespace == "enrich" {
		lane = LaneEnrich
	}
	for attempt := 0; ; attempt++ {
		release, err := t.g.Admit(req.Context(), AdmitReq{Host: host, Lane: lane})
		if err != nil {
			return nil, err
		}
		start := time.Now()
		resp, err := t.base.RoundTrip(req)
		elapsed := time.Since(start)
		if err != nil {
			release()
			t.g.ObserveResponse(host, 0, nil, elapsed, isTimeoutError(err))
			return nil, err
		}
		var bodyPreview []byte
		if resp.Body != nil && t.g.adaptiveEnabled() && isWAFInspectableStatus(resp.StatusCode) {
			origBody := resp.Body
			preview, readErr := io.ReadAll(io.LimitReader(origBody, wafBodyPreviewMaxBytes))
			bodyPreview = DecodeWAFBodyPreview(resp.Header, preview)
			var reader io.Reader
			if readErr != nil {
				reader = io.MultiReader(bytes.NewReader(preview), errReader{err: readErr})
			} else {
				reader = io.MultiReader(bytes.NewReader(preview), origBody)
			}
			resp.Body = struct {
				io.Reader
				io.Closer
			}{
				Reader: reader,
				Closer: origBody,
			}
		}
		t.g.ObserveResponseWithBody(host, resp.StatusCode, resp.Header, bodyPreview, elapsed, false)
		resp.Body = &releaseBody{resp.Body, release}
		if t.g.off() || (resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable) {
			return resp, nil
		}
		d, ok := t.g.backoff(resp.Header, attempt)
		pause := d
		if !ok && pause == 0 {
			pause = t.g.p.MaxDelay
		}
		t.g.mu.Lock()
		if h := t.g.hosts[host]; h != nil {
			if until := t.g.now().Add(min(pause, t.g.p.MaxDelay)); until.After(h.notBefore) {
				h.notBefore = until
			}
		}
		t.g.mu.Unlock()
		idempotent := req.Method == http.MethodGet || req.Method == http.MethodHead || req.Method == http.MethodOptions
		if !ok || !idempotent || (req.Body != nil && req.Body != http.NoBody) || attempt >= t.g.p.MaxRetries {
			return resp, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
	}
}

type releaseBody struct {
	io.ReadCloser
	release func()
}

func (b *releaseBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
