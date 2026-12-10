package traffic

import (
	"database/sql"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic/rewrite"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	maxSnapEntries            = 1024
	maxSnapBytes              = 64 << 20
	maxSnapTombs              = 4096
	snapTTL                   = 15 * time.Minute
	sweepDebounce             = time.Second
	sweepPeriod               = time.Minute
	libraryStreamBody         = 5 << 20
	reasonSnapshotCapacity    = "not rewritten: snapshot capacity"
	reasonOriginalUnavailable = "original request unavailable"
)

var testRuleHook atomic.Pointer[func(stage string)]

func runTestHook(stage string) {
	if h := testRuleHook.Load(); h != nil {
		(*h)(stage)
	}
}

func rulesIsBinary(contentType string, body []byte) bool {
	runTestHook("rule")
	return isBinaryBody(contentType, body)
}

type flowKey [16]byte

func keyOf(f *mproxy.Flow) flowKey { return flowKey(f.Id) }

type reqSnap struct {
	done                          <-chan struct{}
	rules                         *rewrite.Set
	hooks                         *HookSet
	taskRules                     *rewrite.Set
	taskHooks                     *HookSet
	host, method, rawHost, reason string
	tomb, rewritten, keepBody     bool
	created                       time.Time
	cost                          int64
	url                           *url.URL
	header                        http.Header
	body                          []byte
	lines                         []rewrite.TraceLine
	ruleIDs                       []int64
}

type taskRewriteOverlay struct {
	set   *rewrite.Set
	hooks *HookSet
	hosts []string // normalized lowercase hostnames
}

type taskRewriteSnapshot struct {
	byTask map[string]*taskRewriteOverlay
	byHost map[string]*taskRewriteOverlay
}

type effectivePipeline struct {
	globalSet, taskSet     *rewrite.Set
	globalHooks, taskHooks *HookSet
}

func (p effectivePipeline) hasPhase(phase rewrite.Phase) bool {
	return p.globalSet.Len(phase) > 0 || p.globalHooks.Len(phase) > 0 ||
		p.taskSet.Len(phase) > 0 || p.taskHooks.Len(phase) > 0
}

func (p effectivePipeline) empty() bool {
	return !p.hasPhase(rewrite.PhaseRequest) && !p.hasPhase(rewrite.PhaseResponse)
}

func (p effectivePipeline) apply(phase rewrite.Phase, in rewrite.Input) rewrite.Result {
	res := applyRulesAndHooks(phase, p.globalSet, p.globalHooks, in, nil)
	if p.taskSet.Len(phase) == 0 && p.taskHooks.Len(phase) == 0 {
		return res
	}
	nextIn := in
	if res.Changed {
		if phase == rewrite.PhaseRequest {
			nextIn.Request = res.Request
		} else {
			nextIn.Response = res.Response
		}
	}
	tRes := applyRulesAndHooks(phase, p.taskSet, p.taskHooks, nextIn, res.Tainted)
	if tRes.Changed {
		res.Changed = true
		if phase == rewrite.PhaseRequest {
			res.Request = tRes.Request
		} else {
			res.Response = tRes.Response
		}
	}
	res.Lines = append(res.Lines, tRes.Lines...)
	if len(tRes.Tainted) > 0 {
		if res.Tainted == nil {
			res.Tainted = make(map[string]bool, len(tRes.Tainted))
		}
		for k, v := range tRes.Tainted {
			if v {
				res.Tainted[k] = true
			}
		}
	}
	return res
}

// SetTaskRewriteOverlay installs or replaces the task-scoped rewrite rules and
// tamper hooks overlay for taskID. fallbackHosts allows untagged traffic (such
// as a shared browser MCP proxy) to match the overlay by hostname when task_id
// is absent. Passing nil/empty set and hooks clears the overlay.
func (t *Traffic) SetTaskRewriteOverlay(taskID string, set *rewrite.Set, hooks *HookSet, fallbackHosts []string) {
	if t == nil {
		return
	}
	cleanTask := sanitizeTaskIDAttr(taskID)
	if cleanTask == "" {
		return
	}
	emptySet := set == nil || (set.Len(rewrite.PhaseRequest) == 0 && set.Len(rewrite.PhaseResponse) == 0)
	emptyHooks := hooks == nil || (hooks.Len(rewrite.PhaseRequest) == 0 && hooks.Len(rewrite.PhaseResponse) == 0)
	if emptySet && emptyHooks {
		t.ClearTaskRewriteOverlay(cleanTask)
		return
	}
	normHosts := make([]string, 0, len(fallbackHosts))
	seen := make(map[string]struct{}, len(fallbackHosts))
	for _, h := range fallbackHosts {
		h = strings.ToLower(strings.TrimSpace(hostOnly(h)))
		if h == "" {
			continue
		}
		if _, dup := seen[h]; !dup {
			seen[h] = struct{}{}
			normHosts = append(normHosts, h)
		}
	}

	t.taskOverlayMu.Lock()
	defer t.taskOverlayMu.Unlock()
	nextByTask := make(map[string]*taskRewriteOverlay)
	if cur := t.taskOverlays.Load(); cur != nil {
		for k, v := range cur.byTask {
			nextByTask[k] = v
		}
	}
	nextByTask[cleanTask] = &taskRewriteOverlay{
		set:   set,
		hooks: hooks,
		hosts: normHosts,
	}
	t.taskOverlays.Store(buildTaskRewriteSnapshot(nextByTask))
}

// ClearTaskRewriteOverlay removes any task-scoped rewrite rules and tamper hooks for taskID.
func (t *Traffic) ClearTaskRewriteOverlay(taskID string) {
	if t == nil {
		return
	}
	cleanTask := sanitizeTaskIDAttr(taskID)
	if cleanTask == "" {
		return
	}
	t.taskOverlayMu.Lock()
	defer t.taskOverlayMu.Unlock()
	cur := t.taskOverlays.Load()
	if cur == nil {
		return
	}
	if _, exists := cur.byTask[cleanTask]; !exists {
		return
	}
	nextByTask := make(map[string]*taskRewriteOverlay, len(cur.byTask)-1)
	for k, v := range cur.byTask {
		if k != cleanTask {
			nextByTask[k] = v
		}
	}
	if len(nextByTask) == 0 {
		t.taskOverlays.Store(nil)
		return
	}
	t.taskOverlays.Store(buildTaskRewriteSnapshot(nextByTask))
}

func buildTaskRewriteSnapshot(byTask map[string]*taskRewriteOverlay) *taskRewriteSnapshot {
	byHost := make(map[string]*taskRewriteOverlay)
	// Sort task IDs so fallback host assignment is deterministic across updates.
	keys := make([]string, 0, len(byTask))
	for k := range byTask {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	for _, k := range keys {
		ov := byTask[k]
		for _, h := range ov.hosts {
			byHost[h] = ov
		}
	}
	return &taskRewriteSnapshot{byTask: byTask, byHost: byHost}
}

func (t *Traffic) pipelineFor(taskID, host string) effectivePipeline {
	if t == nil {
		return effectivePipeline{}
	}
	pipe := effectivePipeline{
		globalSet:   t.rewriteRules.Load(),
		globalHooks: t.tamperHooks.Load(),
	}
	snap := t.taskOverlays.Load()
	if snap == nil {
		return pipe
	}
	var ov *taskRewriteOverlay
	if tid := sanitizeTaskIDAttr(taskID); tid != "" {
		ov = snap.byTask[tid]
	} else if h := strings.ToLower(strings.TrimSpace(hostOnly(host))); h != "" {
		ov = snap.byHost[h]
	}
	if ov != nil {
		pipe.taskSet = ov.set
		pipe.taskHooks = ov.hooks
	}
	return pipe
}

func (s *reqSnap) requestRewritten() bool {
	if s.tomb {
		return s.reason == reasonOriginalUnavailable
	}
	return s.rewritten
}

func (s *reqSnap) appliedRuleIDs() []int64 {
	if s.tomb {
		return s.ruleIDs
	}
	_, ids := appliedRules(s.lines)
	return ids
}

// snapTable holds per-flow request snapshots under a leaf mutex.
type snapTable struct {
	mu                     sync.Mutex
	slots                  map[flowKey]*reqSnap
	entries, tombs         int
	bytes                  int64
	lastSweep, lastFullLog time.Time
	sweepWanted            atomic.Bool
	now                    func() time.Time
	maxEntries, maxTombs   int
	maxBytes               int64
	ttl                    time.Duration
	sweeps, capacity       atomic.Int64
	tombDrops, conversions atomic.Int64
	largeResponses         atomic.Int64
	wake                   chan struct{}
}

func newSnapTable() *snapTable {
	return &snapTable{
		slots: map[flowKey]*reqSnap{}, now: time.Now,
		maxEntries: maxSnapEntries, maxBytes: maxSnapBytes, maxTombs: maxSnapTombs,
		ttl: snapTTL, wake: make(chan struct{}, 1),
	}
}

func doneClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (t *snapTable) reserve(k flowKey, e *reqSnap) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.removeLocked(k)
	if !t.fitsLocked(e.cost) {
		now := t.now()
		if now.Sub(t.lastSweep) < sweepDebounce {
			t.refuseLocked(k, e)
			return false
		}
		t.sweepLocked(now)
		if !t.fitsLocked(e.cost) && !t.convertLocked(e.cost) {
			t.refuseLocked(k, e)
			return false
		}
	}
	e.created = t.now()
	t.slots[k] = e
	t.entries++
	t.bytes += e.cost
	t.wakeSweeper()
	return true
}

func (t *snapTable) wakeSweeper() {
	if t != nil && t.wake != nil {
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
}

func (t *snapTable) fitsLocked(cost int64) bool {
	return t.entries < t.maxEntries && t.bytes+cost <= t.maxBytes
}

func (t *snapTable) convertLocked(cost int64) bool {
	now := t.now()
	var victim *reqSnap
	for _, s := range t.slots {
		if s.tomb || doneClosed(s.done) || now.Sub(s.created) < t.ttl ||
			t.entries-1 >= t.maxEntries || t.bytes-s.cost+cost > t.maxBytes {
			continue
		}
		if victim == nil || s.created.Before(victim.created) {
			victim = s
		}
	}
	if victim == nil {
		return false
	}
	if t.tombs >= t.maxTombs {
		t.evictFinishedTombsLocked()
	}
	if t.tombs >= t.maxTombs {
		return false
	}
	ids := victim.appliedRuleIDs()
	t.entries--
	t.bytes -= victim.cost
	t.tombs++
	*victim = reqSnap{done: victim.done, rules: victim.rules, hooks: victim.hooks, taskRules: victim.taskRules, taskHooks: victim.taskHooks, host: victim.host, tomb: true, reason: reasonOriginalUnavailable, ruleIDs: ids}
	t.conversions.Add(1)
	log.Printf("[traffic] rewrite snapshot of a request to %s (rules %v) released under pressure: its exchange will be recorded as original request unavailable", victim.host, ids)
	return true
}

func (t *snapTable) refuseLocked(k flowKey, e *reqSnap) {
	t.capacity.Add(1)
	if t.tombs >= t.maxTombs {
		t.evictFinishedTombsLocked()
	}
	if t.tombs >= t.maxTombs {
		t.tombDrops.Add(1)
	} else {
		t.slots[k] = &reqSnap{done: e.done, rules: e.rules, hooks: e.hooks, taskRules: e.taskRules, taskHooks: e.taskHooks, host: e.host, tomb: true, reason: reasonSnapshotCapacity}
		t.tombs++
	}
	if now := t.now(); now.Sub(t.lastFullLog) >= time.Minute {
		t.lastFullLog = now
		log.Printf("[traffic] rewrite snapshot table full: requests are sent without rewriting (%d refused, %d without a trace so far)", t.capacity.Load(), t.tombDrops.Load())
	}
}

func (t *snapTable) evictFinishedTombsLocked() {
	for k, s := range t.slots {
		if s.tomb && doneClosed(s.done) {
			t.removeLocked(k)
		}
	}
}

func (t *snapTable) sweepLocked(now time.Time) {
	for k, s := range t.slots {
		if doneClosed(s.done) {
			t.removeLocked(k)
		}
	}
	t.lastSweep = now
	t.sweepWanted.Store(false)
	t.sweeps.Add(1)
}

func (t *snapTable) removeLocked(k flowKey) {
	s := t.slots[k]
	if s == nil {
		return
	}
	if s.tomb {
		t.tombs--
	} else {
		t.entries--
		t.bytes -= s.cost
	}
	delete(t.slots, k)
}

func (t *snapTable) take(k flowKey) *reqSnap {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.slots[k]
	t.removeLocked(k)
	return s
}

func (t *snapTable) requestSweep() {
	if t != nil {
		t.sweepWanted.Store(true)
	}
}

func (t *snapTable) tick() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.slots) == 0 {
		t.sweepWanted.Store(false)
		return
	}
	now := t.now()
	if since := now.Sub(t.lastSweep); (t.sweepWanted.Load() && since >= sweepDebounce) || since >= sweepPeriod {
		t.sweepLocked(now)
	}
}

func (t *snapTable) counts() (int, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.entries, t.tombs
}

var snapshotSweepTick = time.Second

func (t *Traffic) sweepSnapshots() {
	var timer *time.Timer
	var tickC <-chan time.Time
	arm := func() {
		if tickC != nil {
			return
		}
		if timer == nil {
			timer = time.NewTimer(snapshotSweepTick)
		} else {
			timer.Reset(snapshotSweepTick)
		}
		tickC = timer.C
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-t.closed:
			return
		case <-t.snaps.wake:
			arm()
		case <-tickC:
			tickC = nil
			t.snaps.tick()
			t.sink.sweepFinished()
			if entries, tombs := t.snaps.counts(); entries > 0 || tombs > 0 ||
				(t.sink != nil && (t.sink.hasStreams() || hasLiveDoneMap(&t.sink.bypass, bypassDone) || hasLiveDoneMap(&t.sink.flowMeta, flowMetaDone))) {
				arm()
			}
		}
	}
}

type RewriteStats struct {
	LargeResponses   int64 `json:"large_responses"`
	CapacityRefusals int64 `json:"capacity_refusals"`
	TombstoneDrops   int64 `json:"tombstone_drops"`
	Conversions      int64 `json:"conversions"`
	Sweeps           int64 `json:"sweeps"`
}

func (t *Traffic) RewriteStats() RewriteStats {
	if t.snaps == nil {
		return RewriteStats{}
	}
	s := t.snaps
	return RewriteStats{s.largeResponses.Load(), s.capacity.Load(), s.tombDrops.Load(), s.conversions.Load(), s.sweeps.Load()}
}

func newEntry(f *mproxy.Flow, pipe effectivePipeline, res rewrite.Result) *reqSnap {
	r := f.Request
	u := *r.URL
	e := &reqSnap{
		done: f.Done(), rules: pipe.globalSet, hooks: pipe.globalHooks,
		taskRules: pipe.taskSet, taskHooks: pipe.taskHooks,
		host: r.URL.Hostname(), rewritten: res.Changed,
		method: r.Method, url: &u, header: r.Header.Clone(), lines: res.Lines,
	}
	if raw := r.Raw(); raw != nil {
		e.rawHost = raw.Host
	}
	for _, l := range res.Lines {
		if l.Outcome == rewrite.OutcomeApplied && l.Field == "body" && len(r.Body) <= rewrite.MaxBodySize {
			e.body, e.keepBody = r.Body, true
			break
		}
	}
	e.cost = int64(len(e.method) + len(u.String()) + len(e.rawHost) + len(e.body))
	for k, vs := range e.header {
		for _, v := range vs {
			e.cost += int64(len(k) + len(v))
		}
	}
	for _, l := range e.lines {
		e.cost += int64(len(l.After) + len(l.RuleSnapshot))
	}
	return e
}

func originalRequest(f *mproxy.Flow, snap *reqSnap) (requestView, []rewrite.TraceLine) {
	switch {
	case snap == nil:
		return flowRequestView(f.Request), nil
	case !snap.tomb:
		v := requestView{method: snap.method, url: snap.url, proto: f.Request.Proto, header: snap.header, rawHost: snap.rawHost, body: f.Request.Body}
		if snap.keepBody {
			v.body = snap.body
		}
		return v, snap.lines
	case snap.reason == reasonSnapshotCapacity:
		return flowRequestView(f.Request), []rewrite.TraceLine{{Phase: rewrite.PhaseRequest, Outcome: rewrite.OutcomeSkipped, Reason: reasonSnapshotCapacity}}
	default:
		v := requestView{unavailable: true}
		if raw := f.Request.Raw(); raw != nil {
			v.method, v.url, v.proto, v.rawHost = raw.Method, raw.URL, raw.Proto, raw.Host
		}
		lines := []rewrite.TraceLine{{Phase: rewrite.PhaseRequest, Outcome: rewrite.OutcomeError, Reason: reasonOriginalUnavailable}}
		for _, id := range snap.ruleIDs {
			lines = append(lines, rewrite.TraceLine{Phase: rewrite.PhaseRequest, RuleID: id, Outcome: rewrite.OutcomeApplied})
		}
		return v, lines
	}
}

func engineRequest(r *mproxy.Request) rewrite.Request {
	return rewrite.Request{Method: r.Method, URL: r.URL, Header: r.Header, Body: r.Body}
}

// takeReplayNonce strips every X-ARTEX-Replay-Nonce header and returns its value
// only when exactly one value was present.
func takeReplayNonce(h http.Header) (nonce string, present bool) {
	count := 0
	for k, vs := range h {
		if strings.EqualFold(k, replayNonceHeader) {
			present = true
			for _, v := range vs {
				if count++; count == 1 {
					nonce = strings.TrimSpace(v)
				}
			}
			delete(h, k)
		}
	}
	if count != 1 {
		return "", present
	}
	return nonce, present
}

func (s *sink) markBypass(f *mproxy.Flow) {
	s.bypass.Store(keyOf(f), f.Done())
	if s.t != nil {
		s.t.snaps.wakeSweeper()
	}
}

func (s *sink) markFlowMeta(f *mproxy.Flow, taskID string, isReplay bool, sourceTool string, notifier *recordResultNotifier) {
	if old, loaded := s.flowMeta.Swap(keyOf(f), flowAttribution{
		taskID:     sanitizeTaskIDAttr(taskID),
		isReplay:   isReplay,
		sourceTool: strings.TrimSpace(sourceTool),
		notifier:   notifier,
		done:       f.Done(),
	}); loaded {
		if fa, ok := old.(flowAttribution); ok {
			fa.notifier.Resolve("")
		}
	}
	if s.t != nil {
		s.t.snaps.wakeSweeper()
	}
}

func (s *sink) peekTaskID(f *mproxy.Flow) string {
	if s == nil || f == nil {
		return ""
	}
	if v, ok := s.flowMeta.Load(keyOf(f)); ok {
		if fa, ok := v.(flowAttribution); ok && fa.taskID != "" {
			return fa.taskID
		}
	}
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		if v, ok := s.connMeta.Load(f.ConnContext.ClientConn.Id); ok {
			if ca, ok := v.(connAttribution); ok && ca.taskID != "" {
				return ca.taskID
			}
		}
	}
	return ""
}

func (s *sink) takeAttribution(f *mproxy.Flow) (meta recordMeta) {
	if f == nil {
		return meta
	}
	if v, ok := s.flowMeta.LoadAndDelete(keyOf(f)); ok {
		if fa, ok := v.(flowAttribution); ok {
			meta.taskID, meta.isReplay, meta.sourceTool, meta.notifier = fa.taskID, fa.isReplay, fa.sourceTool, fa.notifier
		}
	}
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		if v, ok := s.connMeta.Load(f.ConnContext.ClientConn.Id); ok {
			if ca, ok := v.(connAttribution); ok {
				if meta.taskID == "" {
					meta.taskID = ca.taskID
				}
				meta.isReplay = meta.isReplay || ca.isReplay
			}
		}
	}
	return meta
}

func sweepDoneMap(m *sync.Map, doneOf func(any) (<-chan struct{}, bool), onEvict func(any)) {
	m.Range(func(k, v any) bool {
		if ch, ok := doneOf(v); !ok || doneClosed(ch) {
			if evicted, loaded := m.LoadAndDelete(k); loaded && onEvict != nil {
				onEvict(evicted)
			}
		}
		return true
	})
}

func hasLiveDoneMap(m *sync.Map, doneOf func(any) (<-chan struct{}, bool)) bool {
	found := false
	m.Range(func(_, v any) bool {
		if ch, ok := doneOf(v); ok && ch != nil {
			found = true
			return false
		}
		return true
	})
	return found
}

func flowMetaDone(v any) (<-chan struct{}, bool) { fa, ok := v.(flowAttribution); return fa.done, ok }
func bypassDone(v any) (<-chan struct{}, bool)   { ch, ok := v.(<-chan struct{}); return ch, ok }
func paceDone(v any) (<-chan struct{}, bool)     { pl, ok := v.(paceLease); return pl.done, ok }

func (s *sink) sweepFinished() {
	if s == nil {
		return
	}
	s.sweepFinishedStreams()
	sweepDoneMap(&s.bypass, bypassDone, nil)
	sweepDoneMap(&s.egressPending, bypassDone, nil)
	sweepDoneMap(&s.egressObserved, bypassDone, nil)
	sweepDoneMap(&s.paceRelease, paceDone, func(v any) {
		if pl, ok := v.(paceLease); ok && pl.release != nil {
			pl.release()
		}
	})
	sweepDoneMap(&s.flowMeta, flowMetaDone, func(v any) {
		if fa, ok := v.(flowAttribution); ok {
			fa.notifier.Resolve("")
		}
	})
}

func withRewriteRecover(msg string, onPanic func(), fn func()) {
	defer func() {
		if recover() != nil {
			if onPanic != nil {
				onPanic()
			}
			log.Print(msg)
		}
	}()
	fn()
}

func applyRulesAndHooks(phase rewrite.Phase, set *rewrite.Set, hooks *HookSet, in rewrite.Input, inheritedTainted map[string]bool) rewrite.Result {
	res := set.Apply(phase, in)
	if len(inheritedTainted) > 0 {
		if res.Tainted == nil {
			res.Tainted = make(map[string]bool, len(inheritedTainted))
		}
		for k, v := range inheritedTainted {
			if v {
				res.Tainted[k] = true
			}
		}
	}
	if hooks.Len(phase) > 0 {
		hIn := in
		if phase == rewrite.PhaseRequest {
			hIn.Request = res.Request
		} else {
			hIn.Response = res.Response
		}
		hRes := hooks.Apply(phase, hIn, res.Tainted)
		if hRes.Changed {
			res.Changed = true
			if phase == rewrite.PhaseRequest {
				res.Request = hRes.Request
			} else {
				res.Response = hRes.Response
			}
		}
		res.Lines = append(res.Lines, hRes.Lines...)
	}
	return res
}

func (s *sink) Request(f *mproxy.Flow) {
	if f == nil || f.Request == nil {
		return
	}
	if nonce, present := takeReplayNonce(f.Request.Header); present && f.Request.URL != nil {
		if entry, ok := consumeReplayNonceMeta(nonce); ok {
			s.markFlowMeta(f, entry.taskID, true, entry.sourceTool, entry.notifier)
			if entry.bypassRules {
				s.markBypass(f)
				return
			}
		}
	}
	if s.t == nil || f.Request.URL == nil {
		return
	}
	if _, bypassed := s.bypass.Load(keyOf(f)); bypassed {
		return
	}
	pipe := s.t.pipelineFor(s.peekTaskID(f), f.Request.URL.Hostname())
	if !pipe.hasPhase(rewrite.PhaseRequest) {
		return
	}
	withRewriteRecover(
		fmt.Sprintf("[traffic] rewrite rules stopped on a request to %s (class %s): it is sent as the client sent it", f.Request.URL.Hostname(), rewrite.ErrClassPanic),
		nil,
		func() {
			res := pipe.apply(rewrite.PhaseRequest, rewrite.Input{Request: engineRequest(f.Request), IsBinary: rulesIsBinary})
			runTestHook("request")
			if len(res.Lines) == 0 || !s.t.snaps.reserve(keyOf(f), newEntry(f, pipe, res)) {
				return
			}
			if res.Changed {
				r := f.Request
				r.Method, r.URL, r.Header, r.Body = res.Request.Method, res.Request.URL, res.Request.Header, res.Request.Body
			}
		},
	)
}

func (s *sink) Response(f *mproxy.Flow) {
	if s == nil {
		return
	}
	s.releasePace(f)
	if f != nil {
		s.egressPending.Delete(keyOf(f))
		_, alreadyObserved := s.egressObserved.LoadAndDelete(keyOf(f))
		if f.Request != nil && f.Response != nil && !alreadyObserved {
			s.observeFlowEgress(f)
		}
	}
	if f == nil || f.Request == nil || f.Response == nil {
		if f != nil {
			s.takeAttribution(f).notifier.Resolve("")
		}
		return
	}
	meta := s.takeAttribution(f)
	if _, bypassed := s.bypass.LoadAndDelete(keyOf(f)); bypassed {
		if s.t != nil {
			s.t.recordWithMeta(f, meta)
		} else {
			meta.notifier.Resolve("")
		}
		return
	}
	snap, pipe := s.takeFlowPipeline(f, meta.taskID)
	if snap == nil && !pipe.hasPhase(rewrite.PhaseResponse) {
		s.t.recordWithMeta(f, meta)
		return
	}
	rq, lines := originalRequest(f, snap)
	rs := flowResponseView(f.Response)
	res := s.applyResponse(f, pipe, rewrite.Input{
		Request:  engineRequest(f.Request),
		Response: rewrite.Response{Status: rs.status, Header: rs.header, Body: rs.body},
		IsBinary: rulesIsBinary,
	})
	s.t.recordViewsWithMeta(rq, rs, append(lines, res.Lines...), meta)
	if res.Changed {
		f.Response.StatusCode, f.Response.Header, f.Response.Body = res.Response.Status, res.Response.Header, res.Response.Body
	}
}

func (s *sink) takeFlowPipeline(f *mproxy.Flow, taskID string) (*reqSnap, effectivePipeline) {
	snap := s.t.snaps.take(keyOf(f))
	if snap != nil {
		return snap, effectivePipeline{
			globalSet:   snap.rules,
			globalHooks: snap.hooks,
			taskSet:     snap.taskRules,
			taskHooks:   snap.taskHooks,
		}
	}
	host := ""
	if f != nil && f.Request != nil && f.Request.URL != nil {
		host = f.Request.URL.Hostname()
	}
	return nil, s.t.pipelineFor(taskID, host)
}

func (s *sink) applyResponse(f *mproxy.Flow, pipe effectivePipeline, in rewrite.Input) (res rewrite.Result) {
	if !pipe.hasPhase(rewrite.PhaseResponse) {
		return rewrite.Result{}
	}
	withRewriteRecover(
		fmt.Sprintf("[traffic] rewrite rules stopped on a response from %s (class %s): it is sent as the target sent it", f.Request.URL.Hostname(), rewrite.ErrClassPanic),
		func() { res = rewrite.Result{} },
		func() { res = pipe.apply(rewrite.PhaseResponse, in); runTestHook("response") },
	)
	return res
}

func (s *sink) rewriteStream(f *mproxy.Flow, kind, taskID string) (rq requestView, rs responseView, lines []rewrite.TraceLine, res rewrite.Result) {
	if _, bypassed := s.bypass.LoadAndDelete(keyOf(f)); bypassed {
		rq = flowRequestView(f.Request)
		if kind == "sse" {
			rs = flowResponseView(f.Response)
		}
		return rq, rs, nil, rewrite.Result{}
	}
	snap, pipe := s.takeFlowPipeline(f, taskID)
	rq, lines = originalRequest(f, snap)
	if kind == "sse" {
		rs = flowResponseView(f.Response)
	}
	cur := engineRequest(f.Request)
	if kind != "websocket" {
		res = s.applyResponse(f, pipe, rewrite.Input{Request: cur, Response: rewrite.Response{Status: rs.status, Header: rs.header}, Stream: true, IsBinary: rulesIsBinary})
		return rq, rs, append(lines, res.Lines...), res
	}
	if pipe.empty() {
		return rq, rs, lines, rewrite.Result{}
	}
	if cur.Header.Get("Upgrade") == "" {
		if cur.Header = cur.Header.Clone(); cur.Header == nil {
			cur.Header = http.Header{}
		}
		cur.Header.Set("Upgrade", "websocket")
	}
	if snap == nil {
		lines = append(lines, s.applyRequestTrace(f, pipe, cur)...)
	}
	r := s.applyResponse(f, pipe, rewrite.Input{Request: cur, Response: rewrite.Response{Status: http.StatusSwitchingProtocols}, Stream: true, IsBinary: rulesIsBinary})
	return rq, rs, append(lines, r.Lines...), rewrite.Result{}
}

func (s *sink) applyRequestTrace(f *mproxy.Flow, pipe effectivePipeline, req rewrite.Request) (lines []rewrite.TraceLine) {
	withRewriteRecover(
		fmt.Sprintf("[traffic] rewrite rules stopped on a request to %s (class %s)", f.Request.URL.Hostname(), rewrite.ErrClassPanic),
		func() { lines = nil },
		func() {
			in := rewrite.Input{Request: req, IsBinary: rulesIsBinary}
			lines = pipe.apply(rewrite.PhaseRequest, in).Lines
		},
	)
	return lines
}

func (s *sink) applyStreamResponse(f *mproxy.Flow, res rewrite.Result) {
	if res.Changed && f.Response != nil {
		f.Response.StatusCode, f.Response.Header = res.Response.Status, res.Response.Header
	}
}

func (s *sink) RequestError(f *mproxy.Flow, err error) {
	if f != nil {
		s.releasePace(f)
		_, pending := s.egressPending.LoadAndDelete(keyOf(f))
		s.egressObserved.Delete(keyOf(f))
		if err != nil && isTimeoutError(err) && !s.isFlowReplay(f) && f.Request != nil && f.Request.URL != nil {
			var latency time.Duration
			if !f.StartTime.IsZero() {
				latency = time.Since(f.StartTime)
			}
			egress.Current().ObserveResponse(egress.HostKey(f.Request.URL), 0, nil, latency, true)
		} else if pending {
			s.observeFlowEgress(f)
		}
		s.bypass.Delete(keyOf(f))
		if v, ok := s.flowMeta.LoadAndDelete(keyOf(f)); ok {
			if fa, ok := v.(flowAttribution); ok {
				fa.notifier.Resolve("")
			}
		}
		if s.t != nil {
			if snap := s.t.snaps.take(keyOf(f)); snap != nil && snap.requestRewritten() {
				ids := snap.appliedRuleIDs()
				for _, id := range ids {
					snap.rules.NoteError(id, rewrite.ErrClassTransport)
					snap.taskRules.NoteError(id, rewrite.ErrClassTransport)
				}
				log.Printf("[traffic] a request to %s rewritten by rules %v failed (class %s); the host stays intercepted", snap.host, ids, rewrite.ErrClassTransport)
				return
			}
		}
	}
	if s.t != nil {
		s.t.maybePassthrough(f, err)
	}
}

func (s *sink) StreamResponseModifier(f *mproxy.Flow, in io.Reader) (out io.Reader) {
	out = in
	defer func() {
		if recover() != nil {
			out = in
		}
	}()
	if s == nil || f == nil || !f.Stream || f.SSE != nil {
		s.releasePace(f)
		return in
	}
	s.releasePace(f)
	if _, pending := s.egressPending.LoadAndDelete(keyOf(f)); pending {
		s.observeFlowEgress(f)
	}
	s.egressObserved.Delete(keyOf(f))
	s.bypass.Delete(keyOf(f))
	if v, ok := s.flowMeta.LoadAndDelete(keyOf(f)); ok {
		if fa, ok := v.(flowAttribution); ok {
			fa.notifier.Resolve("")
		}
	}
	if s.t == nil {
		return in
	}
	if snap := s.t.snaps.take(keyOf(f)); snap != nil {
		s.t.snaps.largeResponses.Add(1)
		log.Printf("[traffic] the response to a request to %s with rewrite rules %v reached %d MiB: passed through, not recorded", snap.host, snap.appliedRuleIDs(), libraryStreamBody>>20)
	}
	return in
}

func (t *Traffic) spillTrace(lines []rewrite.TraceLine) []storedBody {
	out := make([]storedBody, len(lines))
	for i, l := range lines {
		out[i] = t.spillNoIndex(l.After, "")
	}
	return out
}

func writeTrace(tx *sql.Tx, id string, lines []rewrite.TraceLine, trace []storedBody) error {
	for _, b := range trace {
		if err := insertBlobRefs(tx, id, b.hash); err != nil {
			return &recordError{"registering blob reference", err}
		}
	}
	for i, l := range lines {
		sourceKind := l.SourceKind
		if sourceKind == "" {
			sourceKind = rewrite.SourceKindRule
		}
		var after any
		if trace[i].inline != nil {
			after = trace[i].inline
		}
		if _, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,source_kind,rule_id,hook_id,hook_version,rule_snapshot,action,field,outcome,reason,before_hash,after_hash,after_inline,after_blob)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, i, string(l.Phase), sourceKind, nullIfZero(l.RuleID), nullIfZero(l.HookID), nullIfZero(int64(l.HookVersion)),
			nullIfZero(l.RuleSnapshot), nullIfZero(l.Action), nullIfZero(l.Field), l.Outcome, l.Reason,
			nullIfZero(l.BeforeHash), nullIfZero(l.AfterHash), after, nullIfZero(trace[i].hash)); err != nil {
			return &recordError{"writing rewrite trace", err}
		}
	}
	return nil
}

func (t *Traffic) RewriteInfo(id string) (rewritten bool, ruleIDs []int64, err error) {
	if err := t.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=? AND r.outcome='applied')`, id).Scan(&rewritten); err != nil || !rewritten {
		return false, nil, err
	}
	rows, err := t.db.Query(`SELECT DISTINCT rule_id FROM exchange_rewrites WHERE exchange_id=? AND outcome='applied' AND rule_id IS NOT NULL ORDER BY rule_id`, id)
	ids, err := scanRows(rows, err, func(sc rowScanner) (int64, error) { var rid int64; return rid, sc.Scan(&rid) })
	return true, ids, err
}
