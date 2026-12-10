package traffic

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/traffic/hookvm"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

const (
	TamperHooksEnabledEnv      = "ARTEX_TAMPER_HOOKS_ENABLED"
	DefaultHookTimeout         = 25 * time.Millisecond
	DefaultPhaseHookTimeout    = 100 * time.Millisecond
	DefaultHookTimeoutMaxCount = 3
)

func TamperHooksEnabledFromEnv() bool {
	val, _, ok := parseEnvBool(TamperHooksEnabledEnv)
	return ok && val
}

// TaskTamperHooksEnabledFromEnv reports whether task-scoped HookVM tamper hooks
// execute in the live proxy. Unlike global tamper hooks (opt-in), task-scoped
// hooks default to true because HookVM is stateless, deterministic, and bounded;
// setting ARTEX_TAMPER_HOOKS_ENABLED=0/false explicitly disables them.
func TaskTamperHooksEnabledFromEnv() bool {
	val, set, ok := parseEnvBool(TamperHooksEnabledEnv)
	if !set || !ok {
		return true
	}
	return val
}

type HookDef struct {
	ID                         int64
	Name, Source, SourceSHA256 string
	Note                       string
	Enabled                    bool
	Phase                      rewrite.Phase
	Priority, Version          int
	Matchers                   rewrite.Matchers
}

type compiledHook struct {
	id                int64
	name, snapshot    string
	phase             rewrite.Phase
	priority, version int
	matchers          *rewrite.CompiledMatchers
	prog              *hookvm.Program
	timeouts          atomic.Int64
	tripped           atomic.Bool
}

// HookTripNotice describes a HookVM hook auto-disabled by the timeout circuit breaker.
type HookTripNotice struct {
	HookID   int64         `json:"hook_id"`
	HookName string        `json:"hook_name"`
	Phase    rewrite.Phase `json:"phase"`
	Timeouts int64         `json:"timeouts"`
	Message  string        `json:"message"`
}

type HookSet struct {
	req, resp                 []*compiledHook
	traceKey                  []byte
	errors                    *rewrite.ErrorLog
	hookTimeout, phaseTimeout time.Duration
	maxSteps                  int
	maxMemory                 int64
	maxTimeouts               int64
	tripMu                    sync.Mutex
	onTrip                    func(HookTripNotice)
	tripNotices               []HookTripNotice
}

func newHookSet(traceKey []byte) *HookSet {
	return &HookSet{
		traceKey: append([]byte(nil), traceKey...), errors: &rewrite.ErrorLog{},
		hookTimeout: DefaultHookTimeout, phaseTimeout: DefaultPhaseHookTimeout,
		maxSteps: hookvm.DefaultMaxSteps, maxMemory: hookvm.DefaultMaxMemory,
		maxTimeouts: DefaultHookTimeoutMaxCount,
	}
}

func ValidateHookDef(def HookDef) error {
	_, err := compileHookDef(def)
	return err
}

func compileHookDef(def HookDef) (*compiledHook, error) {
	if strings.TrimSpace(def.Name) == "" {
		return nil, errors.New("name cannot be empty")
	}
	if def.Phase != rewrite.PhaseRequest && def.Phase != rewrite.PhaseResponse {
		return nil, errors.New("phase must be request or response")
	}
	cm, err := rewrite.CompileMatchers(def.Phase, def.Matchers)
	if err != nil {
		return nil, fmt.Errorf("matchers: %w", err)
	}
	prog, err := hookvm.Compile(string(def.Phase), def.Source)
	if err != nil {
		return nil, err
	}
	sha := def.SourceSHA256
	if sha == "" {
		sha = rewrite.SHA256Hex([]byte(def.Source))
	}
	ver := defaultOr(def.Version, 1)
	snap, _ := json.Marshal(map[string]any{"kind": rewrite.SourceKindHook, "id": def.ID, "name": def.Name, "version": ver, "sha256": sha})
	return &compiledHook{id: def.ID, name: def.Name, snapshot: string(snap), phase: def.Phase, priority: def.Priority, version: ver, matchers: cm, prog: prog}, nil
}

func CompileHooks(defs []HookDef, traceKey []byte) (*HookSet, map[int64]string) {
	sorted := slices.Clone(defs)
	slices.SortFunc(sorted, func(a, b HookDef) int {
		if c := cmp.Compare(a.Priority, b.Priority); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	hs, loadErrors := newHookSet(traceKey), map[int64]string{}
	for _, d := range sorted {
		if !d.Enabled {
			continue
		}
		ch, err := compileHookDef(d)
		if err != nil {
			loadErrors[d.ID] = err.Error()
			continue
		}
		if ch.phase == rewrite.PhaseRequest {
			hs.req = append(hs.req, ch)
		} else {
			hs.resp = append(hs.resp, ch)
		}
	}
	return hs, loadErrors
}

func (s *HookSet) Len(phase rewrite.Phase) int {
	if s == nil {
		return 0
	}
	if phase == rewrite.PhaseRequest {
		return len(s.req)
	}
	return len(s.resp)
}

func (s *HookSet) LastError(id int64) *rewrite.LastError {
	if s == nil {
		return nil
	}
	if e, ok := s.errors.Get(id); ok {
		return &e
	}
	return nil
}

// OnCircuitTrip registers a callback invoked once when a hook exceeds maxTimeouts
// (>3 by default) and is auto-disabled by the circuit breaker.
func (s *HookSet) OnCircuitTrip(fn func(HookTripNotice)) {
	if s == nil {
		return
	}
	s.tripMu.Lock()
	s.onTrip = fn
	s.tripMu.Unlock()
}

// SetTimeoutsForTest overrides per-hook and per-phase timeouts in tests.
func (s *HookSet) SetTimeoutsForTest(hookTimeout, phaseTimeout time.Duration) {
	if s == nil {
		return
	}
	if hookTimeout > 0 {
		s.hookTimeout = hookTimeout
	}
	if phaseTimeout > 0 {
		s.phaseTimeout = phaseTimeout
	}
}

// IsTripped reports whether hook id has been auto-disabled due to repeated timeouts.
func (s *HookSet) IsTripped(id int64) bool {
	if s == nil {
		return false
	}
	for _, h := range s.req {
		if h.id == id && h.tripped.Load() {
			return true
		}
	}
	for _, h := range s.resp {
		if h.id == id && h.tripped.Load() {
			return true
		}
	}
	return false
}

// DrainTripNotices returns and clears any pending circuit-breaker notifications for workers.
func (s *HookSet) DrainTripNotices() []HookTripNotice {
	if s == nil {
		return nil
	}
	s.tripMu.Lock()
	defer s.tripMu.Unlock()
	if len(s.tripNotices) == 0 {
		return nil
	}
	out := s.tripNotices
	s.tripNotices = nil
	return out
}

func (s *HookSet) recordHookTimeout(h *compiledHook, phase rewrite.Phase) bool {
	if s == nil || h == nil {
		return false
	}
	limit := s.maxTimeouts
	if limit <= 0 {
		limit = DefaultHookTimeoutMaxCount
	}
	cnt := h.timeouts.Add(1)
	if cnt <= limit {
		return false
	}
	if h.tripped.CompareAndSwap(false, true) {
		msg := fmt.Sprintf("tamper hook %q (id=%d, phase=%s) auto-disabled after %d timeouts (> %d limit); circuit breaker open", h.name, h.id, phase, cnt, limit)
		log.Printf("[traffic] %s", msg)
		if h.id != 0 {
			s.errors.Record(h.id, "circuit_open")
		}
		notice := HookTripNotice{
			HookID:   h.id,
			HookName: h.name,
			Phase:    phase,
			Timeouts: cnt,
			Message:  msg,
		}
		s.tripMu.Lock()
		s.tripNotices = append(s.tripNotices, notice)
		cb := s.onTrip
		s.tripMu.Unlock()
		if cb != nil {
			cb(notice)
		}
		return true
	}
	return false
}

func DryRunHook(def HookDef, in rewrite.Input, traceKey []byte) (rewrite.Result, error) {
	ch, err := compileHookDef(def)
	if err != nil {
		return rewrite.Result{}, err
	}
	hs := newHookSet(traceKey)
	if ch.phase == rewrite.PhaseRequest {
		hs.req = []*compiledHook{ch}
	} else {
		hs.resp = []*compiledHook{ch}
	}
	return hs.Apply(ch.phase, in, nil), nil
}

func (s *HookSet) Apply(phase rewrite.Phase, in rewrite.Input, tainted map[string]bool) rewrite.Result {
	res := rewrite.Result{Request: in.Request, Response: in.Response}
	if s.Len(phase) == 0 {
		return res
	}
	hooks := s.req
	if phase == rewrite.PhaseResponse {
		hooks = s.resp
	}
	curReq, curResp := in.Request, in.Response
	if curReq.URL == nil {
		curReq.URL = &url.URL{}
	}
	upgrade := len(in.Request.Header.Values("Upgrade")) > 0
	phaseDeadline := time.Now().Add(defaultOr(s.phaseTimeout, DefaultPhaseHookTimeout))

	var lines []rewrite.TraceLine
	changed := false
	for _, h := range hooks {
		if h.tripped.Load() {
			lines = append(lines, hookTraceEvent(h, phase, rewrite.OutcomeSkipped, "circuit_open"))
			continue
		}
		if !h.matchers.MatchHead(curReq, curResp) {
			continue
		}
		if upgrade {
			lines = append(lines, hookTraceEvent(h, phase, rewrite.OutcomeSkipped, rewrite.ReasonStream))
			continue
		}
		if reason := hookBodyIneligible(phase, in, curReq, curResp); reason != "" {
			lines = append(lines, hookTraceEvent(h, phase, rewrite.OutcomeSkipped, reason))
			continue
		}
		if !h.matchers.MatchBody(curReq, curResp) {
			continue
		}
		remaining := time.Until(phaseDeadline)
		if remaining <= 0 {
			if h.id != 0 {
				s.errors.Record(h.id, "timeout")
			}
			lines = append(lines, hookTraceEvent(h, phase, rewrite.OutcomeError, "timeout"))
			if s.recordHookTimeout(h, phase) {
				lines = append(lines, hookTraceEvent(h, phase, rewrite.OutcomeSkipped, "circuit_open"))
			}
			continue
		}
		timeout := min(remaining, defaultOr(s.hookTimeout, DefaultHookTimeout))
		nextReq, nextResp, hLines, errClass := s.runOne(h, phase, curReq, curResp, tainted, timeout)
		if errClass != "" {
			if h.id != 0 {
				s.errors.Record(h.id, errClass)
			}
			lines = append(lines, hookTraceEvent(h, phase, rewrite.OutcomeError, errClass))
			if errClass == "timeout" && s.recordHookTimeout(h, phase) {
				lines = append(lines, hookTraceEvent(h, phase, rewrite.OutcomeSkipped, "circuit_open"))
			}
			continue
		}
		if len(hLines) > 0 {
			curReq, curResp, changed = nextReq, nextResp, true
			lines = append(lines, hLines...)
		}
	}
	res.Lines = lines
	if changed {
		res.Changed, res.Request, res.Response = true, curReq, curResp
	}
	return res
}

func hookBodyIneligible(phase rewrite.Phase, in rewrite.Input, req rewrite.Request, resp rewrite.Response) string {
	isBin := in.IsBinary
	if isBin == nil {
		isBin = func(_ string, b []byte) bool { return bytes.IndexByte(b[:min(len(b), 512)], 0) >= 0 }
	}
	check := func(h http.Header, body []byte) string {
		if len(body) > rewrite.MaxBodySize {
			return rewrite.ReasonBodyTooLarge
		}
		if ce := strings.TrimSpace(h.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
			return rewrite.ReasonContentEncoding
		}
		if isBin(h.Get("Content-Type"), body) {
			return rewrite.ReasonBinary
		}
		return ""
	}
	if phase == rewrite.PhaseRequest {
		return check(req.Header, req.Body)
	}
	if in.Stream {
		return rewrite.ReasonStream
	}
	if req.Method == http.MethodHead || !rewrite.BodyAllowedForStatus(resp.Status) {
		return rewrite.ReasonNoBodyAllowed
	}
	return check(resp.Header, resp.Body)
}

func (s *HookSet) runOne(h *compiledHook, phase rewrite.Phase, req rewrite.Request, resp rewrite.Response, tainted map[string]bool, timeout time.Duration) (rewrite.Request, rewrite.Response, []rewrite.TraceLine, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	initPath := req.URL.EscapedPath()
	if initPath == "" {
		initPath = "/"
	}
	initQuery := req.URL.RawQuery
	vmReq := &hookvm.Request{
		Scheme: req.URL.Scheme, Host: req.URL.Hostname(), Port: req.URL.Port(),
		Method: req.Method, Path: initPath, RawQuery: initQuery,
		Headers: cloneHeaderMap(req.Header),
	}
	opts := hookvm.RunOptions{MaxSteps: s.maxSteps, MaxMemory: s.maxMemory}
	if phase == rewrite.PhaseRequest {
		vmReq.Body = append([]byte(nil), req.Body...)
		if err := h.prog.RunRequest(ctx, vmReq, opts); err != nil {
			return req, resp, nil, classifyHookErr(err)
		}
		return s.commitRequest(h, req, resp, vmReq, initPath, initQuery, tainted)
	}
	// Response phase treats vmReq as strictly read-only, so req.Body can be shared.
	vmReq.Body = req.Body
	vmResp := &hookvm.Response{Status: resp.Status, Headers: cloneHeaderMap(resp.Header), Body: append([]byte(nil), resp.Body...)}
	if err := h.prog.RunResponse(ctx, vmReq, vmResp, opts); err != nil {
		return req, resp, nil, classifyHookErr(err)
	}
	return s.commitResponse(h, req, resp, vmResp, tainted)
}

func headersIdentical(orig http.Header, mutated map[string][]string) bool {
	if len(orig) != len(mutated) {
		return false
	}
	for k, ov := range orig {
		if mv, ok := mutated[k]; !ok || !slices.Equal(ov, mv) {
			return false
		}
	}
	return true
}

func cloneOrEmptyHeader(h http.Header) http.Header {
	if c := h.Clone(); c != nil {
		return c
	}
	return http.Header{}
}

func commitHookBody(dstHeader http.Header, dstBody *[]byte, newBody []byte) string {
	if len(newBody) > rewrite.MaxBodySize {
		return "body_too_large"
	}
	*dstBody = append([]byte(nil), newBody...)
	for _, hdr := range rewrite.BodyDependentHeaders() {
		dstHeader.Del(hdr)
	}
	return ""
}

func (s *HookSet) commitHeadersAndBody(
	h *compiledHook, phase rewrite.Phase,
	origHdr http.Header, vmHdr map[string][]string, dstHdr http.Header,
	origBody, vmBody []byte, dstBody *[]byte,
	tainted map[string]bool, lines *[]rewrite.TraceLine, headersChanged, bodyChanged bool,
) string {
	if headersChanged {
		hdrLines, errClass := s.diffAndValidateHeaders(h, phase, origHdr, vmHdr, dstHdr, tainted, len(*lines) == 0)
		if errClass != "" {
			return errClass
		}
		*lines = append(*lines, hdrLines...)
	}
	if bodyChanged {
		if errClass := commitHookBody(dstHdr, dstBody, vmBody); errClass != "" {
			return errClass
		}
		*lines = append(*lines, s.makeAppliedLine(h, phase, len(*lines) == 0, "body", origBody, *dstBody, tainted["body"]))
	}
	return ""
}

func (s *HookSet) commitRequest(h *compiledHook, origReq rewrite.Request, origResp rewrite.Response, vmReq *hookvm.Request, initPath, initQuery string, tainted map[string]bool) (rewrite.Request, rewrite.Response, []rewrite.TraceLine, string) {
	headersChanged, bodyChanged := !headersIdentical(origReq.Header, vmReq.Headers), !bytes.Equal(vmReq.Body, origReq.Body)
	if vmReq.Method == origReq.Method && vmReq.Path == initPath && vmReq.RawQuery == initQuery && !headersChanged && !bodyChanged {
		return origReq, origResp, nil, ""
	}
	nextReq := origReq
	nextReq.Header = cloneOrEmptyHeader(origReq.Header)
	var lines []rewrite.TraceLine
	emit := func(field string, before, after []byte) {
		lines = append(lines, s.makeAppliedLine(h, rewrite.PhaseRequest, len(lines) == 0, field, before, after, tainted[field]))
	}
	if vmReq.Method != origReq.Method {
		if !rewrite.ValidToken(vmReq.Method) || strings.EqualFold(vmReq.Method, http.MethodConnect) {
			return origReq, origResp, nil, "forbidden_method"
		}
		nextReq.Method = vmReq.Method
		emit("method", []byte(origReq.Method), []byte(vmReq.Method))
	}
	if vmReq.Path != initPath || vmReq.RawQuery != initQuery {
		origURI, wantURI := origReq.URL.RequestURI(), vmReq.Path
		if vmReq.RawQuery != "" {
			wantURI += "?" + vmReq.RawQuery
		}
		u, ok := rewrite.ParsePathQuery(wantURI)
		if !ok {
			return origReq, origResp, nil, rewrite.ErrClassInvalidURL
		}
		cp := *origReq.URL
		cp.Path, cp.RawPath, cp.RawQuery, cp.ForceQuery = u.Path, u.RawPath, u.RawQuery, u.ForceQuery
		if cp.RequestURI() != origURI {
			nextReq.URL = &cp
			emit("url", []byte(origURI), []byte(cp.RequestURI()))
		}
	}
	if errClass := s.commitHeadersAndBody(h, rewrite.PhaseRequest, origReq.Header, vmReq.Headers, nextReq.Header, origReq.Body, vmReq.Body, &nextReq.Body, tainted, &lines, headersChanged, bodyChanged); errClass != "" {
		return origReq, origResp, nil, errClass
	}
	return nextReq, origResp, lines, ""
}

func (s *HookSet) commitResponse(h *compiledHook, origReq rewrite.Request, origResp rewrite.Response, vmResp *hookvm.Response, tainted map[string]bool) (rewrite.Request, rewrite.Response, []rewrite.TraceLine, string) {
	headersChanged, bodyChanged := !headersIdentical(origResp.Header, vmResp.Headers), !bytes.Equal(vmResp.Body, origResp.Body)
	if !headersChanged && !bodyChanged && vmResp.Status == origResp.Status {
		return origReq, origResp, nil, ""
	}
	nextResp := origResp
	nextResp.Header = cloneOrEmptyHeader(origResp.Header)
	var lines []rewrite.TraceLine
	if errClass := s.commitHeadersAndBody(h, rewrite.PhaseResponse, origResp.Header, vmResp.Headers, nextResp.Header, origResp.Body, vmResp.Body, &nextResp.Body, tainted, &lines, headersChanged, bodyChanged); errClass != "" {
		return origReq, origResp, nil, errClass
	}
	if vmResp.Status != origResp.Status {
		if vmResp.Status < 200 || vmResp.Status > 599 || !rewrite.BodyAllowedForStatus(vmResp.Status) {
			return origReq, origResp, nil, "invalid_status"
		}
		nextResp.Status = vmResp.Status
		lines = append(lines, s.makeAppliedLine(h, rewrite.PhaseResponse, len(lines) == 0, "status", []byte(strconv.Itoa(origResp.Status)), []byte(strconv.Itoa(vmResp.Status)), tainted["status"]))
	}
	return origReq, nextResp, lines, ""
}

func (s *HookSet) diffAndValidateHeaders(h *compiledHook, phase rewrite.Phase, orig http.Header, mutated map[string][]string, dst http.Header, tainted map[string]bool, firstLine bool) ([]rewrite.TraceLine, string) {
	canonMut, allKeys := http.Header{}, map[string]bool{}
	for _, k := range slices.Sorted(maps.Keys(mutated)) {
		ck := http.CanonicalHeaderKey(k)
		canonMut[ck] = append(canonMut[ck], mutated[k]...)
		allKeys[ck] = true
	}
	for k := range orig {
		allKeys[http.CanonicalHeaderKey(k)] = true
	}
	var lines []rewrite.TraceLine
	for _, k := range slices.Sorted(maps.Keys(allKeys)) {
		oldVals, newVals := orig.Values(k), canonMut.Values(k)
		if slices.Equal(oldVals, newVals) {
			continue
		}
		ck, err := rewrite.ValidateHeaderTarget(k)
		if err != nil || strings.EqualFold(ck, replayNonceHeader) || rewrite.HasConnectionHeader(orig, ck) {
			return nil, "forbidden_header"
		}
		for _, v := range newVals {
			if err := rewrite.ValidateHeaderValue(v); err != nil {
				return nil, "invalid_header"
			}
		}
		if len(newVals) == 0 {
			dst.Del(ck)
		} else {
			dst[ck] = append([]string(nil), newVals...)
		}
		field := "header:" + ck
		lines = append(lines, s.makeAppliedLine(h, phase, firstLine && len(lines) == 0, field, []byte(strings.Join(oldVals, "\n")), []byte(strings.Join(newVals, "\n")), tainted[field]))
	}
	return lines, ""
}

func (s *HookSet) makeAppliedLine(h *compiledHook, phase rewrite.Phase, includeSnap bool, field string, before, after []byte, masked bool) rewrite.TraceLine {
	l := rewrite.TraceLine{
		Phase: phase, SourceKind: rewrite.SourceKindHook, HookID: h.id,
		HookVersion: h.version, Action: "hook", Field: field, Outcome: rewrite.OutcomeApplied,
	}
	if includeSnap {
		l.RuleSnapshot = h.snapshot
	}
	if masked {
		l.BeforeHash, l.AfterHash = rewrite.Fingerprint(s.traceKey, before), rewrite.Fingerprint(s.traceKey, after)
	} else {
		l.BeforeHash, l.AfterHash, l.After = rewrite.SHA256Hex(before), rewrite.SHA256Hex(after), append([]byte(nil), after...)
	}
	return l
}

func hookTraceEvent(h *compiledHook, phase rewrite.Phase, outcome, reason string) rewrite.TraceLine {
	return rewrite.TraceLine{
		Phase: phase, SourceKind: rewrite.SourceKindHook, HookID: h.id, HookVersion: h.version,
		RuleSnapshot: h.snapshot, Action: "hook", Outcome: outcome, Reason: reason,
	}
}

var hookErrClasses = []struct {
	err   error
	class string
}{
	{hookvm.ErrTimeout, "timeout"}, {hookvm.ErrStepLimit, "step_limit"},
	{hookvm.ErrMemoryLimit, "memory_limit"}, {hookvm.ErrForbiddenMutation, "forbidden_mutation"},
	{hookvm.ErrCallDepth, "call_depth"},
}

func classifyHookErr(err error) string {
	var pe *hookvm.PanicError
	if errors.As(err, &pe) {
		return rewrite.ErrClassPanic
	}
	for _, c := range hookErrClasses {
		if errors.Is(err, c.err) {
			return c.class
		}
	}
	return "hook_error"
}

func cloneHeaderMap(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, vs := range h {
		out[http.CanonicalHeaderKey(k)] = append([]string(nil), vs...)
	}
	return out
}
