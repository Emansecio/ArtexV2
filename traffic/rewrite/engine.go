package rewrite

import (
	"bytes"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/traffic/hookvm"
)

var expandedLen = hookvm.ExpandedLen

type Request struct {
	Method string
	URL    *url.URL
	Header http.Header
	Body   []byte
}

type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Input holds the exchange state for one phase (Stream skips response-body rules;
// nil IsBinary defaults to a NUL byte in the first 512 bytes).
type Input struct {
	Request  Request
	Response Response
	Stream   bool
	IsBinary func(contentType string, body []byte) bool
}

// Result is the outcome of one phase; rewritten objects are always fresh copies.
type Result struct {
	Request  Request
	Response Response
	Changed  bool
	Lines    []TraceLine
	Tainted  map[string]bool // fields written by sensitive actions (kept HMAC-masked in trace)
}

const (
	fieldMethod = "method"
	fieldURL    = "url"
	fieldBody   = "body"
	fieldStatus = "status"
)

var bodyDependentHeaders = []string{"Content-Length", "Etag", "Content-Md5", "Content-Encoding"}

type state struct {
	req  Request
	resp Response
}

type run struct {
	set     *Set
	phase   Phase
	in      *Input
	st      state
	tainted map[string]bool
	seen    map[int64]bool
	lines   []TraceLine
	changed bool
}

// Apply runs a phase's rules as a pipeline; each rule is atomic and fails open.
func (s *Set) Apply(phase Phase, in Input) Result {
	res := Result{Request: in.Request, Response: in.Response}
	if s.Len(phase) == 0 {
		return res
	}
	x := &run{set: s, phase: phase, in: &in, st: state{in.Request, in.Response}, tainted: map[string]bool{}, seen: map[int64]bool{}}
	if x.st.req.URL == nil {
		x.st.req.URL = &url.URL{}
	}
	upgrade := len(in.Request.Header.Values("Upgrade")) > 0
	for _, r := range s.rules(phase) {
		x.applyRule(r, upgrade)
	}
	// Trace keeps After body only for the last applied body action of the phase.
	last := -1
	for i, l := range x.lines {
		if l.Field == fieldBody && l.Outcome == OutcomeApplied {
			last = i
		}
	}
	for i := range x.lines {
		if x.lines[i].Field == fieldBody && i != last {
			x.lines[i].After = nil
		}
	}
	res.Lines = x.lines
	if len(x.tainted) > 0 {
		res.Tainted = x.tainted
	}
	if x.changed {
		res.Changed, res.Request, res.Response = true, x.st.req, x.st.resp
	}
	return res
}

func (x *run) applyRule(r *compiledRule, upgrade bool) {
	defer func() {
		if recover() != nil {
			x.fail(r, "", "", ErrClassPanic)
		}
	}()
	if !r.matchHead(&x.st) {
		return
	}
	if upgrade {
		x.skip(r, ReasonStream)
		return
	}
	if reason := x.ineligible(r); reason != "" {
		x.skip(r, reason)
		return
	}
	if !r.matchBody(&x.st) {
		return
	}
	if r.writesConnectionHeader(*x.header(&x.st)) {
		x.skip(r, ReasonConnectionHeader)
		return
	}
	w := work{x: x, st: x.st}
	for i := range r.actions {
		a := &r.actions[i]
		if class := w.exec(a); class != "" {
			x.fail(r, a.typ, a.field(), class)
			return
		}
	}
	if len(w.lines) == 0 {
		return
	}
	x.st, x.changed = w.st, true
	for _, f := range w.taint {
		x.tainted[f] = true
	}
	for _, l := range w.lines {
		x.emit(r, l)
	}
}

func (x *run) skip(r *compiledRule, reason string) {
	x.emit(r, TraceLine{Outcome: OutcomeSkipped, Reason: reason})
}

func (x *run) fail(r *compiledRule, action, field, class string) {
	x.set.errors.Record(r.id, class)
	x.emit(r, TraceLine{Action: action, Field: field, Outcome: OutcomeError, Reason: class})
}

func (x *run) emit(r *compiledRule, l TraceLine) {
	l.Phase, l.RuleID = x.phase, r.id
	if !x.seen[r.id] {
		x.seen[r.id] = true
		l.RuleSnapshot = r.snapshot
	}
	x.lines = append(x.lines, l)
}

func (x *run) header(st *state) *http.Header {
	if x.phase == PhaseRequest {
		return &st.req.Header
	}
	return &st.resp.Header
}

func (x *run) body(st *state) *[]byte {
	if x.phase == PhaseRequest {
		return &st.req.Body
	}
	return &st.resp.Body
}

func (x *run) hash(b []byte, secret bool) string {
	if secret {
		return x.set.fingerprint(b)
	}
	return sha256Hex(b)
}

func (x *run) ineligible(r *compiledRule) string {
	if r.respBody {
		if x.in.Stream {
			return ReasonStream
		}
		if x.st.req.Method == http.MethodHead || !bodyAllowedForStatus(x.st.resp.Status) {
			return ReasonNoBodyAllowed
		}
		if reason := x.bodyIneligible(x.st.resp.Header, x.st.resp.Body); reason != "" {
			return reason
		}
	}
	if r.reqBody {
		return x.bodyIneligible(x.st.req.Header, x.st.req.Body)
	}
	return ""
}

func (x *run) bodyIneligible(h http.Header, body []byte) string {
	if len(body) > MaxBodySize {
		return ReasonBodyTooLarge
	}
	if ce := strings.TrimSpace(h.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return ReasonContentEncoding
	}
	binary := x.in.IsBinary
	if binary == nil {
		binary = func(_ string, b []byte) bool { return bytes.IndexByte(b[:min(len(b), 512)], 0) >= 0 }
	}
	if binary(h.Get("Content-Type"), body) {
		return ReasonBinary
	}
	return ""
}

func (r *compiledRule) matchHead(st *state) bool {
	if r.methods != nil && !r.methods[strings.ToUpper(st.req.Method)] {
		return false
	}
	if r.host != "" {
		h := strings.ToLower(st.req.URL.Hostname())
		if r.hostGlob && (len(h) == len(r.host) || !strings.HasSuffix(h, r.host)) || !r.hostGlob && h != r.host {
			return false
		}
	}
	if r.status != nil && !slices.ContainsFunc(r.status, func(s statusRange) bool { return st.resp.Status >= s.lo && st.resp.Status < s.hi }) {
		return false
	}
	if !matchHeaders(r.headers, st.req.Header) || !matchHeaders(r.respHeaders, st.resp.Header) {
		return false
	}
	return r.urlRe == nil || r.urlRe.MatchString(st.req.URL.RequestURI())
}

func matchHeaders(ms []headerMatcher, h http.Header) bool {
	for _, m := range ms {
		values := h.Values(m.name)
		if len(values) == 0 || (m.re != nil && !slices.ContainsFunc(values, m.re.MatchString)) {
			return false
		}
	}
	return true
}

func (r *compiledRule) matchBody(st *state) bool {
	return (r.bodyRe == nil || r.bodyRe.Match(st.req.Body)) && (r.respBodyRe == nil || r.respBodyRe.Match(st.resp.Body))
}

func (r *compiledRule) writesConnectionHeader(h http.Header) bool {
	for _, a := range r.actions {
		if a.name != "" && HasConnectionHeader(h, a.name) {
			return true
		}
	}
	return false
}

func (a *compiledAction) field() string {
	switch actionClass(a.typ) {
	case classTarget:
		if a.typ == ActionSetMethod {
			return fieldMethod
		}
		return fieldURL
	case classDeleteHeader, classHeader:
		return "header:" + a.name
	case classBody:
		return fieldBody
	}
	return fieldStatus
}

type work struct {
	x         *run
	st        state
	ownHeader bool
	lines     []TraceLine
	taint     []string
}

func (w *work) exec(a *compiledAction) string {
	switch a.typ {
	case ActionSetMethod:
		if old := w.st.req.Method; old != a.value {
			w.note(a, []byte(old), true, []byte(a.value), true)
			w.st.req.Method = a.value
		}
	case ActionSetPathQuery, ActionReplaceURL:
		before, after := w.st.req.URL.RequestURI(), a.value
		if a.typ == ActionReplaceURL {
			out, ok := a.repl.replace([]byte(before))
			if !ok {
				return ErrClassExpansion
			}
			after = string(out)
		}
		if after == before {
			return ""
		}
		pq, ok := parsePathQuery(after)
		if !ok {
			return ErrClassInvalidURL
		}
		nu := *w.st.req.URL
		nu.Path, nu.RawPath, nu.RawQuery, nu.ForceQuery = pq.Path, pq.RawPath, pq.RawQuery, pq.ForceQuery
		w.note(a, []byte(before), true, []byte(nu.RequestURI()), true)
		w.st.req.URL = &nu
	case ActionDeleteHeader, ActionSetHeader, ActionReplaceHeader:
		old := w.x.header(&w.st).Values(a.name)
		var next []string
		switch a.typ {
		case ActionSetHeader:
			next = []string{a.value}
		case ActionReplaceHeader:
			for _, v := range old {
				out, ok := a.repl.replace([]byte(v))
				if !ok {
					return ErrClassExpansion
				}
				next = append(next, string(out))
			}
		}
		if slices.Equal(old, next) {
			return ""
		}
		w.note(a, []byte(strings.Join(old, "\n")), len(old) > 0, []byte(strings.Join(next, "\n")), len(next) > 0)
		if h := w.header(); len(next) == 0 {
			h.Del(a.name)
		} else {
			h[a.name] = next
		}
	case ActionSetBody, ActionReplaceBody:
		body, next := w.x.body(&w.st), []byte(a.value)
		if a.typ == ActionReplaceBody {
			out, ok := a.repl.replace(*body)
			if !ok {
				return ErrClassExpansion
			}
			next = out
		}
		if bytes.Equal(*body, next) {
			return ""
		}
		w.note(a, *body, true, next, true)
		*body = next
		h := w.header()
		for _, name := range bodyDependentHeaders {
			h.Del(name)
		}
	case ActionSetStatus:
		if old := w.st.resp.Status; old != a.status {
			w.note(a, []byte(strconv.Itoa(old)), true, []byte(a.value), true)
			w.st.resp.Status = a.status
		}
	}
	return ""
}

func (w *work) header() http.Header {
	p := w.x.header(&w.st)
	if !w.ownHeader {
		if *p == nil {
			*p = http.Header{}
		} else {
			*p = p.Clone()
		}
		w.ownHeader = true
	}
	return *p
}

func (w *work) note(a *compiledAction, before []byte, hadBefore bool, after []byte, hasAfter bool) {
	field := a.field()
	tainted := w.x.tainted[field] || slices.Contains(w.taint, field)
	secret := tainted || a.sensitive
	l := TraceLine{Action: a.typ, Field: field, Outcome: OutcomeApplied}
	if hadBefore {
		l.BeforeHash = w.x.hash(before, tainted)
	}
	if hasAfter {
		l.AfterHash = w.x.hash(after, secret)
		if !secret {
			l.After = after
		}
	}
	if a.sensitive && !tainted {
		w.taint = append(w.taint, field)
	}
	w.lines = append(w.lines, l)
}

type compiledReplace struct {
	re, reNext         *regexp.Regexp
	template           string
	tmpl               []byte
	subexpNames        []string
	hasDollar, hasLeft bool
	mustBeginText      bool
}

func prepareReplace(re *regexp.Regexp, template string) (compiledReplace, error) {
	cr := compiledReplace{re: re, template: template, hasDollar: strings.Contains(template, "$")}
	cr.hasLeft, cr.mustBeginText = hookvm.RegexLeftContext(re.String())
	if cr.hasDollar {
		cr.subexpNames, cr.tmpl = re.SubexpNames(), []byte(template)
	}
	if cr.hasLeft && !cr.mustBeginText {
		reNext, err := regexp.Compile(`(?s:\A.+?)(` + re.String() + `)`)
		if err != nil {
			return compiledReplace{}, err
		}
		cr.reNext = reNext
	}
	return cr, nil
}

// expandReplace is regexp.ReplaceAll bounded by MaxExpansion, scanning incrementally.
func expandReplace(re *regexp.Regexp, src []byte, template string) ([]byte, bool) {
	cr, err := prepareReplace(re, template)
	if err != nil {
		return nil, false
	}
	return cr.replace(src)
}

func (cr *compiledReplace) replace(src []byte) ([]byte, bool) {
	find := func(b []byte) []int {
		if cr.hasDollar {
			return cr.re.FindSubmatchIndex(b)
		}
		return cr.re.FindIndex(b)
	}
	shift := func(m []int, off int) {
		for i := range m {
			if m[i] >= 0 {
				m[i] += off
			}
		}
	}
	var dst []byte
	appendBounded := func(b []byte) bool {
		if len(b) > MaxExpansion-len(dst) {
			return false
		}
		dst = append(dst, b...)
		return true
	}
	matched, lastMatchEnd, searchPos := false, 0, 0
	for searchPos <= len(src) {
		var m []int
		switch {
		case searchPos == 0:
			m = find(src)
		case cr.mustBeginText:
		case !cr.hasLeft:
			m = find(src[searchPos:])
			shift(m, searchPos)
		default:
			_, prevWidth := utf8.DecodeLastRune(src[:searchPos])
			base := searchPos - prevWidth
			if full := cr.reNext.FindSubmatchIndex(src[base:]); len(full) >= 4 {
				m = full[2:]
				shift(m, base)
			}
		}
		if len(m) == 0 {
			break
		}
		matched = true
		if !appendBounded(src[lastMatchEnd:m[0]]) {
			return nil, false
		}
		if m[1] > lastMatchEnd || m[0] == 0 {
			if !cr.hasDollar {
				if !appendBounded([]byte(cr.template)) {
					return nil, false
				}
			} else if _, ok := hookvm.ExpandedLen(cr.subexpNames, cr.template, m, int64(MaxExpansion-len(dst))); !ok {
				return nil, false
			} else if dst = cr.re.Expand(dst, cr.tmpl, src, m); len(dst) > MaxExpansion {
				return nil, false
			}
		}
		lastMatchEnd = m[1]
		_, width := utf8.DecodeRune(src[searchPos:])
		searchPos = max(m[1], searchPos+max(width, 1))
	}
	if !matched {
		return src, true
	}
	if !appendBounded(src[lastMatchEnd:]) {
		return nil, false
	}
	return dst, true
}
