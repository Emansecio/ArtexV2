// Package rewrite implements capture-proxy rewrite rules: validation, immutable
// compiled snapshots, and atomic fail-open request/response transformations.
package rewrite

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/traffic/hookvm"
)

const (
	MaxBodySize      = 1 << 20
	MaxPatternSize   = 1 << 10
	MaxRegexOps      = 10_000
	MaxValueSize     = 1 << 20
	MaxExpansion     = 1 << 20
	snapshotValueMax = 4 << 10
)

// ErrRegexComplexity marks a regexp whose expanded NFA exceeds MaxRegexOps.
var ErrRegexComplexity = hookvm.ErrRegexComplexity

type Phase string

const (
	PhaseRequest  Phase = "request"
	PhaseResponse Phase = "response"
)

const (
	ActionSetMethod     = "set_method"
	ActionSetPathQuery  = "set_path_query"
	ActionReplaceURL    = "replace_url"
	ActionDeleteHeader  = "delete_header"
	ActionSetHeader     = "set_header"
	ActionReplaceHeader = "replace_header"
	ActionSetBody       = "set_body"
	ActionReplaceBody   = "replace_body"
	ActionSetStatus     = "set_status"
)

type HeaderMatcher struct {
	Name       string `json:"name"`
	ValueRegex string `json:"value_regex,omitempty"`
}

type Matchers struct {
	Methods       []string        `json:"methods,omitempty"`
	Host          string          `json:"host,omitempty"`
	URLRegex      string          `json:"url_regex,omitempty"`
	Headers       []HeaderMatcher `json:"headers,omitempty"`
	BodyRegex     string          `json:"body_regex,omitempty"`
	Status        []string        `json:"status,omitempty"`
	RespHeaders   []HeaderMatcher `json:"resp_headers,omitempty"`
	RespBodyRegex string          `json:"resp_body_regex,omitempty"`
}

type Action struct {
	Type      string `json:"type"`
	Name      string `json:"name,omitempty"`
	Regex     string `json:"regex,omitempty"`
	Value     string `json:"value,omitempty"`
	Sensitive bool   `json:"sensitive,omitempty"`
}

type Rule struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Phase    Phase    `json:"phase"`
	Priority int      `json:"priority"`
	Matchers Matchers `json:"matchers"`
	Actions  []Action `json:"actions"`
	Note     string   `json:"note"`
}

// Validate reports the first reason a rule cannot be saved without leaking action values.
func Validate(r Rule) error {
	_, err := compileRule(r)
	return err
}

type headerMatcher struct {
	name string
	re   *regexp.Regexp
}

type statusRange struct{ lo, hi int }

type compiledAction struct {
	typ, name, value string
	repl             compiledReplace
	status           int
	sensitive        bool
}

type compiledRule struct {
	id                   int64
	phase                Phase
	snapshot, host       string
	methods              map[string]bool
	hostGlob, reqBody    bool
	respBody             bool
	urlRe, bodyRe        *regexp.Regexp
	respBodyRe           *regexp.Regexp
	headers, respHeaders []headerMatcher
	status               []statusRange
	actions              []compiledAction
}

func compileRule(r Rule) (*compiledRule, error) {
	if strings.TrimSpace(r.Name) == "" {
		return nil, errors.New("name cannot be empty")
	}
	if r.Phase != PhaseRequest && r.Phase != PhaseResponse {
		return nil, errors.New("phase must be request or response")
	}
	c := &compiledRule{id: r.ID, phase: r.Phase}
	if err := c.compileMatchers(r.Matchers); err != nil {
		return nil, err
	}
	if len(r.Actions) == 0 {
		return nil, errors.New("a rule needs at least one action")
	}
	bodyAction := false
	for i, a := range r.Actions {
		ca, err := compileAction(r.Phase, a)
		if err != nil {
			return nil, fmt.Errorf("action %d (%s): %w", i+1, a.Type, err)
		}
		bodyAction = bodyAction || actionClass(ca.typ) == classBody
		c.actions = append(c.actions, ca)
	}
	sort.SliceStable(c.actions, func(i, j int) bool { return actionClass(c.actions[i].typ) < actionClass(c.actions[j].typ) })
	c.reqBody = c.bodyRe != nil || (r.Phase == PhaseRequest && bodyAction)
	c.respBody = r.Phase == PhaseResponse && (c.respBodyRe != nil || bodyAction)
	c.snapshot = ruleSnapshot(r)
	return c, nil
}

const (
	classTarget = iota
	classDeleteHeader
	classHeader
	classBody
	classStatus
)

var actionClasses = map[string]int{
	ActionSetMethod: classTarget, ActionSetPathQuery: classTarget, ActionReplaceURL: classTarget,
	ActionDeleteHeader: classDeleteHeader,
	ActionSetHeader:    classHeader, ActionReplaceHeader: classHeader,
	ActionSetBody: classBody, ActionReplaceBody: classBody,
	ActionSetStatus: classStatus,
}

func actionClass(typ string) int {
	if c, ok := actionClasses[typ]; ok {
		return c
	}
	return classStatus
}

func (c *compiledRule) compileMatchers(m Matchers) (err error) {
	if c.phase == PhaseRequest && (len(m.Status) > 0 || len(m.RespHeaders) > 0 || m.RespBodyRegex != "") {
		return errors.New("status, resp_headers and resp_body_regex are response-phase matchers")
	}
	if len(m.Methods) > 0 {
		c.methods = map[string]bool{}
		for _, method := range m.Methods {
			if !validToken(method) {
				return errors.New("methods: invalid method")
			}
			c.methods[strings.ToUpper(method)] = true
		}
	}
	if m.Host != "" {
		if c.host, c.hostGlob, err = compileHost(m.Host); err != nil {
			return err
		}
	}
	if c.urlRe, err = compilePattern("url_regex", m.URLRegex); err != nil {
		return err
	}
	if c.headers, err = compileHeaderMatchers("headers", m.Headers); err != nil {
		return err
	}
	if c.bodyRe, err = compilePattern("body_regex", m.BodyRegex); err != nil {
		return err
	}
	for _, s := range m.Status {
		sr, ok := parseStatus(s)
		if !ok {
			return fmt.Errorf("status: %q is neither a code (404) nor a class (4xx)", s)
		}
		c.status = append(c.status, sr)
	}
	if c.respHeaders, err = compileHeaderMatchers("resp_headers", m.RespHeaders); err != nil {
		return err
	}
	c.respBodyRe, err = compilePattern("resp_body_regex", m.RespBodyRegex)
	return err
}

func compileHost(h string) (host string, glob bool, err error) {
	h = strings.ToLower(strings.TrimSpace(h))
	if strings.HasPrefix(h, "*.") {
		h, glob = h[1:], true
	}
	if strings.TrimPrefix(h, ".") == "" || strings.ContainsAny(h, "*/ \t") {
		return "", false, errors.New("host: use an exact host name or a suffix glob such as *.example.com")
	}
	if _, _, perr := net.SplitHostPort(h); perr == nil {
		return "", false, errors.New("host: a host name without port is expected")
	}
	return h, glob, nil
}

func compilePattern(field, expr string) (*regexp.Regexp, error) {
	if expr == "" {
		return nil, nil
	}
	if len(expr) > MaxPatternSize {
		return nil, fmt.Errorf("%s: pattern longer than %d bytes", field, MaxPatternSize)
	}
	if _, _, err := hookvm.ValidateRegexComplexity(expr, MaxRegexOps); err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	return re, nil
}

func compileHeaderMatchers(field string, in []HeaderMatcher) ([]headerMatcher, error) {
	var out []headerMatcher
	for _, h := range in {
		if !validToken(h.Name) {
			return nil, fmt.Errorf("%s: invalid header name", field)
		}
		re, err := compilePattern(field, h.ValueRegex)
		if err != nil {
			return nil, err
		}
		out = append(out, headerMatcher{http.CanonicalHeaderKey(h.Name), re})
	}
	return out, nil
}

func parseStatus(s string) (statusRange, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 3 || s[0] < '1' || s[0] > '5' {
		return statusRange{}, false
	}
	if s[1:] == "xx" {
		lo := int(s[0]-'0') * 100
		return statusRange{lo, lo + 100}, true
	}
	n, err := strconv.Atoi(s)
	return statusRange{n, n + 1}, err == nil
}

func compileAction(phase Phase, a Action) (compiledAction, error) {
	ca := compiledAction{typ: a.Type, value: a.Value, sensitive: a.Sensitive}
	if len(a.Value) > MaxValueSize {
		return ca, fmt.Errorf("value longer than %d bytes", MaxValueSize)
	}
	var err error
	switch a.Type {
	case ActionSetMethod, ActionSetPathQuery, ActionReplaceURL:
		if phase != PhaseRequest {
			return ca, errors.New("request-phase action")
		}
	case ActionSetStatus:
		if phase != PhaseResponse {
			return ca, errors.New("response-phase action")
		}
	}
	switch a.Type {
	case ActionSetMethod:
		if !validToken(a.Value) || strings.EqualFold(a.Value, http.MethodConnect) {
			return ca, errors.New("value must be an HTTP method other than CONNECT")
		}
	case ActionSetPathQuery:
		if _, ok := parsePathQuery(a.Value); !ok {
			return ca, errors.New("value must start with / and be a valid request URI")
		}
	case ActionReplaceURL, ActionReplaceBody:
		var re *regexp.Regexp
		if re, err = requiredPattern(a.Regex); err == nil {
			ca.repl, err = prepareReplace(re, a.Value)
		}
	case ActionDeleteHeader:
		ca.name, err = headerTarget(a.Name)
	case ActionSetHeader:
		if ca.name, err = headerTarget(a.Name); err == nil {
			err = headerValue(a.Value)
		}
	case ActionReplaceHeader:
		if ca.name, err = headerTarget(a.Name); err == nil {
			var re *regexp.Regexp
			if re, err = requiredPattern(a.Regex); err == nil {
				if err = headerValue(a.Value); err == nil {
					ca.repl, err = prepareReplace(re, a.Value)
				}
			}
		}
	case ActionSetBody:
	case ActionSetStatus:
		n, serr := strconv.Atoi(a.Value)
		if serr != nil || n < 200 || n > 599 || !bodyAllowedForStatus(n) {
			return ca, errors.New("value must be a status from 200 to 599, except 204 and 304")
		}
		ca.status = n
	default:
		return ca, errors.New("unknown action type")
	}
	return ca, err
}

func requiredPattern(expr string) (*regexp.Regexp, error) {
	if expr == "" {
		return nil, errors.New("regex cannot be empty")
	}
	return compilePattern("regex", expr)
}

var forbiddenHeaderTargets = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true,
	"Keep-Alive": true, "Te": true, "Trailer": true, "Expect": true, "Upgrade": true,
}

func headerTarget(name string) (string, error) {
	if !validToken(name) {
		return "", errors.New("invalid header name")
	}
	if c := http.CanonicalHeaderKey(name); forbiddenHeaderTargets[c] || strings.HasPrefix(c, "Proxy-") {
		return "", fmt.Errorf("header %s cannot be rewritten", c)
	} else {
		return c, nil
	}
}

func headerValue(v string) error {
	if strings.ContainsAny(v, "\r\n\x00") {
		return errors.New("value contains a line break or a NUL byte")
	}
	return nil
}

func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// parsePathQuery restricts URL rewrites to path+query (rejecting scheme/host/protocol-relative "//").
func parsePathQuery(s string) (*url.URL, bool) {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") {
		return nil, false
	}
	u, err := url.ParseRequestURI(s)
	return u, err == nil && u.Scheme == "" && u.Host == "" && u.User == nil
}

func bodyAllowedForStatus(status int) bool {
	return !(status >= 100 && status <= 199) && status != 204 && status != 304
}
