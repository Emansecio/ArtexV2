package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

type OracleVerdict string

const (
	OracleProven        OracleVerdict = "proven"
	OracleDisproved     OracleVerdict = "disproved"
	OracleInconclusive  OracleVerdict = "inconclusive"
	OracleNotApplicable OracleVerdict = "not_applicable"
)

type OracleResult struct {
	Class        string        `json:"class"`
	Oracle       string        `json:"oracle"`
	Verdict      OracleVerdict `json:"verdict"`
	PoE          int           `json:"poe_level"`
	Summary      string        `json:"summary"`
	Details      string        `json:"details,omitempty"`
	ControlsUsed int           `json:"controls_used"`
	AuthStale    bool          `json:"auth_stale,omitempty"`
	DurationMS   int64         `json:"duration_ms"`
}

func (o OracleResult) RawJSON() json.RawMessage {
	b, _ := json.Marshal(o)
	return b
}

var (
	evidenceURLRE     = regexp.MustCompile(`https?://[^\s"` + "`" + `]+`)
	uuidRE            = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	isoTimeDiffRE     = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?`)
	digitsLongRE      = regexp.MustCompile(`\b\d{6,}\b`)
	whitespaceCollapseRE = regexp.MustCompile(`\s+`)
	sqliErrorRE       = regexp.MustCompile(`(?i)(you have an error in your sql syntax|warning:[^\n]*mysql|pg::syntaxerror|psqlexception|unclosed quotation mark|sqlite3::sqlexception|ora-\d{4,5}|odbc sql server driver|syntax error at or near)`)
	sqliTimePayloadRE = regexp.MustCompile(`(?i)(sleep\s*\(|pg_sleep\s*\(|waitfor\s+delay|benchmark\s*\()`)
	oobWordRE         = regexp.MustCompile(`(?i)\boob\b`)
	sqliTrueFalsePairs = []struct{ t, f string }{
		{"AND 1=1", "AND 1=2"},
		{"and 1=1", "and 1=2"},
		{"OR 1=1", "OR 1=2"},
		{"or 1=1", "or 1=2"},
		{"'1'='1'", "'1'='2'"},
		{"'1'='1", "'1'='2"},
		{`"1"="1"`, `"1"="2"`},
		{"AND true", "AND false"},
		{"and true", "and false"},
		{"OR true", "OR false"},
		{"or true", "or false"},
	}
)

func normalizeOracleClass(vulnClass, name string) string {
	s := strings.ToLower(strings.TrimSpace(vulnClass + " " + name))
	switch {
	case strings.Contains(s, "open redirect") || strings.Contains(s, "open_redirect") || strings.Contains(s, "unvalidated redirect"):
		return "open_redirect"
	case strings.Contains(s, "xss") || strings.Contains(s, "cross-site scripting") || strings.Contains(s, "cross site scripting"):
		return "xss"
	case strings.Contains(s, "sqli") || strings.Contains(s, "sql injection") || strings.Contains(s, "sql-injection"):
		return "sqli"
	case strings.Contains(s, "idor") || strings.Contains(s, "bola") || strings.Contains(s, "bfla") || strings.Contains(s, "broken object") || strings.Contains(s, "broken access") || strings.Contains(s, "insecure direct") || strings.Contains(s, "authorization bypass"):
		return "idor"
	case strings.Contains(s, "ssrf") || strings.Contains(s, "server-side request forgery") || strings.Contains(s, "server side request forgery") ||
		strings.Contains(s, "blind xxe") || strings.Contains(s, "xxe") || strings.Contains(s, "xml external entity") ||
		strings.Contains(s, "blind rce") || strings.Contains(s, "blind command injection") ||
		strings.Contains(s, "out-of-band") || strings.Contains(s, "out of band") || oobWordRE.MatchString(s):
		return "oob"
	case strings.Contains(s, "cors") || strings.Contains(s, "cross-origin resource sharing") || strings.Contains(s, "access-control-allow-origin"):
		return "cors"
	default:
		return ""
	}
}

func (s *Server) runDeterministicOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	start := time.Now()
	cls := normalizeOracleClass(f.VulnClass, f.Name)
	if cls == "" {
		return OracleResult{
			Class:      strings.ToLower(strings.TrimSpace(f.VulnClass)),
			Oracle:     "none",
			Verdict:    OracleNotApplicable,
			Summary:    "no deterministic oracle for vulnerability class; deferring to blind verifier",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	if f.TaskID != nil && s != nil && s.m != nil {
		if tk, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok && tk.targetGate.Load() {
			return OracleResult{
				Class:      cls,
				Oracle:     "target_gate",
				Verdict:    OracleInconclusive,
				Summary:    "target_gate is enabled on this task; deferring live replay to gated verifier",
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
	}

	oCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if f.TaskID != nil && *f.TaskID > 0 {
		oCtx = context.WithValue(oCtx, oracleTaskIDCtxKey{}, strconv.FormatInt(*f.TaskID, 10))
	}

	var res OracleResult
	switch cls {
	case "open_redirect":
		res = s.runOpenRedirectOracle(oCtx, f, bindings)
	case "xss":
		res = s.runXSSOracle(oCtx, f, bindings)
	case "sqli":
		res = s.runSQLiOracle(oCtx, f, bindings)
	case "idor":
		res = s.runIDOROracle(oCtx, f, bindings)
	case "oob":
		res = s.runOOBOracle(oCtx, f, bindings)
	case "cors":
		res = s.runCORSOracle(oCtx, f, bindings)
	}
	res.Class = cls
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func (s *Server) validateOracleURL(ctx context.Context, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("missing host")
	}
	if !s.oracleAllowLoopback {
		if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") || strings.HasSuffix(strings.ToLower(host), ".local") {
			return fmt.Errorf("blocked non-public host %q", host)
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if intercept.IsNonPublicAddr(addr) {
				return fmt.Errorf("blocked non-public address %s", addr)
			}
			return nil
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return err
		}
		if len(ips) == 0 {
			return fmt.Errorf("no IP resolved for %q", host)
		}
		for _, ip := range ips {
			if intercept.IsNonPublicAddr(ip) {
				return fmt.Errorf("blocked non-public resolved address %s", ip)
			}
		}
	}
	return nil
}

type oracleTaskIDCtxKey struct{}

func oracleTaskIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(oracleTaskIDCtxKey{}).(string)
	return id
}

func isMutatingOracleMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func (s *Server) oracleSend(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
	req.EnforceSafety = true
	if req.TaskID == "" {
		req.TaskID = oracleTaskIDFromContext(ctx)
	}
	if err := s.validateOracleURL(ctx, req.URL); err != nil {
		return traffic.ReplayResult{}, err
	}
	if req.CSRFSourceURL != "" {
		if err := s.validateOracleURL(ctx, req.CSRFSourceURL); err != nil {
			return traffic.ReplayResult{}, err
		}
	}
	safety := traffic.ClassifyReplaySafety(req.Method, req.URL, req.Headers, req.Body, nil)
	if !safety.Safe {
		return traffic.ReplayResult{}, fmt.Errorf("%w: %s", traffic.ErrReplayUnsafe, safety.Reason)
	}
	if isMutatingOracleMethod(req.Method) || len(safety.SingleUseFields) > 0 {
		req.RefreshCSRF = true
	}
	// Always use oracleDirectSend so dial-time IP pinning and IsNonPublicAddr
	// checks hold (preventing DNS rebinding across the proxy boundary).
	return s.oracleDirectSend(ctx, req)
}

func (s *Server) oracleDirectSend(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			if !s.oracleAllowLoopback {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupNetIP(dCtx, "ip", host)
				if err != nil || len(ips) == 0 {
					return nil, fmt.Errorf("resolve %s: %v", host, err)
				}
				for _, ip := range ips {
					if intercept.IsNonPublicAddr(ip) {
						return nil, fmt.Errorf("blocked non-public dial address %s", ip)
					}
				}
				addr = net.JoinHostPort(ips[0].String(), port)
			}
			return dialer.DialContext(dCtx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport:     tr,
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if req.RefreshCSRF {
		req = traffic.RefreshReplayCSRF(ctx, req, client)
	}

	var body io.Reader
	if len(req.Body) > 0 {
		body = strings.NewReader(string(req.Body))
	}
	cleanURL := strings.ReplaceAll(req.URL, " ", "%20")
	hreq, err := http.NewRequestWithContext(ctx, req.Method, cleanURL, body)
	if err != nil {
		return traffic.ReplayResult{}, err
	}
	for _, h := range req.Headers {
		k := strings.TrimSpace(h.Name)
		if k == "" || strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		hreq.Header.Add(k, h.Value)
	}
	start := time.Now()
	resp, err := client.Do(hreq)
	if err != nil {
		return traffic.ReplayResult{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return traffic.ReplayResult{}, err
	}
	var hdrs []traffic.ReplayHeader
	for k, vs := range resp.Header {
		for _, v := range vs {
			hdrs = append(hdrs, traffic.ReplayHeader{Name: k, Value: v})
		}
	}
	return traffic.ReplayResult{
		Status:     resp.StatusCode,
		Headers:    hdrs,
		Body:       data,
		DurationMS: time.Since(start).Milliseconds(),
		AuthStale:  traffic.IsAuthStale(resp.StatusCode, hdrs, data),
	}, nil
}

func (s *Server) findBindingByRole(bindings []db.FindingTrafficBinding, roles ...string) *db.FindingTrafficBinding {
	for _, want := range roles {
		for i := range bindings {
			if bindings[i].Role == want {
				return &bindings[i]
			}
		}
	}
	return nil
}

func (s *Server) firstBindingByRole(bindings []db.FindingTrafficBinding, roles ...string) *db.FindingTrafficBinding {
	if b := s.findBindingByRole(bindings, roles...); b != nil {
		return b
	}
	if len(bindings) > 0 {
		return &bindings[0]
	}
	return nil
}

func (s *Server) bindingToReplayRequest(b *db.FindingTrafficBinding) (traffic.ReplayRequest, bool) {
	if b == nil || strings.TrimSpace(b.Snapshot.URL) == "" {
		return traffic.ReplayRequest{}, false
	}
	method := strings.ToUpper(strings.TrimSpace(b.Snapshot.Method))
	if method == "" {
		method = http.MethodGet
	}
	headers := parseRawHTTPHeaders(b.Snapshot.ReqHead)
	var body []byte
	if b.Snapshot.ReqLen > 0 && s.m != nil {
		store := s.evidenceStore()
		if f, _, err := store.OpenBody(b.Snapshot, "request"); err == nil {
			body, _ = io.ReadAll(io.LimitReader(f, 256*1024))
			_ = f.Close()
		}
	}
	return traffic.ReplayRequest{
		Method:        method,
		URL:           b.Snapshot.URL,
		Headers:       headers,
		Body:          body,
		EnforceSafety: true,
		RefreshCSRF:   isMutatingOracleMethod(method),
	}, true
}

func parseRawHTTPHeaders(head string) []traffic.ReplayHeader {
	var out []traffic.ReplayHeader
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "GET ") || strings.HasPrefix(line, "POST ") || strings.HasPrefix(line, "PUT ") || strings.HasPrefix(line, "DELETE ") || strings.HasPrefix(line, "PATCH ") || strings.HasPrefix(line, "HTTP/") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		name := strings.TrimSpace(parts[0])
		if name == "" {
			continue
		}
		out = append(out, traffic.ReplayHeader{Name: name, Value: strings.TrimSpace(parts[1])})
	}
	return out
}

func extractURLFromEvidence(evidence string) string {
	loc := evidenceURLRE.FindStringIndex(evidence)
	if loc == nil {
		return ""
	}
	m := evidence[loc[0]:loc[1]]
	prev := byte(0)
	if loc[0] > 0 {
		prev = evidence[loc[0]-1]
	}
	for len(m) > 0 {
		last := m[len(m)-1]
		switch last {
		case '.', ',', ';':
			m = m[:len(m)-1]
			continue
		case '\'':
			if prev == '\'' {
				m = m[:len(m)-1]
				continue
			}
		case '>':
			if prev == '<' {
				m = m[:len(m)-1]
				continue
			}
		case ']':
			if strings.Count(m, "[") < strings.Count(m, "]") {
				m = m[:len(m)-1]
				continue
			}
		case ')':
			if strings.Count(m, "(") < strings.Count(m, ")") {
				m = m[:len(m)-1]
				continue
			}
		}
		break
	}
	return m
}

func (s *Server) buildProofRequest(f *db.DBFinding, bindings []db.FindingTrafficBinding) (traffic.ReplayRequest, bool) {
	if b := s.firstBindingByRole(bindings, "proof", "verification"); b != nil {
		if req, ok := s.bindingToReplayRequest(b); ok {
			return req, true
		}
	}
	if rawURL := extractURLFromEvidence(f.Evidence); rawURL != "" {
		return traffic.ReplayRequest{
			Method:        http.MethodGet,
			URL:           rawURL,
			EnforceSafety: true,
		}, true
	}
	return traffic.ReplayRequest{}, false
}

func normalizeDiffBody(b []byte) string {
	s := string(b)
	s = isoTimeDiffRE.ReplaceAllString(s, "<TS>")
	s = uuidRE.ReplaceAllString(s, "<UUID>")
	s = digitsLongRE.ReplaceAllString(s, "<NUM>")
	s = whitespaceCollapseRE.ReplaceAllString(strings.TrimSpace(s), " ")
	return s
}

func headerValue(hdrs []traffic.ReplayHeader, name string) string {
	for _, h := range hdrs {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return h.Value
		}
	}
	return ""
}

func sameTargetHost(a, b string) bool {
	ha := strings.ToLower(strings.TrimSpace(a))
	hb := strings.ToLower(strings.TrimSpace(b))
	if ha == hb {
		return true
	}
	ha = strings.TrimPrefix(ha, "www.")
	hb = strings.TrimPrefix(hb, "www.")
	return ha == hb
}

func stripHostHeader(headers []traffic.ReplayHeader) []traffic.ReplayHeader {
	if len(headers) == 0 {
		return nil
	}
	out := make([]traffic.ReplayHeader, 0, len(headers))
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Host") {
			continue
		}
		out = append(out, h)
	}
	return out
}

const openRedirectCanaryHost = "artex-redirect-canary.invalid"

// replaceRedirectTargetHost replaces a matching external host inside req's
// query parameters (or form body) with canaryHost so we can prove attacker
// control of the Location header rather than a legitimate cross-host redirect.
func replaceRedirectTargetHost(req traffic.ReplayRequest, targetHost, canaryHost string) (traffic.ReplayRequest, bool) {
	if targetHost == "" {
		return req, false
	}
	lowTarget := strings.ToLower(targetHost)
	replaceVal := func(v string) (string, bool) {
		if u, err := url.Parse(strings.TrimSpace(v)); err == nil && strings.EqualFold(u.Hostname(), lowTarget) {
			port := u.Port()
			if port != "" {
				u.Host = net.JoinHostPort(canaryHost, port)
			} else {
				u.Host = canaryHost
			}
			return u.String(), true
		}
		if strings.Contains(strings.ToLower(v), lowTarget) {
			idx := strings.Index(strings.ToLower(v), lowTarget)
			return v[:idx] + canaryHost + v[idx+len(lowTarget):], true
		}
		return v, false
	}
	if u, err := url.Parse(req.URL); err == nil {
		q := u.Query()
		changed := false
		for k, vals := range q {
			for i, v := range vals {
				if nv, ok := replaceVal(v); ok {
					vals[i] = nv
					changed = true
				}
			}
			q[k] = vals
		}
		if changed {
			u.RawQuery = q.Encode()
			out := req
			out.URL = u.String()
			return out, true
		}
	}
	if len(req.Body) > 0 {
		if vals, err := url.ParseQuery(string(req.Body)); err == nil && len(vals) > 0 {
			changed := false
			for k, vs := range vals {
				for i, v := range vs {
					if nv, ok := replaceVal(v); ok {
						vs[i] = nv
						changed = true
					}
				}
				vals[k] = vs
			}
			if changed {
				out := req
				out.Body = []byte(vals.Encode())
				return out, true
			}
		}
	}
	return req, false
}

func (s *Server) runOpenRedirectOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	req, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return OracleResult{Oracle: "open_redirect", Verdict: OracleInconclusive, Summary: "no proof URL or HTTP binding found"}
	}
	originParsed, err := url.Parse(req.URL)
	if err != nil {
		return OracleResult{Oracle: "open_redirect", Verdict: OracleInconclusive, Summary: "invalid proof URL"}
	}

	hopHeaders := stripHostHeader(req.Headers)
	cur := req
	usedHops := 0
	for hop := 0; hop < 5; hop++ {
		res, err := s.oracleSend(ctx, cur)
		if err != nil {
			return OracleResult{Oracle: "open_redirect", Verdict: OracleInconclusive, Summary: err.Error(), ControlsUsed: usedHops}
		}
		usedHops++
		if res.AuthStale {
			return OracleResult{Oracle: "open_redirect", Verdict: OracleInconclusive, AuthStale: true, Summary: "session expired or login redirect reached before target redirect", ControlsUsed: usedHops}
		}
		if res.Status >= 300 && res.Status < 400 {
			loc := strings.TrimSpace(headerValue(res.Headers, "Location"))
			if loc == "" {
				break
			}
			curParsed, _ := url.Parse(cur.URL)
			nextParsed, err := curParsed.Parse(loc)
			if err != nil {
				return OracleResult{Oracle: "open_redirect", Verdict: OracleInconclusive, Summary: "malformed Location header: " + loc, ControlsUsed: usedHops}
			}
			if (nextParsed.Scheme == "http" || nextParsed.Scheme == "https") && !sameTargetHost(originParsed.Hostname(), nextParsed.Hostname()) {
				// Confirm the external destination host is controlled by a request parameter
				// via a fresh canary host control so legitimate cross-host redirects never auto-verify.
				canaryReq, mutated := replaceRedirectTargetHost(req, nextParsed.Hostname(), openRedirectCanaryHost)
				if !mutated {
					return OracleResult{
						Oracle:       "open_redirect",
						Verdict:      OracleInconclusive,
						ControlsUsed: usedHops,
						Summary:      fmt.Sprintf("cross-host redirect (%d -> %s) does not clearly reflect a request parameter; deferring to blind verifier", res.Status, nextParsed.String()),
					}
				}
				cCur := canaryReq
				for cHop := 0; cHop < 5; cHop++ {
					cRes, cErr := s.oracleSend(ctx, cCur)
					if cErr != nil {
						return OracleResult{Oracle: "open_redirect", Verdict: OracleInconclusive, ControlsUsed: usedHops, Summary: cErr.Error()}
					}
					usedHops++
					if cRes.AuthStale {
						return OracleResult{Oracle: "open_redirect", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: usedHops, Summary: "session expired during open redirect canary control"}
					}
					if cRes.Status < 300 || cRes.Status >= 400 {
						break
					}
					cLoc := strings.TrimSpace(headerValue(cRes.Headers, "Location"))
					if cLoc == "" {
						break
					}
					cBase, _ := url.Parse(cCur.URL)
					cNext, pErr := cBase.Parse(cLoc)
					if pErr != nil {
						break
					}
					if (cNext.Scheme == "http" || cNext.Scheme == "https") && strings.EqualFold(cNext.Hostname(), openRedirectCanaryHost) {
						return OracleResult{
							Oracle:       "open_redirect",
							Verdict:      OracleProven,
							PoE:          3,
							ControlsUsed: usedHops,
							Summary:      fmt.Sprintf("external redirect verified (%d -> %s; canary host %s accepted)", res.Status, nextParsed.String(), openRedirectCanaryHost),
						}
					}
					cCur = traffic.ReplayRequest{Method: http.MethodGet, URL: cNext.String(), Headers: hopHeaders, EnforceSafety: true}
				}
				return OracleResult{
					Oracle:       "open_redirect",
					Verdict:      OracleInconclusive,
					ControlsUsed: usedHops,
					Summary:      fmt.Sprintf("external redirect (%s) did not follow attacker canary host (%s); host may be allowlisted or hardcoded", nextParsed.Hostname(), openRedirectCanaryHost),
				}
			}
			cur = traffic.ReplayRequest{Method: http.MethodGet, URL: nextParsed.String(), Headers: hopHeaders, EnforceSafety: true}
			continue
		}
		lowBody := strings.ToLower(string(res.Body))
		if res.Status >= 200 && res.Status < 300 && (strings.Contains(lowBody, "http-equiv=\"refresh\"") || strings.Contains(lowBody, "http-equiv='refresh'") || strings.Contains(lowBody, "location.href") || strings.Contains(lowBody, "location.replace")) {
			return OracleResult{
				Oracle:       "open_redirect",
				Verdict:      OracleInconclusive,
				ControlsUsed: usedHops,
				Summary:      "HTTP 200 response contains client-side redirect script/meta refresh; deferring to blind verifier",
			}
		}
		return OracleResult{
			Oracle:       "open_redirect",
			Verdict:      OracleDisproved,
			ControlsUsed: usedHops,
			Summary:      fmt.Sprintf("no cross-origin redirect observed (final status %d stayed within %s)", res.Status, originParsed.Hostname()),
		}
	}
	return OracleResult{
		Oracle:       "open_redirect",
		Verdict:      OracleDisproved,
		ControlsUsed: usedHops,
		Summary:      "redirect chain stayed within same target origin",
	}
}

func (s *Server) runSQLiOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, Summary: "no proof URL or HTTP binding for SQLi verification"}
	}

	// Check explicit timing payloads and boolean true/false predicates BEFORE
	// comparing against a baseline binding, because time-based and true-branch
	// boolean SQLi legitimately match the baseline body.
	reqPayload := proofReq.URL + " " + string(proofReq.Body)
	if sqliTimePayloadRE.MatchString(reqPayload) {
		return s.runSQLiTimingOracle(ctx, proofReq)
	}

	// Check paired true/false SQL predicate mutations in URL or body.
	for _, pair := range sqliTrueFalsePairs {
		nextURL, urlMatched := replaceSQLPredicate(proofReq.URL, pair.t, pair.f)
		nextBody, bodyMatched := replaceSQLPredicate(string(proofReq.Body), pair.t, pair.f)
		if urlMatched || bodyMatched {
			falseReq := proofReq
			falseReq.URL = nextURL
			if bodyMatched {
				falseReq.Body = []byte(nextBody)
			}
			return s.runSQLiTrueFalseOracle(ctx, proofReq, falseReq)
		}
	}

	if baseB := s.findBindingByRole(bindings, "baseline"); baseB != nil {
		if baseReq, bOK := s.bindingToReplayRequest(baseB); bOK && (baseReq.URL != proofReq.URL || string(baseReq.Body) != string(proofReq.Body)) {
			return s.runSQLiWithBaseline(ctx, proofReq, baseReq)
		}
	}

	// Fallback: replay proof directly once and compare against a clean benign query mutation if possible.
	resProof, err := s.oracleSend(ctx, proofReq)
	if err != nil {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, Summary: err.Error()}
	}
	if resProof.AuthStale {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: 1, Summary: "session expired during SQLi check"}
	}
	if m := sqliErrorRE.FindString(string(resProof.Body)); m != "" {
		ctrlReq, mutated := mutateLastQueryParam(proofReq, "artexctrl987")
		if mutated {
			resCtrl, cErr := s.oracleSend(ctx, ctrlReq)
			if cErr == nil && !sqliErrorRE.MatchString(string(resCtrl.Body)) {
				return OracleResult{
					Oracle:       "sqli_diff",
					Verdict:      OracleProven,
					PoE:          3,
					ControlsUsed: 2,
					Summary:      fmt.Sprintf("DBMS SQL error triggered by proof (%q) and absent on benign control", m),
				}
			}
		}
	}
	return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, ControlsUsed: 1, Summary: "inconclusive single-sample SQLi proof; escalating to blind verifier"}
}

func (s *Server) runSQLiWithBaseline(ctx context.Context, proofReq, baseReq traffic.ReplayRequest) OracleResult {
	p1, err := s.oracleSend(ctx, proofReq)
	if err != nil {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, Summary: err.Error()}
	}
	b1, err := s.oracleSend(ctx, baseReq)
	if err != nil {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, Summary: err.Error(), ControlsUsed: 1}
	}
	if p1.AuthStale || b1.AuthStale {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: 2, Summary: "session expired during SQLi comparison"}
	}
	if m := sqliErrorRE.FindString(string(p1.Body)); m != "" && !sqliErrorRE.MatchString(string(b1.Body)) {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleProven, PoE: 3, ControlsUsed: 2, Summary: fmt.Sprintf("SQL error %q present in proof and absent in baseline", m)}
	}
	if p1.Status == b1.Status && normalizeDiffBody(p1.Body) == normalizeDiffBody(b1.Body) {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleDisproved, ControlsUsed: 2, Summary: "proof and baseline returned identical normalized responses"}
	}
	return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, ControlsUsed: 2, Summary: "response differed from baseline without explicit SQL error or true/false pair"}
}

func (s *Server) runSQLiTrueFalseOracle(ctx context.Context, trueReq, falseReq traffic.ReplayRequest) OracleResult {
	t1, err := s.oracleSend(ctx, trueReq)
	if err != nil {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, Summary: err.Error()}
	}
	f1, err := s.oracleSend(ctx, falseReq)
	if err != nil {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, ControlsUsed: 1, Summary: err.Error()}
	}
	if t1.AuthStale || f1.AuthStale {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: 2, Summary: "session expired during boolean SQLi test"}
	}
	nt1, nf1 := normalizeDiffBody(t1.Body), normalizeDiffBody(f1.Body)
	if t1.Status == f1.Status && nt1 == nf1 {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleDisproved, ControlsUsed: 2, Summary: "boolean true and false SQL predicates produced identical normalized responses"}
	}
	t2, err2 := s.oracleSend(ctx, trueReq)
	f2, err3 := s.oracleSend(ctx, falseReq)
	if err2 != nil || err3 != nil {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, ControlsUsed: 2, Summary: "repeat check failed"}
	}
	if t2.AuthStale || f2.AuthStale {
		return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: 4, Summary: "session expired during boolean SQLi repeat check"}
	}
	nt2, nf2 := normalizeDiffBody(t2.Body), normalizeDiffBody(f2.Body)
	if t1.Status == t2.Status && f1.Status == f2.Status && nt1 == nt2 && nf1 == nf2 && nt2 != nf2 {
		return OracleResult{
			Oracle:       "sqli_diff",
			Verdict:      OracleProven,
			PoE:          3,
			ControlsUsed: 4,
			Summary:      fmt.Sprintf("repeatable boolean SQLi differential verified (true status=%d vs false status=%d)", t1.Status, f1.Status),
		}
	}
	return OracleResult{Oracle: "sqli_diff", Verdict: OracleInconclusive, ControlsUsed: 4, Summary: "boolean response variation was not repeatable across rounds"}
}

func mutateMatchingQueryParam(req traffic.ReplayRequest, re *regexp.Regexp, replacement string) (traffic.ReplayRequest, bool) {
	u, err := url.Parse(req.URL)
	if err != nil {
		return req, false
	}
	q := u.Query()
	if len(q) == 0 {
		return req, false
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range q[k] {
			if re.MatchString(v) {
				q.Set(k, replacement)
				u.RawQuery = q.Encode()
				out := req
				out.URL = u.String()
				return out, true
			}
		}
	}
	return req, false
}

func (s *Server) runSQLiTimingOracle(ctx context.Context, proofReq traffic.ReplayRequest) OracleResult {
	ctrlReq, mutated := mutateMatchingQueryParam(proofReq, sqliTimePayloadRE, "1")
	if !mutated {
		ctrlReq = proofReq
		ctrlReq.URL = sqliTimePayloadRE.ReplaceAllString(ctrlReq.URL, "0")
		ctrlReq.Body = []byte(sqliTimePayloadRE.ReplaceAllString(string(ctrlReq.Body), "0"))
	}
	var baseMS []float64
	for i := 0; i < 3; i++ {
		r, err := s.oracleSend(ctx, ctrlReq)
		if err != nil {
			return OracleResult{Oracle: "sqli_timing", Verdict: OracleInconclusive, ControlsUsed: i, Summary: err.Error()}
		}
		if r.AuthStale {
			return OracleResult{Oracle: "sqli_timing", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: i + 1, Summary: "session expired during timing baseline"}
		}
		baseMS = append(baseMS, float64(r.DurationMS))
	}
	mean, stddev := meanStddev(baseMS)
	threshold := math.Max(2500, 3*stddev)
	var proofDeltas []float64
	for i := 0; i < 2; i++ {
		r, err := s.oracleSend(ctx, proofReq)
		if err != nil {
			return OracleResult{Oracle: "sqli_timing", Verdict: OracleInconclusive, ControlsUsed: 3 + i, Summary: err.Error()}
		}
		if r.AuthStale {
			return OracleResult{Oracle: "sqli_timing", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: 4 + i, Summary: "session expired during timing proof sample"}
		}
		proofDeltas = append(proofDeltas, float64(r.DurationMS)-mean)
	}
	if proofDeltas[0] >= threshold && proofDeltas[1] >= threshold {
		return OracleResult{
			Oracle:       "sqli_timing",
			Verdict:      OracleProven,
			PoE:          3,
			ControlsUsed: 5,
			Summary:      fmt.Sprintf("time-based SQLi verified (baseline %.0fms, deltas +%.0fms / +%.0fms)", mean, proofDeltas[0], proofDeltas[1]),
		}
	}
	if proofDeltas[0] < 800 && proofDeltas[1] < 800 {
		return OracleResult{
			Oracle:       "sqli_timing",
			Verdict:      OracleDisproved,
			ControlsUsed: 5,
			Summary:      fmt.Sprintf("timing payload did not exceed baseline jitter (baseline %.0fms, deltas %.0fms / %.0fms)", mean, proofDeltas[0], proofDeltas[1]),
		}
	}
	return OracleResult{Oracle: "sqli_timing", Verdict: OracleInconclusive, ControlsUsed: 5, Summary: "inconsistent timing delta across samples"}
}

func requestHasAuthHeaders(headers []traffic.ReplayHeader) bool {
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		switch name {
		case "cookie", "authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token", "x-session-id":
			if strings.TrimSpace(h.Value) != "" {
				return true
			}
		}
	}
	return false
}

func stripAuthHeaders(headers []traffic.ReplayHeader) []traffic.ReplayHeader {
	var out []traffic.ReplayHeader
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		switch name {
		case "cookie", "authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token", "x-session-id":
			continue
		}
		out = append(out, h)
	}
	return out
}

func hasSensitiveAccountKeys(body []byte) bool {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return false
	}
	sensitive := []string{"email", "mail", "phone", "mobile", "address", "ssn", "password", "secret", "token", "api_key", "apikey", "plan", "role", "balance", "billing", "credit", "account", "username", "user_id", "userid", "profile", "invoice", "order", "tenant", "org_id"}
	for k := range m {
		lk := strings.ToLower(k)
		for _, kw := range sensitive {
			if lk == kw || strings.Contains(lk, kw) {
				return true
			}
		}
	}
	return false
}

func (s *Server) runIDOROracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return OracleResult{Oracle: "idor_triad", Verdict: OracleInconclusive, Summary: "no proof HTTP request for IDOR verification"}
	}
	negReq, mutated := synthesizeNonexistentResourceReq(proofReq)
	if !mutated {
		return OracleResult{Oracle: "idor_triad", Verdict: OracleInconclusive, Summary: "could not isolate resource identifier for negative control"}
	}
	proofRes, err := s.oracleSend(ctx, proofReq)
	if err != nil {
		return OracleResult{Oracle: "idor_triad", Verdict: OracleInconclusive, Summary: err.Error()}
	}
	negRes, err := s.oracleSend(ctx, negReq)
	if err != nil {
		return OracleResult{Oracle: "idor_triad", Verdict: OracleInconclusive, ControlsUsed: 1, Summary: err.Error()}
	}
	if proofRes.AuthStale || negRes.AuthStale {
		return OracleResult{Oracle: "idor_triad", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: 2, Summary: "session expired during IDOR differential check"}
	}
	if proofRes.Status >= 400 {
		return OracleResult{
			Oracle:       "idor_triad",
			Verdict:      OracleDisproved,
			ControlsUsed: 2,
			Summary:      fmt.Sprintf("proof request rejected with HTTP %d", proofRes.Status),
		}
	}
	normProof := normalizeDiffBody(proofRes.Body)
	normNeg := normalizeDiffBody(negRes.Body)
	if proofRes.Status == negRes.Status && normProof == normNeg {
		return OracleResult{
			Oracle:       "idor_triad",
			Verdict:      OracleDisproved,
			ControlsUsed: 2,
			Summary:      fmt.Sprintf("soft-200 or uniform fallback detected (HTTP %d matches nonexistent resource control)", proofRes.Status),
		}
	}
	if proofRes.Status >= 200 && proofRes.Status < 300 && hasStructuredDataKeys(proofRes.Body) && (negRes.Status >= 400 || normProof != normNeg) {
		// When proofReq carries session credentials, an existence differential alone
		// cannot distinguish an authorized own-resource read from cross-user IDOR.
		// Test an unauthenticated control first; if auth is enforced, defer cross-user
		// ownership inspection to the blind verifier instead of auto-verifying.
		if requestHasAuthHeaders(proofReq.Headers) {
			unauthReq := proofReq
			unauthReq.Headers = stripAuthHeaders(proofReq.Headers)
			unauthRes, uErr := s.oracleSend(ctx, unauthReq)
			if uErr != nil {
				return OracleResult{Oracle: "idor_triad", Verdict: OracleInconclusive, ControlsUsed: 2, Summary: uErr.Error()}
			}
			if !unauthRes.AuthStale && unauthRes.Status >= 200 && unauthRes.Status < 300 && hasStructuredDataKeys(unauthRes.Body) && normalizeDiffBody(unauthRes.Body) == normProof {
				return OracleResult{
					Oracle:       "idor_triad",
					Verdict:      OracleProven,
					PoE:          3,
					ControlsUsed: 3,
					Summary:      fmt.Sprintf("broken access control verified: unauthenticated control returned identical HTTP %d structured payload vs negative control HTTP %d", unauthRes.Status, negRes.Status),
				}
			}
			return OracleResult{
				Oracle:       "idor_triad",
				Verdict:      OracleInconclusive,
				ControlsUsed: 3,
				Summary:      fmt.Sprintf("endpoint enforces authentication (unauthenticated HTTP %d); cross-user ownership check requires blind verifier", unauthRes.Status),
			}
		}
		if !hasSensitiveAccountKeys(proofRes.Body) {
			return OracleResult{
				Oracle:       "idor_triad",
				Verdict:      OracleInconclusive,
				ControlsUsed: 2,
				Summary:      "unauthenticated structured response lacks sensitive user/account fields (may be a public resource); deferring to blind verifier",
			}
		}
		return OracleResult{
			Oracle:       "idor_triad",
			Verdict:      OracleProven,
			PoE:          3,
			ControlsUsed: 2,
			Summary:      fmt.Sprintf("IDOR differential verified: unauthenticated target returned HTTP %d sensitive structured payload vs negative control HTTP %d", proofRes.Status, negRes.Status),
		}
	}
	return OracleResult{Oracle: "idor_triad", Verdict: OracleInconclusive, ControlsUsed: 2, Summary: "differential response requires semantic ownership inspection"}
}

func replaceSQLPredicate(input, truePred, falsePred string) (string, bool) {
	if input == "" {
		return input, false
	}
	variants := []struct{ t, f string }{
		{truePred, falsePred},
		{strings.ReplaceAll(truePred, " ", "%20"), strings.ReplaceAll(falsePred, " ", "%20")},
		{strings.ReplaceAll(truePred, " ", "+"), strings.ReplaceAll(falsePred, " ", "+")},
	}
	for _, v := range variants {
		if v.t != "" && strings.Contains(input, v.t) {
			return strings.Replace(input, v.t, v.f, 1), true
		}
	}
	return input, false
}

func mutateLastQueryParam(req traffic.ReplayRequest, replacement string) (traffic.ReplayRequest, bool) {
	u, err := url.Parse(req.URL)
	if err != nil {
		return req, false
	}
	q := u.Query()
	if len(q) == 0 {
		return req, false
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	q.Set(keys[len(keys)-1], replacement)
	u.RawQuery = q.Encode()
	out := req
	out.URL = u.String()
	return out, true
}

func synthesizeNonexistentResourceReq(req traffic.ReplayRequest) (traffic.ReplayRequest, bool) {
	u, err := url.Parse(req.URL)
	if err != nil {
		return req, false
	}
	if uuidRE.MatchString(u.Path) {
		u.Path = uuidRE.ReplaceAllString(u.Path, "ffffffff-ffff-4fff-bfff-fffffffffff1")
		out := req
		out.URL = u.String()
		return out, true
	}
	segs := strings.Split(u.Path, "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] != "" && isAllDigits(segs[i]) {
			segs[i] = "999999991"
			u.Path = strings.Join(segs, "/")
			out := req
			out.URL = u.String()
			return out, true
		}
	}
	q := u.Query()
	for _, key := range []string{"id", "user_id", "account_id", "order_id", "item_id", "doc_id"} {
		if cur := q.Get(key); cur != "" {
			if uuidRE.MatchString(cur) {
				q.Set(key, "ffffffff-ffff-4fff-bfff-fffffffffff1")
			} else {
				q.Set(key, "999999991")
			}
			u.RawQuery = q.Encode()
			out := req
			out.URL = u.String()
			return out, true
		}
	}
	qKeys := make([]string, 0, len(q))
	for k := range q {
		qKeys = append(qKeys, k)
	}
	slices.Sort(qKeys)
	for _, k := range qKeys {
		vals := q[k]
		if len(vals) > 0 && (isAllDigits(vals[0]) || uuidRE.MatchString(vals[0])) {
			if uuidRE.MatchString(vals[0]) {
				q.Set(k, "ffffffff-ffff-4fff-bfff-fffffffffff1")
			} else {
				q.Set(k, "999999991")
			}
			u.RawQuery = q.Encode()
			out := req
			out.URL = u.String()
			return out, true
		}
	}
	return req, false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasStructuredDataKeys(body []byte) bool {
	var m map[string]any
	if json.Unmarshal(body, &m) == nil {
		if len(m) == 0 {
			return false
		}
		// Reject common multi-key error envelopes (e.g. {"status":"error","message":"not found"} or {"ok":false,"code":404}).
		if okVal, hasOK := m["ok"].(bool); hasOK && !okVal {
			return false
		}
		if stVal, hasSt := m["status"].(string); hasSt && (strings.EqualFold(stVal, "error") || strings.EqualFold(stVal, "fail") || strings.EqualFold(stVal, "failed")) {
			return false
		}
		errorOnly := true
		for k := range m {
			switch strings.ToLower(k) {
			case "error", "err", "message", "msg", "code", "status", "statuscode", "detail", "errors", "ok", "success":
			default:
				errorOnly = false
			}
		}
		return !errorOnly
	}
	return len(strings.TrimSpace(string(body))) > 64 && !strings.Contains(strings.ToLower(string(body)), "not found")
}

// runCORSOracle verifies credentialed cross-origin reflection using a neutral
// canary Origin header that cannot legitimately be allowlisted by the target.
func (s *Server) runCORSOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	req, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return OracleResult{Oracle: "cors_reflection", Verdict: OracleInconclusive, Summary: "no proof URL or HTTP binding for CORS verification"}
	}
	const canaryOrigin = "https://artex-cors-canary.invalid"
	setOrigin := func(base traffic.ReplayRequest, origin string) traffic.ReplayRequest {
		out := base
		hdrs := make([]traffic.ReplayHeader, 0, len(base.Headers)+1)
		for _, h := range base.Headers {
			if strings.EqualFold(strings.TrimSpace(h.Name), "Origin") {
				continue
			}
			hdrs = append(hdrs, h)
		}
		hdrs = append(hdrs, traffic.ReplayHeader{Name: "Origin", Value: origin})
		out.Headers = hdrs
		return out
	}
	res, err := s.oracleSend(ctx, setOrigin(req, canaryOrigin))
	if err != nil {
		return OracleResult{Oracle: "cors_reflection", Verdict: OracleInconclusive, Summary: err.Error()}
	}
	if res.AuthStale {
		return OracleResult{Oracle: "cors_reflection", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: 1, Summary: "session expired during CORS verification"}
	}
	acao := strings.TrimSpace(headerValue(res.Headers, "Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(headerValue(res.Headers, "Access-Control-Allow-Credentials")), "true")
	if strings.EqualFold(acao, canaryOrigin) && acac {
		return OracleResult{
			Oracle:       "cors_reflection",
			Verdict:      OracleProven,
			PoE:          3,
			ControlsUsed: 1,
			Summary:      fmt.Sprintf("arbitrary canary Origin (%s) reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true", canaryOrigin),
		}
	}
	// Test Origin: null as second check if canary did not reflect with credentials.
	nullRes, nErr := s.oracleSend(ctx, setOrigin(req, "null"))
	if nErr == nil && !nullRes.AuthStale {
		nullACAO := strings.TrimSpace(headerValue(nullRes.Headers, "Access-Control-Allow-Origin"))
		nullACAC := strings.EqualFold(strings.TrimSpace(headerValue(nullRes.Headers, "Access-Control-Allow-Credentials")), "true")
		if strings.EqualFold(nullACAO, "null") && nullACAC {
			return OracleResult{
				Oracle:       "cors_reflection",
				Verdict:      OracleProven,
				PoE:          3,
				ControlsUsed: 2,
				Summary:      "Origin: null reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true",
			}
		}
	}
	if acao == "" || (!strings.EqualFold(acao, canaryOrigin) && acao != "*") {
		return OracleResult{
			Oracle:       "cors_reflection",
			Verdict:      OracleDisproved,
			ControlsUsed: 2,
			Summary:      fmt.Sprintf("target did not reflect arbitrary or null Origin with credentials (ACAO=%q, ACAC=%v)", acao, acac),
		}
	}
	return OracleResult{
		Oracle:       "cors_reflection",
		Verdict:      OracleInconclusive,
		ControlsUsed: 2,
		Summary:      fmt.Sprintf("CORS header observed (ACAO=%q, ACAC=%v) without credentialed reflection; requires manual/blind review", acao, acac),
	}
}

func meanStddev(xs []float64) (float64, float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	var sum float64
	for _, x := range xs {
		sum += x
	}
	mean := sum / float64(len(xs))
	var sq float64
	for _, x := range xs {
		d := x - mean
		sq += d * d
	}
	return mean, math.Sqrt(sq / float64(len(xs)))
}
