package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

type OracleVerdict string

const (
	OracleProven           OracleVerdict = "proven"
	OracleDisproved        OracleVerdict = "disproved"
	OracleInconclusive     OracleVerdict = "inconclusive"
	OracleNotApplicable    OracleVerdict = "not_applicable"
	openRedirectCanaryHost               = "artex-redirect-canary.invalid"
)

type OracleResult struct {
	Class             string        `json:"class"`
	Oracle            string        `json:"oracle"`
	Verdict           OracleVerdict `json:"verdict"`
	PoE               int           `json:"poe_level"`
	Summary           string        `json:"summary"`
	Details           string        `json:"details,omitempty"`
	ControlsUsed      int           `json:"controls_used"`
	AuthStale         bool          `json:"auth_stale,omitempty"`
	DurationMS        int64         `json:"duration_ms"`
	OOBCorrID         string        `json:"oob_corr_id,omitempty"`
	FastPathCompleted bool          `json:"fast_path_completed,omitempty"`
	EvidenceVersion   int64         `json:"evidence_version,omitempty"`
}

const fastOracleTimeout = 3500 * time.Millisecond

func (o OracleResult) RawJSON() json.RawMessage { b, _ := json.Marshal(o); return b }
func oRes(oracle string, v OracleVerdict, poe, ctrl int, summary string) OracleResult {
	return OracleResult{Oracle: oracle, Verdict: v, PoE: poe, ControlsUsed: ctrl, Summary: summary}
}
func oInc(oracle string, ctrl int, summary string) OracleResult {
	return OracleResult{Oracle: oracle, Verdict: OracleInconclusive, ControlsUsed: ctrl, Summary: summary}
}
func oStale(oracle string, ctrl int, summary string) OracleResult {
	return OracleResult{Oracle: oracle, Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: ctrl, Summary: summary}
}

var (
	evidenceURLRE        = regexp.MustCompile(`https?://[^\s"` + "`" + `]+`)
	uuidRE               = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	isoTimeDiffRE        = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?`)
	digitsLongRE         = regexp.MustCompile(`\b\d{6,}\b`)
	whitespaceCollapseRE = regexp.MustCompile(`\s+`)
	sqliErrorRE          = regexp.MustCompile(`(?i)(you have an error in your sql syntax|warning:[^\n]*mysql|pg::syntaxerror|psqlexception|unclosed quotation mark|sqlite3::sqlexception|ora-\d{4,5}|odbc sql server driver|syntax error at or near)`)
	sqliMySQLSleepRE     = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(sleep\s*\(\s*)(\d+(?:\.\d+)?)(\s*\))`)
	sqliPostgresSleepRE  = regexp.MustCompile(`(?i)(pg_sleep\s*\(\s*)(\d+(?:\.\d+)?)(\s*\))`)
	sqliOracleSleepRE    = regexp.MustCompile(`(?i)(dbms_lock\.sleep\s*\(\s*)(\d+(?:\.\d+)?)(\s*\))`)
	sqliMSSQLWaitforRE   = regexp.MustCompile(`(?i)(waitfor(?:%20|\+|\s)+delay(?:%20|\+|\s)+(?:'|%27)\d{1,2}(?::|%3[aA])\d{1,2}(?::|%3[aA]))(\d+(?:\.\d+)?)((?:'|%27))`)
	oobWordRE            = regexp.MustCompile(`(?i)\boob\b`)
	sqliTrueFalsePairs   = []struct{ t, f string }{
		{"AND 1=1", "AND 1=2"}, {"and 1=1", "and 1=2"}, {"OR 1=1", "OR 1=2"}, {"or 1=1", "or 1=2"},
		{"'1'='1'", "'1'='2'"}, {"'1'='1", "'1'='2"}, {`"1"="1"`, `"1"="2"`},
		{"AND true", "AND false"}, {"and true", "and false"}, {"OR true", "OR false"}, {"or true", "or false"},
	}
)

func oracleContainsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
func oracleSortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func isGenericOracleClass(vc string) bool {
	switch vc {
	case "", "other", "general", "unknown", "misc", "misconfiguration",
		"security_misconfiguration", "security misconfiguration",
		"configuration", "vulnerability", "finding", "web",
		"info_disclosure", "information disclosure", "information_disclosure",
		"exposure", "injection", "input_validation":
		return true
	default:
		return false
	}
}

func classifyOracleClassText(s string) string {
	switch {
	case oracleContainsAny(s, "open redirect", "open_redirect", "unvalidated redirect"):
		return "open_redirect"
	case oracleContainsAny(s, "race condition", "race_condition", "race_toctou", "toctou", "double spend", "double-spend", "limit overrun"):
		return "race_toctou"
	case oracleContainsAny(s, "csrf", "cross-site request forgery", "cross site request forgery", "xsrf"):
		return "csrf"
	case oracleContainsAny(s, "graphql_authz", "graphql authz", "graphql authorization") ||
		(strings.Contains(s, "graphql") && oracleContainsAny(s, "idor", "bola", "bfla", "auth", "access", "bypass", "broken", "privilege")):
		return "graphql_authz"
	case oracleContainsAny(s, "mass assignment", "mass_assignment", "over-posting", "overposting"):
		return "mass_assignment"
	case oracleContainsAny(s, "host header", "host_header", "host injection", "x-forwarded-host", "password reset poisoning"):
		return "host_header"
	case oracleContainsAny(s, ".git", "git exposure", "git config", ".env", "env exposure", "dotenv", "directory listing", "dir listing", "index of /", "open directory", "sensitive_exposure"):
		return "sensitive_exposure"
	case oracleContainsAny(s, "xss", "cross-site scripting", "cross site scripting"):
		return "xss"
	case oracleContainsAny(s, "sqli", "sql injection", "sql-injection"):
		return "sqli"
	case !strings.Contains(s, "jwt") && oracleContainsAny(s, "idor", "bola", "bfla", "broken object", "broken access", "insecure direct", "authorization bypass"):
		return "idor"
	case oracleContainsAny(s, "ssrf", "server-side request forgery", "server side request forgery", "blind xxe", "xxe", "xml external entity", "blind rce", "blind command injection", "out-of-band", "out of band") || oobWordRE.MatchString(s):
		return "oob"
	case oracleContainsAny(s, "cors", "cross-origin resource sharing", "access-control-allow-origin"):
		return "cors"
	case oracleContainsAny(s, "lfi", "local file inclusion", "path traversal", "directory traversal", "arbitrary file read"):
		return "lfi"
	case oracleContainsAny(s, "ssti", "server-side template injection", "server side template injection", "template injection"):
		return "ssti"
	case oracleContainsAny(s, "crlf", "header injection", "http response splitting", "response splitting"):
		return "crlf"
	case oracleContainsAny(s, "auth bypass", "authentication bypass", "missing authentication", "unauthenticated access", "broken authentication", "jwt", "alg:none", "alg none", "signature bypass", "unsigned token"):
		return "auth_bypass"
	default:
		return ""
	}
}

func normalizeOracleClass(vulnClass, name string) string {
	vc := strings.ToLower(strings.TrimSpace(vulnClass))
	if cls := classifyOracleClassText(vc); cls != "" {
		return cls
	}
	if !isGenericOracleClass(vc) {
		return ""
	}
	nm := strings.ToLower(strings.TrimSpace(name))
	if nm == "" {
		return ""
	}
	return classifyOracleClassText(nm)
}

func isReadOnlyOracleMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

func (s *Server) newOracleContext(ctx context.Context, f *db.DBFinding) (context.Context, context.CancelFunc) {
	return s.newOracleContextWithTimeout(ctx, f, 25*time.Second)
}

func (s *Server) newOracleContextWithTimeout(ctx context.Context, f *db.DBFinding, timeout time.Duration) (context.Context, context.CancelFunc) {
	oCtx, cancel := context.WithTimeout(ctx, timeout)
	if f != nil && f.TaskID != nil && *f.TaskID > 0 {
		tid := strconv.FormatInt(*f.TaskID, 10)
		oCtx = context.WithValue(oCtx, oracleTaskIDCtxKey{}, tid)
		if s != nil && s.m != nil {
			if tk, ok := s.m.Task(tid); ok && tk != nil {
				oCtx = intercept.WithTargetScope(oCtx, tk.targetScope(0))
			}
		}
	}
	return oCtx, cancel
}

func (s *Server) newFastOracleContext(ctx context.Context, f *db.DBFinding) (context.Context, context.CancelFunc) {
	oCtx, cancel := context.WithTimeout(ctx, fastOracleTimeout)
	if f != nil && f.TaskID != nil && *f.TaskID > 0 {
		tid := strconv.FormatInt(*f.TaskID, 10)
		oCtx = context.WithValue(oCtx, oracleTaskIDCtxKey{}, tid)
		if s != nil && s.m != nil {
			if tk, ok := s.m.Task(tid); ok && tk != nil {
				scope := tk.targetScope(0)
				scope.WaitBound = 0 // fail-fast: never block report_finding waiting for human approval
				oCtx = intercept.WithTargetScope(oCtx, scope)
			}
		}
	}
	return oCtx, cancel
}

// runFastReadOnlyOracle executes the post-commit allowlisted fast read-only
// oracle subset (cors, lfi, crlf, ssti, sqli error/boolean, and xss
// Content-Type fast-reject) with a strict 3.5s timeout and fail-fast target_gate.
// Returns (res, true) only when an allowlisted fast check actually ran.
func (s *Server) runFastReadOnlyOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) (OracleResult, bool) {
	if s == nil || f == nil {
		return OracleResult{}, false
	}
	start := time.Now()
	cls := normalizeOracleClass(f.VulnClass, f.Name)
	switch cls {
	case "xss":
		// Instant Content-Type / Content-Disposition fast-reject only; never launch Chromium synchronously.
		if b := s.findBindingByRole(bindings, "proof", "verification"); b != nil {
			if isNonExecutableXSSResponse(b.Snapshot.ContentType, b.Snapshot.RespHead) {
				return OracleResult{
					Class:             "xss",
					Oracle:            "xss_dom",
					Verdict:           OracleDisproved,
					ControlsUsed:      0,
					Summary:           fmt.Sprintf("non-executable response Content-Type (%s) blocks DOM XSS", b.Snapshot.ContentType),
					DurationMS:        time.Since(start).Milliseconds(),
					FastPathCompleted: true,
					EvidenceVersion:   f.EvidenceVersion,
				}, true
			}
		}
		return OracleResult{}, false
	case "cors", "lfi", "crlf", "ssti", "sqli":
	default:
		return OracleResult{}, false
	}

	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok || !isReadOnlyOracleMethod(proofReq.Method) {
		return OracleResult{}, false
	}
	if cls == "sqli" {
		// Timing SQLi requires multi-second sleeps; defer directly to async pipeline.
		if _, _, isTiming := replaceDelayTemplateInRequest(proofReq, 0); isTiming {
			return OracleResult{}, false
		}
	}

	fastCtx, cancel := s.newFastOracleContext(ctx, f)
	defer cancel()

	var res OracleResult
	ran := s.withOracleSlot(fastCtx, func() {
		switch cls {
		case "cors":
			res = s.runCORSOracle(fastCtx, f, bindings)
		case "lfi":
			res = s.runLFIOracle(fastCtx, f, bindings)
		case "crlf":
			res = s.runCRLFOracle(fastCtx, f, bindings)
		case "ssti":
			res = s.runSSTIOracle(fastCtx, f, bindings)
		case "sqli":
			res = s.runSQLiOracle(fastCtx, f, bindings)
		}
	})
	if !ran {
		return OracleResult{}, false
	}
	if res.Verdict == OracleInconclusive && (res.Oracle == "target_gate" || isTargetGateOracleSummary(fastCtx, res.Summary)) {
		res.Oracle = "target_gate"
	}
	res.Class = cls
	res.DurationMS = time.Since(start).Milliseconds()
	res.EvidenceVersion = f.EvidenceVersion
	// If the 3.5s fast-path timed out inconclusively, allow async verification to retry with the full budget.
	if fastCtx.Err() != nil && res.Verdict == OracleInconclusive && !isOracleBlockedResult(res) {
		return OracleResult{}, false
	}
	res.FastPathCompleted = true
	return res, true
}

func isTargetGateOracleSummary(ctx context.Context, summary string) bool {
	if strings.Contains(summary, intercept.TargetApprovalPending) ||
		strings.Contains(summary, intercept.TargetGateUnavailable) ||
		strings.Contains(summary, intercept.TargetRuleBlocked) {
		return true
	}
	return intercept.GateOn(ctx) && strings.Contains(summary, "[ARTEX platform control, not target defense]")
}

func (s *Server) runDeterministicOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	start := time.Now()
	cls := normalizeOracleClass(f.VulnClass, f.Name)
	if cls == "" {
		proofReq, ok := s.buildProofRequest(f, bindings)
		oCtx, cancel := s.newOracleContext(ctx, f)
		defer cancel()
		if !ok || !isReadOnlyOracleMethod(proofReq.Method) ||
			!traffic.ClassifyReplaySafety(proofReq.Method, proofReq.URL, proofReq.Headers, proofReq.Body, nil).Safe {
			return OracleResult{Class: strings.ToLower(strings.TrimSpace(f.VulnClass)), Oracle: "none", Verdict: OracleNotApplicable, Summary: "no deterministic oracle for vulnerability class; deferring to blind verifier", DurationMS: time.Since(start).Milliseconds()}
		}
		if err := s.validateOracleURL(oCtx, proofReq.URL); err != nil {
			if isTargetGateOracleSummary(oCtx, err.Error()) {
				return OracleResult{Class: strings.ToLower(strings.TrimSpace(f.VulnClass)), Oracle: "target_gate", Verdict: OracleInconclusive, Summary: err.Error(), DurationMS: time.Since(start).Milliseconds()}
			}
			return OracleResult{Class: strings.ToLower(strings.TrimSpace(f.VulnClass)), Oracle: "none", Verdict: OracleNotApplicable, Summary: "no deterministic oracle for vulnerability class; deferring to blind verifier", DurationMS: time.Since(start).Milliseconds()}
		}
		res := s.runDiagnosticDiffOracle(oCtx, f, bindings, proofReq)
		if res.Verdict == OracleInconclusive && (res.Oracle == "target_gate" || isTargetGateOracleSummary(oCtx, res.Summary)) {
			res.Oracle = "target_gate"
		}
		res.Class, res.DurationMS = strings.ToLower(strings.TrimSpace(f.VulnClass)), time.Since(start).Milliseconds()
		return res
	}
	timeout := 25 * time.Second
	if cls == "sqli" {
		timeout = 35 * time.Second
	}
	oCtx, cancel := s.newOracleContextWithTimeout(ctx, f, timeout)
	defer cancel()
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
	case "lfi":
		res = s.runLFIOracle(oCtx, f, bindings)
	case "ssti":
		res = s.runSSTIOracle(oCtx, f, bindings)
	case "crlf":
		res = s.runCRLFOracle(oCtx, f, bindings)
	case "auth_bypass":
		res = s.runAuthBypassOracle(oCtx, f, bindings)
	case "race_toctou":
		res = s.runRaceTOCTOUOracle(oCtx, f, bindings)
	case "csrf":
		res = s.runCSRFOracle(oCtx, f, bindings)
	case "graphql_authz":
		res = s.runGraphQLAuthzOracle(oCtx, f, bindings)
	case "mass_assignment":
		res = s.runMassAssignmentOracle(oCtx, f, bindings)
	case "sensitive_exposure":
		res = s.runSensitiveExposureOracle(oCtx, f, bindings)
	case "host_header":
		res = s.runHostHeaderOracle(oCtx, f, bindings)
	}
	if res.Verdict == OracleInconclusive && (res.Oracle == "target_gate" || isTargetGateOracleSummary(oCtx, res.Summary)) {
		res.Oracle = "target_gate"
	}
	res.Class, res.DurationMS = cls, time.Since(start).Milliseconds()
	return res
}

func lookupPublicIPs(ctx context.Context, host, errPrefix string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP resolved for %q", host)
	}
	for _, ip := range ips {
		if intercept.IsNonPublicAddr(ip) {
			return nil, fmt.Errorf("blocked non-public %s address %s", errPrefix, ip)
		}
	}
	return ips, nil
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
	allowInternal := s.oracleAllowLoopback || oracleInternalHostAllowed(ctx, host)
	if !allowInternal {
		if low := strings.ToLower(host); low == "localhost" || strings.HasSuffix(low, ".localhost") || strings.HasSuffix(low, ".local") {
			return fmt.Errorf("blocked non-public host %q", host)
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if intercept.IsNonPublicAddr(addr) {
				return fmt.Errorf("blocked non-public address %s", addr)
			}
		}
	}
	if err := targetGateURLChecker("finding_oracle")(ctx, "finding_oracle", rawURL); err != nil {
		return err
	}
	if allowInternal {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	_, err = lookupPublicIPs(ctx, host, "resolved")
	return err
}

type (
	oracleTaskIDCtxKey                 struct{}
	oracleProfileCtxKey                struct{}
	oracleSkipAutoRefreshCtxKey        struct{}
	oracleSkipRefreshCSRFCtxKey        struct{}
	oracleAuthorizedInternalHostCtxKey struct{}
)

func oracleInternalHostAllowed(ctx context.Context, host string) bool {
	if ctx == nil {
		return false
	}
	allowed, _ := ctx.Value(oracleAuthorizedInternalHostCtxKey{}).(string)
	if allowed == "" {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == allowed {
		return true
	}
	if a1, err1 := netip.ParseAddr(strings.Trim(h, "[]")); err1 == nil {
		if a2, err2 := netip.ParseAddr(strings.Trim(allowed, "[]")); err2 == nil {
			return a1.Unmap() == a2.Unmap()
		}
	}
	return false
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
	if req.TaskID == "" && ctx != nil {
		req.TaskID, _ = ctx.Value(oracleTaskIDCtxKey{}).(string)
	}
	if err := targetGateURLChecker("finding_oracle")(ctx, "finding_oracle", req.URL); err != nil {
		return traffic.ReplayResult{}, err
	}
	if err := s.validateOracleURL(ctx, req.URL); err != nil {
		return traffic.ReplayResult{}, err
	}
	if req.CSRFSourceURL != "" {
		if err := targetGateURLChecker("finding_oracle")(ctx, "finding_oracle", req.CSRFSourceURL); err != nil {
			return traffic.ReplayResult{}, err
		}
		if err := s.validateOracleURL(ctx, req.CSRFSourceURL); err != nil {
			return traffic.ReplayResult{}, err
		}
	}
	safety := traffic.ClassifyReplaySafety(req.Method, req.URL, req.Headers, req.Body, nil)
	if !safety.Safe {
		return traffic.ReplayResult{}, fmt.Errorf("%w: %s", traffic.ErrReplayUnsafe, safety.Reason)
	}
	if skipCSRF, _ := ctx.Value(oracleSkipRefreshCSRFCtxKey{}).(bool); skipCSRF {
		req.RefreshCSRF = false
	} else if isMutatingOracleMethod(req.Method) || len(safety.SingleUseFields) > 0 {
		req.RefreshCSRF = true
	}
	// Direct send pins resolved public IPs at dial time to prevent DNS rebinding.
	res, err := s.oracleDirectSend(ctx, req)
	if err != nil || !res.AuthStale || s == nil || s.m == nil || s.m.Sessions() == nil || !requestHasAuthHeaders(req.Headers) {
		return res, err
	}
	if skip, _ := ctx.Value(oracleSkipAutoRefreshCtxKey{}).(bool); skip {
		return res, nil
	}
	taskID, parseErr := strconv.ParseInt(strings.TrimSpace(req.TaskID), 10, 64)
	if parseErr != nil || taskID <= 0 {
		return res, nil
	}
	sm := s.m.Sessions()
	profName, _ := ctx.Value(oracleProfileCtxKey{}).(string)
	if profName == "" {
		if prof, ok := sm.MatchProfileForRequest(taskID, req, true); ok {
			profName = prof.Name
		}
	}
	if profName == "" || strings.EqualFold(profName, "unauth") {
		return res, nil
	}
	gen := sm.ProfileGeneration(taskID, profName)
	refreshed, rErr := sm.RefreshIfStaleSince(ctx, taskID, profName, gen, res.Status, res.Headers, res.Body)
	retryReq := req
	retryReq.Headers = append([]traffic.ReplayHeader(nil), req.Headers...)
	if sm.ApplyProfile(ctx, taskID, profName, &retryReq) != nil {
		return res, nil
	}
	if (rErr == nil && refreshed) || authHeaderFingerprint(retryReq.Headers) != authHeaderFingerprint(req.Headers) {
		if retryRes, retryErr := s.oracleDirectSend(ctx, retryReq); retryErr == nil {
			return retryRes, nil
		}
	}
	return res, nil
}

func isOracleTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (s *Server) oraclePinnedDialContext() func(context.Context, string, string) (net.Conn, error) {
	pinnedDial := intercept.PinnedDialer("finding_oracle", false)
	return func(dCtx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		allowInternal := (s != nil && s.oracleAllowLoopback) || oracleInternalHostAllowed(dCtx, host)
		if !allowInternal {
			ips, err := lookupPublicIPs(dCtx, host, "dial")
			if err != nil {
				return nil, err
			}
			if !intercept.GateOn(dCtx) {
				addr = net.JoinHostPort(ips[0].String(), port)
			}
		}
		return pinnedDial(dCtx, network, addr)
	}
}

func (s *Server) oracleDirectSend(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		DialContext:     s.oraclePinnedDialContext(),
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if req.RefreshCSRF {
		req = traffic.RefreshReplayCSRF(ctx, req, client)
	}
	var body io.Reader
	if len(req.Body) > 0 {
		body = strings.NewReader(string(req.Body))
	}
	hreq, err := http.NewRequestWithContext(ctx, req.Method, strings.ReplaceAll(req.URL, " ", "%20"), body)
	if err != nil {
		return traffic.ReplayResult{}, err
	}
	for _, h := range req.Headers {
		k := strings.TrimSpace(h.Name)
		if k == "" || strings.EqualFold(k, "Content-Length") {
			continue
		}
		if strings.EqualFold(k, "Host") {
			if hv := strings.TrimSpace(h.Value); hv != "" && !strings.ContainsAny(hv, "\r\n\x00") {
				hreq.Host = hv
			}
			continue
		}
		hreq.Header.Add(k, h.Value)
	}
	hostKey := egress.HostKey(hreq.URL)
	var taskID int64
	if req.TaskID != "" {
		taskID, _ = strconv.ParseInt(strings.TrimSpace(req.TaskID), 10, 64)
	}
	gov := egress.Current()
	if gov != nil {
		release, admitErr := gov.Admit(ctx, egress.AdmitReq{
			Host:   hostKey,
			TaskID: taskID,
			Lane:   egress.LaneVerify,
		})
		if admitErr != nil {
			return traffic.ReplayResult{}, admitErr
		}
		defer release()
	}
	start := time.Now()
	resp, err := client.Do(hreq)
	if err != nil {
		if gov != nil {
			gov.ObserveResponse(hostKey, 0, nil, time.Since(start), isOracleTimeoutErr(err))
		}
		return traffic.ReplayResult{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	elapsed := time.Since(start)
	if err != nil {
		if gov != nil {
			gov.ObserveResponse(hostKey, resp.StatusCode, resp.Header, elapsed, isOracleTimeoutErr(err))
		}
		return traffic.ReplayResult{}, err
	}
	if gov != nil {
		gov.ObserveResponseWithBody(hostKey, resp.StatusCode, resp.Header, egress.DecodeWAFBodyPreview(resp.Header, data), elapsed, false)
	}
	var hdrs []traffic.ReplayHeader
	for k, vs := range resp.Header {
		for _, v := range vs {
			hdrs = append(hdrs, traffic.ReplayHeader{Name: k, Value: v})
		}
	}
	return traffic.ReplayResult{Status: resp.StatusCode, Headers: hdrs, Body: data, DurationMS: time.Since(start).Milliseconds(), AuthStale: traffic.IsAuthStale(resp.StatusCode, hdrs, data)}, nil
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

func (s *Server) bindingToReplayRequest(b *db.FindingTrafficBinding) (traffic.ReplayRequest, bool) {
	if b == nil || strings.TrimSpace(b.Snapshot.URL) == "" {
		return traffic.ReplayRequest{}, false
	}
	method := strings.ToUpper(strings.TrimSpace(b.Snapshot.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body []byte
	if b.Snapshot.ReqLen > 0 && s.m != nil {
		if f, _, err := s.evidenceStore().OpenBody(b.Snapshot, "request"); err == nil {
			body, _ = io.ReadAll(io.LimitReader(f, 256*1024))
			_ = f.Close()
		}
	}
	return traffic.ReplayRequest{Method: method, URL: b.Snapshot.URL, Headers: parseRawHTTPHeaders(b.Snapshot.ReqHead), Body: body, EnforceSafety: true, RefreshCSRF: isMutatingOracleMethod(method)}, true
}

func parseRawHTTPHeaders(head string) []traffic.ReplayHeader {
	var out []traffic.ReplayHeader
	for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		name, val, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, "GET ") || strings.HasPrefix(line, "POST ") || strings.HasPrefix(line, "PUT ") || strings.HasPrefix(line, "DELETE ") || strings.HasPrefix(line, "PATCH ") || strings.HasPrefix(line, "HTTP/") {
			continue
		}
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, traffic.ReplayHeader{Name: name, Value: strings.TrimSpace(val)})
		}
	}
	return out
}

func extractURLFromEvidence(evidence string) string {
	loc := evidenceURLRE.FindStringIndex(evidence)
	if loc == nil {
		return ""
	}
	m, prev := evidence[loc[0]:loc[1]], byte(0)
	if loc[0] > 0 {
		prev = evidence[loc[0]-1]
	}
	for len(m) > 0 {
		last := m[len(m)-1]
		if last != '.' && last != ',' && last != ';' && !(last == '\'' && prev == '\'') && !(last == '>' && prev == '<') && !(last == ']' && strings.Count(m, "[") < strings.Count(m, "]")) && !(last == ')' && strings.Count(m, "(") < strings.Count(m, ")")) {
			break
		}
		m = m[:len(m)-1]
	}
	return m
}

func (s *Server) buildProofRequest(f *db.DBFinding, bindings []db.FindingTrafficBinding) (traffic.ReplayRequest, bool) {
	b := s.findBindingByRole(bindings, "proof", "verification")
	if b == nil && len(bindings) > 0 {
		b = &bindings[0]
	}
	if req, ok := s.bindingToReplayRequest(b); ok {
		return req, true
	}
	if rawURL := extractURLFromEvidence(f.Evidence); rawURL != "" {
		return traffic.ReplayRequest{Method: http.MethodGet, URL: rawURL, EnforceSafety: true}, true
	}
	return traffic.ReplayRequest{}, false
}

func normalizeDiffBody(b []byte) string {
	s := digitsLongRE.ReplaceAllString(uuidRE.ReplaceAllString(isoTimeDiffRE.ReplaceAllString(string(b), "<TS>"), "<UUID>"), "<NUM>")
	return whitespaceCollapseRE.ReplaceAllString(strings.TrimSpace(s), " ")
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
	ha, hb := strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	return ha == hb || strings.TrimPrefix(ha, "www.") == strings.TrimPrefix(hb, "www.")
}

func filterReplayHeaders(headers []traffic.ReplayHeader, drop func(lowName string) bool) []traffic.ReplayHeader {
	if len(headers) == 0 {
		return nil
	}
	out := make([]traffic.ReplayHeader, 0, len(headers))
	for _, h := range headers {
		if !drop(strings.ToLower(strings.TrimSpace(h.Name))) {
			out = append(out, h)
		}
	}
	return out
}

func stripSensitiveAuthHeaders(headers []traffic.ReplayHeader) []traffic.ReplayHeader {
	return filterReplayHeaders(headers, func(name string) bool {
		return name == "host" || name == "cookie" || name == "authorization" || name == "proxy-authorization" || name == "x-api-key" || name == "x-auth-token"
	})
}

func isAuthHeaderName(low string) bool {
	return low == "cookie" || low == "authorization" || low == "proxy-authorization" ||
		low == "x-api-key" || low == "api-key" || low == "x-auth-token" ||
		low == "x-session-token" || low == "x-session-id" || low == "x-access-token"
}

func requestHasAuthHeaders(headers []traffic.ReplayHeader) bool {
	return slices.ContainsFunc(headers, func(h traffic.ReplayHeader) bool {
		return isAuthHeaderName(strings.ToLower(strings.TrimSpace(h.Name))) && strings.TrimSpace(h.Value) != ""
	})
}

func replaceRedirectTargetHost(req traffic.ReplayRequest, targetHost, canaryHost string) (traffic.ReplayRequest, bool) {
	if targetHost == "" {
		return req, false
	}
	lowTarget := strings.ToLower(targetHost)
	replaceValues := func(vals url.Values) bool {
		changed := false
		for k, vs := range vals {
			for i, v := range vs {
				if u, err := url.Parse(strings.TrimSpace(v)); err == nil && strings.EqualFold(u.Hostname(), lowTarget) {
					if port := u.Port(); port != "" {
						u.Host = net.JoinHostPort(canaryHost, port)
					} else {
						u.Host = canaryHost
					}
					vs[i], changed = u.String(), true
				} else if idx := strings.Index(strings.ToLower(v), lowTarget); idx >= 0 {
					vs[i], changed = v[:idx]+canaryHost+v[idx+len(lowTarget):], true
				}
			}
			vals[k] = vs
		}
		return changed
	}
	if u, err := url.Parse(req.URL); err == nil {
		if q := u.Query(); replaceValues(q) {
			u.RawQuery = q.Encode()
			req.URL = u.String()
			return req, true
		}
	}
	if len(req.Body) > 0 {
		if vals, err := url.ParseQuery(string(req.Body)); err == nil && len(vals) > 0 && replaceValues(vals) {
			req.Body = []byte(vals.Encode())
			return req, true
		}
	}
	return req, false
}

func (s *Server) followRedirectHop(ctx context.Context, cur traffic.ReplayRequest, originHost string, hopHeaders []traffic.ReplayHeader) (res traffic.ReplayResult, next *url.URL, nextReq traffic.ReplayRequest, err error) {
	res, err = s.oracleSend(ctx, cur)
	if err != nil || res.AuthStale || res.Status < 300 || res.Status >= 400 {
		return res, nil, traffic.ReplayRequest{}, err
	}
	loc := strings.TrimSpace(headerValue(res.Headers, "Location"))
	if loc == "" {
		return res, nil, traffic.ReplayRequest{}, nil
	}
	curParsed, _ := url.Parse(cur.URL)
	if next, err = curParsed.Parse(loc); err != nil {
		return res, nil, traffic.ReplayRequest{}, fmt.Errorf("malformed Location header: %s", loc)
	}
	hdrs := hopHeaders
	if !sameTargetHost(originHost, next.Hostname()) {
		hdrs = stripSensitiveAuthHeaders(hopHeaders)
	}
	return res, next, traffic.ReplayRequest{Method: http.MethodGet, URL: next.String(), Headers: hdrs, EnforceSafety: true}, nil
}

func (s *Server) runOpenRedirectOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	req, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc("open_redirect", 0, "no proof URL or HTTP binding found")
	}
	originParsed, err := url.Parse(req.URL)
	if err != nil {
		return oInc("open_redirect", 0, "invalid proof URL")
	}
	originHost, hopHeaders := originParsed.Hostname(), filterReplayHeaders(req.Headers, func(n string) bool { return n == "host" })
	cur, usedHops := req, 0
	for hop := 0; hop < 5; hop++ {
		res, next, nextReq, err := s.followRedirectHop(ctx, cur, originHost, hopHeaders)
		if err != nil {
			if res.Status > 0 {
				usedHops++
			}
			return oInc("open_redirect", usedHops, err.Error())
		}
		usedHops++
		if res.AuthStale {
			return oStale("open_redirect", usedHops, "session expired or login redirect reached before target redirect")
		}
		if next != nil {
			if (next.Scheme == "http" || next.Scheme == "https") && !sameTargetHost(originHost, next.Hostname()) {
				canaryReq, mutated := replaceRedirectTargetHost(req, next.Hostname(), openRedirectCanaryHost)
				if !mutated {
					return oInc("open_redirect", usedHops, fmt.Sprintf("cross-host redirect (%d -> %s) does not clearly reflect a request parameter; deferring to blind verifier", res.Status, next.String()))
				}
				for cHop, cCur := 0, canaryReq; cHop < 5; cHop++ {
					cRes, cNext, cNextReq, cErr := s.followRedirectHop(ctx, cCur, originHost, hopHeaders)
					if cErr != nil {
						if cRes.Status == 0 {
							return oInc("open_redirect", usedHops, cErr.Error())
						}
						usedHops++
						break
					}
					usedHops++
					if cRes.AuthStale {
						return oStale("open_redirect", usedHops, "session expired during open redirect canary control")
					}
					if cNext == nil {
						break
					}
					if (cNext.Scheme == "http" || cNext.Scheme == "https") && strings.EqualFold(cNext.Hostname(), openRedirectCanaryHost) {
						return oRes("open_redirect", OracleProven, 3, usedHops, fmt.Sprintf("external redirect verified (%d -> %s; canary host %s accepted)", res.Status, next.String(), openRedirectCanaryHost))
					}
					cCur = cNextReq
				}
				return oInc("open_redirect", usedHops, fmt.Sprintf("external redirect (%s) did not follow attacker canary host (%s); host may be allowlisted or hardcoded", next.Hostname(), openRedirectCanaryHost))
			}
			cur = nextReq
			continue
		}
		if res.Status >= 200 && res.Status < 300 && oracleContainsAny(strings.ToLower(string(res.Body)), `http-equiv="refresh"`, "http-equiv='refresh'", "location.href", "location.replace") {
			return oInc("open_redirect", usedHops, "HTTP 200 response contains client-side redirect script/meta refresh; deferring to blind verifier")
		}
		return oRes("open_redirect", OracleDisproved, 0, usedHops, fmt.Sprintf("no cross-origin redirect observed (final status %d stayed within %s)", res.Status, originHost))
	}
	return oRes("open_redirect", OracleDisproved, 0, usedHops, "redirect chain stayed within same target origin")
}

func (s *Server) runSQLiOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc("sqli_diff", 0, "no proof URL or HTTP binding for SQLi verification")
	}
	// Check timing & boolean predicates before baseline (true-branch/timing legitimately match baseline).
	if _, _, ok := replaceDelayTemplateInRequest(proofReq, 0); ok {
		return s.runSQLiTimingOracle(ctx, proofReq)
	}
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
	resProof, err := s.oracleSend(ctx, proofReq)
	if err != nil {
		return oInc("sqli_diff", 0, err.Error())
	}
	if resProof.AuthStale {
		return oStale("sqli_diff", 1, "session expired during SQLi check")
	}
	if m := sqliErrorRE.FindString(string(resProof.Body)); m != "" {
		if ctrlReq, mutated := mutateLastQueryParam(proofReq, "artexctrl987"); mutated {
			if resCtrl, cErr := s.oracleSend(ctx, ctrlReq); cErr == nil && !sqliErrorRE.MatchString(string(resCtrl.Body)) {
				return oRes("sqli_diff", OracleProven, 3, 2, fmt.Sprintf("DBMS SQL error triggered by proof (%q) and absent on benign control", m))
			}
		}
	}
	return oInc("sqli_diff", 1, "inconclusive single-sample SQLi proof; escalating to blind verifier")
}

func (s *Server) sendPair(ctx context.Context, oracle string, r1, r2 traffic.ReplayRequest, staleMsg string) (a, b traffic.ReplayResult, fail *OracleResult) {
	a, err := s.oracleSend(ctx, r1)
	if err != nil {
		r := oInc(oracle, 0, err.Error())
		return a, b, &r
	}
	b, err = s.oracleSend(ctx, r2)
	if err != nil {
		r := oInc(oracle, 1, err.Error())
		return a, b, &r
	}
	if a.AuthStale || b.AuthStale {
		r := oStale(oracle, 2, staleMsg)
		return a, b, &r
	}
	return a, b, nil
}

func (s *Server) runSQLiWithBaseline(ctx context.Context, proofReq, baseReq traffic.ReplayRequest) OracleResult {
	p1, b1, fail := s.sendPair(ctx, "sqli_diff", proofReq, baseReq, "session expired during SQLi comparison")
	if fail != nil {
		return *fail
	}
	if m := sqliErrorRE.FindString(string(p1.Body)); m != "" && !sqliErrorRE.MatchString(string(b1.Body)) {
		return oRes("sqli_diff", OracleProven, 3, 2, fmt.Sprintf("SQL error %q present in proof and absent in baseline", m))
	}
	if p1.Status == b1.Status && normalizeDiffBody(p1.Body) == normalizeDiffBody(b1.Body) {
		return oRes("sqli_diff", OracleDisproved, 0, 2, "proof and baseline returned identical normalized responses")
	}
	return oInc("sqli_diff", 2, "response differed from baseline without explicit SQL error or true/false pair")
}

func (s *Server) runSQLiTrueFalseOracle(ctx context.Context, trueReq, falseReq traffic.ReplayRequest) OracleResult {
	t1, f1, fail := s.sendPair(ctx, "sqli_diff", trueReq, falseReq, "session expired during boolean SQLi test")
	if fail != nil {
		return *fail
	}
	nt1, nf1 := normalizeDiffBody(t1.Body), normalizeDiffBody(f1.Body)
	if t1.Status == f1.Status && nt1 == nf1 {
		return oRes("sqli_diff", OracleDisproved, 0, 2, "boolean true and false SQL predicates produced identical normalized responses")
	}
	t2, err2 := s.oracleSend(ctx, trueReq)
	f2, err3 := s.oracleSend(ctx, falseReq)
	if err2 != nil || err3 != nil {
		return oInc("sqli_diff", 2, "repeat check failed")
	}
	if t2.AuthStale || f2.AuthStale {
		return oStale("sqli_diff", 4, "session expired during boolean SQLi repeat check")
	}
	if nt2, nf2 := normalizeDiffBody(t2.Body), normalizeDiffBody(f2.Body); t1.Status == t2.Status && f1.Status == f2.Status && nt1 == nt2 && nf1 == nf2 && nt2 != nf2 {
		return oRes("sqli_diff", OracleProven, 3, 4, fmt.Sprintf("repeatable boolean SQLi differential verified (true status=%d vs false status=%d)", t1.Status, f1.Status))
	}
	return oInc("sqli_diff", 4, "boolean response variation was not repeatable across rounds")
}

func extractDelayTemplate(raw string) (kind, prefix string, origSec float64, suffix string, ok bool) {
	if raw == "" {
		return "", "", 0, "", false
	}
	specs := []struct {
		kind string
		re   *regexp.Regexp
	}{
		{kind: "postgres_sleep", re: sqliPostgresSleepRE},
		{kind: "oracle_sleep", re: sqliOracleSleepRE},
		{kind: "mssql_waitfor", re: sqliMSSQLWaitforRE},
		{kind: "mysql_sleep", re: sqliMySQLSleepRE},
	}
	for _, sp := range specs {
		idx := sp.re.FindStringSubmatchIndex(raw)
		if idx == nil || len(idx) < 8 {
			continue
		}
		sec, err := strconv.ParseFloat(raw[idx[4]:idx[5]], 64)
		if err != nil {
			continue
		}
		return sp.kind, raw[:idx[4]], sec, raw[idx[5]:], true
	}
	return "", "", 0, "", false
}

func formatDelaySeconds(sec float64) string {
	return strconv.FormatFloat(sec, 'f', -1, 64)
}

func replaceDelayTemplateInRequest(req traffic.ReplayRequest, sec float64) (traffic.ReplayRequest, string, bool) {
	var matchedKind string
	nextVal := formatDelaySeconds(sec)
	mutatedReq, ok := replaceMatchingQueryOrBodyValue(req,
		func(s string) bool {
			_, _, _, _, hit := extractDelayTemplate(s)
			return hit
		},
		func(s string) (string, bool) {
			kind, prefix, _, suffix, hit := extractDelayTemplate(s)
			if !hit {
				return s, false
			}
			matchedKind = kind
			return prefix + nextVal + suffix, true
		},
	)
	if ok {
		return mutatedReq, matchedKind, true
	}
	if kind, prefix, _, suffix, hit := extractDelayTemplate(req.URL); hit {
		req.URL = prefix + nextVal + suffix
		return req, kind, true
	}
	if len(req.Body) > 0 {
		if kind, prefix, _, suffix, hit := extractDelayTemplate(string(req.Body)); hit {
			req.Body = []byte(prefix + nextVal + suffix)
			return req, kind, true
		}
	}
	return req, "", false
}

var (
	sqliTimingLowWantSec  = 1.5
	sqliTimingHighWantSec = 3.5
	sqliTimingFlatFloorMS = 800.0
)

func (s *Server) runSQLiTimingOracle(ctx context.Context, proofReq traffic.ReplayRequest) OracleResult {
	lowWantSec := sqliTimingLowWantSec
	highWantSec := sqliTimingHighWantSec
	lowWantMS := lowWantSec * 1000.0
	highWantMS := highWantSec * 1000.0
	ctrlReq, kind, okCtrl := replaceDelayTemplateInRequest(proofReq, 0)
	lowReq, _, okLow := replaceDelayTemplateInRequest(proofReq, lowWantSec)
	highReq, _, okHigh := replaceDelayTemplateInRequest(proofReq, highWantSec)
	if !okCtrl || !okLow || !okHigh {
		return oInc("sqli_timing", 0, "could not synthesize scaled delay control/low/high probes")
	}
	controlsUsed := 0
	var lastLowDelta, lastHighDelta float64
	bothRoundsFlat := true
	for round := 0; round < 2; round++ {
		ctrlRes, err := s.oracleSend(ctx, ctrlReq)
		if err != nil {
			return oInc("sqli_timing", controlsUsed, err.Error())
		}
		controlsUsed++
		if ctrlRes.AuthStale {
			return oStale("sqli_timing", controlsUsed, "session expired during timing control probe")
		}
		lowRes, err := s.oracleSend(ctx, lowReq)
		if err != nil {
			return oInc("sqli_timing", controlsUsed, err.Error())
		}
		controlsUsed++
		if lowRes.AuthStale {
			return oStale("sqli_timing", controlsUsed, "session expired during timing low probe")
		}
		highRes, err := s.oracleSend(ctx, highReq)
		if err != nil {
			return oInc("sqli_timing", controlsUsed, err.Error())
		}
		controlsUsed++
		if highRes.AuthStale {
			return oStale("sqli_timing", controlsUsed, "session expired during timing high probe")
		}
		lowDelta := float64(lowRes.DurationMS - ctrlRes.DurationMS)
		highDelta := float64(highRes.DurationMS - ctrlRes.DurationMS)
		lastLowDelta, lastHighDelta = lowDelta, highDelta
		if lowDelta >= sqliTimingFlatFloorMS || highDelta >= sqliTimingFlatFloorMS {
			bothRoundsFlat = false
		}
		scaled := lowDelta >= 0.75*lowWantMS &&
			highDelta >= 0.75*highWantMS &&
			highDelta <= 2.5*highWantMS &&
			(highDelta-lowDelta) >= 0.65*(highWantMS-lowWantMS)
		if scaled {
			return oRes("sqli_timing", OracleProven, 3, controlsUsed, fmt.Sprintf("ScaledDelayConfirmed (%s): ctrl=%dms low=+%.0fms (want %.0fms) high=+%.0fms (want %.0fms)", kind, ctrlRes.DurationMS, lowDelta, lowWantMS, highDelta, highWantMS))
		}
	}
	if bothRoundsFlat && lastLowDelta < sqliTimingFlatFloorMS && lastHighDelta < sqliTimingFlatFloorMS {
		return oRes("sqli_timing", OracleDisproved, 0, controlsUsed, fmt.Sprintf("timing payload did not exceed baseline latency across 2 rounds (lowDelta=%.0fms, highDelta=%.0fms)", lastLowDelta, lastHighDelta))
	}
	return oInc("sqli_timing", controlsUsed, fmt.Sprintf("timing deltas did not satisfy ScaledDelayConfirmed (lowDelta=%.0fms, highDelta=%.0fms)", lastLowDelta, lastHighDelta))
}

func hasSensitiveAccountKeys(body []byte) bool {
	var root any
	if json.Unmarshal(body, &root) != nil {
		return false
	}
	return jsonHasSensitiveAccountKey(root, 0)
}

func jsonHasSensitiveAccountKey(v any, depth int) bool {
	if depth > 4 {
		return false
	}
	switch node := v.(type) {
	case map[string]any:
		for k, child := range node {
			if oracleContainsAny(strings.ToLower(k), "email", "mail", "phone", "mobile", "address", "ssn", "password", "secret", "token", "api_key", "apikey", "plan", "role", "balance", "billing", "credit", "account", "username", "user_id", "userid", "profile", "invoice", "order", "tenant", "org_id") {
				return true
			}
			if jsonHasSensitiveAccountKey(child, depth+1) {
				return true
			}
		}
	case []any:
		for _, item := range node {
			if jsonHasSensitiveAccountKey(item, depth+1) {
				return true
			}
		}
	}
	return false
}

func isPrivilegedPath(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	for _, seg := range strings.Split(strings.ToLower(u.Path), "/") {
		switch seg {
		case "admin", "internal", "manage", "management", "export", "audit", "billing", "settings", "users", "roles", "permissions":
			return true
		}
	}
	return false
}

func (s *Server) runIDOROracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc("idor_triad", 0, "no proof HTTP request for IDOR verification")
	}
	negReq, hasResourceID := synthesizeNonexistentResourceReq(proofReq)
	if !hasResourceID {
		return s.runIDLessBFLAOracle(ctx, f, proofReq)
	}
	proofRes, negRes, fail := s.sendPair(ctx, "idor_triad", proofReq, negReq, "session expired during IDOR differential check")
	if fail != nil {
		return *fail
	}
	if proofRes.Status >= 400 {
		return oRes("idor_triad", OracleDisproved, 0, 2, fmt.Sprintf("proof request rejected with HTTP %d", proofRes.Status))
	}
	normProof, normNeg := normalizeDiffBody(proofRes.Body), normalizeDiffBody(negRes.Body)
	if proofRes.Status == negRes.Status && normProof == normNeg {
		return oRes("idor_triad", OracleDisproved, 0, 2, fmt.Sprintf("soft-200 or uniform fallback detected (HTTP %d matches nonexistent resource control)", proofRes.Status))
	}
	if proofRes.Status >= 200 && proofRes.Status < 300 && hasStructuredDataKeys(proofRes.Body) && (negRes.Status >= 400 || normProof != normNeg) {
		if requestHasAuthHeaders(proofReq.Headers) {
			unauthReq := proofReq
			unauthReq.Headers = filterReplayHeaders(proofReq.Headers, isAuthHeaderName)
			unauthRes, uErr := s.oracleSend(context.WithValue(ctx, oracleSkipAutoRefreshCtxKey{}, true), unauthReq)
			if uErr != nil {
				return oInc("idor_triad", 2, uErr.Error())
			}
			if !unauthRes.AuthStale && unauthRes.Status >= 200 && unauthRes.Status < 300 && hasStructuredDataKeys(unauthRes.Body) && normalizeDiffBody(unauthRes.Body) == normProof {
				return oRes("idor_triad", OracleProven, 3, 3, fmt.Sprintf("broken access control verified: unauthenticated control returned identical HTTP %d structured payload vs negative control HTTP %d", unauthRes.Status, negRes.Status))
			}
			if prov, extraControls, matchedRole := s.checkSecondaryAuthProfiles(ctx, f, proofReq, normProof); prov {
				return oRes("idor_triad", OracleProven, 3, 3+extraControls, fmt.Sprintf("cross-user IDOR/BFLA verified: secondary profile %s returned identical HTTP 2xx structured payload vs negative control HTTP %d", matchedRole, negRes.Status))
			} else {
				return oInc("idor_triad", 3+extraControls, fmt.Sprintf("endpoint enforces authentication (unauthenticated HTTP %d); cross-user ownership check requires blind verifier", unauthRes.Status))
			}
		}
		if !hasSensitiveAccountKeys(proofRes.Body) {
			return oInc("idor_triad", 2, "unauthenticated structured response lacks sensitive user/account fields (may be a public resource); deferring to blind verifier")
		}
		return oRes("idor_triad", OracleProven, 3, 2, fmt.Sprintf("IDOR differential verified: unauthenticated target returned HTTP %d sensitive structured payload vs negative control HTTP %d", proofRes.Status, negRes.Status))
	}
	return oInc("idor_triad", 2, "differential response requires semantic ownership inspection")
}

func (s *Server) runIDLessBFLAOracle(ctx context.Context, f *db.DBFinding, proofReq traffic.ReplayRequest) OracleResult {
	if !requestHasAuthHeaders(proofReq.Headers) {
		return oInc("idor_triad", 0, "could not isolate resource identifier for negative control")
	}
	proofRes, err := s.oracleSend(ctx, proofReq)
	if err != nil {
		return oInc("idor_triad", 0, err.Error())
	}
	if proofRes.AuthStale {
		return oStale("idor_triad", 1, "session expired during BFLA verification")
	}
	if proofRes.Status >= 400 {
		return oRes("idor_triad", OracleDisproved, 0, 1, fmt.Sprintf("proof request rejected with HTTP %d", proofRes.Status))
	}
	if proofRes.Status < 200 || proofRes.Status >= 300 || !hasStructuredDataKeys(proofRes.Body) {
		return oInc("idor_triad", 1, "BFLA endpoint without resource identifier requires semantic inspection")
	}
	normProof := normalizeDiffBody(proofRes.Body)
	var matchedProf db.TaskAuthProfile
	var hasMatch bool
	proofRank := 0
	if f.TaskID != nil && *f.TaskID > 0 && s.m != nil && s.m.Sessions() != nil {
		if prof, ok := s.m.Sessions().MatchProfileForRequest(*f.TaskID, proofReq, false); ok {
			matchedProf, hasMatch = prof, true
			proofRank = authRolePrivilegeRank(prof.Role, prof.Name)
		}
	}
	controls := 1
	unauthReq := proofReq
	unauthReq.Headers = filterReplayHeaders(proofReq.Headers, isAuthHeaderName)
	unauthRes, uErr := s.oracleSend(context.WithValue(ctx, oracleSkipAutoRefreshCtxKey{}, true), unauthReq)
	if uErr == nil {
		controls++
		if !unauthRes.AuthStale && unauthRes.Status >= 200 && unauthRes.Status < 300 &&
			hasStructuredDataKeys(unauthRes.Body) && normalizeDiffBody(unauthRes.Body) == normProof &&
			hasSensitiveAccountKeys(proofRes.Body) && (isPrivilegedPath(proofReq.URL) || proofRank >= 2) {
			return oRes("idor_triad", OracleProven, 3, controls, fmt.Sprintf("BFLA verified on privileged endpoint: unauthenticated request returned identical HTTP %d sensitive payload", unauthRes.Status))
		}
	}
	if proofRank >= 2 && (hasSensitiveAccountKeys(proofRes.Body) || isPrivilegedPath(proofReq.URL)) {
		if prov, extraControls, matchedRole := s.checkSecondaryAuthProfilesStrictlyLower(ctx, f, proofReq, normProof, proofRank, matchedProf, hasMatch); prov {
			return oRes("idor_triad", OracleProven, 3, controls+extraControls, fmt.Sprintf("vertical BFLA verified: lower-privilege profile %s accessed privileged endpoint with identical HTTP 2xx payload", matchedRole))
		} else {
			controls += extraControls
		}
	}
	return oInc("idor_triad", controls, "endpoint without resource identifier requires blind verifier to confirm privilege boundary")
}

func (s *Server) selectSecondaryIDORProfiles(f *db.DBFinding, proofReq traffic.ReplayRequest, maxRankInclusive int, requireStrictlyLower bool, preMatched *db.TaskAuthProfile) []db.TaskAuthProfileSummary {
	if f.TaskID == nil || *f.TaskID <= 0 || s.m == nil || s.m.pg == nil || s.m.Sessions() == nil {
		return nil
	}
	profiles, perr := s.m.pg.ListTaskAuthProfileSummaries(*f.TaskID)
	if perr != nil || len(profiles) == 0 {
		return nil
	}
	var matched db.TaskAuthProfile
	var hasMatch bool
	if preMatched != nil {
		matched, hasMatch = *preMatched, true
	} else {
		matched, hasMatch = s.m.Sessions().MatchProfileForRequest(*f.TaskID, proofReq, false)
	}
	maxRank := 1 // conservative fallback when proof profile is unknown
	if hasMatch {
		maxRank = authRolePrivilegeRank(matched.Role, matched.Name)
	}
	if maxRankInclusive >= 0 && maxRankInclusive < maxRank {
		maxRank = maxRankInclusive
	}
	var eligible []db.TaskAuthProfileSummary
	for _, p := range profiles {
		if strings.EqualFold(p.Role, "unauth") || strings.EqualFold(p.Status, "failed") {
			continue
		}
		if hasMatch && strings.EqualFold(p.Name, matched.Name) {
			continue
		}
		r := authRolePrivilegeRank(p.Role, p.Name)
		if requireStrictlyLower {
			if !hasMatch || r >= maxRank {
				continue
			}
		} else if r > maxRank {
			continue
		}
		eligible = append(eligible, p)
	}
	// Test lowest-privilege roles first (vertical BFLA before horizontal IDOR).
	slices.SortFunc(eligible, func(a, b db.TaskAuthProfileSummary) int {
		ra, rb := authRolePrivilegeRank(a.Role, a.Name), authRolePrivilegeRank(b.Role, b.Name)
		if c := cmp.Compare(ra, rb); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return eligible
}

func (s *Server) checkSecondaryAuthProfiles(ctx context.Context, f *db.DBFinding, proofReq traffic.ReplayRequest, normProof string) (proven bool, controls int, matched string) {
	return s.runSecondaryAuthProfilesCheck(ctx, f, proofReq, normProof, -1, false, nil)
}

func (s *Server) checkSecondaryAuthProfilesStrictlyLower(ctx context.Context, f *db.DBFinding, proofReq traffic.ReplayRequest, normProof string, proofRank int, matchedProf db.TaskAuthProfile, hasMatch bool) (proven bool, controls int, matched string) {
	var ptr *db.TaskAuthProfile
	if hasMatch {
		ptr = &matchedProf
	}
	return s.runSecondaryAuthProfilesCheck(ctx, f, proofReq, normProof, proofRank, true, ptr)
}

func (s *Server) runSecondaryAuthProfilesCheck(ctx context.Context, f *db.DBFinding, proofReq traffic.ReplayRequest, normProof string, maxRank int, strictlyLower bool, preMatched *db.TaskAuthProfile) (bool, int, string) {
	eligible := s.selectSecondaryIDORProfiles(f, proofReq, maxRank, strictlyLower, preMatched)
	if len(eligible) == 0 {
		return false, 0, ""
	}
	sm := s.m.Sessions()
	baseAuthSig := authHeaderFingerprint(proofReq.Headers)
	controls, tested := 0, 0
	for _, p := range eligible {
		if tested >= 3 {
			break
		}
		altReq := proofReq
		altReq.Headers = append([]traffic.ReplayHeader(nil), proofReq.Headers...)
		if sm.ApplyProfile(ctx, *f.TaskID, p.Name, &altReq) != nil {
			continue
		}
		if authHeaderFingerprint(altReq.Headers) == baseAuthSig || authCredentialsOverlap(proofReq.Headers, altReq.Headers) {
			continue
		}
		tested++
		controls++
		altRes, aErr := s.oracleSend(context.WithValue(ctx, oracleProfileCtxKey{}, p.Name), altReq)
		if aErr != nil || altRes.AuthStale {
			continue
		}
		if altRes.Status >= 200 && altRes.Status < 300 && hasStructuredDataKeys(altRes.Body) && normalizeDiffBody(altRes.Body) == normProof {
			return true, controls, fmt.Sprintf("%q (%s)", p.Name, p.Role)
		}
	}
	return false, controls, ""
}

func authHeaderFingerprint(headers []traffic.ReplayHeader) string {
	var parts []string
	var cookiePairs []string
	for _, h := range headers {
		low := strings.ToLower(strings.TrimSpace(h.Name))
		if !isAuthHeaderName(low) {
			continue
		}
		if low == "cookie" {
			for _, seg := range strings.Split(h.Value, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(seg), "=")
				if ok && strings.TrimSpace(k) != "" {
					cookiePairs = append(cookiePairs, strings.TrimSpace(k)+"="+strings.TrimSpace(v))
				}
			}
			continue
		}
		parts = append(parts, low+"="+strings.TrimSpace(h.Value))
	}
	if len(cookiePairs) > 0 {
		slices.Sort(cookiePairs)
		parts = append(parts, "cookie="+strings.Join(cookiePairs, "; "))
	}
	slices.Sort(parts)
	return strings.Join(parts, "\n")
}

func authCredentialsOverlap(a, b []traffic.ReplayHeader) bool {
	hdrsA := make(map[string]string)
	cookiesA := make(map[string]string)
	for _, h := range a {
		low := strings.ToLower(strings.TrimSpace(h.Name))
		if !isAuthHeaderName(low) {
			continue
		}
		if low == "cookie" {
			for _, seg := range strings.Split(h.Value, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(seg), "=")
				if ok && strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
					cookiesA[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
		} else if val := strings.TrimSpace(h.Value); val != "" {
			hdrsA[low] = val
		}
	}
	for _, h := range b {
		low := strings.ToLower(strings.TrimSpace(h.Name))
		if !isAuthHeaderName(low) {
			continue
		}
		if low == "cookie" {
			for _, seg := range strings.Split(h.Value, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(seg), "=")
				if !ok {
					continue
				}
				name, val := strings.TrimSpace(k), strings.TrimSpace(v)
				lowName := strings.ToLower(name)
				if val != "" && cookiesA[name] == val && (strings.Contains(lowName, "sess") || strings.Contains(lowName, "sid") || strings.Contains(lowName, "auth") || strings.Contains(lowName, "tok") || strings.Contains(lowName, "jwt")) {
					return true
				}
			}
			continue
		}
		if val := strings.TrimSpace(h.Value); val != "" && hdrsA[low] == val {
			return true
		}
	}
	return false
}

func replaceSQLPredicate(input, truePred, falsePred string) (string, bool) {
	if input == "" {
		return input, false
	}
	for _, enc := range []string{" ", "%20", "+"} {
		if t := strings.ReplaceAll(truePred, " ", enc); t != "" && strings.Contains(input, t) {
			return strings.Replace(input, t, strings.ReplaceAll(falsePred, " ", enc), 1), true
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
	keys := oracleSortedKeys(q)
	q.Set(keys[len(keys)-1], replacement)
	u.RawQuery = q.Encode()
	req.URL = u.String()
	return req, true
}

func mutateIDQueryValues(vals url.Values) bool {
	const fakeUUID, fakeID = "ffffffff-ffff-4fff-bfff-fffffffffff1", "999999991"
	setID := func(k, cur string) bool {
		if uuidRE.MatchString(cur) {
			vals.Set(k, fakeUUID)
		} else {
			vals.Set(k, fakeID)
		}
		return true
	}
	for _, key := range []string{"id", "user_id", "account_id", "order_id", "item_id", "doc_id", "org_id", "tenant_id"} {
		if cur := vals.Get(key); cur != "" {
			return setID(key, cur)
		}
	}
	for _, k := range oracleSortedKeys(vals) {
		if vs := vals[k]; len(vs) > 0 && (isAllDigits(vs[0]) || uuidRE.MatchString(vs[0])) {
			return setID(k, vs[0])
		}
	}
	return false
}

func isIDORJSONKey(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "id", "user_id", "userid", "account_id", "accountid", "order_id", "item_id", "doc_id", "org_id", "tenant_id", "record_id", "resource_id":
		return true
	}
	return false
}

func mutateIDORJSON(v any) bool {
	const fakeUUID, fakeID = "ffffffff-ffff-4fff-bfff-fffffffffff1", "999999991"
	switch node := v.(type) {
	case map[string]any:
		keys := oracleSortedKeys(node)
		for _, k := range keys {
			if !isIDORJSONKey(k) {
				continue
			}
			switch val := node[k].(type) {
			case json.Number:
				if val.String() != fakeID {
					node[k] = json.Number(fakeID)
					return true
				}
			case string:
				if uuidRE.MatchString(val) && val != fakeUUID {
					node[k] = fakeUUID
					return true
				}
				if isAllDigits(val) && val != fakeID {
					node[k] = fakeID
					return true
				}
			}
		}
		for _, k := range keys {
			if mutateIDORJSON(node[k]) {
				return true
			}
		}
	case []any:
		for _, item := range node {
			if mutateIDORJSON(item) {
				return true
			}
		}
	}
	return false
}

func synthesizeNonexistentResourceReq(req traffic.ReplayRequest) (traffic.ReplayRequest, bool) {
	const fakeUUID, fakeID = "ffffffff-ffff-4fff-bfff-fffffffffff1", "999999991"
	u, err := url.Parse(req.URL)
	if err != nil {
		return req, false
	}
	if uuidRE.MatchString(u.Path) {
		u.Path = uuidRE.ReplaceAllString(u.Path, fakeUUID)
		req.URL = u.String()
		return req, true
	}
	segs := strings.Split(u.Path, "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if isAllDigits(segs[i]) {
			segs[i] = fakeID
			u.Path = strings.Join(segs, "/")
			req.URL = u.String()
			return req, true
		}
	}
	if q := u.Query(); mutateIDQueryValues(q) {
		u.RawQuery = q.Encode()
		req.URL = u.String()
		return req, true
	}
	if len(req.Body) > 0 {
		ct, trimmed := strings.ToLower(headerValue(req.Headers, "Content-Type")), bytes.TrimSpace(req.Body)
		if strings.Contains(ct, "application/json") || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) {
			var root any
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			if dec.Decode(&root) == nil && mutateIDORJSON(root) {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if enc.Encode(root) == nil {
					req.Body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
					return req, true
				}
			}
		}
		if strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && bytes.ContainsRune(trimmed, '=') && len(trimmed) > 0 && trimmed[0] != '<') {
			if vals, perr := url.ParseQuery(string(trimmed)); perr == nil && mutateIDQueryValues(vals) {
				req.Body = []byte(vals.Encode())
				return req, true
			}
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
		if okVal, hasOK := m["ok"].(bool); hasOK && !okVal {
			return false
		}
		if stVal, hasSt := m["status"].(string); hasSt && (strings.EqualFold(stVal, "error") || strings.EqualFold(stVal, "fail") || strings.EqualFold(stVal, "failed")) {
			return false
		}
		for k := range m {
			switch strings.ToLower(k) {
			case "error", "err", "message", "msg", "code", "status", "statuscode", "detail", "errors", "ok", "success":
			default:
				return true
			}
		}
		return false
	}
	return len(strings.TrimSpace(string(body))) > 64 && !strings.Contains(strings.ToLower(string(body)), "not found")
}

func (s *Server) runCORSOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	req, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc("cors_reflection", 0, "no proof URL or HTTP binding for CORS verification")
	}
	const canaryOrigin = "https://artex-cors-canary.invalid"
	withOrigin := func(origin string) traffic.ReplayRequest {
		out := req
		out.Headers = append(filterReplayHeaders(req.Headers, func(n string) bool { return n == "origin" }), traffic.ReplayHeader{Name: "Origin", Value: origin})
		return out
	}
	res, err := s.oracleSend(ctx, withOrigin(canaryOrigin))
	if err != nil {
		return oInc("cors_reflection", 0, err.Error())
	}
	if res.AuthStale {
		return oStale("cors_reflection", 1, "session expired during CORS verification")
	}
	acao := strings.TrimSpace(headerValue(res.Headers, "Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(headerValue(res.Headers, "Access-Control-Allow-Credentials")), "true")
	if strings.EqualFold(acao, canaryOrigin) && acac {
		return oRes("cors_reflection", OracleProven, 3, 1, fmt.Sprintf("arbitrary canary Origin (%s) reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true", canaryOrigin))
	}
	if nullRes, nErr := s.oracleSend(ctx, withOrigin("null")); nErr == nil && !nullRes.AuthStale &&
		strings.EqualFold(strings.TrimSpace(headerValue(nullRes.Headers, "Access-Control-Allow-Origin")), "null") &&
		strings.EqualFold(strings.TrimSpace(headerValue(nullRes.Headers, "Access-Control-Allow-Credentials")), "true") {
		return oRes("cors_reflection", OracleProven, 3, 2, "Origin: null reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true")
	}
	if acao == "" || (!strings.EqualFold(acao, canaryOrigin) && acao != "*") {
		return oRes("cors_reflection", OracleDisproved, 0, 2, fmt.Sprintf("target did not reflect arbitrary or null Origin with credentials (ACAO=%q, ACAC=%v)", acao, acac))
	}
	return oInc("cors_reflection", 2, fmt.Sprintf("CORS header observed (ACAO=%q, ACAC=%v) without credentialed reflection; requires manual/blind review", acao, acac))
}
