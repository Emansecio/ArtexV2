package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
)

type xssOracleCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	URL   string `json:"url,omitempty"`
}

type xssOracleInput struct {
	URL             string                 `json:"url"`
	Headers         []traffic.ReplayHeader `json:"headers,omitempty"`
	Cookies         []xssOracleCookie      `json:"cookies,omitempty"`
	LocalStorage    map[string]string      `json:"local_storage,omitempty"`
	SessionStorage  map[string]string      `json:"session_storage,omitempty"`
	WaitNetworkIdle bool                   `json:"wait_network_idle"`
	PayloadTokens   []string               `json:"payload_tokens,omitempty"`
	Proxy           string                 `json:"proxy,omitempty"`
	TimeoutMS       int                    `json:"timeout_ms,omitempty"`
	AllowLoopback   bool                   `json:"allow_loopback,omitempty"`
}

type xssOracleOutput struct {
	Executed    bool              `json:"executed"`
	Trigger     string            `json:"trigger"`
	Message     string            `json:"message"`
	Status      int               `json:"status"`
	ContentType string            `json:"content_type"`
	FinalURL    string            `json:"final_url"`
	Headers     map[string]string `json:"headers,omitempty"`
	Error       string            `json:"error"`
}

func isNonExecutableXSSResponse(contentType, respHead string) bool {
	lowHead := strings.ToLower(respHead)
	if strings.Contains(lowHead, "content-disposition:") && strings.Contains(lowHead, "attachment") {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	if ct == "" {
		return false
	}
	if strings.HasPrefix(ct, "image/") && ct != "image/svg+xml" {
		return true
	}
	switch ct {
	case "application/json", "application/problem+json", "application/octet-stream",
		"text/plain", "application/javascript", "text/javascript", "application/pdf", "text/csv":
		return true
	default:
		return false
	}
}

func (s *Server) resolveXSSOracleScript() string {
	if s != nil && s.xssOracleScriptOverride != "" {
		return s.xssOracleScriptOverride
	}
	candidates := []string{
		filepath.Join("tools", "patchright-mcp", "xss-oracle.mjs"),
		filepath.Join("..", "tools", "patchright-mcp", "xss-oracle.mjs"),
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "tools", "patchright-mcp", "xss-oracle.mjs"))
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func (s *Server) runXSSOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	// Fast content-type rejection before spawning Chromium when a proof snapshot clearly cannot execute DOM JS.
	if b := s.findBindingByRole(bindings, "proof", "verification"); b != nil {
		if isNonExecutableXSSResponse(b.Snapshot.ContentType, b.Snapshot.RespHead) {
			return OracleResult{
				Oracle:       "xss_dom",
				Verdict:      OracleDisproved,
				ControlsUsed: 0,
				Summary:      fmt.Sprintf("non-executable response Content-Type (%s) blocks DOM XSS", b.Snapshot.ContentType),
			}
		}
	}

	req, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return OracleResult{Oracle: "xss_dom", Verdict: OracleInconclusive, Summary: "no proof URL available for browser DOM execution"}
	}
	if err := targetGateURLChecker("finding_oracle")(ctx, "finding_oracle", req.URL); err != nil {
		return OracleResult{Oracle: "target_gate", Verdict: OracleInconclusive, Summary: err.Error()}
	}
	if err := s.validateOracleURL(ctx, req.URL); err != nil {
		return OracleResult{Oracle: "xss_dom", Verdict: OracleInconclusive, Summary: err.Error()}
	}
	scriptPath := s.resolveXSSOracleScript()
	if scriptPath == "" {
		return OracleResult{Oracle: "xss_dom", Verdict: OracleInconclusive, Summary: "xss-oracle.mjs helper script unavailable"}
	}
	nodeBin := "node"
	if s != nil && s.oracleNodeBinOverride != "" {
		nodeBin = s.oracleNodeBinOverride
	}

	sessionCookies, localStore, sessionStore, enrichedHeaders := s.collectXSSSessionState(f, req)
	payloadTokens := extractXSSPayloadTokens(req.URL)

	runOnce := func(targetURL string) (xssOracleOutput, string, error) {
		inPayload := xssOracleInput{
			URL:             targetURL,
			Headers:         enrichedHeaders,
			Cookies:         sessionCookies,
			LocalStorage:    localStore,
			SessionStorage:  sessionStore,
			WaitNetworkIdle: true,
			PayloadTokens:   payloadTokens,
			TimeoutMS:       12000,
			AllowLoopback:   s != nil && s.oracleAllowLoopback,
		}
		if s != nil && s.m != nil && s.m.TrafficEnabled() && s.m.Traffic() != nil && !s.oracleAllowLoopback {
			taskID := ""
			if f.TaskID != nil && *f.TaskID > 0 {
				taskID = fmt.Sprintf("%d", *f.TaskID)
			}
			inPayload.Proxy = egress.MarkProxyURLReplay(s.m.Traffic().ProxyAddr(), taskID)
		}
		rawIn, _ := json.Marshal(inPayload)
		cmd := exec.CommandContext(ctx, nodeBin, scriptPath)
		cmd.Stdin = bytes.NewReader(rawIn)
		stdout := &cappedBuffer{max: 2 << 20}
		stderr := &cappedBuffer{max: 2 << 20}
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		var releaseEgress func()
		if gov := egress.Current(); gov != nil && !s.oracleAllowLoopback {
			if parsedTarget, perr := url.Parse(targetURL); perr == nil && parsedTarget.Host != "" {
				var taskIDNum int64
				if f.TaskID != nil && *f.TaskID > 0 {
					taskIDNum = *f.TaskID
				}
				rel, admitErr := gov.Admit(ctx, egress.AdmitReq{
					Host:   egress.HostKey(parsedTarget),
					TaskID: taskIDNum,
					Lane:   egress.LaneVerify,
				})
				if admitErr != nil {
					return xssOracleOutput{}, "", admitErr
				}
				releaseEgress = rel
			}
		}
		if releaseEgress != nil {
			defer releaseEgress()
		}
		var runErr error
		if !s.withXSSDomSlot(ctx, func() {
			if err := cmd.Run(); err != nil && stdout.Len() == 0 {
				runErr = err
			}
		}) {
			return xssOracleOutput{}, stderr.String(), ctx.Err()
		}
		if runErr != nil {
			return xssOracleOutput{}, stderr.String(), runErr
		}
		var out xssOracleOutput
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &out); err != nil {
			return xssOracleOutput{}, stderr.String(), fmt.Errorf("invalid DOM oracle output")
		}
		return out, stderr.String(), nil
	}

	out, stderrStr, err := runOnce(req.URL)
	if err != nil {
		return OracleResult{
			Oracle:       "xss_dom",
			Verdict:      OracleInconclusive,
			ControlsUsed: 1,
			Summary:      fmt.Sprintf("Patchright DOM check unavailable: %v", err),
			Details:      strings.TrimSpace(stderrStr),
		}
	}
	if out.Error != "" {
		return OracleResult{Oracle: "xss_dom", Verdict: OracleInconclusive, ControlsUsed: 1, Summary: out.Error}
	}
	var respHeaders []traffic.ReplayHeader
	for k, v := range out.Headers {
		respHeaders = append(respHeaders, traffic.ReplayHeader{Name: k, Value: v})
	}
	if traffic.IsAuthStale(out.Status, respHeaders, nil) || xssRedirectedToLogin(req.URL, out.FinalURL) {
		return OracleResult{Oracle: "xss_dom", Verdict: OracleInconclusive, AuthStale: true, ControlsUsed: 1, Summary: "session expired in headless browser check"}
	}
	if out.Executed {
		controls := 1
		// Verify dialog execution actually came from the XSS payload rather than a
		// native page alert/confirm on load. If the dialog message does not contain
		// a distinctive token from the payload URL, verify a sanitized baseline does not fire.
		if out.Trigger != "callback" && !xssDialogMatchesPayload(req.URL, out.Message) {
			if baseURL, ok := sanitizeXSSQueryURL(req.URL); ok && baseURL != req.URL {
				baseOut, _, bErr := runOnce(baseURL)
				controls++
				if bErr != nil || baseOut.Error != "" || baseOut.Executed {
					return OracleResult{
						Oracle:       "xss_dom",
						Verdict:      OracleInconclusive,
						ControlsUsed: controls,
						Summary:      "page triggered a native dialog without the XSS payload; deferring to blind verifier",
					}
				}
			}
		}
		return OracleResult{
			Oracle:       "xss_dom",
			Verdict:      OracleProven,
			PoE:          3,
			ControlsUsed: controls,
			Summary:      fmt.Sprintf("DOM JavaScript execution confirmed (%s)", out.Trigger),
			Details:      out.Message,
		}
	}
	lowURL := strings.ToLower(req.URL)
	if strings.EqualFold(req.Method, http.MethodGet) &&
		out.Status >= 200 && out.Status < 300 &&
		(strings.Contains(lowURL, "<") || strings.Contains(lowURL, "%3c")) &&
		!hasInteractionXSSHandler(lowURL) &&
		!hasNonDialogOrExternalXSSPayload(lowURL) {
		return OracleResult{
			Oracle:       "xss_dom",
			Verdict:      OracleDisproved,
			ControlsUsed: 1,
			Summary:      fmt.Sprintf("reflected XSS URL rendered HTTP %d (%s) with zero DOM JS execution", out.Status, out.ContentType),
		}
	}
	return OracleResult{
		Oracle:       "xss_dom",
		Verdict:      OracleInconclusive,
		ControlsUsed: 1,
		Summary:      "no JS trigger detected on direct navigation (may require POST, user interaction, or Stored XSS path)",
	}
}

func xssRedirectedToLogin(origURL, finalURL string) bool {
	if finalURL == "" {
		return false
	}
	ou, err1 := url.Parse(origURL)
	fu, err2 := url.Parse(finalURL)
	if err1 != nil || err2 != nil {
		return false
	}
	origPath := strings.ToLower(ou.Path)
	finalPath := strings.ToLower(fu.Path)
	if origPath == finalPath {
		return false
	}
	for _, marker := range []string{"/login", "/signin", "/sign-in", "/auth/login", "/sso/login"} {
		if strings.Contains(finalPath, marker) && !strings.Contains(origPath, marker) {
			return true
		}
	}
	return false
}

func xssDialogMatchesPayload(rawURL, msg string) bool {
	m := strings.TrimSpace(msg)
	if len(m) < 4 {
		return false
	}
	if decoded, err := url.QueryUnescape(rawURL); err == nil && strings.Contains(decoded, m) {
		return true
	}
	return strings.Contains(rawURL, m)
}

func sanitizeXSSQueryURL(rawURL string) (string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	q := u.Query()
	changed := false
	for k, vals := range q {
		for i, v := range vals {
			lv := strings.ToLower(v)
			if strings.ContainsAny(lv, "<>\"'`()") || strings.Contains(lv, "javascript:") || strings.Contains(lv, "alert") {
				vals[i] = "artexsafe"
				changed = true
			}
		}
		q[k] = vals
	}
	if u.Fragment != "" {
		u.Fragment = ""
		u.RawFragment = ""
		changed = true
	}
	if !changed {
		return "", false
	}
	u.RawQuery = q.Encode()
	return u.String(), true
}

func hasInteractionXSSHandler(lowURL string) bool {
	for _, ev := range []string{"onclick", "onmouseover", "onmouseenter", "onfocus", "onblur", "onchange", "oninput", "onsubmit", "onkeydown", "onkeyup"} {
		if strings.Contains(lowURL, ev+"=") || strings.Contains(lowURL, ev+"%3d") {
			return true
		}
	}
	return false
}

// hasNonDialogOrExternalXSSPayload prevents false OracleDisproved when a payload
// uses an external script source (blocked by same-host routing) or non-dialog
// sinks like fetch/document/eval/console that do not trigger alert/confirm/prompt.
func hasNonDialogOrExternalXSSPayload(lowURL string) bool {
	decoded := lowURL
	if u, err := url.QueryUnescape(lowURL); err == nil {
		decoded = strings.ToLower(u)
	}
	for _, marker := range []string{"src=", "fetch(", "document.", "window.location", "console.", "eval(", "xmlhttprequest"} {
		if strings.Contains(decoded, marker) {
			return true
		}
	}
	return false
}

func (s *Server) collectXSSSessionState(f *db.DBFinding, req traffic.ReplayRequest) ([]xssOracleCookie, map[string]string, map[string]string, []traffic.ReplayHeader) {
	headers := append([]traffic.ReplayHeader(nil), req.Headers...)
	cookieMap := map[string]string{}
	for _, h := range headers {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "Cookie") {
			continue
		}
		for _, pair := range strings.Split(h.Value, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if ok && strings.TrimSpace(k) != "" {
				cookieMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	var localStore, sessionStore map[string]string
	if s != nil && s.m != nil && s.m.pg != nil && f != nil && f.TaskID != nil && *f.TaskID > 0 {
		var prof db.TaskAuthProfile
		var matched bool
		if s.m.Sessions() != nil {
			prof, matched = s.m.Sessions().MatchProfileForRequest(*f.TaskID, req, true)
		}
		if !matched {
			if profiles, err := s.m.pg.ListTaskAuthProfiles(*f.TaskID); err == nil {
				targetHost := ""
				if u, uerr := url.Parse(req.URL); uerr == nil {
					targetHost = strings.ToLower(u.Hostname())
				}
				for _, p := range profiles {
					if strings.EqualFold(p.Role, "unauth") || strings.EqualFold(p.Status, "failed") {
						continue
					}
					if p.Domain != "" && targetHost != "" && !strings.EqualFold(p.Domain, targetHost) && !strings.HasSuffix(targetHost, "."+strings.ToLower(p.Domain)) {
						continue
					}
					prof, matched = p, true
					if strings.EqualFold(p.Status, "valid") {
						break
					}
				}
			}
		}
		if matched {
			for k, v := range prof.Cookies {
				if strings.TrimSpace(k) != "" && cookieMap[k] == "" {
					cookieMap[k] = v
				}
			}
			for k, v := range prof.Headers {
				if strings.TrimSpace(k) != "" && headerValue(headers, k) == "" {
					headers = append(headers, traffic.ReplayHeader{Name: k, Value: v})
				}
			}
			if len(prof.RefreshRecipe) > 0 {
				var recipe struct {
					LocalStorage   map[string]string `json:"local_storage"`
					SessionStorage map[string]string `json:"session_storage"`
				}
				if json.Unmarshal(prof.RefreshRecipe, &recipe) == nil {
					if len(recipe.LocalStorage) > 0 {
						localStore = recipe.LocalStorage
					}
					if len(recipe.SessionStorage) > 0 {
						sessionStore = recipe.SessionStorage
					}
				}
			}
		}
	}
	var originURL string
	if u, err := url.Parse(req.URL); err == nil && u.Host != "" {
		originURL = u.Scheme + "://" + u.Host
	}
	var cookies []xssOracleCookie
	for _, k := range oracleSortedKeys(cookieMap) {
		cookies = append(cookies, xssOracleCookie{Name: k, Value: cookieMap[k], URL: originURL})
	}
	if len(cookies) > 0 {
		filtered := make([]traffic.ReplayHeader, 0, len(headers))
		for _, h := range headers {
			if strings.EqualFold(strings.TrimSpace(h.Name), "Cookie") {
				continue
			}
			filtered = append(filtered, h)
		}
		headers = filtered
	}
	return cookies, localStore, sessionStore, headers
}

func extractXSSPayloadTokens(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	var tokens []string
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) < 4 || seen[v] {
			return
		}
		lv := strings.ToLower(v)
		if strings.ContainsAny(lv, "<>\"'`()") || strings.Contains(lv, "javascript:") || strings.Contains(lv, "alert") || strings.Contains(lv, "onerror") || strings.Contains(lv, "onload") {
			seen[v] = true
			tokens = append(tokens, v)
		}
	}
	for _, k := range oracleSortedKeys(u.Query()) {
		for _, v := range u.Query()[k] {
			add(v)
		}
	}
	if u.Fragment != "" {
		add(u.Fragment)
	}
	return tokens
}
