package analyzer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/traffic"
)

var (
	jwtCandidateRE = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*`)
	piiEmailRE     = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	cookieTechs    = [][2]string{{"phpsessid", "PHP"}, {"jsessionid", "Java/Servlet"}, {"laravel_session", "Laravel"}, {"connect.sid", "Express"}, {"csrftoken", "Django"}}
	htmlTechs      = []struct {
		pat  []byte
		name string
	}{{[]byte("__NEXT_DATA__"), "Next.js"}, {[]byte("__NUXT__"), "Nuxt.js"}, {[]byte("ng-version="), "Angular"}}
	stackTracePats = []struct {
		rule, title string
		pat         []byte
	}{
		{"debug_go_panic", "Go runtime panic/stack trace exposed", []byte("goroutine ")},
		{"debug_python_traceback", "Python traceback exposed", []byte("Traceback (most recent call last):")},
		{"debug_java_stacktrace", "Java exception stack trace exposed", []byte("\tat java.")},
		{"debug_php_fatal", "PHP fatal error path disclosed", []byte("Fatal error:")},
		{"debug_django_page", "Django debug exception page exposed", []byte("You're seeing this error because you have <code>DEBUG = True")},
		{"debug_werkzeug", "Werkzeug interactive debugger exposed", []byte("Werkzeug Debugger")},
		{"debug_pprof", "Go pprof debug endpoint exposed", []byte("/debug/pprof/")},
	}
)

func analyzeWebSignals(ex traffic.ObservedExchange, tmpl string, reqBody, respBody []byte, opts struct{ isAuth bool }) (signals []Signal, techs []TechHint) {
	addSig := func(ruleID, cat string, sev Severity, title, detail, preview string) {
		signals = append(signals, newSignal(ex, tmpl, ruleID, cat, sev, title, detail, preview, nil))
	}
	addTech := func(name string) {
		if name = strings.TrimSpace(name); name != "" && len(name) <= 80 {
			techs = append(techs, TechHint{TaskID: ex.TaskID, Host: ex.Host, URL: ex.URL, Name: name})
		}
	}

	// 1. Passive technology hints (info-tier only).
	for _, hdr := range []string{"Server", "X-Powered-By", "X-Generator"} {
		addTech(ex.RespHeader.Get(hdr))
	}
	for _, c := range ex.RespHeader.Values("Set-Cookie") {
		low := strings.ToLower(c)
		for _, ct := range cookieTechs {
			if strings.Contains(low, ct[0]) {
				addTech(ct[1])
				break
			}
		}
	}
	if len(respBody) > 0 && strings.Contains(strings.ToLower(ex.ContentType), "html") {
		for _, ht := range htmlTechs {
			if bytes.Contains(respBody, ht.pat) {
				addTech(ht.name)
				break
			}
		}
	}

	// 2. Credentialed CORS reflection or null origin on authenticated endpoints.
	acac := strings.EqualFold(strings.TrimSpace(ex.RespHeader.Get("Access-Control-Allow-Credentials")), "true")
	acao := strings.TrimSpace(ex.RespHeader.Get("Access-Control-Allow-Origin"))
	reqOrigin := strings.TrimSpace(ex.ReqHeader.Get("Origin"))
	if acac && acao != "" && acao != "*" && opts.isAuth &&
		(strings.EqualFold(acao, "null") || (reqOrigin != "" && strings.EqualFold(acao, reqOrigin) && !sameOriginHeader(ex.URL, reqOrigin))) {
		addSig("cors_credentialed_origin_reflection", "cors", SeverityHigh,
			"Credentialed CORS allows untrusted or null origin ("+acao+")",
			"Access-Control-Allow-Credentials: true paired with reflected/null Access-Control-Allow-Origin on an authenticated endpoint.",
			"Origin: "+reqOrigin+" -> ACAO: "+acao+", ACAC: true")
	}

	// 3. OAuth/OIDC passive anomalies.
	if parsedURL, err := url.Parse(ex.URL); err == nil {
		lowPath, q := strings.ToLower(parsedURL.Path), parsedURL.Query()
		if (strings.Contains(lowPath, "/authorize") || strings.Contains(lowPath, "/oauth")) &&
			q.Has("client_id") && (q.Has("redirect_uri") || q.Has("response_type")) && !q.Has("state") {
			addSig("oauth_missing_state", "oauth", SeverityMedium,
				"OAuth authorization request without CSRF state parameter",
				"Authorization flow carries client_id/redirect_uri without a state parameter, creating Login CSRF risk.",
				parsedURL.Path+"?"+truncateStr(parsedURL.RawQuery, 120))
		}
		if ref := strings.TrimSpace(ex.ReqHeader.Get("Referer")); ref != "" {
			if refU, err := url.Parse(ref); err == nil && refU.Host != "" && !strings.EqualFold(refU.Hostname(), ex.Host) &&
				(strings.Contains(refU.RawQuery, "code=") || strings.Contains(refU.RawQuery, "access_token=") || strings.Contains(refU.RawQuery, "id_token=")) {
				addSig("oauth_token_referer_leak", "oauth", SeverityHigh,
					"OAuth credential/code leaked via Referer header",
					"Cross-origin Referer carries code/access_token/id_token query parameter.",
					"Referer host="+refU.Hostname()+" path="+refU.Path)
			}
		}
	}

	// 4. JWT structural checks.
	jwtSeen := make(map[string]bool)
	inspectJWT := func(tok string) {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			return
		}
		hb, err := base64.RawURLEncoding.DecodeString(parts[0])
		var hdr, claims map[string]any
		if err != nil || json.Unmarshal(hb, &hdr) != nil {
			return
		}
		alg, _ := hdr["alg"].(string)
		if pb, _ := base64.RawURLEncoding.DecodeString(parts[1]); len(pb) > 0 {
			_ = json.Unmarshal(pb, &claims)
		}
		emitJWT := func(ruleID string, sev Severity, title, detail string) {
			if !jwtSeen[ruleID] {
				jwtSeen[ruleID] = true
				addSig(ruleID, "jwt", sev, title, detail, "JWT alg="+alg+" token="+redactSecret(tok))
			}
		}
		if strings.EqualFold(strings.TrimSpace(alg), "none") {
			emitJWT("jwt_alg_none", SeverityHigh, "JWT uses alg=none", "Token header specifies alg=none; test whether the backend accepts unsigned forged tokens.")
		}
		for _, r := range [][3]string{
			{"jku", "jwt_jku_header", "SSRF or rogue JWKS key injection"},
			{"x5u", "jwt_x5u_header", "SSRF or untrusted certificate chain"},
		} {
			if u, ok := hdr[r[0]].(string); ok && u != "" {
				emitJWT(r[1], SeverityHigh, "JWT header embeds remote "+r[0]+" URL", "JWT contains "+r[0]+" claim pointing to "+truncateStr(u, 80)+"; test "+r[2]+".")
			}
		}
		if kid, ok := hdr["kid"].(string); ok && (strings.Contains(kid, "..") || strings.ContainsAny(kid, `'"/;\\$`)) {
			emitJWT("jwt_suspicious_kid", SeverityHigh, "JWT kid header contains traversal/injection characters", "JWT kid contains suspicious characters suitable for path traversal or SQL/command injection testing.")
		}
		if claims != nil {
			if _, hasExp := claims["exp"]; !hasExp {
				emitJWT("jwt_missing_exp", SeverityMedium, "JWT lacks expiration (exp) claim", "Session/bearer JWT omits exp claim; verify whether issued tokens ever expire or revoke.")
			}
			for _, k := range []string{"password", "secret", "private_key", "ssn", "credit_card"} {
				if _, ok := claims[k]; ok {
					emitJWT("jwt_sensitive_claim", SeverityHigh, "JWT payload exposes sensitive field ("+k+")", "Unencrypted JWT payload carries "+k+"; JWTs are base64-encoded and readable by clients.")
					break
				}
			}
		}
	}
	scanJWTs := func(src string, limit int) {
		if src != "" {
			for _, tok := range jwtCandidateRE.FindAllString(src, limit) {
				inspectJWT(tok)
			}
		}
	}
	scanJWTs(ex.ReqHeader.Get("Authorization"), 2)
	for _, c := range ex.ReqHeader.Values("Cookie") {
		scanJWTs(c, 3)
	}
	if len(respBody) > 0 && len(respBody) <= 256*1024 {
		scanJWTs(string(respBody), 3)
	}

	// 5. Debug disclosures, Actuator, and PII with Cache-Control: public.
	if len(respBody) > 0 {
		for _, st := range stackTracePats {
			if bytes.Contains(respBody, st.pat) {
				addSig(st.rule, "debug_disclosure", SeverityMedium, st.title, "Detailed backend error or debug endpoint payload observed in HTTP response.", excerptAround(respBody, st.pat, 140))
				break
			}
		}
		lowPath := strings.ToLower(tmpl)
		if ex.Status == 200 && (strings.HasPrefix(lowPath, "/actuator/") || strings.Contains(lowPath, "/actuator/env") || strings.Contains(lowPath, "/actuator/heapdump")) {
			addSig("spring_actuator_exposed", "debug_disclosure", SeverityHigh,
				"Spring Boot Actuator endpoint accessible ("+tmpl+")",
				"Actuator management endpoint returned HTTP 200; inspect for environment secrets, beans, or heapdump.",
				truncateStr(string(respBody), 140))
		}
		if opts.isAuth && ex.Status == 200 && strings.Contains(strings.ToLower(ex.RespHeader.Get("Cache-Control")), "public") && piiEmailRE.Match(respBody) {
			addSig("pii_cache_control_public", "caching", SeverityMedium,
				"Authenticated PII response marked Cache-Control: public",
				"Response to authenticated request exposes user email/PII with Cache-Control: public, risking shared/CDN cache leakage.",
				"Cache-Control: "+ex.RespHeader.Get("Cache-Control"))
		}
	}
	return signals, techs
}

func sameOriginHeader(reqURL, origin string) bool {
	u1, err1 := url.Parse(reqURL)
	u2, err2 := url.Parse(origin)
	return err1 == nil && err2 == nil && strings.EqualFold(u1.Scheme, u2.Scheme) && strings.EqualFold(u1.Host, u2.Host)
}

func truncateStr(s string, maxLen int) string {
	if s = strings.TrimSpace(s); len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func excerptAround(body, needle []byte, maxLen int) string {
	idx := bytes.Index(body, needle)
	if idx < 0 {
		return truncateStr(string(body), maxLen)
	}
	start := max(idx-20, 0)
	return strings.TrimSpace(strings.ReplaceAll(string(body[start:min(start+maxLen, len(body))]), "\n", " "))
}

var authObsHeaders = []string{"Authorization", "X-API-Key", "X-Auth-Token", "X-CSRF-Token", "X-XSRF-Token"}

func respHeadersToReplay(h http.Header) []traffic.ReplayHeader {
	if len(h) == 0 {
		return nil
	}
	out := make([]traffic.ReplayHeader, 0, len(h))
	for k, vs := range h {
		for _, v := range vs {
			out = append(out, traffic.ReplayHeader{Name: k, Value: v})
		}
	}
	return out
}

func extractAuthObservation(ex traffic.ObservedExchange, respBody []byte) (AuthObservation, bool) {
	taskID := strings.TrimSpace(ex.TaskID)
	if ex.IsReplay || taskID == "" || !hasSessionCredentials(ex) {
		return AuthObservation{}, false
	}
	if ex.Status < 200 || ex.Status >= 400 {
		return AuthObservation{}, false
	}
	if traffic.IsAuthStale(ex.Status, respHeadersToReplay(ex.RespHeader), respBody) {
		return AuthObservation{}, false
	}

	cookies := make(map[string]string)
	for _, hdr := range ex.ReqHeader.Values("Cookie") {
		for _, part := range strings.Split(hdr, ";") {
			name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			name, val = strings.TrimSpace(name), strings.TrimSpace(val)
			if name != "" && val != "" {
				cookies[name] = val
			}
		}
	}
	for _, sc := range ex.RespHeader.Values("Set-Cookie") {
		nv, rest, _ := strings.Cut(sc, ";")
		name, val, ok := strings.Cut(strings.TrimSpace(nv), "=")
		if !ok {
			continue
		}
		name, val = strings.TrimSpace(name), strings.TrimSpace(val)
		if name == "" {
			continue
		}
		lowRest := strings.ToLower(rest)
		if val == "" || strings.EqualFold(val, "deleted") || strings.Contains(lowRest, "max-age=0") {
			delete(cookies, name)
			continue
		}
		cookies[name] = val
	}

	headers := make(map[string]string)
	for _, h := range authObsHeaders {
		if v := strings.TrimSpace(ex.ReqHeader.Get(h)); v != "" {
			headers[h] = v
		}
	}

	var jwtExp int64
	extractExp := func(src string) {
		if jwtExp > 0 || src == "" {
			return
		}
		for _, tok := range jwtCandidateRE.FindAllString(src, 3) {
			parts := strings.Split(tok, ".")
			if len(parts) != 3 {
				continue
			}
			pb, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				continue
			}
			var claims map[string]any
			if json.Unmarshal(pb, &claims) != nil || claims == nil {
				continue
			}
			switch v := claims["exp"].(type) {
			case float64:
				if int64(v) > 0 {
					jwtExp = int64(v)
					return
				}
			case string:
				if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
					jwtExp = n
					return
				}
			}
		}
	}
	extractExp(headers["Authorization"])
	for _, v := range cookies {
		extractExp(v)
	}
	if jwtExp == 0 && len(respBody) > 0 && len(respBody) <= 256*1024 {
		extractExp(string(respBody))
	}

	if len(cookies) == 0 && len(headers) == 0 && jwtExp == 0 {
		return AuthObservation{}, false
	}
	if len(cookies) == 0 {
		cookies = nil
	}
	if len(headers) == 0 {
		headers = nil
	}
	return AuthObservation{
		TaskID:     taskID,
		Host:       ex.Host,
		URL:        ex.URL,
		ExchangeID: ex.ID,
		Cookies:    cookies,
		Headers:    headers,
		JWTExp:     jwtExp,
	}, true
}
