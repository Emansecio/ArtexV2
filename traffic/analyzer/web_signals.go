package analyzer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/traffic"
)

var (
	jwtCandidateRE = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*`)
	piiEmailRE     = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	stackTracePats = []struct {
		rule  string
		title string
		pat   []byte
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

func analyzeWebSignals(ex traffic.ObservedExchange, tmpl string, reqBody, respBody []byte, opts struct{ isAuth bool }) ([]Signal, []TechHint) {
	var signals []Signal
	var techs []TechHint
	addSig := func(s Signal) {
		if s.Host == "" {
			s.Host = ex.Host
		}
		if s.Method == "" {
			s.Method = ex.Method
		}
		if s.URLTemplate == "" {
			s.URLTemplate = tmpl
		}
		s.ExchangeID = ex.ID
		s.TaskID = ex.TaskID
		signals = append(signals, s)
	}
	addTech := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 80 {
			return
		}
		techs = append(techs, TechHint{TaskID: ex.TaskID, Host: ex.Host, URL: ex.URL, Name: name})
	}

	// 1. Technologies (strictly info-tier asset enrichment, zero planner noise).
	for _, hdr := range []string{"Server", "X-Powered-By", "X-Generator"} {
		if v := strings.TrimSpace(ex.RespHeader.Get(hdr)); v != "" {
			addTech(v)
		}
	}
	for _, c := range ex.RespHeader.Values("Set-Cookie") {
		low := strings.ToLower(c)
		switch {
		case strings.Contains(low, "phpsessid"):
			addTech("PHP")
		case strings.Contains(low, "jsessionid"):
			addTech("Java/Servlet")
		case strings.Contains(low, "laravel_session"):
			addTech("Laravel")
		case strings.Contains(low, "connect.sid"):
			addTech("Express")
		case strings.Contains(low, "csrftoken"):
			addTech("Django")
		}
	}
	if len(respBody) > 0 && strings.Contains(strings.ToLower(ex.ContentType), "html") {
		switch {
		case bytes.Contains(respBody, []byte("__NEXT_DATA__")):
			addTech("Next.js")
		case bytes.Contains(respBody, []byte("__NUXT__")):
			addTech("Nuxt.js")
		case bytes.Contains(respBody, []byte("ng-version=")):
			addTech("Angular")
		}
	}

	// 2. High-ROI CORS: only ACAO reflection or null WITH Access-Control-Allow-Credentials: true
	// on an authenticated or clearly sensitive endpoint. Wildcard ACAO:* without creds is ignored.
	acac := strings.EqualFold(strings.TrimSpace(ex.RespHeader.Get("Access-Control-Allow-Credentials")), "true")
	acao := strings.TrimSpace(ex.RespHeader.Get("Access-Control-Allow-Origin"))
	reqOrigin := strings.TrimSpace(ex.ReqHeader.Get("Origin"))
	if acac && acao != "" && acao != "*" && opts.isAuth {
		if strings.EqualFold(acao, "null") || (reqOrigin != "" && strings.EqualFold(acao, reqOrigin) && !sameOriginHeader(ex.URL, reqOrigin)) {
			addSig(Signal{
				RuleID:          "cors_credentialed_origin_reflection",
				Category:        "cors",
				Severity:        SeverityHigh,
				Title:           "Credentialed CORS allows untrusted or null origin (" + acao + ")",
				Detail:          "Access-Control-Allow-Credentials: true paired with reflected/null Access-Control-Allow-Origin on an authenticated endpoint.",
				EvidencePreview: "Origin: " + reqOrigin + " -> ACAO: " + acao + ", ACAC: true",
			})
		}
	}

	// 3. OAuth/OIDC passive anomalies (missing state, token/code leaked in Referer).
	if parsedURL, err := url.Parse(ex.URL); err == nil {
		lowPath := strings.ToLower(parsedURL.Path)
		q := parsedURL.Query()
		if (strings.Contains(lowPath, "/authorize") || strings.Contains(lowPath, "/oauth")) &&
			(q.Has("client_id") && (q.Has("redirect_uri") || q.Has("response_type"))) && !q.Has("state") {
			addSig(Signal{
				RuleID:          "oauth_missing_state",
				Category:        "oauth",
				Severity:        SeverityMedium,
				Title:           "OAuth authorization request without CSRF state parameter",
				Detail:          "Authorization flow carries client_id/redirect_uri without a state parameter, creating Login CSRF risk.",
				EvidencePreview: parsedURL.Path + "?" + truncateStr(parsedURL.RawQuery, 120),
			})
		}
		if ref := strings.TrimSpace(ex.ReqHeader.Get("Referer")); ref != "" {
			if refU, err := url.Parse(ref); err == nil && refU.Host != "" && !strings.EqualFold(refU.Hostname(), ex.Host) {
				if strings.Contains(refU.RawQuery, "code=") || strings.Contains(refU.RawQuery, "access_token=") || strings.Contains(refU.RawQuery, "id_token=") {
					addSig(Signal{
						RuleID:          "oauth_token_referer_leak",
						Category:        "oauth",
						Severity:        SeverityHigh,
						Title:           "OAuth credential/code leaked via Referer header",
						Detail:          "Cross-origin Referer carries code/access_token/id_token query parameter.",
						EvidencePreview: "Referer host=" + refU.Hostname() + " path=" + refU.Path,
					})
				}
			}
		}
	}

	// 4. JWT structural checks (request headers/cookies + response bodies, zero brute-force).
	jwtSeen := make(map[string]bool)
	inspectJWT := func(tok string) {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			return
		}
		hb, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			return
		}
		var hdr map[string]any
		if json.Unmarshal(hb, &hdr) != nil {
			return
		}
		alg, _ := hdr["alg"].(string)
		algLow := strings.ToLower(strings.TrimSpace(alg))
		pb, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		if len(pb) > 0 {
			_ = json.Unmarshal(pb, &claims)
		}

		emitJWT := func(ruleID string, sev Severity, title, detail string) {
			if jwtSeen[ruleID] {
				return
			}
			jwtSeen[ruleID] = true
			addSig(Signal{
				RuleID:          ruleID,
				Category:        "jwt",
				Severity:        sev,
				Title:           title,
				Detail:          detail,
				EvidencePreview: "JWT alg=" + alg + " token=" + redactSecret(tok),
			})
		}

		if algLow == "none" {
			emitJWT("jwt_alg_none", SeverityHigh, "JWT uses alg=none", "Token header specifies alg=none; test whether the backend accepts unsigned forged tokens.")
		}
		if jku, ok := hdr["jku"].(string); ok && jku != "" {
			emitJWT("jwt_jku_header", SeverityHigh, "JWT header embeds remote jku URL", "JWT contains jku claim pointing to "+truncateStr(jku, 80)+"; test SSRF or rogue JWKS key injection.")
		}
		if x5u, ok := hdr["x5u"].(string); ok && x5u != "" {
			emitJWT("jwt_x5u_header", SeverityHigh, "JWT header embeds remote x5u URL", "JWT contains x5u claim pointing to "+truncateStr(x5u, 80)+"; test SSRF or untrusted certificate chain.")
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

	if auth := ex.ReqHeader.Get("Authorization"); auth != "" {
		for _, tok := range jwtCandidateRE.FindAllString(auth, 2) {
			inspectJWT(tok)
		}
	}
	for _, c := range ex.ReqHeader.Values("Cookie") {
		for _, tok := range jwtCandidateRE.FindAllString(c, 3) {
			inspectJWT(tok)
		}
	}
	if len(respBody) > 0 && len(respBody) <= 256*1024 {
		for _, tok := range jwtCandidateRE.FindAllString(string(respBody), 3) {
			inspectJWT(tok)
		}
	}

	// 5. Debug endpoints, stack traces, Actuator/pprof, and PII with Cache-Control: public.
	if len(respBody) > 0 {
		for _, st := range stackTracePats {
			if bytes.Contains(respBody, st.pat) {
				addSig(Signal{
					RuleID:          st.rule,
					Category:        "debug_disclosure",
					Severity:        SeverityMedium,
					Title:           st.title,
					Detail:          "Detailed backend error or debug endpoint payload observed in HTTP response.",
					EvidencePreview: excerptAround(respBody, st.pat, 140),
				})
				break
			}
		}
		lowPath := strings.ToLower(tmpl)
		if (strings.HasPrefix(lowPath, "/actuator/") || strings.Contains(lowPath, "/actuator/env") || strings.Contains(lowPath, "/actuator/heapdump")) && ex.Status == 200 {
			addSig(Signal{
				RuleID:          "spring_actuator_exposed",
				Category:        "debug_disclosure",
				Severity:        SeverityHigh,
				Title:           "Spring Boot Actuator endpoint accessible (" + tmpl + ")",
				Detail:          "Actuator management endpoint returned HTTP 200; inspect for environment secrets, beans, or heapdump.",
				EvidencePreview: truncateStr(string(respBody), 140),
			})
		}
		cc := strings.ToLower(ex.RespHeader.Get("Cache-Control"))
		if opts.isAuth && ex.Status == 200 && strings.Contains(cc, "public") && piiEmailRE.Match(respBody) {
			addSig(Signal{
				RuleID:          "pii_cache_control_public",
				Category:        "caching",
				Severity:        SeverityMedium,
				Title:           "Authenticated PII response marked Cache-Control: public",
				Detail:          "Response to authenticated request exposes user email/PII with Cache-Control: public, risking shared/CDN cache leakage.",
				EvidencePreview: "Cache-Control: " + ex.RespHeader.Get("Cache-Control"),
			})
		}
	}

	return signals, techs
}

func sameOriginHeader(reqURL, origin string) bool {
	u1, err1 := url.Parse(reqURL)
	u2, err2 := url.Parse(origin)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(u1.Scheme, u2.Scheme) && strings.EqualFold(u1.Host, u2.Host)
}

func truncateStr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func excerptAround(body, needle []byte, max int) string {
	idx := bytes.Index(body, needle)
	if idx < 0 {
		return truncateStr(string(body), max)
	}
	start := idx - 20
	if start < 0 {
		start = 0
	}
	end := start + max
	if end > len(body) {
		end = len(body)
	}
	return strings.TrimSpace(strings.ReplaceAll(string(body[start:end]), "\n", " "))
}
