package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
)

var ErrReplayUnsafe = errors.New("replay blocked by safety classifier")

type ReplaySafetyVerdict struct {
	Safe            bool     `json:"safe"`
	Reason          string   `json:"reason,omitempty"`
	SingleUseFields []string `json:"single_use_fields,omitempty"`
}

var (
	unsafeExchangePaths = []string{
		"/logout", "/signout", "/log-out", "/sign-out",
		"/oauth/token", "/oauth2/token", "/auth/callback", "/oauth/callback",
		"/sso/callback", "/saml/acs", "/auth/refresh", "/token/refresh",
		"/api/auth/refresh", "/session/logout",
	}
	singleUseBodyKeys  = map[string]bool{"code_verifier": true, "refresh_token": true, "samlresponse": true}
	rotatingTokenNames = map[string]bool{
		"csrf": true, "_csrf": true, "csrf_token": true, "xsrf": true, "xsrf_token": true,
		"x-csrf-token": true, "x-xsrf-token": true, "authenticity_token": true,
		"__requestverificationtoken": true, "nonce": true,
	}
	sessionCookiePrefixes = []string{
		"session", "sess", "sid", "jsessionid", "phpsessid", "connect.sid",
		"auth", "token", "jwt", "access_token", "refresh_token", "__host-", "__secure-",
	}
	staleLoginMarkers = []string{"/login", "/signin", "/sign-in", "/auth/login", "/sso/", "/oauth/authorize", "/oauth2/auth"}
)

func ClassifyReplaySafety(method, rawURL string, reqHeaders []ReplayHeader, reqBody []byte, respHeaders []ReplayHeader) ReplaySafetyVerdict {
	verdict := ReplaySafetyVerdict{Safe: true}
	seenField := map[string]bool{}
	addField := func(name string) {
		if k := strings.ToLower(strings.TrimSpace(name)); rotatingTokenNames[k] && !seenField[k] {
			seenField[k] = true
			verdict.SingleUseFields = append(verdict.SingleUseFields, name)
		}
	}

	if parsed, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
		lowerPath := normalizeSafetyPath(parsed.Path)
		for _, p := range unsafeExchangePaths {
			if lowerPath == p || strings.HasSuffix(lowerPath, p) || strings.Contains(lowerPath, p+"/") {
				return ReplaySafetyVerdict{Safe: false, Reason: "auth-exchange or session-termination endpoint (" + p + ")"}
			}
		}
		if reason := checkSafetyValues(parsed.Query(), addField); reason != "" {
			return ReplaySafetyVerdict{Safe: false, Reason: reason, SingleUseFields: verdict.SingleUseFields}
		}
	}
	for _, h := range reqHeaders {
		addField(h.Name)
	}
	if len(reqBody) > 0 {
		if reason := inspectBodyFields(reqHeaders, reqBody, addField); reason != "" {
			return ReplaySafetyVerdict{Safe: false, Reason: reason, SingleUseFields: verdict.SingleUseFields}
		}
	}
	if isMutatingMethod(strings.ToUpper(strings.TrimSpace(method))) {
		for _, h := range respHeaders {
			if !strings.EqualFold(strings.TrimSpace(h.Name), "Set-Cookie") {
				continue
			}
			cName, _, _ := strings.Cut(h.Value, "=")
			cookieName := strings.ToLower(strings.TrimSpace(cName))
			if slices.ContainsFunc(sessionCookiePrefixes, func(p string) bool { return strings.HasPrefix(cookieName, p) }) {
				return ReplaySafetyVerdict{
					Safe: false, Reason: "prior mutating response rotated session cookie (" + cookieName + ")",
					SingleUseFields: verdict.SingleUseFields,
				}
			}
		}
	}
	return verdict
}

func normalizeSafetyPath(rawPath string) string {
	if rawPath == "" {
		return ""
	}
	parts := strings.Split(rawPath, "/")
	for i, seg := range parts {
		if semi := strings.IndexByte(seg, ';'); semi >= 0 {
			parts[i] = seg[:semi]
		}
	}
	return strings.ToLower(path.Clean(strings.Join(parts, "/")))
}

func checkSingleUseParam(lk, val string) string {
	if lk == "grant_type" {
		if gt := strings.ToLower(strings.TrimSpace(val)); gt == "authorization_code" || gt == "refresh_token" {
			return "single-use OAuth grant_type=" + gt
		}
	}
	if singleUseBodyKeys[lk] {
		return "single-use auth parameter (" + lk + ")"
	}
	return ""
}

func checkSafetyValues(vals url.Values, addRotating func(string)) string {
	for k, vs := range vals {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "grant_type" {
			for _, v := range vs {
				if reason := checkSingleUseParam(lk, v); reason != "" {
					return reason
				}
			}
		} else if reason := checkSingleUseParam(lk, ""); reason != "" {
			return reason
		}
		addRotating(k)
	}
	return ""
}

func inspectJSONSafetyValue(v any, addRotating func(string), depth int) string {
	if depth > 16 {
		return ""
	}
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			s, _ := val.(string)
			if reason := checkSingleUseParam(strings.ToLower(strings.TrimSpace(k)), s); reason != "" {
				return reason
			}
			addRotating(k)
			if reason := inspectJSONSafetyValue(val, addRotating, depth+1); reason != "" {
				return reason
			}
		}
	case []any:
		for _, item := range node {
			if reason := inspectJSONSafetyValue(item, addRotating, depth+1); reason != "" {
				return reason
			}
		}
	}
	return ""
}

func inspectBodyFields(reqHeaders []ReplayHeader, body []byte, addRotating func(string)) string {
	ct, trimmed := contentTypeHeader(reqHeaders), bytes.TrimSpace(body)
	if strings.Contains(ct, "application/json") || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) {
		var root any
		if json.Unmarshal(trimmed, &root) == nil {
			return inspectJSONSafetyValue(root, addRotating, 0)
		}
	}
	if strings.Contains(ct, "application/x-www-form-urlencoded") || bytes.ContainsRune(trimmed, '=') {
		if vals, _ := url.ParseQuery(string(trimmed)); len(vals) > 0 {
			return checkSafetyValues(vals, addRotating)
		}
	}
	return ""
}

func isMutatingMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
}

func IsAuthStale(status int, respHeaders []ReplayHeader, body []byte) bool {
	if status == http.StatusUnauthorized {
		return true
	}
	for _, h := range respHeaders {
		name := strings.TrimSpace(h.Name)
		if (status == http.StatusUnauthorized || status == http.StatusForbidden) && strings.EqualFold(name, "WWW-Authenticate") {
			return true
		}
		if status >= 300 && status < 400 && strings.EqualFold(name, "Location") {
			loc := strings.ToLower(strings.TrimSpace(h.Value))
			if slices.ContainsFunc(staleLoginMarkers, func(m string) bool { return strings.Contains(loc, m) }) {
				return true
			}
		}
	}
	if (status == http.StatusOK || status == http.StatusForbidden) && len(body) > 0 && len(body) <= 64*1024 {
		lower := strings.ToLower(string(body))
		return strings.Contains(lower, "<form") &&
			(strings.Contains(lower, `type="password"`) || strings.Contains(lower, `type='password'`)) &&
			(strings.Contains(lower, "sign in") || strings.Contains(lower, "log in") || strings.Contains(lower, "/login"))
	}
	return false
}
