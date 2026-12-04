package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// ErrReplayUnsafe is returned before sending any network request when
// EnforceSafety is enabled and ClassifyReplaySafety rejects the request.
var ErrReplayUnsafe = errors.New("replay blocked by safety classifier")

// ReplaySafetyVerdict describes whether an HTTP request is safe to replay
// automatically without invalidating live auth sessions or consuming
// single-use OAuth/auth exchange tokens.
type ReplaySafetyVerdict struct {
	Safe            bool     `json:"safe"`
	Reason          string   `json:"reason,omitempty"`
	SingleUseFields []string `json:"single_use_fields,omitempty"`
}

var unsafeExchangePaths = []string{
	"/logout",
	"/signout",
	"/log-out",
	"/sign-out",
	"/oauth/token",
	"/oauth2/token",
	"/auth/callback",
	"/oauth/callback",
	"/sso/callback",
	"/saml/acs",
	"/auth/refresh",
	"/token/refresh",
	"/api/auth/refresh",
	"/session/logout",
}

var singleUseBodyKeys = map[string]bool{
	"code_verifier": true,
	"refresh_token": true,
	"samlresponse":  true,
}

var rotatingTokenNames = map[string]bool{
	"csrf":                     true,
	"_csrf":                    true,
	"csrf_token":               true,
	"xsrf":                     true,
	"xsrf_token":               true,
	"x-csrf-token":             true,
	"x-xsrf-token":             true,
	"authenticity_token":       true,
	"__requestverificationtoken": true,
	"nonce":                    true,
}

var sessionCookiePrefixes = []string{
	"session",
	"sess",
	"sid",
	"jsessionid",
	"phpsessid",
	"connect.sid",
	"auth",
	"token",
	"jwt",
	"access_token",
	"refresh_token",
	"__host-",
	"__secure-",
}

// ClassifyReplaySafety inspects method, URL, request headers/body, and optional
// prior response headers to protect live sessions during automated verification.
func ClassifyReplaySafety(method, rawURL string, reqHeaders []ReplayHeader, reqBody []byte, respHeaders []ReplayHeader) ReplaySafetyVerdict {
	verdict := ReplaySafetyVerdict{Safe: true}
	m := strings.ToUpper(strings.TrimSpace(method))

	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err == nil {
		lowerPath := normalizeSafetyPath(parsed.Path)
		for _, p := range unsafeExchangePaths {
			if lowerPath == p || strings.HasSuffix(lowerPath, p) || strings.Contains(lowerPath, p+"/") {
				return ReplaySafetyVerdict{
					Safe:   false,
					Reason: "auth-exchange or session-termination endpoint (" + p + ")",
				}
			}
		}
		collectRotatingAndCheckSingleUseQuery(parsed.Query(), &verdict)
		if !verdict.Safe {
			return verdict
		}
	}

	seenField := map[string]bool{}
	for _, f := range verdict.SingleUseFields {
		seenField[strings.ToLower(f)] = true
	}
	addField := func(name string) {
		k := strings.ToLower(strings.TrimSpace(name))
		if rotatingTokenNames[k] && !seenField[k] {
			seenField[k] = true
			verdict.SingleUseFields = append(verdict.SingleUseFields, name)
		}
	}

	for _, h := range reqHeaders {
		addField(h.Name)
	}

	if len(reqBody) > 0 {
		if reason := inspectBodyFields(reqHeaders, reqBody, addField); reason != "" {
			return ReplaySafetyVerdict{
				Safe:            false,
				Reason:          reason,
				SingleUseFields: verdict.SingleUseFields,
			}
		}
	}

	if isMutatingMethod(m) && len(respHeaders) > 0 {
		for _, h := range respHeaders {
			if !strings.EqualFold(strings.TrimSpace(h.Name), "Set-Cookie") {
				continue
			}
			cookieName := strings.ToLower(strings.TrimSpace(strings.SplitN(h.Value, "=", 2)[0]))
			for _, prefix := range sessionCookiePrefixes {
				if cookieName == prefix || strings.HasPrefix(cookieName, prefix) {
					return ReplaySafetyVerdict{
						Safe:            false,
						Reason:          "prior mutating response rotated session cookie (" + cookieName + ")",
						SingleUseFields: verdict.SingleUseFields,
					}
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
	cleaned := path.Clean(strings.Join(parts, "/"))
	return strings.ToLower(cleaned)
}

func collectRotatingAndCheckSingleUseQuery(vals url.Values, verdict *ReplaySafetyVerdict) {
	for k, vs := range vals {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "grant_type" {
			for _, v := range vs {
				gt := strings.ToLower(strings.TrimSpace(v))
				if gt == "authorization_code" || gt == "refresh_token" {
					verdict.Safe = false
					verdict.Reason = "single-use OAuth grant_type=" + gt
					return
				}
			}
		}
		if singleUseBodyKeys[lk] {
			verdict.Safe = false
			verdict.Reason = "single-use auth parameter (" + lk + ")"
			return
		}
		if rotatingTokenNames[lk] {
			verdict.SingleUseFields = append(verdict.SingleUseFields, k)
		}
	}
}

func inspectJSONSafetyValue(v any, addRotating func(string), depth int) string {
	if depth > 16 {
		return ""
	}
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "grant_type" {
				if s, ok := val.(string); ok {
					ls := strings.ToLower(strings.TrimSpace(s))
					if ls == "authorization_code" || ls == "refresh_token" {
						return "single-use OAuth grant_type=" + ls
					}
				}
			}
			if singleUseBodyKeys[lk] {
				return "single-use auth parameter (" + lk + ")"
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
	ct := ""
	for _, h := range reqHeaders {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Content-Type") {
			ct = strings.ToLower(h.Value)
			break
		}
	}
	trimmed := bytes.TrimSpace(body)
	if strings.Contains(ct, "application/json") || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) {
		var root any
		if json.Unmarshal(trimmed, &root) == nil {
			if reason := inspectJSONSafetyValue(root, addRotating, 0); reason != "" {
				return reason
			}
			return ""
		}
	}
	if strings.Contains(ct, "application/x-www-form-urlencoded") || bytes.ContainsRune(trimmed, '=') {
		// Process any successfully parsed pairs even if an unrelated field has a malformed % escape.
		if vals, _ := url.ParseQuery(string(trimmed)); len(vals) > 0 {
			for k, vs := range vals {
				lk := strings.ToLower(strings.TrimSpace(k))
				if lk == "grant_type" {
					for _, v := range vs {
						gt := strings.ToLower(strings.TrimSpace(v))
						if gt == "authorization_code" || gt == "refresh_token" {
							return "single-use OAuth grant_type=" + gt
						}
					}
				}
				if singleUseBodyKeys[lk] {
					return "single-use auth parameter (" + lk + ")"
				}
				addRotating(k)
			}
		}
	}
	return ""
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// IsAuthStale detects whether an HTTP response indicates an expired or
// unauthenticated session (401, login redirect, or HTML login gate).
func IsAuthStale(status int, respHeaders []ReplayHeader, body []byte) bool {
	if status == http.StatusUnauthorized {
		return true
	}
	for _, h := range respHeaders {
		name := strings.TrimSpace(h.Name)
		if (status == http.StatusUnauthorized || status == http.StatusForbidden) && strings.EqualFold(name, "WWW-Authenticate") {
			return true
		}
		if (status >= 300 && status < 400) && strings.EqualFold(name, "Location") {
			loc := strings.ToLower(strings.TrimSpace(h.Value))
			for _, marker := range []string{"/login", "/signin", "/sign-in", "/auth/login", "/sso/", "/oauth/authorize", "/oauth2/auth"} {
				if strings.Contains(loc, marker) {
					return true
				}
			}
		}
	}
	if (status == http.StatusOK || status == http.StatusForbidden) && len(body) > 0 && len(body) <= 64*1024 {
		lower := strings.ToLower(string(body))
		if strings.Contains(lower, "<form") &&
			(strings.Contains(lower, `type="password"`) || strings.Contains(lower, `type='password'`)) &&
			(strings.Contains(lower, "sign in") || strings.Contains(lower, "log in") || strings.Contains(lower, "/login")) {
			return true
		}
	}
	return false
}
