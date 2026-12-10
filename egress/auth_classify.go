package egress

import (
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

var authPathMarkers = []string{
	"/login",
	"/signin",
	"/sign-in",
	"/sign_in",
	"/log-in",
	"/log_in",
	"/wp-login.php",
	"/oauth/token",
	"/oauth2/token",
	"/auth/login",
	"/auth/signin",
	"/auth/token",
	"/api/auth",
	"/api/login",
	"/admin/login",
	"/authenticate",
	"/session/login",
	"/sessions",
	"/token",
}

// ClassifyAuthAttempt reports whether an HTTP request targets an authentication
// endpoint eligible for the anti-lockout attempt budget. It inspects only the
// method and URL path (zero body buffering, safe on the hot proxy path).
func ClassifyAuthAttempt(method string, u *url.URL) (bool, string) {
	if u == nil {
		return false, ""
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m != http.MethodPost && m != http.MethodPut {
		return false, ""
	}
	rawPath := strings.TrimSpace(u.Path)
	if rawPath == "" {
		return false, ""
	}
	norm := strings.ToLower(path.Clean("/" + rawPath))
	for _, marker := range authPathMarkers {
		if norm == marker || strings.HasSuffix(norm, marker) || strings.Contains(norm, marker+"/") {
			return true, strings.ToLower(m) + ":" + norm
		}
	}
	return false, ""
}

var nonSessionCookieSubstrings = []string{
	"csrf",
	"xsrf",
	"flash",
	"notice",
	"alert",
	"locale",
	"theme",
	"__cf",
	"cf_bm",
	"awsalb",
}

func isNonSessionCookieName(name string) bool {
	if name == "lang" || name == "error" ||
		strings.HasPrefix(name, "lang_") || strings.HasSuffix(name, "_lang") ||
		strings.HasPrefix(name, "error_") || strings.HasSuffix(name, "_error") {
		return true
	}
	for _, m := range nonSessionCookieSubstrings {
		if strings.Contains(name, m) {
			return true
		}
	}
	return false
}

func hasLikelyAuthSessionCookie(setCookies []string) bool {
	if len(setCookies) == 0 {
		return false
	}
	cookies := (&http.Response{Header: http.Header{"Set-Cookie": setCookies}}).Cookies()
	if len(cookies) == 0 {
		return false
	}
	now := time.Now()
	for _, c := range cookies {
		name := strings.ToLower(strings.TrimSpace(c.Name))
		val := strings.TrimSpace(c.Value)
		if name == "" || val == "" || strings.EqualFold(val, "deleted") || strings.EqualFold(val, "null") || strings.EqualFold(val, "none") {
			continue
		}
		// Go's Set-Cookie parser sets MaxAge < 0 for Max-Age=0 or negative Max-Age (cookie deletion).
		if c.MaxAge < 0 {
			continue
		}
		if !c.Expires.IsZero() && c.Expires.Before(now.Add(-time.Minute)) {
			continue
		}
		if isNonSessionCookieName(name) {
			continue
		}
		return true
	}
	return false
}

func isFailedAuthRedirect(location string) bool {
	loc := strings.ToLower(strings.TrimSpace(location))
	if loc == "" {
		return false
	}
	for _, m := range []string{"error=", "err=", "invalid", "failed", "denied", "unauthorized"} {
		if strings.Contains(loc, m) {
			return true
		}
	}
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	norm := strings.ToLower(path.Clean("/" + strings.TrimSpace(u.Path)))
	for _, marker := range authPathMarkers {
		if norm == marker || strings.HasSuffix(norm, marker) || strings.Contains(norm, marker+"/") {
			return true
		}
	}
	return false
}

// IsAuthSuccessResponse reports whether a response to a classified auth attempt
// clearly succeeded (and should clear the failed-attempt window).
// Plain HTML 200 OK responses without session cookies, cookie-deletion headers,
// CSRF/flash cookies, and 3xx redirects back to login/error pages are NOT
// treated as success so failed logins never reset the anti-lockout cap.
func IsAuthSuccessResponse(status int, hdr http.Header, authKey string) bool {
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests || status >= 400 || status < 200 {
		return false
	}
	if status == http.StatusCreated || status == http.StatusNoContent {
		return true
	}
	if hdr != nil {
		if status >= 300 && status < 400 && isFailedAuthRedirect(headerGetCI(hdr, "Location")) {
			return false
		}
		if hasLikelyAuthSessionCookie(headerValuesCI(hdr, "Set-Cookie")) {
			return true
		}
		if strings.TrimSpace(headerGetCI(hdr, "Authorization")) != "" ||
			strings.TrimSpace(headerGetCI(hdr, "X-Auth-Token")) != "" {
			return true
		}
		// REST/SPA and OAuth/API auth endpoints return 200 application/json on success (4xx on failure).
		if status == http.StatusOK && authKey != "" &&
			strings.Contains(strings.ToLower(headerGetCI(hdr, "Content-Type")), "application/json") {
			return true
		}
	}
	return false
}
