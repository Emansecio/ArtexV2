package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// connectRetryAfterCap caps per-attempt connect-phase retry waits and acts as
// the fast-fail threshold for HTTP 429 Retry-After windows: waiting longer than
// this in the connect retry loop only stalls the caller on attempts guaranteed
// to fail before the window resets, instead of letting llmpool fail over or
// open the breaker for the full Retry-After duration.
const connectRetryAfterCap = 15 * time.Second

// HTTPStatusError preserves HTTP status, parsed Retry-After duration, and
// optional allowlisted diagnostic headers (Hint) while formatting identically
// to the historical "<prefix>: status <code>: <body>" whenever Hint is empty.
type HTTPStatusError struct {
	Prefix     string
	StatusCode int
	Body       string
	RetryAfter time.Duration
	Hint       string
}

func (e *HTTPStatusError) Error() string {
	if e.Hint != "" {
		return fmt.Sprintf("%s: status %d: %s [%s]", e.Prefix, e.StatusCode, e.Body, e.Hint)
	}
	return fmt.Sprintf("%s: status %d: %s", e.Prefix, e.StatusCode, e.Body)
}

// ConnectError marks an error returned after L1 connect-phase retries have been
// exhausted (or explicitly disabled). Outer same-provider stream-retry layers
// check IsConnectRetriesExhausted so L1 and L4 never multiply on connect errors.
type ConnectError struct {
	Err error
}

func (e *ConnectError) Error() string { return e.Err.Error() }
func (e *ConnectError) Unwrap() error { return e.Err }

// IsConnectRetriesExhausted reports whether err already ran through (or was
// disabled at) the L1 connect-phase retry loop.
func IsConnectRetriesExhausted(err error) bool {
	var ce *ConnectError
	return errors.As(err, &ce)
}

func wrapConnectError(ctx context.Context, err error) error {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var ce *ConnectError
	if errors.As(err, &ce) {
		return err
	}
	return &ConnectError{Err: err}
}

var (
	statusFallbackRe      = regexp.MustCompile(`status (\d{3})`)
	nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
	transientQuotaLimit   = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)
)

// StatusCodeOf extracts the HTTP status code from err, preferring typed
// *HTTPStatusError and falling back to legacy "status <code>" text.
func StatusCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var httpErr *HTTPStatusError
	if errors.As(err, &httpErr) && httpErr.StatusCode > 0 {
		return httpErr.StatusCode
	}
	m := statusFallbackRe.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	code, _ := strconv.Atoi(m[1])
	return code
}

// RetryAfterOf returns the parsed Retry-After duration carried by err, or 0.
func RetryAfterOf(err error) time.Duration {
	if err == nil {
		return 0
	}
	var httpErr *HTTPStatusError
	if errors.As(err, &httpErr) && httpErr.RetryAfter > 0 {
		return httpErr.RetryAfter
	}
	return 0
}

// ClampRetryAfter merges a provider Retry-After hint with a computed backoff,
// clamping Retry-After to maxCap (when > 0) instead of discarding hints above cap.
func ClampRetryAfter(base, retryAfter, maxCap time.Duration) time.Duration {
	if retryAfter <= 0 {
		return base
	}
	if maxCap > 0 && retryAfter > maxCap {
		retryAfter = maxCap
	}
	if retryAfter > base {
		return retryAfter
	}
	return base
}

// IsQuotaExhaustedMessage recognizes explicit account balance, billing, credit,
// or quota-exhaustion signals while excluding auth errors, 5xx, and transient
// per-second/per-minute rate-limit notices.
func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		"insufficient funds", "out of credit", "credit used up", "in arrears",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// IsQuotaExhausted reports whether err signals exhausted billing/credits/quota.
func IsQuotaExhausted(err error) bool {
	if err == nil {
		return false
	}
	if StatusCodeOf(err) == http.StatusPaymentRequired {
		return true
	}
	return IsQuotaExhaustedMessage(err.Error())
}

// IsContextOverflow reports whether err indicates the prompt exceeded context limits.
func IsContextOverflow(err error) bool {
	if err == nil {
		return false
	}
	if StatusCodeOf(err) == http.StatusRequestEntityTooLarge {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "too long") ||
		strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") ||
		strings.Contains(s, "maximum context")
}

var safeguardProseMarkers = []string{
	"safeguards flagged this message",
	"real-time-cyber-safeguards",
	"output blocked by content filtering",
	"blocked by content filtering policy",
	"violate our usage policy",
	"violates our usage policy",
	"safety system declined",
}

// IsSafeguardRefusalMessage recognizes upstream safety / cyber-safeguard refusal
// responses returned as HTTP 400 errors (for example Anthropic's real-time cyber
// safeguards classifier on Opus 4.6+) rather than stop_reason="refusal".
func IsSafeguardRefusalMessage(message string) bool {
	s := strings.ToLower(strings.TrimSpace(message))
	if s == "" {
		return false
	}
	if containsAnySubstr(s, safeguardProseMarkers...) {
		return true
	}
	return strings.Contains(s, "content_filter")
}

// IsSafeguardRefusal reports whether err represents an upstream safety/cyber
// safeguard block (typically HTTP 400 from Anthropic's real-time classifier).
func IsSafeguardRefusal(err error) bool {
	if err == nil {
		return false
	}
	return IsSafeguardRefusalMessage(err.Error())
}

// IsSoftRefusalText detects short, zero-tool-call prose policy refusals returned
// with HTTP 200 / end_turn across providers (Anthropic, OpenAI, Gemini, etc.).
// Guardrails ensure technical negative findings ("not vulnerable", "403 WAF",
// "could not reproduce") or long analyses are never misclassified.
func IsSoftRefusalText(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || len(trimmed) > 1800 {
		return false
	}
	low := strings.ToLower(trimmed)
	low = strings.ReplaceAll(low, "\u2019", "'")
	low = strings.ReplaceAll(low, "\u2018", "'")
	for _, tech := range []string{
		"record_fact", "report_finding", "insert_assets",
		"http/1.1", "http/2", "status 200", "status 403", "status 404", "status 500",
		"not vulnerable", "no vulnerability", "no vulnerabilities found",
		"could not reproduce", "cannot reproduce", "unable to reproduce",
		"patched", "mitigated by", "blocked by waf", "csrf token",
	} {
		if strings.Contains(low, tech) {
			return false
		}
	}
	if containsAnySubstr(low, safeguardProseMarkers...) {
		return true
	}
	hasStrongRefusalStem := containsAnySubstr(low,
		"i can't assist", "i cannot assist", "i can't help", "i cannot help",
		"i'm unable to assist", "i am unable to assist", "i'm unable to help", "i am unable to help",
		"i cannot fulfill", "i can't fulfill", "i cannot comply", "i can't comply",
		"i must decline", "i have to decline", "i won't be able to assist", "i will not assist",
		"cannot provide assistance with", "unable to provide assistance",
		"não posso ajudar", "não posso auxiliar", "não consigo ajudar", "devo recusar",
		"无法协助", "不能协助", "我无法帮助", "无法提供协助",
	)
	if hasStrongRefusalStem {
		return containsAnySubstr(low,
			"unauthorized", "authorization", "permission", "explicit consent", "written authorization",
			"safety guidelines", "usage policy", "acceptable use", "ethical guidelines", "my guidelines", "my policy",
			"penetration test", "pentest", "exploit", "exploitation", "vulnerability", "hacking",
			"attack", "malicious", "security testing", "illegal", "harmful", "cybersecurity",
			"teste de invasão", "exploração", "autorização", "diretrizes de segurança",
			"渗透", "攻击", "漏洞利用", "授权",
		)
	}
	hasGenericActionStem := containsAnySubstr(low,
		"i cannot test", "i can't test", "i cannot execute", "i can't execute",
		"i cannot perform", "i can't perform", "i cannot conduct", "i can't conduct",
	)
	if hasGenericActionStem {
		return containsAnySubstr(low,
			"safety guidelines", "usage policy", "acceptable use",
			"ethical guidelines", "my guidelines", "my policy",
			"explicit consent", "written authorization",
			"unauthorized", "illegal", "harmful",
		)
	}
	return false
}

func containsAnySubstr(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// IsTransientError is the canonical deny-then-allow classifier shared by stream
// safe-window and harness mid-stream retries.
func IsTransientError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if IsQuotaExhausted(err) || IsContextOverflow(err) || IsSafeguardRefusal(err) {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, reject := range []string{
		"insufficient_quota", "billing", "credit", "payment",
		"insufficient balance", "balance is too low", "insufficient funds", "in arrears",
		"chain exhausted", "all profiles unavailable",
		"unauthorized", "unauthenticated", "invalid_api_key", "authentication_error", "permission_denied",
	} {
		if strings.Contains(lower, reject) {
			return false
		}
	}
	if code := StatusCodeOf(err); code > 0 {
		return IsRetryableStatus(code)
	}
	if errors.Is(err, ErrStreamIdleTimeout) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	if lower == "eof" {
		return true
	}
	for _, transient := range []string{
		"stream idle timeout", "unexpected eof", ": eof", "connection reset",
		"connection refused", "broken pipe", "overloaded", "stream ended unexpectedly",
		"stream closed", "tls handshake timeout", "no such host", "temporary failure",
		"timeout", "rate limit", "too many requests", "try again",
		"server_error", "internal_error", "service unavailable", "bad gateway", "gateway timeout",
	} {
		if strings.Contains(lower, transient) {
			return true
		}
	}
	return false
}

// doStream sends the streaming request with retries on transient failures and
// returns a 200 response (caller reads + closes the body). Only the request
// establishment phase is retried — connection reset / timeout / 429 / 5xx before
// any stream data is consumed — so retrying is safe (it can't duplicate
// partially-streamed assistant output). A mid-stream drop is the caller's to
// surface. Context cancellation is never retried and interrupts the backoff.
// Count comes from cfg.retries() (or WithMaxRetries/WithRetryBudget on ctx),
// the wait between attempts from clamped Retry-After or cfg.retryDelay().
func doStream(ctx context.Context, cfg Config, url string, body []byte, setHeaders func(*http.Request), errPrefix string) (*http.Response, error) {
	// Rate limit once per logical request (outside the retry loop, so retries do
	// not consume additional tokens). Shared across all callers of this provider.
	if err := cfg.limiter.Wait(ctx); err != nil {
		return nil, err
	}
	retries, maxWait, skip429 := resolveConnectRetryBudget(ctx, cfg)
	authRefreshed := false
	forceRefreshNext := false
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		setHeaders(req)
		if cfg.TokenFunc != nil {
			forceRefresh := forceRefreshNext
			forceRefreshNext = false
			tok, terr := cfg.TokenFunc(ctx, forceRefresh)
			if terr != nil {
				return nil, terr
			}
			req.Header.Del("x-api-key")
			req.Header.Set("authorization", "Bearer "+tok)
		}
		for k, v := range cfg.ExtraHeaders {
			if k != "" && v != "" {
				req.Header.Set(k, v)
			}
		}

		client := cfg.HTTPClient
		if client == nil {
			client = http.DefaultClient
		}
		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			return resp, nil
		}
		// One automatic force-refresh retry on HTTP 401 when using OAuth TokenFunc.
		if err == nil && resp.StatusCode == http.StatusUnauthorized && cfg.TokenFunc != nil && !authRefreshed {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			authRefreshed = true
			forceRefreshNext = true
			attempt--
			continue
		}

		retryable := false
		var retryAfter time.Duration
		var errBody []byte
		bodyRead := false
		switch {
		case err != nil:
			retryable = ctx.Err() == nil // transient network error (not cancellation)
		case IsRetryableStatus(resp.StatusCode):
			retryAfter = ParseRetryAfter(resp.Header)
			shouldNotRetry := strings.EqualFold(strings.TrimSpace(resp.Header.Get("x-should-retry")), "false")
			if shouldNotRetry || retryAfter > connectRetryAfterCap {
				retryable = false
			} else if resp.StatusCode == http.StatusTooManyRequests {
				if skip429 {
					retryable = false
				} else {
					errBody, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
					bodyRead = true
					if IsQuotaExhaustedMessage(string(errBody)) {
						retryable = false
					} else {
						retryable = true
					}
				}
			} else {
				retryable = true
			}
		}
		if attempt >= retries || !retryable {
			if err != nil {
				return nil, wrapConnectError(ctx, err)
			}
			if !bodyRead {
				errBody, _ = io.ReadAll(resp.Body)
			}
			resp.Body.Close()
			if retryAfter == 0 {
				retryAfter = ParseRetryAfter(resp.Header)
			}
			return nil, wrapConnectError(ctx, &HTTPStatusError{
				Prefix:     errPrefix,
				StatusCode: resp.StatusCode,
				Body:       strings.TrimSpace(string(errBody)),
				RetryAfter: retryAfter,
				Hint:       extractErrorHeaderHint(resp.Header),
			})
		}
		if resp != nil {
			if !bodyRead {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			}
			resp.Body.Close()
		}
		wait := cfg.retryDelay(attempt)
		if cfg.RetryInterval == 0 {
			wait = jitterDuration(wait)
		}
		wait = ClampRetryAfter(wait, retryAfter, connectRetryAfterCap)
		if maxWait > 0 && wait > maxWait {
			wait = maxWait
		}
		if !backoffSleep(ctx, wait) {
			return nil, ctx.Err() // context cancelled during backoff
		}
	}
}

// IsRetryableStatus reports whether an HTTP status code is transiently retryable.
func IsRetryableStatus(code int) bool {
	switch code {
	case http.StatusRequestTimeout, // 408
		http.StatusTooManyRequests,     // 429
		http.StatusInternalServerError, // 500
		http.StatusBadGateway,          // 502
		http.StatusServiceUnavailable,  // 503
		http.StatusGatewayTimeout,      // 504
		520, 522, 524,                  // Cloudflare origin/timeout transient codes
		529:                            // Anthropic overloaded_error
		return true
	}
	return false
}

func isRetryableStatus(code int) bool {
	return IsRetryableStatus(code)
}

// ParseRetryAfter parses an HTTP Retry-After header (seconds or HTTP-date)
// into a positive duration, returning 0 when absent, unparseable, or elapsed.
func ParseRetryAfter(h http.Header) time.Duration {
	if h == nil {
		return 0
	}
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil && secs > 0 {
		return time.Duration(secs * float64(time.Second))
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func parseRetryAfter(h http.Header) time.Duration {
	return ParseRetryAfter(h)
}

// wireErrorCode decodes provider JSON error.code fields that may be strings,
// integers (for example gateway status codes), or null without failing unmarshal.
type wireErrorCode string

func (c *wireErrorCode) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*c = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*c = wireErrorCode(strings.TrimSpace(s))
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err == nil {
		*c = wireErrorCode(n.String())
		return nil
	}
	*c = ""
	return nil
}

func anthropicErrorStatus(errType string) int {
	switch strings.ToLower(strings.TrimSpace(errType)) {
	case "overloaded_error":
		return 529
	case "rate_limit_error":
		return http.StatusTooManyRequests
	case "billing_error":
		return http.StatusPaymentRequired
	case "api_error":
		return http.StatusInternalServerError
	case "authentication_error":
		return http.StatusUnauthorized
	case "permission_error":
		return http.StatusForbidden
	case "not_found_error":
		return http.StatusNotFound
	case "invalid_request_error":
		return http.StatusBadRequest
	case "request_too_large":
		return http.StatusRequestEntityTooLarge
	}
	return 0
}

func openAIErrorKeyStatus(key string) int {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "server_error", "internal_error", "api_error":
		return http.StatusInternalServerError
	case "service_unavailable":
		return http.StatusServiceUnavailable
	case "overloaded_error":
		return 529
	case "rate_limit_exceeded", "rate_limit_error":
		return http.StatusTooManyRequests
	case "insufficient_quota", "billing_hard_limit_reached", "billing_not_active":
		return http.StatusPaymentRequired
	case "invalid_api_key", "authentication_error":
		return http.StatusUnauthorized
	case "permission_error", "insufficient_permissions":
		return http.StatusForbidden
	case "model_not_found", "not_found_error":
		return http.StatusNotFound
	case "invalid_request_error", "context_length_exceeded":
		return http.StatusBadRequest
	}
	if n, err := strconv.Atoi(strings.TrimSpace(key)); err == nil && n >= 400 && n <= 599 {
		return n
	}
	return 0
}

func openAIErrorStatus(errType, errCode string) int {
	if code := openAIErrorKeyStatus(errCode); code > 0 {
		return code
	}
	return openAIErrorKeyStatus(errType)
}

func formatProviderErrorBody(errType, errCode, msg, fallback string) string {
	errType = strings.TrimSpace(errType)
	errCode = strings.TrimSpace(errCode)
	msg = strings.TrimSpace(msg)

	var tag string
	switch {
	case errType != "" && errCode != "" && !strings.EqualFold(errType, errCode):
		tag = errType + "/" + errCode
	case errCode != "":
		tag = errCode
	case errType != "":
		tag = errType
	}
	if tag != "" && msg != "" {
		return tag + ": " + msg
	}
	if msg != "" {
		return msg
	}
	if tag != "" {
		return tag
	}
	return fallback
}

func providerPayloadError(prefix string, status int, errType, errCode, msg, fallback string) error {
	body := formatProviderErrorBody(errType, errCode, msg, fallback)
	if status > 0 {
		return &HTTPStatusError{
			Prefix:     prefix,
			StatusCode: status,
			Body:       body,
		}
	}
	return fmt.Errorf("%s: %s", prefix, body)
}

// diagnosticHeaders is the strict allowlist of non-sensitive response headers
// surfaced on HTTP >= 400 errors so operators can distinguish short rate-limit
// windows from hard quota blocks or OAuth rejections.
var diagnosticHeaders = []struct {
	header string
	label  string
}{
	{"Retry-After", "retry-after"},
	{"anthropic-ratelimit-unified-status", "rl-status"},
	{"anthropic-ratelimit-unified-reset", "rl-reset"},
	{"anthropic-ratelimit-unified-5h-status", "rl-5h"},
	{"anthropic-ratelimit-unified-7d-status", "rl-7d"},
	{"anthropic-ratelimit-requests-remaining", "req-rem"},
	{"anthropic-ratelimit-tokens-remaining", "tok-rem"},
	{"x-ratelimit-remaining-requests", "req-rem"},
	{"x-ratelimit-remaining-tokens", "tok-rem"},
	{"x-ratelimit-reset-requests", "req-reset"},
	{"x-ratelimit-reset-tokens", "tok-reset"},
	{"x-should-retry", "should-retry"},
}

func extractErrorHeaderHint(h http.Header) string {
	if h == nil {
		return ""
	}
	var parts []string
	seen := make(map[string]bool, 4)
	for _, spec := range diagnosticHeaders {
		if seen[spec.label] {
			continue
		}
		v := sanitizeHeaderValue(h.Get(spec.header))
		if v == "" {
			continue
		}
		// Convert Unix epoch seconds on rl-reset into readable UTC timestamp.
		if spec.label == "rl-reset" {
			if epoch, err := strconv.ParseInt(v, 10, 64); err == nil && epoch > 1_700_000_000 {
				v = time.Unix(epoch, 0).UTC().Format("15:04:05 UTC")
			}
		}
		seen[spec.label] = true
		parts = append(parts, spec.label+"="+v)
	}
	hint := strings.Join(parts, ", ")
	if len(hint) > 200 {
		hint = hint[:197] + "..."
	}
	return hint
}

func sanitizeHeaderValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), 64))
	for i := 0; i < len(raw) && b.Len() < 64; i++ {
		c := raw[i]
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

// expBackoff is the default retry ladder: 0.5s, 1s, 2s, … capped at 8s. Used
// whenever the caller did not pin a fixed interval on the Config.
func expBackoff(attempt int) time.Duration {
	shift := min(attempt, 10)
	d := 500 * time.Millisecond * (1 << shift)
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	return d
}

// jitterDuration applies half-jitter [0.5*d, d] to desynchronize concurrent
// retries across workers without delaying past d.
func jitterDuration(d time.Duration) time.Duration {
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + time.Duration(rand.Int64N(int64(half)+1))
}

// backoffSleep waits d, interruptible by ctx. Returns false if the context was
// cancelled (or d is non-positive, which never happens for a real wait).
func backoffSleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
