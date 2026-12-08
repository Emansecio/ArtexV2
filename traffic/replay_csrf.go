package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const csrfFetchTimeout = 5 * time.Second

// RefreshReplayCSRF fetches a fresh CSRF/nonce token via same-origin GET and
// updates matching rotating tokens in headers, form, or JSON body (fail-open).
func RefreshReplayCSRF(ctx context.Context, req ReplayRequest, client *http.Client) ReplayRequest {
	return refreshReplayCSRFWithClient(ctx, req, client, ReplayHeader{})
}

func checkReplayCSRFPreconditions(ctx context.Context, req ReplayRequest) bool {
	if !req.RefreshCSRF || !requestHasRotatingToken(req) {
		return false
	}
	if req.CheckURL != nil {
		if src := resolveCSRFSourceURL(req); src != "" {
			toolName := strings.TrimSpace(req.SourceTool)
			if toolName == "" {
				toolName = "traffic_replay"
			}
			if err := req.CheckURL(ctx, toolName, src); err != nil {
				return false
			}
		}
	}
	return true
}

func (t *Traffic) refreshReplayCSRFUsingClient(ctx context.Context, req ReplayRequest, client *http.Client) ReplayRequest {
	if !checkReplayCSRFPreconditions(ctx, req) {
		return req
	}
	return refreshReplayCSRFWithClient(ctx, req, client, ReplayHeader{})
}

func (t *Traffic) refreshReplayCSRF(ctx context.Context, req ReplayRequest) ReplayRequest {
	if !checkReplayCSRFPreconditions(ctx, req) {
		return req
	}
	if t == nil {
		if req.DialContext != nil && !req.ApplyRules {
			client, closeIdle := (*Traffic)(nil).directReplayClient(req.DialContext)
			defer closeIdle()
			return refreshReplayCSRFWithClient(ctx, req, client, ReplayHeader{})
		}
		return refreshReplayCSRFWithClient(ctx, req, nil, ReplayHeader{})
	}
	if req.DialContext != nil && !req.ApplyRules {
		client, closeIdle := t.directReplayClient(req.DialContext)
		defer closeIdle()
		return refreshReplayCSRFWithClient(ctx, req, client, ReplayHeader{})
	}
	client, closeIdle, err := t.replayClient()
	if err != nil {
		return req
	}
	defer closeIdle()
	u, err := url.Parse(resolveCSRFSourceURL(req))
	if err != nil {
		return req
	}
	var nonceHdr ReplayHeader
	if t.replayRecorded(u.Scheme, u.Host) {
		nonce, err := registerReplayNonceWithMeta(!req.ApplyRules, req.TaskID)
		if err != nil {
			return req
		}
		defer deleteReplayNonce(nonce)
		nonceHdr = ReplayHeader{Name: replayNonceHeader, Value: nonce}
	}
	return refreshReplayCSRFWithClient(ctx, req, client, nonceHdr)
}

func refreshReplayCSRFWithClient(ctx context.Context, req ReplayRequest, client *http.Client, extraHdr ReplayHeader) ReplayRequest {
	if !req.RefreshCSRF || !requestHasRotatingToken(req) {
		return req
	}
	if req.EnforceSafety && !ClassifyReplaySafety(req.Method, req.URL, req.Headers, req.Body, nil).Safe {
		return req
	}
	parsedSrc, err := url.Parse(resolveCSRFSourceURL(req))
	parsedTarget, tErr := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || tErr != nil || (parsedSrc.Scheme != "http" && parsedSrc.Scheme != "https") ||
		parsedSrc.Host == "" || parsedSrc.User != nil || !sameCSRFOrigin(parsedTarget, parsedSrc) {
		return req
	}
	fetchHeaders := filterCSRFFetchHeaders(req.Headers)
	if req.EnforceSafety && !ClassifyReplaySafety(http.MethodGet, parsedSrc.String(), fetchHeaders, nil, nil).Safe {
		return req
	}
	if client == nil {
		tr := &http.Transport{DisableCompression: true}
		defer tr.CloseIdleConnections()
		client = &http.Client{
			Transport: tr, Timeout: csrfFetchTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	fetchCtx, cancel := context.WithTimeout(ctx, csrfFetchTimeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, parsedSrc.String(), nil)
	if err != nil {
		return req
	}
	for _, h := range fetchHeaders {
		httpReq.Header.Add(http.CanonicalHeaderKey(strings.TrimSpace(h.Name)), h.Value)
	}
	if _, ok := httpReq.Header["User-Agent"]; !ok {
		httpReq.Header["User-Agent"] = []string{""}
	}
	if extraHdr.Name != "" && extraHdr.Value != "" {
		httpReq.Header.Set(extraHdr.Name, extraHdr.Value)
	}
	releaseEgress, egressHost, egressGov, err := admitReplayEgress(fetchCtx, parsedSrc, req.TaskID)
	if err != nil {
		return req
	}
	defer releaseEgress()
	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		if egressGov != nil && isTimeoutError(err) {
			egressGov.ObserveResponse(egressHost, 0, nil, time.Since(start), true)
		}
		return req
	}
	defer resp.Body.Close()
	if egressGov != nil {
		egressGov.ObserveResponse(egressHost, resp.StatusCode, resp.Header, time.Since(start), false)
	}
	if resp.StatusCode >= 500 {
		return req
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse))
	if err != nil || IsAuthStale(resp.StatusCode, httpHeaderToReplayHeaders(resp.Header, false), body) {
		return req
	}
	tokens := extractCSRFTokens(resp, body)
	if tokens.empty() {
		return req
	}
	return applyFreshCSRFTokens(req, tokens)
}

func resolveCSRFSourceURL(req ReplayRequest) string {
	if s := strings.TrimSpace(req.CSRFSourceURL); s != "" {
		return s
	}
	return strings.TrimSpace(req.URL)
}

func filterCSRFFetchHeaders(headers []ReplayHeader) (out []ReplayHeader) {
	for _, h := range headers {
		name := strings.TrimSpace(h.Name)
		if !strings.ContainsAny(h.Value, "\r\n\x00") && validHeaderName(name) &&
			(strings.EqualFold(name, "Cookie") || strings.EqualFold(name, "Authorization")) {
			out = append(out, ReplayHeader{Name: name, Value: h.Value})
		}
	}
	return out
}

var (
	extraRotatingCSRFNames = map[string]bool{"csrf-token": true, "xsrf-token": true, "csrftoken": true, "xsrftoken": true, "x-csrftoken": true}
	csrfCookieNames        = map[string]bool{"xsrf-token": true, "csrftoken": true, "csrf-token": true}
)

func isRotatingCSRFTokenName(name string) bool {
	k := strings.ToLower(strings.TrimSpace(name))
	return rotatingTokenNames[k] || extraRotatingCSRFNames[k]
}

func isCSRFCookieName(name string) bool {
	return csrfCookieNames[strings.ToLower(strings.TrimSpace(name))]
}

func normalizeCSRFFieldKey(name string) string {
	k := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "x-")
	return strings.ReplaceAll(strings.ReplaceAll(k, "-", ""), "_", "")
}

type extractedCSRFTokens struct {
	exact, normalized, cookies map[string]string
	fallbackCSRF               string
}

func (e extractedCSRFTokens) empty() bool { return len(e.exact) == 0 && len(e.cookies) == 0 }

func sameCSRFOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	sa, sb := strings.ToLower(a.Scheme), strings.ToLower(b.Scheme)
	if sa == "" || sa != sb || !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	defPort := "80"
	if sa == "https" {
		defPort = "443"
	}
	pa, pb := a.Port(), b.Port()
	if pa == "" {
		pa = defPort
	}
	if pb == "" {
		pb = defPort
	}
	return pa == pb
}

func (e *extractedCSRFTokens) add(name, value string, isCookie bool) {
	lk, val := strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
	if lk == "" || val == "" || strings.ContainsAny(val, "\r\n\x00") || (isCookie && strings.ContainsRune(val, ';')) {
		return
	}
	if e.exact == nil {
		e.exact, e.normalized, e.cookies = map[string]string{}, map[string]string{}, map[string]string{}
	}
	setOnce := func(m map[string]string, k string) {
		if _, ok := m[k]; !ok {
			m[k] = val
		}
	}
	if isCookie {
		setOnce(e.cookies, lk)
	}
	setOnce(e.exact, lk)
	setOnce(e.normalized, normalizeCSRFFieldKey(lk))
	if lk != "nonce" && e.fallbackCSRF == "" {
		e.fallbackCSRF = val
	}
}

func (e extractedCSRFTokens) lookup(fieldName string) (string, bool) {
	lk := strings.ToLower(strings.TrimSpace(fieldName))
	if v := e.exact[lk]; v != "" {
		return v, true
	}
	if v := e.normalized[normalizeCSRFFieldKey(lk)]; v != "" {
		return v, true
	}
	if lk != "nonce" && e.fallbackCSRF != "" {
		return e.fallbackCSRF, true
	}
	return "", false
}

func extractCSRFTokens(resp *http.Response, body []byte) (out extractedCSRFTokens) {
	if len(body) > 0 {
		tok := html.NewTokenizer(bytes.NewReader(body))
		for {
			tt := tok.Next()
			if tt == html.ErrorToken {
				break
			}
			if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
				continue
			}
			tn, hasAttr := tok.TagName()
			tag := strings.ToLower(string(tn))
			if !hasAttr || (tag != "input" && tag != "meta") {
				continue
			}
			attrs := map[string]string{}
			for hasAttr {
				k, v, more := tok.TagAttr()
				attrs[strings.ToLower(string(k))], hasAttr = string(v), more
			}
			if name := attrs["name"]; isRotatingCSRFTokenName(name) {
				if val := attrs[map[string]string{"input": "value", "meta": "content"}[tag]]; val != "" {
					out.add(name, val, false)
				}
			}
		}
	}
	if resp != nil {
		for _, c := range resp.Cookies() {
			if isCSRFCookieName(c.Name) && c.Value != "" {
				out.add(c.Name, c.Value, true)
			}
		}
	}
	return out
}

func isJSONRequestBody(ct string, trimmed []byte) bool {
	return strings.Contains(ct, "application/json") || (len(trimmed) > 0 && trimmed[0] == '{')
}

func isFormRequestBody(ct string, trimmed []byte) bool {
	return strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && len(trimmed) > 0 && bytes.ContainsRune(trimmed, '=') && trimmed[0] != '<')
}

func decodeJSONNumber(raw []byte) (any, bool) {
	var root any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	err := dec.Decode(&root)
	return root, err == nil
}

func requestHasRotatingToken(req ReplayRequest) bool {
	for _, h := range req.Headers {
		name := strings.TrimSpace(h.Name)
		if isRotatingCSRFTokenName(name) || (strings.EqualFold(name, "Cookie") && cookieHeaderHasCSRFCookie(h.Value)) {
			return true
		}
	}
	trimmed := bytes.TrimSpace(req.Body)
	if len(trimmed) == 0 {
		return false
	}
	ct := contentTypeHeader(req.Headers)
	if isJSONRequestBody(ct, trimmed) {
		if root, ok := decodeJSONNumber(trimmed); ok && visitJSONRotatingTokens(root, nil) {
			return true
		}
	}
	if isFormRequestBody(ct, trimmed) {
		if vals, err := url.ParseQuery(string(trimmed)); err == nil {
			for k := range vals {
				if isRotatingCSRFTokenName(k) {
					return true
				}
			}
		}
	}
	return false
}

func cookieHeaderHasCSRFCookie(raw string) bool {
	for _, part := range strings.Split(raw, ";") {
		if k, _, ok := strings.Cut(strings.TrimSpace(part), "="); ok && k != "" && isCSRFCookieName(k) {
			return true
		}
	}
	return false
}

// visitJSONRotatingTokens finds or (when tokens != nil) replaces rotating CSRF string fields.
func visitJSONRotatingTokens(v any, tokens *extractedCSRFTokens) bool {
	hit := false
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			if _, isStr := val.(string); isStr && isRotatingCSRFTokenName(k) {
				if tokens == nil {
					return true
				}
				if fresh, ok := tokens.lookup(k); ok {
					node[k] = fresh
					hit = true
					continue
				}
			}
			if visitJSONRotatingTokens(val, tokens) {
				if tokens == nil {
					return true
				}
				hit = true
			}
		}
	case []any:
		for _, item := range node {
			if visitJSONRotatingTokens(item, tokens) {
				if tokens == nil {
					return true
				}
				hit = true
			}
		}
	}
	return hit
}

func contentTypeHeader(headers []ReplayHeader) string {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Content-Type") {
			return strings.ToLower(h.Value)
		}
	}
	return ""
}

func applyFreshCSRFTokens(req ReplayRequest, tokens extractedCSRFTokens) ReplayRequest {
	out := req
	if len(req.Headers) > 0 {
		hdrs := append([]ReplayHeader(nil), req.Headers...)
		for i, h := range hdrs {
			name := strings.TrimSpace(h.Name)
			if strings.EqualFold(name, "Cookie") {
				if updated, changed := replaceCookieHeaderCSRF(h.Value, tokens); changed {
					hdrs[i].Value = updated
				}
			} else if isRotatingCSRFTokenName(name) {
				if fresh, ok := tokens.lookup(name); ok {
					hdrs[i].Value = fresh
				}
			}
		}
		out.Headers = hdrs
	}
	trimmed := bytes.TrimSpace(req.Body)
	if len(trimmed) == 0 {
		return out
	}
	ct := contentTypeHeader(req.Headers)
	if isJSONRequestBody(ct, trimmed) {
		if root, ok := decodeJSONNumber(trimmed); ok && visitJSONRotatingTokens(root, &tokens) {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if enc.Encode(root) == nil {
				out.Body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
				return out
			}
		}
	}
	if isFormRequestBody(ct, trimmed) {
		if vals, err := url.ParseQuery(string(trimmed)); err == nil {
			changed := false
			for k := range vals {
				if isRotatingCSRFTokenName(k) {
					if fresh, ok := tokens.lookup(k); ok {
						vals.Set(k, fresh)
						changed = true
					}
				}
			}
			if changed {
				out.Body = []byte(vals.Encode())
			}
		}
	}
	return out
}

func replaceCookieHeaderCSRF(raw string, tokens extractedCSRFTokens) (string, bool) {
	parts, changed := strings.Split(raw, ";"), false
	for i, part := range parts {
		k, _, ok := strings.Cut(strings.TrimSpace(part), "=")
		cName := strings.TrimSpace(k)
		lcName := strings.ToLower(cName)
		if !ok || cName == "" || !isCSRFCookieName(lcName) {
			continue
		}
		fresh := tokens.cookies[lcName]
		if fresh == "" {
			fresh = tokens.exact[lcName]
		}
		if fresh != "" {
			parts[i], changed = cName+"="+fresh, true
		}
	}
	if !changed {
		return raw, false
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, "; "), true
}
