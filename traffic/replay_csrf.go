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

// RefreshReplayCSRF fetches a fresh CSRF/nonce token via GET to CSRFSourceURL
// (or req.URL when empty) and replaces matching rotating tokens in req's
// headers, form body, or JSON body. It fails open (returning req unchanged) if
// no fresh token is obtained or if safety checks block the fetch.
func RefreshReplayCSRF(ctx context.Context, req ReplayRequest, client *http.Client) ReplayRequest {
	return refreshReplayCSRFWithClient(ctx, req, client, ReplayHeader{})
}

func (t *Traffic) refreshReplayCSRF(ctx context.Context, req ReplayRequest) ReplayRequest {
	if !req.RefreshCSRF || !requestHasRotatingToken(req) {
		return req
	}
	if t == nil {
		return refreshReplayCSRFWithClient(ctx, req, nil, ReplayHeader{})
	}
	client, closeIdle, err := t.replayClient()
	if err != nil {
		return req
	}
	defer closeIdle()

	src := resolveCSRFSourceURL(req)
	u, err := url.Parse(src)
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
	if req.EnforceSafety {
		if safety := ClassifyReplaySafety(req.Method, req.URL, req.Headers, req.Body, nil); !safety.Safe {
			return req
		}
	}

	sourceURL := resolveCSRFSourceURL(req)
	parsedSrc, err := url.Parse(sourceURL)
	if err != nil || (parsedSrc.Scheme != "http" && parsedSrc.Scheme != "https") || parsedSrc.Host == "" || parsedSrc.User != nil {
		return req
	}
	// Never leak Cookie/Authorization cross-origin or across a scheme downgrade.
	parsedTarget, tErr := url.Parse(strings.TrimSpace(req.URL))
	if tErr != nil || !sameCSRFOrigin(parsedTarget, parsedSrc) {
		return req
	}

	fetchHeaders := filterCSRFFetchHeaders(req.Headers)
	if req.EnforceSafety {
		if safety := ClassifyReplaySafety(http.MethodGet, parsedSrc.String(), fetchHeaders, nil, nil); !safety.Safe {
			return req
		}
	}

	if client == nil {
		tr := &http.Transport{DisableCompression: true}
		defer tr.CloseIdleConnections()
		client = &http.Client{
			Transport:     tr,
			Timeout:       csrfFetchTimeout,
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

	resp, err := client.Do(httpReq)
	if err != nil {
		return req
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 {
		return req
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse))
	if err != nil {
		return req
	}

	respHeaders := make([]ReplayHeader, 0, len(resp.Header))
	for k, vals := range resp.Header {
		for _, v := range vals {
			respHeaders = append(respHeaders, ReplayHeader{Name: k, Value: v})
		}
	}
	if IsAuthStale(resp.StatusCode, respHeaders, body) {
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

func filterCSRFFetchHeaders(headers []ReplayHeader) []ReplayHeader {
	var out []ReplayHeader
	for _, h := range headers {
		name := strings.TrimSpace(h.Name)
		if strings.ContainsAny(h.Value, "\r\n\x00") || !validHeaderName(name) {
			continue
		}
		if strings.EqualFold(name, "Cookie") || strings.EqualFold(name, "Authorization") {
			out = append(out, ReplayHeader{Name: name, Value: h.Value})
		}
	}
	return out
}

func isRotatingCSRFTokenName(name string) bool {
	k := strings.ToLower(strings.TrimSpace(name))
	if k == "" {
		return false
	}
	if rotatingTokenNames[k] {
		return true
	}
	switch k {
	case "csrf-token", "xsrf-token", "csrftoken", "xsrftoken", "x-csrftoken":
		return true
	}
	return false
}

func isCSRFCookieName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "xsrf-token", "csrftoken", "csrf-token":
		return true
	}
	return false
}

func normalizeCSRFFieldKey(name string) string {
	k := strings.ToLower(strings.TrimSpace(name))
	k = strings.TrimPrefix(k, "x-")
	k = strings.ReplaceAll(k, "-", "")
	k = strings.ReplaceAll(k, "_", "")
	return k
}

type extractedCSRFTokens struct {
	exact        map[string]string
	normalized   map[string]string
	cookies      map[string]string
	fallbackCSRF string
}

func (e extractedCSRFTokens) empty() bool {
	return len(e.exact) == 0 && len(e.cookies) == 0
}

func sameCSRFOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	sa, sb := strings.ToLower(a.Scheme), strings.ToLower(b.Scheme)
	if sa == "" || sa != sb {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	portOf := func(u *url.URL, scheme string) string {
		if p := u.Port(); p != "" {
			return p
		}
		if scheme == "https" {
			return "443"
		}
		return "80"
	}
	return portOf(a, sa) == portOf(b, sb)
}

func (e *extractedCSRFTokens) add(name, value string, isCookie bool) {
	lk := strings.ToLower(strings.TrimSpace(name))
	val := strings.TrimSpace(value)
	if lk == "" || val == "" || strings.ContainsAny(val, "\r\n\x00") {
		return
	}
	if isCookie && strings.ContainsRune(val, ';') {
		return
	}
	if e.exact == nil {
		e.exact = map[string]string{}
	}
	if e.normalized == nil {
		e.normalized = map[string]string{}
	}
	if e.cookies == nil {
		e.cookies = map[string]string{}
	}
	if isCookie {
		if _, exists := e.cookies[lk]; !exists {
			e.cookies[lk] = val
		}
	}
	if _, exists := e.exact[lk]; !exists {
		e.exact[lk] = val
	}
	nk := normalizeCSRFFieldKey(lk)
	if _, exists := e.normalized[nk]; !exists {
		e.normalized[nk] = val
	}
	if lk != "nonce" && e.fallbackCSRF == "" {
		e.fallbackCSRF = val
	}
}

func (e extractedCSRFTokens) lookup(fieldName string) (string, bool) {
	lk := strings.ToLower(strings.TrimSpace(fieldName))
	if v, ok := e.exact[lk]; ok && v != "" {
		return v, true
	}
	nk := normalizeCSRFFieldKey(lk)
	if v, ok := e.normalized[nk]; ok && v != "" {
		return v, true
	}
	if lk != "nonce" && e.fallbackCSRF != "" {
		return e.fallbackCSRF, true
	}
	return "", false
}

func extractCSRFTokens(resp *http.Response, body []byte) extractedCSRFTokens {
	var out extractedCSRFTokens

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
			if !hasAttr {
				continue
			}
			tag := strings.ToLower(string(tn))
			if tag != "input" && tag != "meta" {
				continue
			}
			var name, val, content string
			for {
				k, v, more := tok.TagAttr()
				attrKey := strings.ToLower(string(k))
				switch attrKey {
				case "name":
					name = string(v)
				case "value":
					val = string(v)
				case "content":
					content = string(v)
				}
				if !more {
					break
				}
			}
			if !isRotatingCSRFTokenName(name) {
				continue
			}
			if tag == "input" && val != "" {
				out.add(name, val, false)
			} else if tag == "meta" && content != "" {
				out.add(name, content, false)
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

func requestHasRotatingToken(req ReplayRequest) bool {
	for _, h := range req.Headers {
		name := strings.TrimSpace(h.Name)
		if isRotatingCSRFTokenName(name) {
			return true
		}
		if strings.EqualFold(name, "Cookie") && cookieHeaderHasCSRFCookie(h.Value) {
			return true
		}
	}
	if len(req.Body) == 0 {
		return false
	}
	ct := contentTypeHeader(req.Headers)
	trimmed := bytes.TrimSpace(req.Body)
	if strings.Contains(ct, "application/json") || (len(trimmed) > 0 && trimmed[0] == '{') {
		var root any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if dec.Decode(&root) == nil && jsonHasRotatingToken(root) {
			return true
		}
	}
	if strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && bytes.ContainsRune(trimmed, '=') && trimmed[0] != '<') {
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
		part = strings.TrimSpace(part)
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		if isCSRFCookieName(part[:eq]) {
			return true
		}
	}
	return false
}

func jsonHasRotatingToken(v any) bool {
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			if _, isStr := val.(string); isStr && isRotatingCSRFTokenName(k) {
				return true
			}
			if jsonHasRotatingToken(val) {
				return true
			}
		}
	case []any:
		for _, item := range node {
			if jsonHasRotatingToken(item) {
				return true
			}
		}
	}
	return false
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
		hdrs := make([]ReplayHeader, len(req.Headers))
		copy(hdrs, req.Headers)
		for i, h := range hdrs {
			name := strings.TrimSpace(h.Name)
			if strings.EqualFold(name, "Cookie") {
				if updated, changed := replaceCookieHeaderCSRF(h.Value, tokens); changed {
					hdrs[i].Value = updated
				}
				continue
			}
			if isRotatingCSRFTokenName(name) {
				if fresh, ok := tokens.lookup(name); ok {
					hdrs[i].Value = fresh
				}
			}
		}
		out.Headers = hdrs
	}

	if len(req.Body) == 0 {
		return out
	}

	ct := contentTypeHeader(req.Headers)
	trimmed := bytes.TrimSpace(req.Body)

	if strings.Contains(ct, "application/json") || (len(trimmed) > 0 && trimmed[0] == '{') {
		var root any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if dec.Decode(&root) == nil {
			if replaceJSONCSRFTokens(root, tokens) {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(root); err == nil {
					out.Body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
					return out
				}
			}
		}
	}

	if strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && bytes.ContainsRune(trimmed, '=') && trimmed[0] != '<') {
		if vals, err := url.ParseQuery(string(trimmed)); err == nil {
			changed := false
			for k := range vals {
				if !isRotatingCSRFTokenName(k) {
					continue
				}
				if fresh, ok := tokens.lookup(k); ok {
					vals.Set(k, fresh)
					changed = true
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
	parts := strings.Split(raw, ";")
	changed := false
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			continue
		}
		cName := strings.TrimSpace(trimmed[:eq])
		lcName := strings.ToLower(cName)
		if !isCSRFCookieName(lcName) {
			continue
		}
		fresh := tokens.cookies[lcName]
		if fresh == "" {
			if v, ok := tokens.exact[lcName]; ok {
				fresh = v
			}
		}
		if fresh != "" {
			parts[i] = cName + "=" + fresh
			changed = true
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

func replaceJSONCSRFTokens(v any, tokens extractedCSRFTokens) bool {
	changed := false
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			if _, isStr := val.(string); isStr && isRotatingCSRFTokenName(k) {
				if fresh, ok := tokens.lookup(k); ok {
					node[k] = fresh
					changed = true
					continue
				}
			}
			if replaceJSONCSRFTokens(val, tokens) {
				changed = true
			}
		}
	case []any:
		for _, item := range node {
			if replaceJSONCSRFTokens(item, tokens) {
				changed = true
			}
		}
	}
	return changed
}
