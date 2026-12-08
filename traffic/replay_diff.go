package traffic

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"maps"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// BodyReplaceOp specifies one substring replacement on the request body.
type BodyReplaceOp struct {
	Find    string `json:"find"`
	Replace string `json:"replace"`
}

// StructuredReplayInput defines structured mutations applied on top of a baseline exchange.
type StructuredReplayInput struct {
	FromID             string            `json:"from_id"`
	Profile            string            `json:"profile,omitempty"`
	Method             string            `json:"method,omitempty"`
	URL                string            `json:"url,omitempty"`
	SetQuery           map[string]string `json:"set_query,omitempty"`
	DropQuery          []string          `json:"drop_query,omitempty"`
	SetHeaders         map[string]string `json:"set_headers,omitempty"`
	DropHeaders        []string          `json:"drop_headers,omitempty"`
	JSONPatch          map[string]any    `json:"json_patch,omitempty"`
	FormPatch          map[string]string `json:"form_patch,omitempty"`
	BodyReplace        []BodyReplaceOp   `json:"body_replace,omitempty"`
	RawBody            *string           `json:"raw_body,omitempty"`
	PreserveRawFraming bool              `json:"preserve_raw_framing,omitempty"`
	RefreshCSRF        bool              `json:"refresh_csrf,omitempty"`
	ApplyRules         bool              `json:"apply_rules,omitempty"`
	EnforceSafety      bool              `json:"enforce_safety,omitempty"`
	ProbeTokens        []string          `json:"probe_tokens,omitempty"`
	TaskID             string            `json:"task_id,omitempty"`
}

// ExchangeSnapshot holds parsed HTTP metadata, headers, and body for diffing or mutation.
type ExchangeSnapshot struct {
	Method  string
	URL     string
	Status  int
	Headers []ReplayHeader
	Body    []byte
}

// ReflectionHit reports where a probe canary appeared in the replayed response.
type ReflectionHit struct {
	Token    string   `json:"token"`
	Contexts []string `json:"contexts"`
}

// ReplayDiff summarizes high-signal differences between a baseline and replayed response.
type ReplayDiff struct {
	HeadersAdded    []string        `json:"headers_added,omitempty"`
	HeadersRemoved  []string        `json:"headers_removed,omitempty"`
	HeadersChanged  []string        `json:"headers_changed,omitempty"`
	JSONKeysAdded   []string        `json:"json_keys_added,omitempty"`
	JSONKeysRemoved []string        `json:"json_keys_removed,omitempty"`
	JSONKeysChanged []string        `json:"json_keys_changed,omitempty"`
	Reflected       []ReflectionHit `json:"reflected,omitempty"`
	ErrorMarkers    []string        `json:"error_markers,omitempty"`
	LineSimilarity  float64         `json:"line_similarity"`
}

// ApplyStructuredReplayMutations builds a ReplayRequest by applying structured
// edits from in onto a baseline ExchangeSnapshot.
func ApplyStructuredReplayMutations(base ExchangeSnapshot, in StructuredReplayInput) (ReplayRequest, error) {
	method := strings.TrimSpace(base.Method)
	if m := strings.TrimSpace(in.Method); m != "" {
		method = strings.ToUpper(m)
	}
	rawURL := strings.TrimSpace(base.URL)
	urlOverridden := false
	if u := strings.TrimSpace(in.URL); u != "" {
		rawURL = u
		urlOverridden = true
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil || parsedURL.Host == "" {
		return ReplayRequest{}, fmt.Errorf("invalid target url %q", rawURL)
	}

	if len(in.DropQuery) > 0 || len(in.SetQuery) > 0 {
		q := parsedURL.Query()
		for _, k := range in.DropQuery {
			q.Del(k)
		}
		for _, k := range slices.Sorted(maps.Keys(in.SetQuery)) {
			q.Set(k, in.SetQuery[k])
		}
		parsedURL.RawQuery = q.Encode()
	}

	dropSet := make(map[string]bool, len(in.DropHeaders)+len(in.SetHeaders))
	for _, name := range in.DropHeaders {
		if k := strings.ToLower(strings.TrimSpace(name)); k != "" {
			dropSet[k] = true
		}
	}
	for name := range in.SetHeaders {
		if k := strings.ToLower(strings.TrimSpace(name)); k != "" {
			dropSet[k] = true
		}
	}

	headers := make([]ReplayHeader, 0, len(base.Headers)+len(in.SetHeaders))
	for _, h := range base.Headers {
		lk := strings.ToLower(strings.TrimSpace(h.Name))
		if lk == "" || dropSet[lk] {
			continue
		}
		if urlOverridden && lk == "host" {
			continue
		}
		headers = append(headers, h)
	}
	for _, name := range slices.Sorted(maps.Keys(in.SetHeaders)) {
		headers = append(headers, ReplayHeader{Name: name, Value: in.SetHeaders[name]})
	}

	body := slices.Clone(base.Body)
	bodyMutated := false
	if in.RawBody != nil {
		body = []byte(*in.RawBody)
		bodyMutated = true
	}
	if len(in.JSONPatch) > 0 {
		var root map[string]any
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 {
			root = map[string]any{}
		} else {
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&root); err != nil || root == nil {
				return ReplayRequest{}, fmt.Errorf("json_patch requires a JSON object request body: %w", err)
			}
		}
		for _, path := range slices.Sorted(maps.Keys(in.JSONPatch)) {
			setJSONDotPath(root, path, in.JSONPatch[path])
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(root); err != nil {
			return ReplayRequest{}, fmt.Errorf("encode patched JSON body: %w", err)
		}
		body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		bodyMutated = true
	}
	if len(in.FormPatch) > 0 {
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return ReplayRequest{}, fmt.Errorf("form_patch failed to parse form body: %w", err)
		}
		for _, k := range slices.Sorted(maps.Keys(in.FormPatch)) {
			vals.Set(k, in.FormPatch[k])
		}
		body = []byte(vals.Encode())
		bodyMutated = true
	}
	if len(in.BodyReplace) > 0 {
		for _, op := range in.BodyReplace {
			if op.Find == "" {
				continue
			}
			body = bytes.ReplaceAll(body, []byte(op.Find), []byte(op.Replace))
			bodyMutated = true
		}
	}

	if bodyMutated && !in.PreserveRawFraming {
		filtered := headers[:0]
		for _, h := range headers {
			if strings.EqualFold(strings.TrimSpace(h.Name), "Content-Length") {
				continue
			}
			filtered = append(filtered, h)
		}
		headers = filtered
	}

	return ReplayRequest{
		Method:             method,
		URL:                parsedURL.String(),
		TaskID:             sanitizeTaskIDAttr(in.TaskID),
		SourceTool:         "replay",
		Headers:            headers,
		Body:               body,
		ApplyRules:         in.ApplyRules,
		EnforceSafety:      in.EnforceSafety,
		RefreshCSRF:        in.RefreshCSRF,
		PreserveRawFraming: in.PreserveRawFraming,
	}, nil
}

func setJSONDotPath(root map[string]any, dotPath string, val any) {
	parts := strings.Split(dotPath, ".")
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		next, ok := cur[seg].(map[string]any)
		if !ok || next == nil {
			next = map[string]any{}
			cur[seg] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = val
}

var diffVolatileHeaders = map[string]bool{
	"date":          true,
	"age":           true,
	"server-timing": true,
	"x-request-id":  true,
	"cf-ray":        true,
}

var errorMarkerPatterns = []struct {
	label  string
	substr string
}{
	{"SQLSTATE", "sqlstate["},
	{"SQL syntax error", "you have an error in your sql syntax"},
	{"PostgreSQL syntax error", "syntax error at or near"},
	{"PostgreSQL error", "pg::"},
	{"Oracle DB error", "ora-0"},
	{"SQLite error", "sqlite3"},
	{"Python Traceback", "traceback (most recent call last)"},
	{"Java NullPointerException", "nullpointerexception"},
	{"Go panic", "panic:"},
	{"PHP Fatal error", "fatal error:"},
	{"TemplateSyntaxError", "templatesyntaxerror"},
	{"Jinja2 error", "jinja2.exceptions"},
	{"Freemarker error", "freemarker.core"},
	{"OGNL error", "ognl.ognlexception"},
	{"Stack trace", "stack trace:"},
}

// ComputeReplayDiff computes a compact, high-signal diff between baseResp and newResp.
func ComputeReplayDiff(baseReq, baseResp, newResp ExchangeSnapshot, probes []string) ReplayDiff {
	var diff ReplayDiff

	// 1. Header diff.
	baseHdrs := headerMapForDiff(baseResp.Headers)
	newHdrs := headerMapForDiff(newResp.Headers)
	for _, k := range slices.Sorted(maps.Keys(newHdrs)) {
		nv := newHdrs[k]
		bv, exists := baseHdrs[k]
		if !exists {
			diff.HeadersAdded = append(diff.HeadersAdded, nv.name+": "+nv.val)
		} else if bv.val != nv.val {
			diff.HeadersChanged = append(diff.HeadersChanged, nv.name)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(baseHdrs)) {
		if _, exists := newHdrs[k]; !exists {
			diff.HeadersRemoved = append(diff.HeadersRemoved, baseHdrs[k].name)
		}
	}

	// 2. JSON key diff.
	baseJSON := flattenJSONKeys(baseResp.Body)
	newJSON := flattenJSONKeys(newResp.Body)
	if len(baseJSON) > 0 || len(newJSON) > 0 {
		const maxJSONDiffKeys = 40
		for _, k := range slices.Sorted(maps.Keys(newJSON)) {
			nv := newJSON[k]
			bv, exists := baseJSON[k]
			if !exists {
				if len(diff.JSONKeysAdded) < maxJSONDiffKeys {
					diff.JSONKeysAdded = append(diff.JSONKeysAdded, k)
				}
			} else if bv != nv {
				if len(diff.JSONKeysChanged) < maxJSONDiffKeys {
					diff.JSONKeysChanged = append(diff.JSONKeysChanged, k)
				}
			}
		}
		for _, k := range slices.Sorted(maps.Keys(baseJSON)) {
			if _, exists := newJSON[k]; !exists {
				if len(diff.JSONKeysRemoved) < maxJSONDiffKeys {
					diff.JSONKeysRemoved = append(diff.JSONKeysRemoved, k)
				}
			}
		}
	}

	// 3. Probe token reflection detection.
	newBodyStr := string(newResp.Body)
	for _, tok := range probes {
		if tok == "" {
			continue
		}
		var contexts []string
		if strings.Contains(newBodyStr, tok) {
			contexts = append(contexts, "body_raw")
		}
		if esc := html.EscapeString(tok); esc != tok && strings.Contains(newBodyStr, esc) {
			contexts = append(contexts, "body_html_escaped")
		}
		if enc := url.QueryEscape(tok); enc != tok && strings.Contains(newBodyStr, enc) {
			contexts = append(contexts, "body_url_encoded")
		}
		seenHdr := map[string]bool{}
		for _, h := range newResp.Headers {
			if strings.Contains(h.Value, tok) {
				tag := "header:" + h.Name
				if !seenHdr[tag] {
					seenHdr[tag] = true
					contexts = append(contexts, tag)
				}
			}
		}
		if len(contexts) > 0 {
			diff.Reflected = append(diff.Reflected, ReflectionHit{Token: tok, Contexts: contexts})
		}
	}

	// 4. Error signature markers (suppressing markers already in baseline or reflected from request inputs).
	lowerNew := strings.ToLower(newBodyStr)
	lowerBase := strings.ToLower(string(baseResp.Body))
	reqSurfaces := collectReplayReqSurfaces(baseReq, probes)
	for _, pat := range errorMarkerPatterns {
		if strings.Contains(lowerNew, pat.substr) {
			if strings.Contains(lowerBase, pat.substr) || containsSubstrAny(reqSurfaces, pat.substr) {
				continue
			}
			diff.ErrorMarkers = append(diff.ErrorMarkers, pat.label)
			if len(diff.ErrorMarkers) >= 10 {
				break
			}
		}
	}

	// 5. Line similarity (Dice coefficient over normalized lines).
	diff.LineSimilarity = computeLineSimilarity(baseResp.Body, newResp.Body)
	return diff
}

type headerDiffEntry struct{ name, val string }

func headerMapForDiff(hdrs []ReplayHeader) map[string]headerDiffEntry {
	out := make(map[string]headerDiffEntry, len(hdrs))
	for _, h := range hdrs {
		name := strings.TrimSpace(h.Name)
		lk := strings.ToLower(name)
		if lk == "" || diffVolatileHeaders[lk] {
			continue
		}
		if existing, ok := out[lk]; ok {
			existing.val += ", " + h.Value
			out[lk] = existing
		} else {
			out[lk] = headerDiffEntry{name: name, val: h.Value}
		}
	}
	return out
}

func flattenJSONKeys(raw []byte) map[string]string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return nil
	}
	out := make(map[string]string)
	flattenJSONWalk(root, "", 0, out)
	return out
}

var (
	noiseVolatileJSONRE = regexp.MustCompile(`(?i)"(csrf(?:_token)?|_csrf|nonce|trace_id|request_id|etag|timestamp)"\s*:\s*(?:"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?)`)
	noiseISO8601RE      = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	noiseUUIDRE         = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	noiseEpochMSRE      = regexp.MustCompile(`\b1[0-9]{12}\b`)
	noiseHexTokenRE     = regexp.MustCompile(`(?i)\b[0-9a-f]{16,}\b`)

	diffVolatileJSONKeys = map[string]bool{
		"csrf":       true,
		"csrf_token": true,
		"_csrf":      true,
		"nonce":      true,
		"trace_id":   true,
		"request_id": true,
		"etag":       true,
		"timestamp":  true,
	}
)

// NormalizeDynamicNoise replaces per-request dynamic artifacts (ISO timestamps,
// epoch ms, UUIDs, >=16-char hex tokens, and volatile JSON keys like csrf/nonce/
// trace_id/request_id/etag/timestamp) with stable placeholders.
func NormalizeDynamicNoise(s string) string {
	if s == "" {
		return ""
	}
	s = noiseVolatileJSONRE.ReplaceAllString(s, `"$1":"<DYNAMIC>"`)
	s = noiseISO8601RE.ReplaceAllString(s, "<TS>")
	s = noiseUUIDRE.ReplaceAllString(s, "<UUID>")
	s = noiseEpochMSRE.ReplaceAllString(s, "<EPOCH_MS>")
	s = noiseHexTokenRE.ReplaceAllString(s, "<HEX>")
	return s
}

func collectReplayReqSurfaces(req ExchangeSnapshot, probes []string) []string {
	var raw []string
	if req.URL != "" {
		raw = append(raw, req.URL)
	}
	if len(req.Body) > 0 {
		raw = append(raw, string(req.Body))
	}
	for _, h := range req.Headers {
		if h.Value != "" {
			raw = append(raw, h.Value)
		}
	}
	for _, p := range probes {
		if p != "" {
			raw = append(raw, p)
		}
	}
	out := make([]string, 0, len(raw)*3)
	for _, s := range raw {
		out = append(out, strings.ToLower(s))
		if dec, err := url.QueryUnescape(s); err == nil && dec != s {
			out = append(out, strings.ToLower(dec))
		}
		if dec, err := url.PathUnescape(s); err == nil && dec != s {
			out = append(out, strings.ToLower(dec))
		}
	}
	return out
}

func containsSubstrAny(hay []string, needle string) bool {
	for _, s := range hay {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func flattenJSONWalk(obj map[string]any, prefix string, depth int, out map[string]string) {
	if depth > 16 || len(out) >= 500 {
		return
	}
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		v := obj[k]
		if len(out) >= 500 {
			return
		}
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		if diffVolatileJSONKeys[strings.ToLower(strings.TrimSpace(k))] {
			out[path] = `"<DYNAMIC>"`
			continue
		}
		if child, ok := v.(map[string]any); ok && len(child) > 0 {
			flattenJSONWalk(child, path, depth+1, out)
			continue
		}
		b, _ := json.Marshal(v)
		out[path] = NormalizeDynamicNoise(string(b))
	}
}

func computeLineSimilarity(a, b []byte) float64 {
	linesA := normalizedLines(a)
	linesB := normalizedLines(b)
	if len(linesA) == 0 && len(linesB) == 0 {
		return 1.0
	}
	if len(linesA) == 0 || len(linesB) == 0 {
		return 0.0
	}
	counts := make(map[string]int, len(linesA))
	for _, l := range linesA {
		counts[l]++
	}
	overlap := 0
	for _, l := range linesB {
		if counts[l] > 0 {
			counts[l]--
			overlap++
		}
	}
	sim := (2.0 * float64(overlap)) / float64(len(linesA)+len(linesB))
	return math.Round(sim*10000) / 10000
}

func normalizedLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	raw := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	out := make([]string, 0, len(raw))
	for _, l := range raw {
		if t := strings.TrimSpace(l); t != "" {
			out = append(out, NormalizeDynamicNoise(t))
		}
	}
	return out
}

func parseHeaderLinesFromHead(head string) []ReplayHeader {
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) <= 1 {
		return nil
	}
	out := make([]ReplayHeader, 0, len(lines)-1)
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name := strings.TrimSpace(k)
		if name == "" {
			continue
		}
		out = append(out, ReplayHeader{Name: name, Value: strings.TrimSpace(v)})
	}
	return out
}

func (t *Traffic) loadExchangeSnapshots(id string) (baseReq, baseResp ExchangeSnapshot, err error) {
	if t == nil || t.db == nil {
		return baseReq, baseResp, errors.New("traffic store unavailable")
	}
	t.flushPending()
	var method, rawURL, legacyPath string
	var status int
	err = t.db.QueryRow(`SELECT method, url, status, path FROM exchanges WHERE id=?`, id).
		Scan(&method, &rawURL, &status, &legacyPath)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return baseReq, baseResp, fmt.Errorf("exchange %q not found", id)
		}
		return baseReq, baseResp, err
	}

	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	err = t.db.QueryRow(`SELECT req_head, req_body, req_blob, resp_head, resp_body, resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob)
	if err == nil {
		if reqBlob.Valid && reqBlob.String != "" {
			if full, _, berr := t.BlobRange(reqBlob.String, 0, maxReplayBody); berr == nil {
				reqBody = full
			}
		}
		if respBlob.Valid && respBlob.String != "" {
			if full, _, berr := t.BlobRange(respBlob.String, 0, maxReplayResponse); berr == nil {
				respBody = full
			}
		}
	} else if errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacyPath) != "" {
		rb, _ := os.ReadFile(filepath.Join(t.dir, legacyPath, "request.http"))
		pb, _ := os.ReadFile(filepath.Join(t.dir, legacyPath, "response.http"))
		var rBodyStr, pBodyStr string
		reqHead, rBodyStr = splitRawHeadBody(string(rb))
		respHead, pBodyStr = splitRawHeadBody(string(pb))
		reqBody, respBody = []byte(rBodyStr), []byte(pBodyStr)
	} else {
		return baseReq, baseResp, err
	}

	baseReq = ExchangeSnapshot{
		Method:  method,
		URL:     rawURL,
		Headers: parseHeaderLinesFromHead(reqHead),
		Body:    reqBody,
	}
	baseResp = ExchangeSnapshot{
		Status:  status,
		Headers: parseHeaderLinesFromHead(respHead),
		Body:    respBody,
	}
	return baseReq, baseResp, nil
}
