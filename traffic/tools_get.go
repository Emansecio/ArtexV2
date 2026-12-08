package traffic

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// GetViewMode controls how traffic_get renders a captured exchange.
type GetViewMode string

const (
	GetViewCompact     GetViewMode = "compact"
	GetViewFull        GetViewMode = "full"
	GetViewHeadersOnly GetViewMode = "headers_only"
	GetViewDistilled   GetViewMode = "distilled"

	getCompactReqCap      = 2000
	getCompactRespCap     = 4000
	getFullSectionCap     = 8192
	getDefaultContext     = 180
	getMaxContext         = 600
	getMinContext         = 20
	getMaxGrepMatches     = 20
	getMaxGrepBodySize    = maxIndexBody
	getMaxGrepMatchSpan   = 512
	getMaxGrepTotalOutput = 24 * 1024
)

// GetOptions configures traffic_get rendering and optional server-side grep.
type GetOptions struct {
	ID           string      `json:"id"`
	View         GetViewMode `json:"view"`
	GrepRegex    string      `json:"grep_regex"`
	ContextChars int         `json:"context_chars"`
	ReflectQuery string      `json:"reflect_query"`
}

// noisyInfraHeaders are telemetry/CDN/cache headers stripped in compact view.
// Auth, session, security, CORS, CSRF, and content headers are always preserved.
var noisyInfraHeaders = map[string]bool{
	"date":                  true,
	"etag":                  true,
	"via":                   true,
	"x-request-id":          true,
	"cf-ray":                true,
	"cf-cache-status":       true,
	"server-timing":         true,
	"age":                   true,
	"x-amz-cf-id":           true,
	"x-amz-cf-pop":          true,
	"x-served-by":           true,
	"x-cache":               true,
	"x-cache-hits":          true,
	"x-timer":               true,
	"x-varnish":             true,
	"nel":                   true,
	"report-to":             true,
	"alt-svc":               true,
	"accept-ranges":         true,
	"last-modified":         true,
	"expires":               true,
	"x-cloud-trace-context": true,
	"traceparent":           true,
	"tracestate":            true,
}

// RenderExchangeView formats raw request and response HTTP text according to opts.
func RenderExchangeView(reqRaw, respRaw string, opts GetOptions) (string, error) {
	if pattern := strings.TrimSpace(opts.GrepRegex); pattern != "" {
		return renderExchangeGrep(reqRaw, respRaw, pattern, opts.ContextChars)
	}
	view := GetViewMode(strings.ToLower(strings.TrimSpace(string(opts.View))))
	if view == "" {
		view = GetViewCompact
	}
	switch view {
	case GetViewHeadersOnly:
		reqHead, _ := splitRawHeadBody(reqRaw)
		respHead, _ := splitRawHeadBody(respRaw)
		return "=== REQUEST ===\n" + strings.TrimRight(reqHead, "\r\n") +
			"\n\n=== RESPONSE ===\n" + strings.TrimRight(respHead, "\r\n"), nil
	case GetViewFull:
		return "=== REQUEST ===\n" + clipPreservingBlobTrailer(reqRaw, getFullSectionCap) +
			"\n\n=== RESPONSE ===\n" + clipPreservingBlobTrailer(respRaw, getFullSectionCap), nil
	case GetViewCompact:
		reqCompact := compactRawMessage(reqRaw)
		respCompact := compactRawMessage(respRaw)
		return "=== REQUEST ===\n" + clipPreservingBlobTrailer(reqCompact, getCompactReqCap) +
			"\n\n=== RESPONSE ===\n" + clipPreservingBlobTrailer(respCompact, getCompactRespCap), nil
	case GetViewDistilled:
		reqCompact := compactRawMessage(reqRaw)
		respHead, respBody := splitRawHeadBody(respRaw)
		filteredRespHead := filterNoisyHeaders(respHead)
		ct := headerValueFromRawHead(respHead, "Content-Type")
		distilledResp := DistillBody(ct, []byte(respBody), opts.ReflectQuery, getCompactRespCap)
		respOut := filteredRespHead
		if distilledResp != "" {
			respOut = filteredRespHead + "\n\n" + distilledResp
		}
		return "=== REQUEST ===\n" + clipPreservingBlobTrailer(reqCompact, getCompactReqCap) +
			"\n\n=== RESPONSE ===\n" + clipPreservingBlobTrailer(respOut, getCompactRespCap+len(filteredRespHead)+16), nil
	default:
		return "", fmt.Errorf("invalid view %q (expected 'compact', 'full', 'headers_only', or 'distilled')", opts.View)
	}
}

func headerValueFromRawHead(head, target string) string {
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	for _, line := range lines[min(1, len(lines)):] {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), target) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func clipPreservingBlobTrailer(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	const blobMarker = "\n…[truncated] @blob sha256:"
	if idx := strings.LastIndex(s, blobMarker); idx >= 0 {
		trailer := s[idx:]
		mainCap := max(256, maxLen-len(trailer))
		if idx > mainCap {
			return truncateUTF8([]byte(s[:idx]), mainCap) + trailer
		}
		return s
	}
	return clip(s, maxLen)
}

func splitRawHeadBody(raw string) (head, body string) {
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		return raw[:i], raw[i+4:]
	}
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return raw[:i], raw[i+2:]
	}
	return raw, ""
}

func compactRawMessage(raw string) string {
	head, body := splitRawHeadBody(raw)
	filteredHead := filterNoisyHeaders(head)
	compactedBody := compactJSONBody(body)
	if compactedBody == "" {
		return filteredHead
	}
	return filteredHead + "\n\n" + compactedBody
}

func filterNoisyHeaders(head string) string {
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return head
	}
	out := make([]string, 0, len(lines))
	out = append(out, lines[0]) // request line or status line
	for _, line := range lines[1:] {
		if k, _, ok := strings.Cut(line, ":"); ok {
			if noisyInfraHeaders[strings.ToLower(strings.TrimSpace(k))] {
				continue
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func compactJSONBody(body string) string {
	if body == "" {
		return ""
	}
	// Preserve any trailing @blob pointer line intact.
	mainBody, trailer := body, ""
	if idx := strings.LastIndex(body, "\n…[truncated] @blob sha256:"); idx >= 0 {
		mainBody = body[:idx]
		trailer = body[idx:]
	}
	trimmed := strings.TrimSpace(mainBody)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return body
	}
	var root any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return body
	}
	collapsed, changed := collapseJSONArrays(root, 0)
	if !changed {
		return body
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(collapsed); err != nil {
		return body
	}
	return strings.TrimSuffix(buf.String(), "\n") + trailer
}

func collapseJSONArrays(v any, depth int) (any, bool) {
	if depth > 16 {
		return v, false
	}
	switch node := v.(type) {
	case []any:
		if len(node) > 2 {
			sample, _ := collapseJSONArrays(node[0], depth+1)
			return map[string]any{
				"_array_len":   len(node),
				"_sample_item": sample,
			}, true
		}
		changed := false
		out := make([]any, len(node))
		for i, item := range node {
			c, ch := collapseJSONArrays(item, depth+1)
			out[i] = c
			changed = changed || ch
		}
		return out, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(node))
		for k, val := range node {
			c, ch := collapseJSONArrays(val, depth+1)
			out[k] = c
			changed = changed || ch
		}
		return out, changed
	default:
		return v, false
	}
}

func renderExchangeGrep(reqRaw, respRaw, pattern string, contextChars int) (string, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", fmt.Errorf("invalid grep_regex %q: %w", pattern, err)
	}
	if contextChars <= 0 {
		contextChars = getDefaultContext
	} else if contextChars < getMinContext {
		contextChars = getMinContext
	} else if contextChars > getMaxContext {
		contextChars = getMaxContext
	}

	reqSnippets := grepSnippets(re, reqRaw, contextChars, getMaxGrepMatches)
	respSnippets := grepSnippets(re, respRaw, contextChars, getMaxGrepMatches)
	if len(reqSnippets) == 0 && len(respSnippets) == 0 {
		return fmt.Sprintf("No matches for regex %q in this exchange.", pattern), nil
	}
	budget := getMaxGrepTotalOutput
	var b strings.Builder
	if len(reqSnippets) > 0 {
		b.WriteString("=== REQUEST MATCHES ===\n")
		for i, s := range reqSnippets {
			if i > 0 {
				b.WriteString("\n---\n")
			}
			if b.Len()+len(s) > budget {
				b.WriteString("...[grep output truncated at budget]")
				return b.String(), nil
			}
			b.WriteString(s)
		}
	}
	if len(respSnippets) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString("=== RESPONSE MATCHES ===\n")
		for i, s := range respSnippets {
			if i > 0 {
				b.WriteString("\n---\n")
			}
			if b.Len()+len(s) > budget {
				b.WriteString("...[grep output truncated at budget]")
				return b.String(), nil
			}
			b.WriteString(s)
		}
	}
	return b.String(), nil
}

func grepSnippets(re *regexp.Regexp, text string, radius, maxMatches int) []string {
	if text == "" {
		return nil
	}
	locs := re.FindAllStringIndex(text, maxMatches)
	if len(locs) == 0 {
		return nil
	}
	type window struct {
		start, end int
		clipped    bool
	}
	var wins []window
	for _, loc := range locs {
		matchEnd := loc[1]
		clipped := false
		if matchEnd-loc[0] > getMaxGrepMatchSpan {
			matchEnd = adjustUTF8End(text, loc[0]+getMaxGrepMatchSpan)
			clipped = true
		}
		start := adjustUTF8Start(text, max(0, loc[0]-radius))
		end := adjustUTF8End(text, min(len(text), matchEnd+radius))
		if len(wins) > 0 && start <= wins[len(wins)-1].end {
			if end > wins[len(wins)-1].end {
				wins[len(wins)-1].end = end
				wins[len(wins)-1].clipped = wins[len(wins)-1].clipped || clipped
			}
			continue
		}
		wins = append(wins, window{start: start, end: end, clipped: clipped})
	}
	out := make([]string, 0, len(wins))
	for _, w := range wins {
		snip := text[w.start:w.end]
		if w.clipped {
			snip += " [truncated]"
		}
		out = append(out, fmt.Sprintf("[offset=%d..%d]\n%s", w.start, w.end, snip))
	}
	return out
}

func adjustUTF8Start(s string, i int) int {
	for i > 0 && i < len(s) && !utf8.RuneStart(s[i]) {
		i--
	}
	return i
}

func adjustUTF8End(s string, i int) int {
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return i
}

// getFullRawForGrep loads full request and response text, expanding spilled
// blobs up to getMaxGrepBodySize so server-side grep_regex searches the entire body.
func (t *Traffic) getFullRawForGrep(id string) (reqRaw, respRaw string, err error) {
	if t == nil || t.db == nil {
		return "", "", errors.New("traffic store unavailable")
	}
	t.flushPending()
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	err = t.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob)
	if err == nil {
		if reqBlob.Valid && reqBlob.String != "" {
			if full, _, berr := t.BlobRange(reqBlob.String, 0, getMaxGrepBodySize); berr == nil {
				reqBody = full
			}
		}
		if respBlob.Valid && respBlob.String != "" {
			if full, _, berr := t.BlobRange(respBlob.String, 0, getMaxGrepBodySize); berr == nil {
				respBody = full
			}
		}
		return reqHead + "\n" + string(reqBody), respHead + "\n" + string(respBody), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	var rel string
	if err = t.db.QueryRow(`SELECT path FROM exchanges WHERE id=?`, id).Scan(&rel); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(rel) == "" {
		return "", "", fmt.Errorf("exchange %s has no body record", id)
	}
	rb, _ := os.ReadFile(filepath.Join(t.dir, rel, "request.http"))
	pb, _ := os.ReadFile(filepath.Join(t.dir, rel, "response.http"))
	return string(rb), string(pb), nil
}

func (t *Traffic) buildGetTool() actool.CoreTool {
	prop := func(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }
	ro := func(json.RawMessage) bool { return true }
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return actool.Build(actool.Spec{
		Name:        "traffic_get",
		Description: TrafficGetDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":            prop("string", "Exchange id from traffic_search, traffic_sitemap, or traffic_replay"),
				"view":          map[string]any{"type": "string", "enum": []any{"compact", "full", "headers_only", "distilled"}, "description": "Rendering mode (default 'compact')"},
				"grep_regex":    prop("string", "Optional regex applied server-side against full request+response (including spilled blobs)"),
				"context_chars": prop("integer", "Snippet radius around grep matches (default 180, max 600)"),
				"reflect_query": prop("string", "Optional probe/canary string to locate and tag exact reflection context in view='distilled'"),
			},
			"required": []any{"id"},
		},
		ReadOnly:    ro,
		Concurrent:  ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if t == nil || t.db == nil {
				return actool.Errorf("traffic store unavailable"), nil
			}
			a, err := decodeToolArgs[GetOptions](in)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if strings.TrimSpace(a.ID) == "" {
				return actool.Errorf("id is a required parameter"), nil
			}
			var reqRaw, respRaw string
			if strings.TrimSpace(a.GrepRegex) != "" {
				reqRaw, respRaw, err = t.getFullRawForGrep(a.ID)
			} else {
				reqRaw, respRaw, err = t.Get(a.ID)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rewritten, ruleIDs, err := t.RewriteInfo(a.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			body, err := RenderExchangeView(reqRaw, respRaw, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			head := ""
			if rewritten {
				head = fmt.Sprintf("=== REWRITTEN === rewrite rules %v changed this exchange in the proxy. Shown below: the request as the client sent it and the response as the target sent it, not the rewritten values.\n\n", ruleIDs)
			}
			return actool.Text(head + body), nil
		},
	})
}
