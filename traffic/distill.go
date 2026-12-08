package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

const (
	distillMaxJSONDepth = 5
	distillDefaultMax   = 4000
	blobTrailerMarker   = "\n…[truncated] @blob sha256:"
)

var (
	distillSensitiveTokens = map[string]bool{
		"id":     true,
		"role":   true,
		"admin":  true,
		"token":  true,
		"secret": true,
		"key":    true,
		"email":  true,
		"auth":   true,
		"tenant": true,
	}
	distillVendorScriptMarkers = []string{
		"jquery", "bootstrap", "react", "angular", "vue", "lodash", "moment",
		"gtag", "googletagmanager", "google-analytics", "analytics", "sentry",
		"chunk-vendors", "vendor.", "polyfills", "hotjar", "intercom", "segment",
	}
	distillAPIRouteRE = regexp.MustCompile(`["'](/(?:api|v[0-9]+|graphql|auth|oauth|admin|internal|users|account)[A-Za-z0-9_./{}:?=&-]*)["']`)
)

// DistillBody produces a compact structural representation of JSON or HTML
// response/request bodies for LLM inspection while preserving sensitive keys,
// forms/routes, and exact reflection context tags when reflectQuery is set.
func DistillBody(ct string, body []byte, reflectQuery string, maxChars int) string {
	if len(body) == 0 {
		return ""
	}
	if maxChars <= 0 {
		maxChars = distillDefaultMax
	}
	mainBody, trailer := splitBlobTrailerBytes(body)
	reflectQuery = strings.TrimSpace(reflectQuery)

	lowCT := strings.ToLower(strings.TrimSpace(ct))
	trimmed := bytes.TrimSpace(mainBody)

	var out string
	switch {
	case strings.Contains(lowCT, "json") || (lowCT == "" && len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')):
		if distilled, ok := distillJSON(trimmed, reflectQuery); ok {
			out = distilled
		}
	case strings.Contains(lowCT, "html") || strings.Contains(lowCT, "xhtml") || (lowCT == "" && looksLikeHTML(trimmed)):
		out = distillHTML(mainBody, reflectQuery)
	}

	if out == "" {
		out = distillPlainText(string(mainBody), reflectQuery)
	}

	if trailer != "" {
		budget := max(256, maxChars-len(trailer))
		if len(out) > budget {
			out = truncateUTF8([]byte(out), budget)
		}
		return out + trailer
	}
	if len(out) > maxChars {
		return truncateUTF8([]byte(out), maxChars)
	}
	return out
}

func splitBlobTrailerBytes(b []byte) (mainBody []byte, trailer string) {
	if idx := bytes.LastIndex(b, []byte(blobTrailerMarker)); idx >= 0 {
		return b[:idx], string(b[idx:])
	}
	return b, ""
}

func looksLikeHTML(trimmed []byte) bool {
	if len(trimmed) == 0 || trimmed[0] != '<' {
		return false
	}
	head := strings.ToLower(string(trimmed[:min(len(trimmed), 256)]))
	return strings.Contains(head, "<!doctype") ||
		strings.Contains(head, "<html") ||
		strings.Contains(head, "<head") ||
		strings.Contains(head, "<body") ||
		strings.Contains(head, "<form") ||
		strings.Contains(head, "<div")
}

func distillJSON(trimmed []byte, reflectQuery string) (string, bool) {
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return "", false
	}
	var root any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return "", false
	}
	distilled := distillJSONNode(root, "", reflectQuery, 0)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(distilled); err != nil {
		return "", false
	}
	return strings.TrimSuffix(buf.String(), "\n"), true
}

func distillJSONNode(v any, key, reflectQuery string, depth int) any {
	if depth > distillMaxJSONDepth {
		return "..."
	}
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, val := range node {
			out[k] = distillJSONNode(val, k, reflectQuery, depth+1)
		}
		return out
	case []any:
		if len(node) == 0 {
			return []any{}
		}
		first := distillJSONNode(node[0], key, reflectQuery, depth+1)
		if len(node) == 1 {
			return []any{first}
		}
		return []any{first, fmt.Sprintf("... +%d items", len(node)-1)}
	default:
		if reflectQuery != "" && v != nil {
			s := fmt.Sprint(v)
			if strings.Contains(s, reflectQuery) {
				return fmt.Sprintf("%s [reflected:%s]", distillJSONType(v), clip(s, 120))
			}
		}
		if isSensitiveDistillKey(key) {
			if s, ok := v.(string); ok && len(s) > 128 {
				return clip(s, 128)
			}
			return v
		}
		return distillJSONType(v)
	}
}

func distillJSONType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case json.Number, float64, float32, int, int64:
		return "int"
	case string:
		return "string"
	default:
		return "string"
	}
}

func isSensitiveDistillKey(key string) bool {
	if key == "" {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(key))
	if low == "user_id" || distillSensitiveTokens[low] {
		return true
	}
	for _, tok := range splitIdentifierTokens(key) {
		if distillSensitiveTokens[tok] {
			return true
		}
	}
	return false
}

func splitIdentifierTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	var prev rune
	for i, r := range s {
		if r == '_' || r == '-' || r == '.' || unicode.IsSpace(r) {
			flush()
			prev = r
			continue
		}
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev)) {
			flush()
		}
		cur.WriteRune(unicode.ToLower(r))
		prev = r
	}
	flush()
	return tokens
}

type htmlDistillState struct {
	title       string
	forms       []string
	links       []string
	apiRoutes   []string
	scripts     []string
	comments    []string
	reflections []string
	textParts   []string

	seenLink  map[string]bool
	seenRoute map[string]bool
	seenRefl  map[string]bool
	textLen   int
}

func distillHTML(raw []byte, reflectQuery string) string {
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return distillPlainText(string(raw), reflectQuery)
	}
	st := &htmlDistillState{
		seenLink:  make(map[string]bool),
		seenRoute: make(map[string]bool),
		seenRefl:  make(map[string]bool),
	}
	st.walk(doc, "", reflectQuery, false)

	var b strings.Builder
	if st.title != "" {
		fmt.Fprintf(&b, "TITLE: %s\n", st.title)
	}
	if len(st.reflections) > 0 {
		b.WriteString("REFLECTION:\n")
		for _, r := range st.reflections {
			b.WriteString("  - ")
			b.WriteString(r)
			b.WriteByte('\n')
		}
	}
	if len(st.forms) > 0 {
		b.WriteString("FORMS:\n")
		for _, f := range st.forms {
			b.WriteString("  ")
			b.WriteString(f)
			b.WriteByte('\n')
		}
	}
	if len(st.apiRoutes) > 0 {
		b.WriteString("API_ROUTES:\n")
		for _, r := range st.apiRoutes {
			b.WriteString("  - ")
			b.WriteString(r)
			b.WriteByte('\n')
		}
	}
	if len(st.links) > 0 {
		b.WriteString("LINKS:\n")
		for _, l := range st.links {
			b.WriteString("  - ")
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	if len(st.scripts) > 0 {
		b.WriteString("SCRIPTS:\n")
		for _, sc := range st.scripts {
			b.WriteString("  - ")
			b.WriteString(sc)
			b.WriteByte('\n')
		}
	}
	if len(st.comments) > 0 {
		b.WriteString("COMMENTS:\n")
		for _, c := range st.comments {
			b.WriteString("  <!-- ")
			b.WriteString(c)
			b.WriteString(" -->\n")
		}
	}
	if len(st.textParts) > 0 {
		b.WriteString("TEXT:\n")
		b.WriteString(strings.Join(st.textParts, " "))
		b.WriteByte('\n')
	}
	if b.Len() == 0 {
		return distillPlainText(string(raw), reflectQuery)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (st *htmlDistillState) addReflection(ctxName, snippet, query string) {
	if query == "" || len(st.reflections) >= 16 {
		return
	}
	key := ctxName + "\x00" + snippet
	if st.seenRefl[key] {
		return
	}
	st.seenRefl[key] = true
	st.reflections = append(st.reflections, fmt.Sprintf("context=%s match=%q", ctxName, excerptMatch(snippet, query, 96)))
}

func (st *htmlDistillState) walk(n *html.Node, parentTag, reflectQuery string, inForm bool) {
	if n == nil {
		return
	}
	switch n.Type {
	case html.ElementNode:
		tag := strings.ToLower(n.Data)
		if reflectQuery != "" {
			for _, a := range n.Attr {
				if strings.Contains(a.Val, reflectQuery) {
					st.addReflection("attribute_"+tag+"_"+strings.ToLower(a.Key), a.Val, reflectQuery)
				}
			}
		}
		if tag == "style" || tag == "svg" || tag == "noscript" {
			return
		}
		if tag == "title" {
			if txt := strings.TrimSpace(collectNodeText(n)); txt != "" && st.title == "" {
				st.title = clip(txt, 140)
				if reflectQuery != "" && strings.Contains(txt, reflectQuery) {
					st.addReflection("html_body_text", txt, reflectQuery)
				}
			}
			return
		}
		if tag == "script" {
			src := attrVal(n, "src")
			if src != "" {
				if !isVendorScriptURL(src) && len(st.scripts) < 20 {
					st.scripts = append(st.scripts, clip(src, 160))
					st.recordRouteIfAPI(src)
				}
				return
			}
			inline := collectNodeText(n)
			if reflectQuery != "" && strings.Contains(inline, reflectQuery) {
				st.addReflection("script_inline", inline, reflectQuery)
			}
			for _, m := range distillAPIRouteRE.FindAllStringSubmatch(inline, 20) {
				if len(m) > 1 {
					st.recordRoute(m[1])
				}
			}
			return
		}
		if tag == "form" {
			if len(st.forms) < 20 {
				st.forms = append(st.forms, summarizeHTMLForm(n))
			}
			inForm = true
		} else if !inForm && (tag == "input" || tag == "select" || tag == "textarea") && len(st.forms) < 20 {
			st.forms = append(st.forms, summarizeFormControl(n, tag))
		}
		if tag == "a" || tag == "link" {
			if href := strings.TrimSpace(attrVal(n, "href")); href != "" && !strings.HasPrefix(strings.ToLower(href), "javascript:") && !strings.HasPrefix(strings.ToLower(href), "data:") {
				if !st.seenLink[href] && len(st.links) < 25 {
					st.seenLink[href] = true
					st.links = append(st.links, clip(href, 160))
				}
				st.recordRouteIfAPI(href)
			}
		}
		parentTag = tag
	case html.CommentNode:
		c := strings.TrimSpace(n.Data)
		if reflectQuery != "" && strings.Contains(c, reflectQuery) {
			st.addReflection("html_comment", c, reflectQuery)
		}
		if c != "" && !strings.HasPrefix(c, "[if ") && !strings.HasPrefix(c, "<![endif]") && len(st.comments) < 12 {
			st.comments = append(st.comments, clip(strings.Join(strings.Fields(c), " "), 140))
		}
		return
	case html.TextNode:
		if parentTag == "script" || parentTag == "style" || parentTag == "svg" {
			return
		}
		txt := strings.Join(strings.Fields(n.Data), " ")
		if txt == "" {
			return
		}
		if reflectQuery != "" && strings.Contains(n.Data, reflectQuery) {
			st.addReflection("html_body_text", txt, reflectQuery)
		}
		if st.textLen < 900 {
			take := clip(txt, 900-st.textLen)
			st.textParts = append(st.textParts, take)
			st.textLen += len(take)
		}
		return
	}

	for c := n.FirstChild; c != nil; c = c.NextSibling {
		st.walk(c, parentTag, reflectQuery, inForm)
	}
}

func (st *htmlDistillState) recordRouteIfAPI(raw string) {
	low := strings.ToLower(raw)
	if strings.Contains(low, "/api") || strings.Contains(low, "/v1/") || strings.Contains(low, "/v2/") ||
		strings.Contains(low, "/graphql") || strings.Contains(low, "/auth") || strings.Contains(low, "/admin") {
		st.recordRoute(raw)
	}
}

func (st *htmlDistillState) recordRoute(r string) {
	r = strings.TrimSpace(r)
	if r == "" || st.seenRoute[r] || len(st.apiRoutes) >= 25 {
		return
	}
	st.seenRoute[r] = true
	st.apiRoutes = append(st.apiRoutes, clip(r, 160))
}

func isVendorScriptURL(src string) bool {
	low := strings.ToLower(src)
	return slices.ContainsFunc(distillVendorScriptMarkers, func(m string) bool {
		return strings.Contains(low, m)
	})
}

func attrVal(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func collectNodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func summarizeHTMLForm(form *html.Node) string {
	method := strings.ToUpper(strings.TrimSpace(attrVal(form, "method")))
	if method == "" {
		method = "GET"
	}
	action := strings.TrimSpace(attrVal(form, "action"))
	if action == "" {
		action = "."
	}
	var controls []string
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.ElementNode {
			tag := strings.ToLower(cur.Data)
			if (tag == "input" || tag == "select" || tag == "textarea" || tag == "button") && len(controls) < 20 {
				controls = append(controls, summarizeFormControl(cur, tag))
			}
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
	if len(controls) == 0 {
		return fmt.Sprintf("form[%s %s]", method, clip(action, 120))
	}
	return fmt.Sprintf("form[%s %s]: %s", method, clip(action, 120), strings.Join(controls, ", "))
}

func summarizeFormControl(n *html.Node, tag string) string {
	name := strings.TrimSpace(attrVal(n, "name"))
	if name == "" {
		name = strings.TrimSpace(attrVal(n, "id"))
	}
	typ := strings.TrimSpace(attrVal(n, "type"))
	if typ == "" {
		typ = tag
	}
	val := strings.TrimSpace(attrVal(n, "value"))
	if strings.EqualFold(typ, "hidden") && val != "" {
		return fmt.Sprintf("%s(%s=%q)", name, typ, clip(val, 40))
	}
	if name == "" {
		return tag + "(" + typ + ")"
	}
	return fmt.Sprintf("%s(%s)", name, typ)
}

func distillPlainText(s, reflectQuery string) string {
	if reflectQuery != "" && strings.Contains(s, reflectQuery) {
		return fmt.Sprintf("[reflected:plain_text match=%q]\n%s", excerptMatch(s, reflectQuery, 120), s)
	}
	return s
}

func excerptMatch(text, query string, maxLen int) string {
	idx := strings.Index(text, query)
	if idx < 0 {
		return clip(text, maxLen)
	}
	start := max(0, idx-24)
	end := min(len(text), idx+len(query)+48)
	out := strings.Join(strings.Fields(text[start:end]), " ")
	if len(out) > maxLen {
		return clip(out, maxLen)
	}
	return out
}
