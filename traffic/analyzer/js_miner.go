package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/traffic"
	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

const (
	maxASTJSBytes             = 1536 * 1024
	maxSourceMapContentBudget = 2 * 1024 * 1024
	maxJSRoutesPerFile        = 60
)

var (
	vendorMarkers = []string{"node_modules", "/vendor.", "vendor-", "chunk-vendors", "react-dom", "lodash", "jquery", "bootstrap", "polyfill", "core-js", "moment."}
	boplaKeys     = map[string]bool{
		"role": true, "roles": true, "isadmin": true, "is_admin": true,
		"admin": true, "plan": true, "tier": true, "tenantid": true,
		"tenant_id": true, "orgid": true, "org_id": true, "balance": true,
		"credits": true, "verified": true, "isverified": true, "permissions": true,
		"scope": true, "scopes": true, "privileges": true,
	}
	rbacMarkers = []string{"hasrole", "isadmin", "haspermission", "checkrole", "canaccess", "is_superuser", "superuser"}
)

func equalFoldASCIIBytes(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		if c := lower[i]; c >= 'a' && c <= 'z' {
			if (b[i] | 0x20) != c {
				return false
			}
		} else if b[i] != c {
			return false
		}
	}
	return true
}

func matchRBACMarkerBytes(b []byte) bool {
	if len(b) < 7 || len(b) > 13 {
		return false
	}
	for _, m := range rbacMarkers {
		if equalFoldASCIIBytes(b, m) {
			return true
		}
	}
	return false
}

// isStage2TokenBytes checks zero-alloc whether b matches any Stage-2 AST sink/key/marker.
func isStage2TokenBytes(b []byte) bool {
	switch len(b) {
	case 4:
		return equalFoldASCIIBytes(b, "open") || equalFoldASCIIBytes(b, "path") || equalFoldASCIIBytes(b, "role") || equalFoldASCIIBytes(b, "plan") || equalFoldASCIIBytes(b, "tier")
	case 5:
		return equalFoldASCIIBytes(b, "fetch") || equalFoldASCIIBytes(b, "axios") || equalFoldASCIIBytes(b, "route") || equalFoldASCIIBytes(b, "roles") || equalFoldASCIIBytes(b, "admin") || equalFoldASCIIBytes(b, "orgid") || equalFoldASCIIBytes(b, "scope")
	case 6:
		return equalFoldASCIIBytes(b, "org_id") || equalFoldASCIIBytes(b, "scopes")
	case 7:
		return equalFoldASCIIBytes(b, "isadmin") || equalFoldASCIIBytes(b, "balance") || equalFoldASCIIBytes(b, "credits") || equalFoldASCIIBytes(b, "hasrole")
	case 8:
		return equalFoldASCIIBytes(b, "endpoint") || equalFoldASCIIBytes(b, "is_admin") || equalFoldASCIIBytes(b, "tenantid") || equalFoldASCIIBytes(b, "verified")
	case 9:
		return equalFoldASCIIBytes(b, "tenant_id") || equalFoldASCIIBytes(b, "checkrole") || equalFoldASCIIBytes(b, "canaccess") || equalFoldASCIIBytes(b, "superuser")
	case 10:
		return equalFoldASCIIBytes(b, "isverified") || equalFoldASCIIBytes(b, "privileges")
	case 11:
		return equalFoldASCIIBytes(b, "permissions")
	case 12:
		return equalFoldASCIIBytes(b, "is_superuser")
	case 13:
		return equalFoldASCIIBytes(b, "haspermission")
	}
	return false
}

func isJSIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$'
}

func hasJSStage2Keyword(body []byte) bool {
	for i, n := 0, len(body); i < n; {
		if !isJSIdentByte(body[i]) {
			i++
			continue
		}
		start := i
		for i++; i < n && isJSIdentByte(body[i]); i++ {
		}
		if isStage2TokenBytes(body[start:i]) {
			return true
		}
	}
	return false
}

func unquoteJSBytes(raw []byte) []byte {
	if len(raw) < 2 {
		return nil
	}
	if q := raw[0]; (q == '"' || q == '\'' || q == '`') && raw[len(raw)-1] == q {
		return raw[1 : len(raw)-1]
	}
	return raw
}

func isLikelyJS(ex traffic.ObservedExchange) bool {
	ct := strings.ToLower(ex.ContentType)
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") {
		return true
	}
	if u, err := url.Parse(ex.URL); err == nil {
		p := strings.ToLower(u.Path)
		return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs")
	}
	return false
}

func isLikelySourceMap(ex traffic.ObservedExchange, body []byte) bool {
	if u, err := url.Parse(ex.URL); err == nil && strings.HasSuffix(strings.ToLower(u.Path), ".map") {
		return len(body) > 0 && body[0] == '{'
	}
	if len(body) > 16 && body[0] == '{' && strings.Contains(strings.ToLower(ex.ContentType), "json") {
		head := string(body[:min(512, len(body))])
		return strings.Contains(head, `"version"`) && strings.Contains(head, `"sources"`) && strings.Contains(head, `"mappings"`)
	}
	return false
}

func isVendorChunk(rawURL string, body []byte) bool {
	if hasAnySubstr(strings.ToLower(rawURL), vendorMarkers) {
		return true
	}
	head := strings.ToLower(string(body[:min(1024, len(body))]))
	return strings.Contains(head, "copyright react") || strings.Contains(head, "lodash") || strings.Contains(head, "jquery foundation")
}

func analyzeJSExchange(ctx context.Context, ex traffic.ObservedExchange, tmpl string, body []byte, normalizer *HostPathNormalizer) (signals []Signal, routes []DiscoveredRoute, gqlDocs []string) {
	if len(body) == 0 {
		return nil, nil, nil
	}
	if isVendorChunk(ex.URL, body) {
		return stampSignals(ex, tmpl, scanSecrets(body, false)), nil, nil
	}
	signals = stampSignals(ex, tmpl, scanSecrets(body, true))

	// Fast path: skip lexing and AST parsing when no quotes, sourcemap directive,
	// unicode escapes, or Stage-2 keywords exist.
	if bytes.IndexAny(body, "\"'`") < 0 && !bytes.Contains(body, []byte("sourceMappingURL=")) && !bytes.Contains(body, []byte("\\u")) && !hasJSStage2Keyword(body) {
		return signals, nil, nil
	}

	baseURL, _ := url.Parse(ex.URL)
	seenRoute := make(map[string]bool)
	addRoute := func(method, rawTarget, source string, params []map[string]any) {
		if len(routes) >= maxJSRoutesPerFile {
			return
		}
		fullURL, cleanP, ok := cleanDiscoveredCandidateParsed(baseURL, rawTarget)
		if !ok {
			return
		}
		if method = strings.ToUpper(strings.TrimSpace(method)); method == "" {
			method = "GET"
		}
		key := method + " " + cleanP
		if seenRoute[key] {
			return
		}
		seenRoute[key] = true
		if normalizer != nil {
			_ = normalizer.Normalize(ex.Host, cleanP)
		}
		routes = append(routes, DiscoveredRoute{
			TaskID: ex.TaskID, Host: ex.Host, URL: fullURL, Method: method,
			Source: source, Params: params, Priority: isHighInterestRoute(cleanP),
		})
	}

	// Stage 1: streaming JS lexer; tracks whether Stage-2 AST walking is needed.
	needAST := false
	lex := js.NewLexer(parse.NewInputBytes(body))
	for {
		if ctx.Err() != nil {
			return signals, routes, gqlDocs
		}
		tt, text := lex.Next()
		if tt == js.ErrorToken {
			break
		}
		switch tt {
		case js.IdentifierToken:
			if !needAST && isStage2TokenBytes(text) {
				needAST = true
			}
		case js.CommentToken:
			if _, after, ok := strings.Cut(string(text), "sourceMappingURL="); ok {
				mapRef := strings.TrimRight(strings.TrimSpace(after), "*/ \t\r\n")
				if mapRef != "" && !strings.HasPrefix(strings.ToLower(mapRef), "data:") {
					if resolved := resolveRelativeURLParsed(baseURL, mapRef); resolved != "" {
						routes = append(routes, DiscoveredRoute{TaskID: ex.TaskID, Host: ex.Host, URL: resolved, Method: "GET", Source: "js_sourcemap_ref"})
					}
				}
			}
		case js.StringToken, js.TemplateToken:
			rawInner := unquoteJSBytes(text)
			if len(rawInner) == 0 {
				continue
			}
			if !needAST && tt == js.StringToken && isStage2TokenBytes(rawInner) {
				needAST = true
			}
			if rawInner[0] == '/' || bytes.HasPrefix(rawInner, []byte("http://")) || bytes.HasPrefix(rawInner, []byte("https://")) {
				unq := string(rawInner)
				if looksLikeEmbeddedGraphQL(unq) && len(gqlDocs) < 16 {
					gqlDocs = append(gqlDocs, unq)
				}
				addRoute("GET", unq, "js_lexer", nil)
			} else if len(gqlDocs) < 16 && bytes.IndexByte(rawInner, '{') >= 0 {
				if unq := string(rawInner); looksLikeEmbeddedGraphQL(unq) {
					gqlDocs = append(gqlDocs, unq)
				}
			}
		}
	}

	// Stage 2: selective AST walk for HTTP call sinks, route tables, BOPLA, and RBAC.
	if needAST && len(body) <= maxASTJSBytes && ctx.Err() == nil {
		if astTree, err := js.Parse(parse.NewInputBytes(body), js.Options{}); err == nil && astTree != nil {
			w := &jsASTWalker{ctx: ctx, addRoute: addRoute, boplaHit: make(map[string]bool), rbacHit: make(map[string]bool)}
			js.Walk(w, astTree)
			if len(w.boplaHit) >= 2 && len(routes) > 0 {
				keys := mapKeysSorted(w.boplaHit, 8)
				signals = append(signals, newSignal(ex, tmpl, "js_bopla_client_schema", "mass_assignment", SeverityMedium,
					"Frontend JS references privileged payload fields ("+strings.Join(keys, ", ")+")",
					"Client-side JS payload/schema references privileged attributes near API calls; test Mass Assignment / BOPLA by injecting these fields on state-changing requests.",
					"fields="+strings.Join(keys, ","), map[string]any{"fields": keys}))
			}
			if len(w.rbacHit) > 0 {
				checks := mapKeysSorted(w.rbacHit, 6)
				signals = append(signals, newSignal(ex, tmpl, "js_client_rbac_gating", "authz_surface", SeverityMedium,
					"Client-side RBAC/admin gating detected in JS ("+strings.Join(checks, ", ")+")",
					"Bundle implements role/admin UI checks; inspect backend endpoints behind guarded routes for missing server-side BFLA enforcement.",
					"checks="+strings.Join(checks, ","), map[string]any{"checks": checks}))
			}
		}
	}

	var privRoutes []string
	for _, r := range routes {
		if r.Priority && len(privRoutes) < 6 {
			if pu, err := url.Parse(r.URL); err == nil {
				privRoutes = append(privRoutes, r.Method+" "+pu.Path)
			}
		}
	}
	if len(privRoutes) > 0 {
		signals = append(signals, newSignal(ex, tmpl, "js_hidden_privileged_routes", "js_surface", SeverityMedium,
			"Privileged/API routes uncovered in JS bundle",
			"Client JS revealed high-interest API or admin routes not yet confirmed safe on the backend.",
			strings.Join(privRoutes, "; "), map[string]any{"routes": privRoutes, "total_routes": len(routes)}))
	}
	return signals, routes, gqlDocs
}

type jsASTWalker struct {
	ctx      context.Context
	addRoute func(method, target, source string, params []map[string]any)
	boplaHit map[string]bool
	rbacHit  map[string]bool
}

func (w *jsASTWalker) Enter(n js.INode) js.IVisitor {
	if n == nil || w.ctx.Err() != nil {
		return nil
	}
	switch node := n.(type) {
	case *js.CallExpr:
		w.inspectCall(node)
	case *js.ObjectExpr:
		w.inspectObject(node)
	case *js.DotExpr:
		if v, ok := node.Y.(*js.Var); ok && matchRBACMarkerBytes(v.Data) {
			w.rbacHit[string(v.Data)] = true
		}
	case *js.Var:
		if matchRBACMarkerBytes(node.Data) {
			w.rbacHit[string(node.Data)] = true
		}
	}
	return w
}

func (w *jsASTWalker) Exit(js.INode) {}

func (w *jsASTWalker) inspectCall(c *js.CallExpr) {
	if len(c.Args.List) == 0 {
		return
	}
	callee := strings.ToLower(exprCalleeName(c.X))
	switch {
	case callee == "fetch":
		if u, ok := extractStringExpr(c.Args.List[0].Value); ok {
			method := "GET"
			var params []map[string]any
			if len(c.Args.List) > 1 {
				if obj, ok := c.Args.List[1].Value.(*js.ObjectExpr); ok {
					for _, prop := range obj.List {
						if strings.EqualFold(propName(prop.Name), "method") {
							if m, ok := extractStringExpr(prop.Value); ok {
								method = m
							}
						}
					}
					params = extractBodyObjectKeys(obj)
				}
			}
			w.addRoute(method, u, "js_ast_fetch", params)
		}
	case callee == "axios":
		if obj, ok := c.Args.List[0].Value.(*js.ObjectExpr); ok {
			method, target := "GET", ""
			for _, prop := range obj.List {
				switch strings.ToLower(propName(prop.Name)) {
				case "url":
					target, _ = extractStringExpr(prop.Value)
				case "method":
					if m, ok := extractStringExpr(prop.Value); ok {
						method = m
					}
				}
			}
			if target != "" {
				w.addRoute(method, target, "js_ast_axios", nil)
			}
		}
	case strings.HasPrefix(callee, "axios."):
		if method := strings.TrimPrefix(callee, "axios."); method != "request" && method != "create" {
			if u, ok := extractStringExpr(c.Args.List[0].Value); ok {
				w.addRoute(method, u, "js_ast_axios", nil)
			}
		}
	case strings.HasSuffix(callee, ".open") && len(c.Args.List) >= 2:
		if m, ok := extractStringExpr(c.Args.List[0].Value); ok {
			if u, ok := extractStringExpr(c.Args.List[1].Value); ok {
				w.addRoute(m, u, "js_ast_xhr", nil)
			}
		}
	}
}

func (w *jsASTWalker) inspectObject(obj *js.ObjectExpr) {
	for _, prop := range obj.List {
		k := propName(prop.Name)
		if k == "" {
			continue
		}
		low := strings.ToLower(k)
		if boplaKeys[low] {
			w.boplaHit[k] = true
		}
		if (low == "path" || low == "route" || low == "endpoint") && prop.Value != nil {
			if s, ok := extractStringExpr(prop.Value); ok && strings.HasPrefix(s, "/") {
				w.addRoute("GET", s, "js_ast_route_table", nil)
			}
		}
	}
}

func extractBodyObjectKeys(fetchOpts *js.ObjectExpr) []map[string]any {
	for _, prop := range fetchOpts.List {
		if !strings.EqualFold(propName(prop.Name), "body") {
			continue
		}
		if inner, ok := prop.Value.(*js.ObjectExpr); ok {
			return keysToParams(inner)
		}
		if call, ok := prop.Value.(*js.CallExpr); ok && len(call.Args.List) == 1 {
			if inner, ok := call.Args.List[0].Value.(*js.ObjectExpr); ok {
				return keysToParams(inner)
			}
		}
	}
	return nil
}

func keysToParams(obj *js.ObjectExpr) (out []map[string]any) {
	for _, p := range obj.List {
		if k := propName(p.Name); k != "" {
			out = append(out, map[string]any{"location": "body", "name": k})
		}
	}
	return out
}

func exprCalleeName(x js.IExpr) string {
	switch e := x.(type) {
	case *js.Var:
		return string(e.Data)
	case *js.DotExpr:
		left, right := exprCalleeName(e.X), exprCalleeName(e.Y)
		if left != "" && right != "" {
			return left + "." + right
		}
		return right
	case *js.LiteralExpr:
		return string(unquoteJSBytes(e.Data))
	}
	return ""
}

func propName(p *js.PropertyName) string {
	if p == nil || len(p.Literal.Data) == 0 {
		return ""
	}
	if p.Literal.TokenType == js.StringToken {
		return string(unquoteJSBytes(p.Literal.Data))
	}
	return string(p.Literal.Data)
}

func extractStringExpr(x js.IExpr) (string, bool) {
	lit, ok := x.(*js.LiteralExpr)
	if !ok || (lit.TokenType != js.StringToken && lit.TokenType != js.TemplateToken) {
		return "", false
	}
	s := string(unquoteJSBytes(lit.Data))
	return s, s != ""
}

func resolveRelativeURL(baseRaw, rel string) string {
	base, err := url.Parse(baseRaw)
	if err != nil {
		return ""
	}
	return resolveRelativeURLParsed(base, rel)
}

func resolveRelativeURLParsed(base *url.URL, rel string) string {
	if base == nil {
		return ""
	}
	ref, err := url.Parse(rel)
	if err != nil {
		return ""
	}
	if u := base.ResolveReference(ref); sameSiteish(base.Hostname(), u.Hostname()) {
		return u.String()
	}
	return ""
}

type sourceMapV3 struct {
	Version        int      `json:"version"`
	Sources        []string `json:"sources"`
	Names          []string `json:"names"`
	SourcesContent []string `json:"sourcesContent"`
}

func analyzeSourceMap(ctx context.Context, ex traffic.ObservedExchange, tmpl string, body []byte, normalizer *HostPathNormalizer) (signals []Signal, routes []DiscoveredRoute, gqlDocs []string) {
	var sm sourceMapV3
	if json.Unmarshal(body, &sm) != nil || sm.Version != 3 || len(sm.Sources) == 0 {
		return nil, nil, nil
	}
	var privSources []string
	for _, src := range sm.Sources {
		low := strings.ToLower(src)
		if !strings.Contains(low, "node_modules") && len(privSources) < 8 &&
			(strings.Contains(low, "admin") || strings.Contains(low, "internal") || strings.Contains(low, "auth") || strings.Contains(low, "billing")) {
			privSources = append(privSources, src)
		}
	}
	budget := maxSourceMapContentBudget
	for i, content := range sm.SourcesContent {
		if ctx.Err() != nil || budget <= 0 {
			break
		}
		if content == "" || (i < len(sm.Sources) && strings.Contains(strings.ToLower(sm.Sources[i]), "node_modules")) {
			continue
		}
		if len(content) > budget {
			content = content[:budget]
		}
		budget -= len(content)
		sigs, rts, gqs := analyzeJSExchange(ctx, ex, tmpl, []byte(content), normalizer)
		signals = append(signals, sigs...)
		for _, r := range rts {
			if len(routes) < maxJSRoutesPerFile {
				r.Source = "sourcemap"
				routes = append(routes, r)
			}
		}
		gqlDocs = append(gqlDocs, gqs...)
	}
	if len(privSources) > 0 {
		signals = append(signals, newSignal(ex, tmpl, "sourcemap_internal_sources_exposed", "sourcemap", SeverityMedium,
			"Production JS SourceMap exposes internal application modules",
			"SourceMap v3 reveals internal/admin source paths and client logic; inspect recovered routes and secrets.",
			strings.Join(privSources, ", "), map[string]any{"sources": privSources, "recovered_routes": len(routes)}))
	}
	return signals, routes, gqlDocs
}
