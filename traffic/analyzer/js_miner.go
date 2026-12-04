package analyzer

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/traffic"
	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

const (
	maxASTJSBytes             = 1536 * 1024 // 1.5 MiB selective AST cap
	maxSourceMapContentBudget = 2 * 1024 * 1024
	maxJSRoutesPerFile        = 60
)

var vendorMarkers = []string{
	"node_modules", "/vendor.", "vendor-", "chunk-vendors", "react-dom",
	"lodash", "jquery", "bootstrap", "polyfill", "core-js", "moment.",
}

var boplaKeys = map[string]bool{
	"role": true, "roles": true, "isadmin": true, "is_admin": true,
	"admin": true, "plan": true, "tier": true, "tenantid": true,
	"tenant_id": true, "orgid": true, "org_id": true, "balance": true,
	"credits": true, "verified": true, "isverified": true, "permissions": true,
	"scope": true, "scopes": true, "privileges": true,
}

var rbacMarkers = []string{
	"hasrole", "isadmin", "haspermission", "checkrole", "canaccess", "is_superuser", "superuser",
}

func isLikelyJS(ex traffic.ObservedExchange) bool {
	ct := strings.ToLower(ex.ContentType)
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") {
		return true
	}
	u, err := url.Parse(ex.URL)
	if err == nil {
		lowPath := strings.ToLower(u.Path)
		return strings.HasSuffix(lowPath, ".js") || strings.HasSuffix(lowPath, ".mjs")
	}
	return false
}

func isLikelySourceMap(ex traffic.ObservedExchange, body []byte) bool {
	u, err := url.Parse(ex.URL)
	if err == nil && strings.HasSuffix(strings.ToLower(u.Path), ".map") {
		return len(body) > 0 && body[0] == '{'
	}
	if len(body) > 16 && body[0] == '{' && strings.Contains(strings.ToLower(ex.ContentType), "json") {
		head := string(body[:min(512, len(body))])
		return strings.Contains(head, `"version"`) && strings.Contains(head, `"sources"`) && strings.Contains(head, `"mappings"`)
	}
	return false
}

func isVendorChunk(rawURL string, body []byte) bool {
	lowURL := strings.ToLower(rawURL)
	for _, m := range vendorMarkers {
		if strings.Contains(lowURL, m) {
			return true
		}
	}
	head := strings.ToLower(string(body[:min(1024, len(body))]))
	return strings.Contains(head, "copyright react") || strings.Contains(head, "lodash") || strings.Contains(head, "jquery foundation")
}

func analyzeJSExchange(ctx context.Context, ex traffic.ObservedExchange, tmpl string, body []byte, normalizer *HostPathNormalizer) (signals []Signal, routes []DiscoveredRoute, gqlDocs []string) {
	if len(body) == 0 {
		return nil, nil, nil
	}
	addSig := func(s Signal) {
		s.TaskID = ex.TaskID
		s.Host = ex.Host
		if s.Method == "" {
			s.Method = ex.Method
		}
		if s.URLTemplate == "" {
			s.URLTemplate = tmpl
		}
		s.ExchangeID = ex.ID
		signals = append(signals, s)
	}

	if isVendorChunk(ex.URL, body) {
		// Vendor chunks run Tier-1 secret checks only; skip AST/route extraction.
		for _, sig := range scanSecrets(body, false) {
			addSig(sig)
		}
		return signals, nil, nil
	}

	// First-party JS runs Tier-1 + Tier-2 secrets.
	for _, sig := range scanSecrets(body, true) {
		addSig(sig)
	}

	seenRoute := make(map[string]bool)
	addRoute := func(method, rawTarget, source string, params []map[string]any) {
		if len(routes) >= maxJSRoutesPerFile {
			return
		}
		fullURL, cleanP, ok := cleanDiscoveredCandidate(ex.URL, rawTarget)
		if !ok {
			return
		}
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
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
			TaskID:   ex.TaskID,
			Host:     ex.Host,
			URL:      fullURL,
			Method:   method,
			Source:   source,
			Params:   params,
			Priority: isHighInterestRoute(cleanP),
		})
	}

	// Stage 1: streaming tdewolff/parse/v2/js lexer.
	lex := js.NewLexer(parse.NewInputBytes(body))
	for {
		if ctx.Err() != nil {
			return signals, routes, gqlDocs
		}
		tt, text := lex.Next()
		if tt == js.ErrorToken {
			if lex.Err() == io.EOF || lex.Err() != nil {
				break
			}
			break
		}
		switch tt {
		case js.CommentToken:
			s := string(text)
			if idx := strings.Index(s, "sourceMappingURL="); idx >= 0 {
				mapRef := strings.TrimSpace(s[idx+len("sourceMappingURL="):])
				mapRef = strings.TrimRight(mapRef, "*/ \t\r\n")
				if mapRef != "" && !strings.HasPrefix(strings.ToLower(mapRef), "data:") {
					if resolved := resolveRelativeURL(ex.URL, mapRef); resolved != "" {
						// Record route hint only; bare .map reference does not emit medium+.
						routes = append(routes, DiscoveredRoute{
							TaskID: ex.TaskID,
							Host:   ex.Host,
							URL:    resolved,
							Method: "GET",
							Source: "js_sourcemap_ref",
						})
					}
				}
			}
		case js.StringToken, js.TemplateToken:
			unq := unquoteJSString(string(text))
			if unq == "" {
				continue
			}
			if looksLikeEmbeddedGraphQL(unq) && len(gqlDocs) < 16 {
				gqlDocs = append(gqlDocs, unq)
			}
			if strings.HasPrefix(unq, "/") || strings.HasPrefix(unq, "http://") || strings.HasPrefix(unq, "https://") {
				addRoute("GET", unq, "js_lexer", nil)
			}
		}
	}

	// Stage 2: selective AST walk for HTTP call sinks, route tables, BOPLA keys, and RBAC checks.
	if len(body) <= maxASTJSBytes && ctx.Err() == nil {
		if astTree, err := js.Parse(parse.NewInputBytes(body), js.Options{}); err == nil && astTree != nil {
			w := &jsASTWalker{
				ctx:      ctx,
				addRoute: addRoute,
				boplaHit: make(map[string]bool),
				rbacHit:  make(map[string]bool),
			}
			js.Walk(w, astTree)
			if len(w.boplaHit) >= 2 && len(routes) > 0 {
				keys := mapKeysSorted(w.boplaHit, 8)
				addSig(Signal{
					RuleID:          "js_bopla_client_schema",
					Category:        "mass_assignment",
					Severity:        SeverityMedium,
					Title:           "Frontend JS references privileged payload fields (" + strings.Join(keys, ", ") + ")",
					Detail:          "Client-side JS payload/schema references privileged attributes near API calls; test Mass Assignment / BOPLA by injecting these fields on state-changing requests.",
					EvidencePreview: "fields=" + strings.Join(keys, ","),
					Metadata:        map[string]any{"fields": keys},
				})
			}
			if len(w.rbacHit) > 0 {
				checks := mapKeysSorted(w.rbacHit, 6)
				addSig(Signal{
					RuleID:          "js_client_rbac_gating",
					Category:        "authz_surface",
					Severity:        SeverityMedium,
					Title:           "Client-side RBAC/admin gating detected in JS (" + strings.Join(checks, ", ") + ")",
					Detail:          "Bundle implements role/admin UI checks; inspect backend endpoints behind guarded routes for missing server-side BFLA enforcement.",
					EvidencePreview: "checks=" + strings.Join(checks, ","),
					Metadata:        map[string]any{"checks": checks},
				})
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
		addSig(Signal{
			RuleID:          "js_hidden_privileged_routes",
			Category:        "js_surface",
			Severity:        SeverityMedium,
			Title:           "Privileged/API routes uncovered in JS bundle",
			Detail:          "Client JS revealed high-interest API or admin routes not yet confirmed safe on the backend.",
			EvidencePreview: strings.Join(privRoutes, "; "),
			Metadata:        map[string]any{"routes": privRoutes, "total_routes": len(routes)},
		})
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
		if v, ok := node.Y.(*js.Var); ok {
			name := strings.ToLower(string(v.Data))
			for _, m := range rbacMarkers {
				if name == m {
					w.rbacHit[string(v.Data)] = true
				}
			}
		}
	case *js.Var:
		name := strings.ToLower(string(node.Data))
		for _, m := range rbacMarkers {
			if name == m {
				w.rbacHit[string(node.Data)] = true
			}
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
						k := strings.ToLower(propName(prop.Name))
						if k == "method" {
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
	case callee == "axios" && len(c.Args.List) >= 1:
		if obj, ok := c.Args.List[0].Value.(*js.ObjectExpr); ok {
			method := "GET"
			var target string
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
		method := strings.TrimPrefix(callee, "axios.")
		if method == "request" || method == "create" {
			return
		}
		if u, ok := extractStringExpr(c.Args.List[0].Value); ok {
			w.addRoute(method, u, "js_ast_axios", nil)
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
		if strings.EqualFold(propName(prop.Name), "body") {
			if inner, ok := prop.Value.(*js.ObjectExpr); ok {
				return keysToParams(inner)
			}
			// JSON.stringify({ ... })
			if call, ok := prop.Value.(*js.CallExpr); ok && len(call.Args.List) == 1 {
				if inner, ok := call.Args.List[0].Value.(*js.ObjectExpr); ok {
					return keysToParams(inner)
				}
			}
		}
	}
	return nil
}

func keysToParams(obj *js.ObjectExpr) []map[string]any {
	var out []map[string]any
	for _, p := range obj.List {
		k := propName(p.Name)
		if k != "" {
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
		left := exprCalleeName(e.X)
		right := exprCalleeName(e.Y)
		if left != "" && right != "" {
			return left + "." + right
		}
		return right
	case *js.LiteralExpr:
		return unquoteJSString(string(e.Data))
	default:
		return ""
	}
}

func propName(p *js.PropertyName) string {
	if p == nil {
		return ""
	}
	if len(p.Literal.Data) > 0 {
		if p.Literal.TokenType == js.StringToken {
			return unquoteJSString(string(p.Literal.Data))
		}
		return string(p.Literal.Data)
	}
	return ""
}

func extractStringExpr(x js.IExpr) (string, bool) {
	lit, ok := x.(*js.LiteralExpr)
	if !ok {
		return "", false
	}
	if lit.TokenType != js.StringToken && lit.TokenType != js.TemplateToken {
		return "", false
	}
	s := unquoteJSString(string(lit.Data))
	return s, s != ""
}

func unquoteJSString(raw string) string {
	if len(raw) < 2 {
		return ""
	}
	q := raw[0]
	if (q == '"' || q == '\'' || q == '`') && raw[len(raw)-1] == q {
		return raw[1 : len(raw)-1]
	}
	return raw
}

func resolveRelativeURL(baseRaw, rel string) string {
	base, err := url.Parse(baseRaw)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(rel)
	if err != nil {
		return ""
	}
	u := base.ResolveReference(ref)
	if !sameSiteish(base.Hostname(), u.Hostname()) {
		return ""
	}
	return u.String()
}

type sourceMapV3 struct {
	Version        int      `json:"version"`
	Sources        []string `json:"sources"`
	Names          []string `json:"names"`
	SourcesContent []string `json:"sourcesContent"`
}

func analyzeSourceMap(ctx context.Context, ex traffic.ObservedExchange, tmpl string, body []byte, normalizer *HostPathNormalizer) ([]Signal, []DiscoveredRoute, []string) {
	var sm sourceMapV3
	if json.Unmarshal(body, &sm) != nil || sm.Version != 3 || len(sm.Sources) == 0 {
		return nil, nil, nil
	}

	var signals []Signal
	var routes []DiscoveredRoute
	var gqlDocs []string
	var privSources []string
	for _, src := range sm.Sources {
		low := strings.ToLower(src)
		if strings.Contains(low, "node_modules") {
			continue
		}
		if strings.Contains(low, "admin") || strings.Contains(low, "internal") || strings.Contains(low, "auth") || strings.Contains(low, "billing") {
			if len(privSources) < 8 {
				privSources = append(privSources, src)
			}
		}
	}

	budget := maxSourceMapContentBudget
	var minedSignals []Signal
	for i, content := range sm.SourcesContent {
		if ctx.Err() != nil || budget <= 0 {
			break
		}
		if i < len(sm.Sources) && strings.Contains(strings.ToLower(sm.Sources[i]), "node_modules") {
			continue
		}
		if content == "" {
			continue
		}
		if len(content) > budget {
			content = content[:budget]
		}
		budget -= len(content)
		sigs, rts, gqs := analyzeJSExchange(ctx, ex, tmpl, []byte(content), normalizer)
		minedSignals = append(minedSignals, sigs...)
		for _, r := range rts {
			if len(routes) < maxJSRoutesPerFile {
				r.Source = "sourcemap"
				routes = append(routes, r)
			}
		}
		gqlDocs = append(gqlDocs, gqs...)
	}

	if len(privSources) > 0 || len(minedSignals) > 0 || len(routes) > 0 {
		signals = append(signals, minedSignals...)
		if len(privSources) > 0 {
			signals = append(signals, Signal{
				TaskID:          ex.TaskID,
				RuleID:          "sourcemap_internal_sources_exposed",
				Category:        "sourcemap",
				Severity:        SeverityMedium,
				Host:            ex.Host,
				Method:          ex.Method,
				URLTemplate:     tmpl,
				Title:           "Production JS SourceMap exposes internal application modules",
				Detail:          "SourceMap v3 reveals internal/admin source paths and client logic; inspect recovered routes and secrets.",
				EvidencePreview: strings.Join(privSources, ", "),
				ExchangeID:      ex.ID,
				Metadata:        map[string]any{"sources": privSources, "recovered_routes": len(routes)},
			})
		}
	}
	return signals, routes, gqlDocs
}

func mapKeysSorted(m map[string]bool, limit int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// Deterministic short sort without importing sort for tiny slices.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if len(out) > limit {
		return out[:limit]
	}
	return out
}
