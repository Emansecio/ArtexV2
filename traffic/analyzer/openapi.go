package analyzer

import (
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"gopkg.in/yaml.v3"
)

const (
	maxOpenAPIRefDepth      = 8
	maxHostObservedRoutes   = 2048
	maxOpenAPISpecRouteEmit = 40
)

type parsedOpenAPIRoute struct {
	method, tmpl, rawPath         string
	unauthed, privileged, hasBody bool
	readOnlyFld                   []string
	bodyFields                    []string
}

type hostOpenAPISpec struct {
	basePath string
	routes   map[string]parsedOpenAPIRoute
}

type hostSurfaceTracker struct {
	mu       sync.Mutex
	observed map[string]map[string]map[string]bool
	specs    map[string]*hostOpenAPISpec
}

func newHostSurfaceTracker() *hostSurfaceTracker {
	return &hostSurfaceTracker{observed: make(map[string]map[string]map[string]bool), specs: make(map[string]*hostOpenAPISpec)}
}

func taskHostScopeKey(taskID, host string) string {
	if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
		return strings.TrimSpace(taskID) + "\x00" + h
	}
	return ""
}

func (h *hostSurfaceTracker) recordObserved(taskID, host, method, tmpl string) (shadow, hasSpec bool) {
	scopeKey, method := taskHostScopeKey(taskID, host), strings.ToUpper(strings.TrimSpace(method))
	if scopeKey == "" || method == "" || tmpl == "" {
		return false, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	byTmpl := h.observed[scopeKey]
	if byTmpl == nil {
		if len(h.observed) >= 256 {
			return false, false
		}
		byTmpl = make(map[string]map[string]bool)
		h.observed[scopeKey] = byTmpl
	}
	if _, exists := byTmpl[tmpl]; !exists && len(byTmpl) >= maxHostObservedRoutes {
		return false, h.specs[scopeKey] != nil
	}
	if byTmpl[tmpl] == nil {
		byTmpl[tmpl] = make(map[string]bool)
	}
	byTmpl[tmpl][method] = true
	spec := h.specs[scopeKey]
	if spec == nil {
		return false, false
	}
	_, documented := spec.routes[method+" "+tmpl]
	return !documented, true
}

func (h *hostSurfaceTracker) setSpecAndDiff(ex traffic.ObservedExchange, spec *hostOpenAPISpec, specTmpl string) (signals []Signal, routes []DiscoveredRoute) {
	scopeKey := taskHostScopeKey(ex.TaskID, ex.Host)
	h.mu.Lock()
	h.specs[scopeKey] = spec
	obsCopy := make(map[string]map[string]bool, len(h.observed[scopeKey]))
	for t, ms := range h.observed[scopeKey] {
		obsCopy[t] = maps.Clone(ms)
	}
	h.mu.Unlock()

	scheme := "https"
	if u, err := url.Parse(ex.URL); err == nil && u.Scheme != "" {
		scheme = u.Scheme
	}
	var specOnlyPriv, untestedMethods, readOnlyHits, shadowList []string
	for _, r := range spec.routes {
		observedMethods := obsCopy[r.tmpl]
		if !observedMethods[r.method] {
			if len(routes) < maxOpenAPISpecRouteEmit {
				routes = append(routes, DiscoveredRoute{
					TaskID: ex.TaskID, Host: ex.Host, URL: scheme + "://" + ex.Host + r.rawPath,
					Method: r.method, Source: "openapi",
					Priority: r.privileged || r.unauthed || len(r.readOnlyFld) > 0,
				})
			}
			if len(observedMethods) > 0 && len(untestedMethods) < 8 {
				untestedMethods = append(untestedMethods, r.method+" "+r.tmpl)
			} else if len(observedMethods) == 0 && (r.privileged || r.unauthed) && len(specOnlyPriv) < 8 {
				// handled above
				specOnlyPriv = append(specOnlyPriv, r.method+" "+r.tmpl)
			}
		}
		if len(r.readOnlyFld) > 0 && len(readOnlyHits) < 6 {
			readOnlyHits = append(readOnlyHits, r.method+" "+r.tmpl+" ("+strings.Join(r.readOnlyFld, ",")+")")
		}
	}
	var privCallTemplates, methodCallTemplates []map[string]any
	routeKeys := slices.Sorted(maps.Keys(spec.routes))
	for _, k := range routeKeys {
		r := spec.routes[k]
		if obsCopy[r.tmpl][r.method] {
			continue
		}
		observed := len(obsCopy[r.tmpl]) > 0
		if !r.privileged && !r.unauthed {
			if !observed || (!r.hasBody && len(r.bodyFields) == 0 && len(r.readOnlyFld) == 0) {
				continue
			}
		}
		tpl := map[string]any{
			"method": r.method,
			"path":   r.rawPath,
			"headers": map[string]string{
				"Accept": "application/json",
			},
		}
		if r.method == "POST" || r.method == "PUT" || r.method == "PATCH" {
			tpl["headers"].(map[string]string)["Content-Type"] = "application/json"
			bodyObj := map[string]any{}
			for _, f := range r.bodyFields {
				bodyObj[f] = "test"
			}
			for _, f := range r.readOnlyFld {
				bodyObj[f] = "test"
			}
			if raw, err := json.Marshal(bodyObj); err == nil {
				tpl["body"] = string(raw)
			}
		}
		if !observed {
			if len(privCallTemplates) < 15 {
				privCallTemplates = append(privCallTemplates, tpl)
			}
		} else {
			if len(methodCallTemplates) < 15 {
				methodCallTemplates = append(methodCallTemplates, tpl)
			}
		}
	}
	privMeta := map[string]any{"routes": specOnlyPriv}
	if len(privCallTemplates) > 0 {
		privMeta["call_templates"] = privCallTemplates
	}
	var methodMeta map[string]any
	if len(methodCallTemplates) > 0 {
		methodMeta = map[string]any{"call_templates": methodCallTemplates}
	}
	for tmpl, ms := range obsCopy {
		if strings.HasSuffix(tmpl, ".js") || strings.HasSuffix(tmpl, ".css") || strings.HasSuffix(tmpl, ".html") || !isShadowAPIPath(tmpl) {
			continue
		}
		for m := range ms {
			if _, ok := spec.routes[m+" "+tmpl]; !ok && len(shadowList) < 8 {
				shadowList = append(shadowList, m+" "+tmpl)
			}
		}
	}

	for _, s := range []struct {
		items                    []string
		rule, cat, title, detail string
		meta                     map[string]any
	}{
		{specOnlyPriv, "openapi_untested_privileged_routes", "openapi", "OpenAPI spec exposes untested privileged/unauthenticated operations", "Specification declares high-value or security:[] routes not observed in traffic.", privMeta},
		{untestedMethods, "openapi_untested_http_methods", "openapi", "OpenAPI declares untested HTTP methods on observed endpoints", "Endpoints observed with one method also support additional verbs in the OpenAPI spec.", methodMeta},
		{shadowList, "openapi_shadow_api_routes", "openapi", "Shadow API routes observed outside OpenAPI specification", "Live traffic hits API paths absent from the documented OpenAPI contract (OWASP API9).", nil},
		{readOnlyHits, "openapi_bopla_readonly_fields", "mass_assignment", "OpenAPI schema defines readOnly/privileged properties for mass-assignment testing", "Schemas contain readOnly or privileged properties (role, plan, status, balance) suitable for OWASP API3 BOPLA verification.", nil},
	} {
		if len(s.items) > 0 {
			signals = append(signals, newSignal(ex, specTmpl, s.rule, s.cat, SeverityMedium, s.title, s.detail, strings.Join(s.items, "; "), s.meta))
		}
	}
	return signals, routes
}

func isLikelyOpenAPI(ex traffic.ObservedExchange, body []byte) bool {
	if len(body) < 16 {
		return false
	}
	if u, err := url.Parse(ex.URL); err == nil {
		low := strings.ToLower(u.Path)
		if strings.Contains(low, "openapi") || strings.Contains(low, "swagger") || strings.Contains(low, "api-docs") {
			return true
		}
	}
	head := strings.ToLower(string(body[:min(768, len(body))]))
	return (strings.Contains(head, `"openapi"`) || strings.Contains(head, `"swagger"`) || strings.Contains(head, "openapi:") || strings.Contains(head, "swagger:")) &&
		(strings.Contains(head, `"paths"`) || strings.Contains(head, "paths:"))
}

// parseOpenAPIStructural decodes JSON/YAML Swagger 2.0 or OpenAPI 3.0/3.1 with
// strictly internal JSON-Pointer $ref resolution ("#/...") and cycle/depth caps.
func parseOpenAPIStructural(body []byte, normalizer *HostPathNormalizer, host string) (*hostOpenAPISpec, bool) {
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil && yaml.Unmarshal(body, &doc) != nil || doc == nil {
		return nil, false
	}
	_, hasOAI := doc["openapi"]
	_, hasSwagger := doc["swagger"]
	pathsRaw, hasPaths := asStringMap(doc["paths"])
	if (!hasOAI && !hasSwagger) || !hasPaths {
		return nil, false
	}
	basePath, _ := doc["basePath"].(string)
	basePath = strings.TrimRight(basePath, "/")
	out := &hostOpenAPISpec{basePath: basePath, routes: make(map[string]parsedOpenAPIRoute)}

	for rawP, pathItemRaw := range pathsRaw {
		pathItem, ok := asStringMap(resolveInternalRef(doc, pathItemRaw, 0, map[string]bool{}))
		if !ok {
			continue
		}
		fullPath := basePath + "/" + strings.TrimLeft(rawP, "/")
		// Authoritative OpenAPI specs already use typed parameter templates; avoid mutating the slug trie.
		tmpl := db.TemplatePath(fullPath)
		for _, method := range []string{"get", "post", "put", "patch", "delete", "options", "head"} {
			opRaw, exists := pathItem[method]
			if !exists {
				continue
			}
			op, ok := asStringMap(resolveInternalRef(doc, opRaw, 0, map[string]bool{}))
			if !ok {
				continue
			}
			upper := strings.ToUpper(method)
			roFields, bodyFields, hasBody := collectOpenAPIBodyMetadata(doc, op)
			out.routes[upper+" "+tmpl] = parsedOpenAPIRoute{
				method: upper, tmpl: tmpl, rawPath: fullPath,
				unauthed: hasEmptySecurityOverride(op), privileged: isHighInterestRoute(fullPath),
				hasBody: hasBody, readOnlyFld: roFields, bodyFields: bodyFields,
			}
		}
	}
	return out, len(out.routes) > 0
}

func hasEmptySecurityOverride(op map[string]any) bool {
	sec, _ := op["security"].([]any)
	for _, entry := range sec {
		if m, ok := asStringMap(entry); ok && len(m) == 0 {
			return true
		}
	}
	return false
}

func collectOpenAPIBodyMetadata(root, op map[string]any) (roFields, bodyFields []string, hasBody bool) {
	roFound := make(map[string]bool)
	allFound := make(map[string]bool)
	inspect := func(s any) {
		if s != nil {
			hasBody = true
		}
		collectSchemaPropsWithAll(root, s, 0, map[string]bool{}, roFound, allFound)
	}
	if rb, ok := asStringMap(resolveInternalRef(root, op["requestBody"], 0, map[string]bool{})); ok {
		hasBody = true
		if content, ok := asStringMap(rb["content"]); ok {
			for _, mediaRaw := range content {
				if media, ok := asStringMap(mediaRaw); ok {
					inspect(media["schema"])
				}
			}
		}
	}
	if params, ok := op["parameters"].([]any); ok {
		for _, pRaw := range params {
			if p, ok := asStringMap(resolveInternalRef(root, pRaw, 0, map[string]bool{})); ok && p["in"] == "body" {
				hasBody = true
				inspect(p["schema"])
			}
		}
	}
	return mapKeysSorted(roFound, 6), mapKeysSorted(allFound, 8), hasBody
}

func collectBOPLASchemaFields(root, op map[string]any) []string {
	ro, _, _ := collectOpenAPIBodyMetadata(root, op)
	return ro
}

func collectSchemaProps(root, node any, depth int, visited, found map[string]bool) {
	collectSchemaPropsWithAll(root, node, depth, visited, found, nil)
}

func collectSchemaPropsWithAll(root, node any, depth int, visited, roFound, allFound map[string]bool) {
	if depth >= maxOpenAPIRefDepth || len(roFound) >= 8 {
		return
	}
	m, ok := asStringMap(resolveInternalRef(root, node, depth, visited))
	if !ok {
		return
	}
	if props, ok := asStringMap(m["properties"]); ok {
		for propName, propSchemaRaw := range props {
			if allFound != nil && len(allFound) < 12 {
				allFound[propName] = true
			}
			pm, ok := asStringMap(resolveInternalRef(root, propSchemaRaw, depth+1, visited))
			if !ok {
				continue
			}
			if ro, _ := pm["readOnly"].(bool); ro || boplaKeys[strings.ToLower(propName)] {
				roFound[propName] = true
			}
			collectSchemaPropsWithAll(root, pm, depth+1, visited, roFound, allFound)
		}
	}
	for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
		if arr, ok := m[comb].([]any); ok {
			for _, item := range arr {
				collectSchemaPropsWithAll(root, item, depth+1, visited, roFound, allFound)
			}
		}
	}
}

func resolveInternalRef(root, val any, depth int, visited map[string]bool) any {
	if depth >= maxOpenAPIRefDepth {
		return val
	}
	m, ok := asStringMap(val)
	if !ok {
		return val
	}
	ref, _ := m["$ref"].(string)
	if ref == "" {
		return val
	}
	// Anti-SSRF / anti-LFI: strictly internal JSON Pointer only.
	if !strings.HasPrefix(ref, "#/") || visited[ref] {
		return nil
	}
	visited[ref] = true
	defer delete(visited, ref)
	cur := root
	for _, seg := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		seg = strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
		cm, ok := asStringMap(cur)
		if !ok {
			return nil
		}
		next, exists := cm[seg]
		if !exists {
			return nil
		}
		cur = next
	}
	return resolveInternalRef(root, cur, depth+1, visited)
}

func asStringMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			if ks, ok := k.(string); ok {
				out[ks] = val
			}
		}
		return out, true
	}
	return nil, false
}
