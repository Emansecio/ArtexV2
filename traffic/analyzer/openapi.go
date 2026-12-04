package analyzer

import (
	"encoding/json"
	"net/url"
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
	method      string
	tmpl        string
	rawPath     string
	unauthed    bool
	privileged  bool
	readOnlyFld []string
}

type hostOpenAPISpec struct {
	basePath string
	routes   map[string]parsedOpenAPIRoute // key: METHOD + " " + tmpl
}

// hostSurfaceTracker records observed routes per host and diffs them 4 ways
// against any OpenAPI 3.0/3.1 or Swagger 2.0 specification seen on that host.
type hostSurfaceTracker struct {
	mu       sync.Mutex
	observed map[string]map[string]map[string]bool // host -> tmpl -> method -> true
	specs    map[string]*hostOpenAPISpec
}

func newHostSurfaceTracker() *hostSurfaceTracker {
	return &hostSurfaceTracker{
		observed: make(map[string]map[string]map[string]bool),
		specs:    make(map[string]*hostOpenAPISpec),
	}
}

func taskHostScopeKey(taskID, host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	return strings.TrimSpace(taskID) + "\x00" + h
}

func (h *hostSurfaceTracker) recordObserved(taskID, host, method, tmpl string) (shadow bool, hasSpec bool) {
	scopeKey := taskHostScopeKey(taskID, host)
	method = strings.ToUpper(strings.TrimSpace(method))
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
	methods := byTmpl[tmpl]
	if methods == nil {
		methods = make(map[string]bool)
		byTmpl[tmpl] = methods
	}
	methods[method] = true

	spec := h.specs[scopeKey]
	if spec == nil {
		return false, false
	}
	if _, ok := spec.routes[method+" "+tmpl]; !ok {
		return true, true
	}
	return false, true
}

func (h *hostSurfaceTracker) setSpecAndDiff(ex traffic.ObservedExchange, spec *hostOpenAPISpec, specTmpl string) ([]Signal, []DiscoveredRoute) {
	scopeKey := taskHostScopeKey(ex.TaskID, ex.Host)
	h.mu.Lock()
	h.specs[scopeKey] = spec
	obs := h.observed[scopeKey]
	obsCopy := make(map[string]map[string]bool, len(obs))
	for t, ms := range obs {
		mc := make(map[string]bool, len(ms))
		for m := range ms {
			mc[m] = true
		}
		obsCopy[t] = mc
	}
	h.mu.Unlock()

	var signals []Signal
	var routes []DiscoveredRoute
	var specOnlyPriv []string
	var untestedMethods []string
	var readOnlyHits []string

	scheme := "https"
	if u, err := url.Parse(ex.URL); err == nil && u.Scheme != "" {
		scheme = u.Scheme
	}

	for _, r := range spec.routes {
		observedMethods := obsCopy[r.tmpl]
		if !observedMethods[r.method] {
			if len(routes) < maxOpenAPISpecRouteEmit {
				routes = append(routes, DiscoveredRoute{
					TaskID:   ex.TaskID,
					Host:     ex.Host,
					URL:      scheme + "://" + ex.Host + r.rawPath,
					Method:   r.method,
					Source:   "openapi",
					Priority: r.privileged || r.unauthed || len(r.readOnlyFld) > 0,
				})
			}
			if len(observedMethods) > 0 {
				if len(untestedMethods) < 8 {
					untestedMethods = append(untestedMethods, r.method+" "+r.tmpl)
				}
			} else if r.privileged || r.unauthed {
				if len(specOnlyPriv) < 8 {
					specOnlyPriv = append(specOnlyPriv, r.method+" "+r.tmpl)
				}
			}
		}
		if len(r.readOnlyFld) > 0 && len(readOnlyHits) < 6 {
			readOnlyHits = append(readOnlyHits, r.method+" "+r.tmpl+" ("+strings.Join(r.readOnlyFld, ",")+")")
		}
	}

	// Way 2: traffic routes already observed that are undocumented in spec (Shadow APIs).
	var shadowList []string
	for tmpl, ms := range obsCopy {
		if strings.HasSuffix(tmpl, ".js") || strings.HasSuffix(tmpl, ".css") || strings.HasSuffix(tmpl, ".html") {
			continue
		}
		for m := range ms {
			if _, ok := spec.routes[m+" "+tmpl]; !ok && (strings.Contains(tmpl, "/api") || strings.Contains(tmpl, "/v") || strings.Contains(tmpl, "/admin") || strings.Contains(tmpl, "/internal")) {
				if len(shadowList) < 8 {
					shadowList = append(shadowList, m+" "+tmpl)
				}
			}
		}
	}

	if len(specOnlyPriv) > 0 {
		signals = append(signals, Signal{
			TaskID:          ex.TaskID,
			RuleID:          "openapi_untested_privileged_routes",
			Category:        "openapi",
			Severity:        SeverityMedium,
			Host:            ex.Host,
			Method:          ex.Method,
			URLTemplate:     specTmpl,
			Title:           "OpenAPI spec exposes untested privileged/unauthenticated operations",
			Detail:          "Specification declares high-value or security:[] routes not observed in traffic.",
			EvidencePreview: strings.Join(specOnlyPriv, "; "),
			ExchangeID:      ex.ID,
			Metadata:        map[string]any{"routes": specOnlyPriv},
		})
	}
	if len(untestedMethods) > 0 {
		signals = append(signals, Signal{
			TaskID:          ex.TaskID,
			RuleID:          "openapi_untested_http_methods",
			Category:        "openapi",
			Severity:        SeverityMedium,
			Host:            ex.Host,
			Method:          ex.Method,
			URLTemplate:     specTmpl,
			Title:           "OpenAPI declares untested HTTP methods on observed endpoints",
			Detail:          "Endpoints observed with one method also support additional verbs in the OpenAPI spec.",
			EvidencePreview: strings.Join(untestedMethods, "; "),
			ExchangeID:      ex.ID,
		})
	}
	if len(shadowList) > 0 {
		signals = append(signals, Signal{
			TaskID:          ex.TaskID,
			RuleID:          "openapi_shadow_api_routes",
			Category:        "openapi",
			Severity:        SeverityMedium,
			Host:            ex.Host,
			Method:          ex.Method,
			URLTemplate:     specTmpl,
			Title:           "Shadow API routes observed outside OpenAPI specification",
			Detail:          "Live traffic hits API paths absent from the documented OpenAPI contract (OWASP API9).",
			EvidencePreview: strings.Join(shadowList, "; "),
			ExchangeID:      ex.ID,
		})
	}
	if len(readOnlyHits) > 0 {
		signals = append(signals, Signal{
			TaskID:          ex.TaskID,
			RuleID:          "openapi_bopla_readonly_fields",
			Category:        "mass_assignment",
			Severity:        SeverityMedium,
			Host:            ex.Host,
			Method:          ex.Method,
			URLTemplate:     specTmpl,
			Title:           "OpenAPI schema defines readOnly/privileged properties for mass-assignment testing",
			Detail:          "Schemas contain readOnly or privileged properties (role, plan, status, balance) suitable for OWASP API3 BOPLA verification.",
			EvidencePreview: strings.Join(readOnlyHits, "; "),
			ExchangeID:      ex.ID,
		})
	}
	return signals, routes
}

func isLikelyOpenAPI(ex traffic.ObservedExchange, body []byte) bool {
	if len(body) < 16 {
		return false
	}
	u, err := url.Parse(ex.URL)
	if err == nil {
		low := strings.ToLower(u.Path)
		for _, p := range []string{"openapi", "swagger", "api-docs"} {
			if strings.Contains(low, p) {
				return true
			}
		}
	}
	head := strings.ToLower(string(body[:min(768, len(body))]))
	return (strings.Contains(head, `"openapi"`) || strings.Contains(head, `"swagger"`) || strings.Contains(head, "openapi:") || strings.Contains(head, "swagger:")) &&
		(strings.Contains(head, `"paths"`) || strings.Contains(head, "paths:"))
}

// parseOpenAPIStructural decodes JSON/YAML Swagger 2.0 or OpenAPI 3.0/3.1 documents.
// Security invariant: $ref resolution is strictly limited to internal JSON pointers
// ("#/..."), preventing external HTTP/file SSRF and LFI, with cycle & depth caps.
func parseOpenAPIStructural(body []byte, normalizer *HostPathNormalizer, host string) (*hostOpenAPISpec, bool) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		if yaml.Unmarshal(body, &doc) != nil {
			return nil, false
		}
	}
	if doc == nil {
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
	out := &hostOpenAPISpec{
		basePath: basePath,
		routes:   make(map[string]parsedOpenAPIRoute),
	}

	for rawP, pathItemRaw := range pathsRaw {
		pathItem, ok := asStringMap(resolveInternalRef(doc, pathItemRaw, 0, map[string]bool{}))
		if !ok {
			continue
		}
		fullPath := basePath + "/" + strings.TrimLeft(rawP, "/")
		// Authoritative OpenAPI specs already use typed parameter templates; do not
		// mutate the adaptive slug trie while parsing specs (which would collapse >8
		// sibling REST resources under /api/v1/ into {slug}).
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
			upperMethod := strings.ToUpper(method)
			unauthed := hasEmptySecurityOverride(op)
			roFields := collectBOPLASchemaFields(doc, op)
			out.routes[upperMethod+" "+tmpl] = parsedOpenAPIRoute{
				method:      upperMethod,
				tmpl:        tmpl,
				rawPath:     fullPath,
				unauthed:    unauthed,
				privileged:  isHighInterestRoute(fullPath),
				readOnlyFld: roFields,
			}
		}
	}
	if len(out.routes) == 0 {
		return nil, false
	}
	return out, true
}

func hasEmptySecurityOverride(op map[string]any) bool {
	sec, ok := op["security"].([]any)
	if !ok {
		return false
	}
	for _, entry := range sec {
		if m, ok := asStringMap(entry); ok && len(m) == 0 {
			return true
		}
	}
	return false
}

func collectBOPLASchemaFields(root, op map[string]any) []string {
	found := make(map[string]bool)
	inspectSchema := func(schemaAny any) {
		collectSchemaProps(root, schemaAny, 0, map[string]bool{}, found)
	}
	if rb, ok := asStringMap(resolveInternalRef(root, op["requestBody"], 0, map[string]bool{})); ok {
		if content, ok := asStringMap(rb["content"]); ok {
			for _, mediaRaw := range content {
				if media, ok := asStringMap(mediaRaw); ok {
					inspectSchema(media["schema"])
				}
			}
		}
	}
	if params, ok := op["parameters"].([]any); ok {
		for _, pRaw := range params {
			if p, ok := asStringMap(resolveInternalRef(root, pRaw, 0, map[string]bool{})); ok {
				if p["in"] == "body" {
					inspectSchema(p["schema"])
				}
			}
		}
	}
	return mapKeysSorted(found, 6)
}

func collectSchemaProps(root any, node any, depth int, visited map[string]bool, found map[string]bool) {
	if depth >= maxOpenAPIRefDepth || len(found) >= 8 {
		return
	}
	resolved := resolveInternalRef(root, node, depth, visited)
	m, ok := asStringMap(resolved)
	if !ok {
		return
	}
	if props, ok := asStringMap(m["properties"]); ok {
		for propName, propSchemaRaw := range props {
			pm, ok := asStringMap(resolveInternalRef(root, propSchemaRaw, depth+1, visited))
			if !ok {
				continue
			}
			ro, _ := pm["readOnly"].(bool)
			if ro || boplaKeys[strings.ToLower(propName)] {
				found[propName] = true
			}
			collectSchemaProps(root, pm, depth+1, visited, found)
		}
	}
	for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
		if arr, ok := m[comb].([]any); ok {
			for _, item := range arr {
				collectSchemaProps(root, item, depth+1, visited, found)
			}
		}
	}
}

// resolveInternalRef resolves ONLY local JSON Pointers ("#/...") within root.
// Any external URL, file path, or cyclic/over-deep reference stops safely.
func resolveInternalRef(root, val any, depth int, visited map[string]bool) any {
	if depth >= maxOpenAPIRefDepth {
		return val
	}
	m, ok := asStringMap(val)
	if !ok {
		return val
	}
	ref, hasRef := m["$ref"].(string)
	if !hasRef || ref == "" {
		return val
	}
	// Anti-SSRF / anti-LFI: strictly internal JSON Pointer only.
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	if visited[ref] {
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
			ks, ok := k.(string)
			if ok {
				out[ks] = val
			}
		}
		return out, true
	default:
		return nil, false
	}
}
