package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/traffic"
	"golang.org/x/net/html"
)

const (
	maxHTMLTrackedHosts  = 256
	maxHTMLFieldsPerHost = 512
	maxHTMLRoutesPerPage = 60
	maxHTMLBodyKeysDepth = 8
	maxHTMLBodyKeysCount = 256
)

// ignoredHTMLPlumbingFields excludes standard anti-CSRF and framework view-state
// hidden tokens from request correlation so normal form submissions do not fire
// false-positive mass-assignment signals.
var ignoredHTMLPlumbingFields = map[string]bool{
	"_csrf":                      true,
	"csrf":                       true,
	"csrf_token":                 true,
	"csrftoken":                  true,
	"csrfmiddlewaretoken":        true,
	"_token":                     true,
	"authenticity_token":         true,
	"__requestverificationtoken": true,
	"xsrf":                       true,
	"xsrf_token":                 true,
	"__viewstate":                true,
	"__viewstategenerator":       true,
	"__eventvalidation":          true,
	"__eventtarget":              true,
	"__eventargument":            true,
	"utf8":                       true,
}

type recordedHTMLField struct {
	name       string
	kind       string // "hidden", "readonly", "disabled"
	formAction string
	sourceURL  string
}

type htmlFieldTracker struct {
	mu    sync.Mutex
	hosts map[string]map[string]recordedHTMLField // lower(host) -> lower(fieldName) -> field
}

func newHTMLFieldTracker() *htmlFieldTracker {
	return &htmlFieldTracker{
		hosts: make(map[string]map[string]recordedHTMLField),
	}
}

func (t *htmlFieldTracker) record(host string, fields []recordedHTMLField) {
	if t == nil || len(fields) == 0 {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	byField := t.hosts[host]
	if byField == nil {
		if len(t.hosts) >= maxHTMLTrackedHosts {
			return
		}
		byField = make(map[string]recordedHTMLField)
		t.hosts[host] = byField
	}

	for _, f := range fields {
		name := strings.TrimSpace(f.name)
		if name == "" || len(name) > 128 {
			continue
		}
		low := strings.ToLower(name)
		if ignoredHTMLPlumbingFields[low] {
			continue
		}
		if _, exists := byField[low]; !exists && len(byField) >= maxHTMLFieldsPerHost {
			break
		}
		f.name = name
		byField[low] = f
	}
}

func (t *htmlFieldTracker) match(host string, keys []string) []recordedHTMLField {
	if t == nil || len(keys) == 0 {
		return nil
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	byField := t.hosts[host]
	if len(byField) == 0 {
		return nil
	}

	seen := make(map[string]bool)
	var out []recordedHTMLField
	for _, k := range keys {
		low := strings.ToLower(strings.TrimSpace(k))
		if low == "" || seen[low] {
			continue
		}
		if rec, ok := byField[low]; ok {
			seen[low] = true
			out = append(out, rec)
			if len(out) >= 16 {
				break
			}
		}
	}
	return out
}

func (t *htmlFieldTracker) countForHost(host string) int {
	if t == nil {
		return 0
	}
	host = strings.ToLower(strings.TrimSpace(host))
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.hosts[host])
}

func isLikelyHTML(ex traffic.ObservedExchange) bool {
	ct := strings.ToLower(strings.TrimSpace(ex.ContentType))
	if ct == "" {
		ct = strings.ToLower(strings.TrimSpace(ex.RespHeader.Get("Content-Type")))
	}
	return strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml")
}

type htmlFormState struct {
	actionRaw  string
	fullURL    string
	cleanPath  string
	method     string
	params     []map[string]any
	privileged map[string]string // lower(name) -> display name
}

func analyzeHTMLResponse(ctx context.Context, ex traffic.ObservedExchange, tmpl string, body []byte, normalizer *HostPathNormalizer, tracker *htmlFieldTracker) ([]Signal, []DiscoveredRoute) {
	if len(body) == 0 {
		return nil, nil
	}

	var (
		signals         []Signal
		routes          []DiscoveredRoute
		seenRoutes      = make(map[string]bool)
		recorded        []recordedHTMLField
		loosePrivileged = make(map[string]string)
		activeForm      *htmlFormState
	)

	flushForm := func(f *htmlFormState) {
		if f == nil {
			return
		}
		if f.fullURL != "" && f.cleanPath != "" && len(routes) < maxHTMLRoutesPerPage {
			key := f.method + " " + f.cleanPath
			if !seenRoutes[key] {
				seenRoutes[key] = true
				if normalizer != nil {
					_ = normalizer.Normalize(ex.Host, f.cleanPath)
				}
				routes = append(routes, DiscoveredRoute{
					TaskID:   ex.TaskID,
					Host:     ex.Host,
					URL:      f.fullURL,
					Method:   f.method,
					Source:   "html_form",
					Params:   f.params,
					Priority: isHighInterestRoute(f.cleanPath) || len(f.privileged) > 0,
				})
			}
		}
		if len(f.privileged) > 0 {
			actionDesc := f.cleanPath
			if actionDesc == "" {
				actionDesc = tmpl
			}
			privNames := sortedMapValues(f.privileged, 10)
			signals = append(signals, Signal{
				TaskID:          ex.TaskID,
				RuleID:          "html_hidden_field_mass_assignment",
				Category:        "mass_assignment",
				Severity:        SeverityMedium,
				Host:            ex.Host,
				Method:          ex.Method,
				URLTemplate:     tmpl,
				Title:           "HTML form exposes privileged hidden/readonly field(s) (" + strings.Join(privNames, ", ") + ")",
				Detail:          "HTML DOM form contains privileged BOPLA attribute(s) in hidden, readonly, or disabled fields; test Mass Assignment by modifying or submitting these fields on the form target.",
				EvidencePreview: "form=" + f.method + " " + actionDesc + " fields=" + strings.Join(privNames, ","),
				ExchangeID:      ex.ID,
				Metadata: map[string]any{
					"fields":      privNames,
					"form_action": actionDesc,
					"form_method": f.method,
					"source":      "html_dom",
				},
			})
		}
	}

	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.EndTagToken:
			tn, _ := z.TagName()
			if string(tn) == "form" && activeForm != nil {
				flushForm(activeForm)
				activeForm = nil
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			tn, hasAttr := z.TagName()
			tag := string(tn)
			switch tag {
			case "form":
				if activeForm != nil {
					flushForm(activeForm)
				}
				var actionAttr, methodAttr string
				for hasAttr {
					k, v, more := z.TagAttr()
					switch string(k) {
					case "action":
						actionAttr = string(v)
					case "method":
						methodAttr = string(v)
					}
					hasAttr = more
				}
				method := normalizeHTMLFormMethod(methodAttr)
				fullURL, cleanP, _ := cleanHTMLFormAction(ex.URL, actionAttr)
				activeForm = &htmlFormState{
					actionRaw:  strings.TrimSpace(actionAttr),
					fullURL:    fullURL,
					cleanPath:  cleanP,
					method:     method,
					privileged: make(map[string]string),
				}
			case "input", "select", "textarea":
				var nameAttr, typeAttr string
				var hasReadonly, hasDisabled bool
				for hasAttr {
					k, v, more := z.TagAttr()
					switch string(k) {
					case "name":
						nameAttr = strings.TrimSpace(string(v))
					case "type":
						typeAttr = strings.TrimSpace(string(v))
					case "readonly":
						hasReadonly = true
					case "disabled":
						hasDisabled = true
					}
					hasAttr = more
				}
				if nameAttr == "" {
					continue
				}
				kind := ""
				if tag == "input" && strings.EqualFold(typeAttr, "hidden") {
					kind = "hidden"
				} else if hasReadonly {
					kind = "readonly"
				} else if hasDisabled {
					kind = "disabled"
				}
				if activeForm != nil && len(activeForm.params) < 64 {
					loc := "query"
					if activeForm.method != "GET" {
						loc = "body"
					}
					activeForm.params = append(activeForm.params, map[string]any{
						"location": loc,
						"name":     nameAttr,
					})
				}
				if kind == "" {
					continue
				}
				formAct := tmpl
				if activeForm != nil && activeForm.cleanPath != "" {
					formAct = activeForm.cleanPath
				}
				recorded = append(recorded, recordedHTMLField{
					name:       nameAttr,
					kind:       kind,
					formAction: formAct,
					sourceURL:  ex.URL,
				})
				low := strings.ToLower(nameAttr)
				if boplaKeys[low] {
					if activeForm != nil {
						activeForm.privileged[low] = nameAttr
					} else {
						loosePrivileged[low] = nameAttr
					}
				}
			}
		}
	}

	if activeForm != nil {
		flushForm(activeForm)
	}
	if len(loosePrivileged) > 0 {
		privNames := sortedMapValues(loosePrivileged, 10)
		signals = append(signals, Signal{
			TaskID:          ex.TaskID,
			RuleID:          "html_hidden_field_mass_assignment",
			Category:        "mass_assignment",
			Severity:        SeverityMedium,
			Host:            ex.Host,
			Method:          ex.Method,
			URLTemplate:     tmpl,
			Title:           "HTML DOM exposes privileged hidden/readonly field(s) (" + strings.Join(privNames, ", ") + ")",
			Detail:          "HTML response contains privileged BOPLA attribute(s) in hidden, readonly, or disabled fields; test Mass Assignment by submitting these fields on state-changing requests.",
			EvidencePreview: "page=" + tmpl + " fields=" + strings.Join(privNames, ","),
			ExchangeID:      ex.ID,
			Metadata: map[string]any{
				"fields": privNames,
				"source": "html_dom",
			},
		})
	}

	if tracker != nil && len(recorded) > 0 {
		tracker.record(taskHostScopeKey(ex.TaskID, ex.Host), recorded)
	}
	return signals, routes
}

func correlateRequestWithHTMLFields(ex traffic.ObservedExchange, tmpl string, reqBody []byte, tracker *htmlFieldTracker) []Signal {
	if tracker == nil || len(reqBody) == 0 || ex.Host == "" {
		return nil
	}
	keys := extractRequestPayloadKeys(ex.ReqHeader.Get("Content-Type"), reqBody)
	if len(keys) == 0 {
		return nil
	}
	matched := tracker.match(taskHostScopeKey(ex.TaskID, ex.Host), keys)
	if len(matched) == 0 {
		return nil
	}

	names := make([]string, 0, len(matched))
	descs := make([]string, 0, len(matched))
	metaMatches := make([]map[string]string, 0, len(matched))
	for _, m := range matched {
		names = append(names, m.name)
		descs = append(descs, m.name+" ["+m.kind+"]")
		metaMatches = append(metaMatches, map[string]string{
			"name":        m.name,
			"kind":        m.kind,
			"form_action": m.formAction,
		})
	}

	return []Signal{{
		TaskID:          ex.TaskID,
		RuleID:          "html_hidden_field_mass_assignment",
		Category:        "mass_assignment",
		Severity:        SeverityMedium,
		Host:            ex.Host,
		Method:          ex.Method,
		URLTemplate:     tmpl,
		Title:           "Request payload submits hidden/readonly DOM field(s) (" + strings.Join(descs, ", ") + ")",
		Detail:          "Request body submits key(s) matching hidden, readonly, or disabled HTML DOM fields observed on this host; verify server-side authorization and Mass Assignment protections.",
		EvidencePreview: ex.Method + " " + tmpl + " fields=" + strings.Join(names, ","),
		ExchangeID:      ex.ID,
		Metadata: map[string]any{
			"fields":  names,
			"matches": metaMatches,
			"source":  "html_request_correlation",
		},
	}}
}

func normalizeHTMLFormMethod(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
		return m
	default:
		return "GET"
	}
}

func cleanHTMLFormAction(baseURL, action string) (fullURL, cleanPath string, ok bool) {
	s := strings.TrimSpace(action)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "?") {
		return "", "", false
	}
	low := strings.ToLower(s)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") && !strings.HasPrefix(s, "/") {
		// Reject scheme prefixes before relative resolution.
		if strings.Contains(s, ":") {
			return "", "", false
		}
		resolved := resolveRelativeURL(baseURL, s)
		if resolved == "" {
			return "", "", false
		}
		s = resolved
	}
	return cleanDiscoveredCandidate(baseURL, s)
}

func extractRequestPayloadKeys(contentType string, body []byte) []string {
	if len(body) == 0 {
		return nil
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}

	switch {
	case strings.Contains(ct, "json") || trimmed[0] == '{' || trimmed[0] == '[':
		var v any
		if json.Unmarshal(trimmed, &v) == nil {
			var keys []string
			seen := make(map[string]bool)
			collectJSONKeys(v, 0, seen, &keys)
			return keys
		}
	case strings.Contains(ct, "multipart/form-data"):
		if _, params, err := mime.ParseMediaType(contentType); err == nil {
			if boundary := params["boundary"]; boundary != "" {
				mr := multipart.NewReader(bytes.NewReader(body), boundary)
				var keys []string
				seen := make(map[string]bool)
				for range 128 {
					p, err := mr.NextPart()
					if err == io.EOF || err != nil {
						break
					}
					name := strings.TrimSpace(p.FormName())
					_ = p.Close()
					if name != "" {
						low := strings.ToLower(name)
						if !seen[low] {
							seen[low] = true
							keys = append(keys, name)
						}
					}
				}
				return keys
			}
		}
	case strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && trimmed[0] != '<' && bytes.ContainsRune(trimmed, '=')):
		vals, err := url.ParseQuery(string(trimmed))
		if err != nil || len(vals) == 0 {
			return nil
		}
		keys := make([]string, 0, len(vals))
		for k := range vals {
			if strings.TrimSpace(k) != "" {
				keys = append(keys, k)
				if len(keys) >= maxHTMLBodyKeysCount {
					break
				}
			}
		}
		sort.Strings(keys)
		return keys
	}
	return nil
}

func collectJSONKeys(v any, depth int, seen map[string]bool, out *[]string) {
	if depth >= maxHTMLBodyKeysDepth || len(*out) >= maxHTMLBodyKeysCount || v == nil {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(*out) >= maxHTMLBodyKeysCount {
				return
			}
			low := strings.ToLower(strings.TrimSpace(k))
			if low != "" && !seen[low] {
				seen[low] = true
				*out = append(*out, k)
			}
			collectJSONKeys(x[k], depth+1, seen, out)
		}
	case []any:
		for i, item := range x {
			if i >= 32 || len(*out) >= maxHTMLBodyKeysCount {
				break
			}
			collectJSONKeys(item, depth+1, seen, out)
		}
	}
}

func sortedMapValues(m map[string]string, limit int) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}
