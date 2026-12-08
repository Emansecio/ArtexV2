package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/url"
	"slices"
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

var ignoredHTMLPlumbingFields = map[string]bool{
	"_csrf": true, "csrf": true, "csrf_token": true, "csrftoken": true,
	"csrfmiddlewaretoken": true, "_token": true, "authenticity_token": true,
	"__requestverificationtoken": true, "xsrf": true, "xsrf_token": true,
	"__viewstate": true, "__viewstategenerator": true, "__eventvalidation": true,
	"__eventtarget": true, "__eventargument": true, "utf8": true,
}

type recordedHTMLField struct {
	name, kind, formAction, sourceURL string
}

type htmlFieldTracker struct {
	mu    sync.Mutex
	hosts map[string]map[string]recordedHTMLField
}

func newHTMLFieldTracker() *htmlFieldTracker {
	return &htmlFieldTracker{hosts: make(map[string]map[string]recordedHTMLField)}
}

func (t *htmlFieldTracker) record(host string, fields []recordedHTMLField) {
	if host = strings.ToLower(strings.TrimSpace(host)); t == nil || len(fields) == 0 || host == "" {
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
		low := strings.ToLower(name)
		if name == "" || len(name) > 128 || ignoredHTMLPlumbingFields[low] {
			continue
		}
		if _, exists := byField[low]; !exists && len(byField) >= maxHTMLFieldsPerHost {
			break
		}
		f.name = name
		byField[low] = f
	}
}

func (t *htmlFieldTracker) match(host string, keys []string) (out []recordedHTMLField) {
	if host = strings.ToLower(strings.TrimSpace(host)); t == nil || len(keys) == 0 || host == "" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	byField := t.hosts[host]
	if len(byField) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	for _, k := range keys {
		low := strings.ToLower(strings.TrimSpace(k))
		if low == "" || seen[low] {
			continue
		}
		if rec, ok := byField[low]; ok {
			seen[low] = true
			if out = append(out, rec); len(out) >= 16 {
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
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.hosts[strings.ToLower(strings.TrimSpace(host))])
}

func isLikelyHTML(ex traffic.ObservedExchange) bool {
	ct := strings.ToLower(strings.TrimSpace(ex.ContentType))
	if ct == "" {
		ct = strings.ToLower(strings.TrimSpace(ex.RespHeader.Get("Content-Type")))
	}
	return strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml")
}

func readHTMLAttrs(z *html.Tokenizer, hasAttr bool) (vals map[string]string, present map[string]bool) {
	vals, present = map[string]string{}, map[string]bool{}
	for hasAttr {
		k, v, more := z.TagAttr()
		key := string(k)
		vals[key], present[key], hasAttr = strings.TrimSpace(string(v)), true, more
	}
	return vals, present
}

type htmlFormState struct {
	actionRaw, fullURL, cleanPath, method string
	params                                []map[string]any
	privileged                            map[string]string
}

func analyzeHTMLResponse(ctx context.Context, ex traffic.ObservedExchange, tmpl string, body []byte, normalizer *HostPathNormalizer, tracker *htmlFieldTracker) (signals []Signal, routes []DiscoveredRoute) {
	if len(body) == 0 {
		return nil, nil
	}
	seenRoutes, loosePrivileged := make(map[string]bool), make(map[string]string)
	var recorded []recordedHTMLField
	var activeForm *htmlFormState

	flushForm := func(f *htmlFormState) {
		if f == nil {
			return
		}
		if f.fullURL != "" && f.cleanPath != "" && len(routes) < maxHTMLRoutesPerPage {
			if key := f.method + " " + f.cleanPath; !seenRoutes[key] {
				seenRoutes[key] = true
				if normalizer != nil {
					_ = normalizer.Normalize(ex.Host, f.cleanPath)
				}
				routes = append(routes, DiscoveredRoute{
					TaskID: ex.TaskID, Host: ex.Host, URL: f.fullURL, Method: f.method,
					Source: "html_form", Params: f.params,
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
			signals = append(signals, newSignal(ex, tmpl, "html_hidden_field_mass_assignment", "mass_assignment", SeverityMedium,
				"HTML form exposes privileged hidden/readonly field(s) ("+strings.Join(privNames, ", ")+")",
				"HTML DOM form contains privileged BOPLA attribute(s) in hidden, readonly, or disabled fields; test Mass Assignment by modifying or submitting these fields on the form target.",
				"form="+f.method+" "+actionDesc+" fields="+strings.Join(privNames, ","),
				map[string]any{"fields": privNames, "form_action": actionDesc, "form_method": f.method, "source": "html_dom"}))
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
			if tn, _ := z.TagName(); string(tn) == "form" && activeForm != nil {
				flushForm(activeForm)
				activeForm = nil
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			tn, hasAttr := z.TagName()
			switch tag := string(tn); tag {
			case "form":
				flushForm(activeForm)
				attrs, _ := readHTMLAttrs(z, hasAttr)
				fullURL, cleanP, _ := cleanHTMLFormAction(ex.URL, attrs["action"])
				activeForm = &htmlFormState{
					actionRaw: attrs["action"], fullURL: fullURL, cleanPath: cleanP,
					method: normalizeHTMLFormMethod(attrs["method"]), privileged: make(map[string]string),
				}
			case "input", "select", "textarea":
				attrs, present := readHTMLAttrs(z, hasAttr)
				nameAttr := attrs["name"]
				if nameAttr == "" {
					continue
				}
				if activeForm != nil && len(activeForm.params) < 64 {
					loc := "query"
					if activeForm.method != "GET" {
						loc = "body"
					}
					activeForm.params = append(activeForm.params, map[string]any{"location": loc, "name": nameAttr})
				}
				kind := ""
				switch {
				case tag == "input" && strings.EqualFold(attrs["type"], "hidden"):
					kind = "hidden"
				case present["readonly"]:
					kind = "readonly"
				case present["disabled"]:
					kind = "disabled"
				default:
					continue
				}
				formAct := tmpl
				if activeForm != nil && activeForm.cleanPath != "" {
					formAct = activeForm.cleanPath
				}
				recorded = append(recorded, recordedHTMLField{nameAttr, kind, formAct, ex.URL})
				if low := strings.ToLower(nameAttr); boplaKeys[low] {
					if activeForm != nil {
						activeForm.privileged[low] = nameAttr
					} else {
						loosePrivileged[low] = nameAttr
					}
				}
			}
		}
	}
	flushForm(activeForm)
	if len(loosePrivileged) > 0 {
		privNames := sortedMapValues(loosePrivileged, 10)
		signals = append(signals, newSignal(ex, tmpl, "html_hidden_field_mass_assignment", "mass_assignment", SeverityMedium,
			"HTML DOM exposes privileged hidden/readonly field(s) ("+strings.Join(privNames, ", ")+")",
			"HTML response contains privileged BOPLA attribute(s) in hidden, readonly, or disabled fields; test Mass Assignment by submitting these fields on state-changing requests.",
			"page="+tmpl+" fields="+strings.Join(privNames, ","),
			map[string]any{"fields": privNames, "source": "html_dom"}))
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
	matched := tracker.match(taskHostScopeKey(ex.TaskID, ex.Host), keys)
	if len(matched) == 0 {
		return nil
	}
	names, descs, metaMatches := make([]string, 0, len(matched)), make([]string, 0, len(matched)), make([]map[string]string, 0, len(matched))
	for _, m := range matched {
		names = append(names, m.name)
		descs = append(descs, m.name+" ["+m.kind+"]")
		metaMatches = append(metaMatches, map[string]string{"name": m.name, "kind": m.kind, "form_action": m.formAction})
	}
	return []Signal{newSignal(ex, tmpl, "html_hidden_field_mass_assignment", "mass_assignment", SeverityMedium,
		"Request payload submits hidden/readonly DOM field(s) ("+strings.Join(descs, ", ")+")",
		"Request body submits key(s) matching hidden, readonly, or disabled HTML DOM fields observed on this host; verify server-side authorization and Mass Assignment protections.",
		ex.Method+" "+tmpl+" fields="+strings.Join(names, ","),
		map[string]any{"fields": names, "matches": metaMatches, "source": "html_request_correlation"})}
}

func normalizeHTMLFormMethod(raw string) string {
	switch m := strings.ToUpper(strings.TrimSpace(raw)); m {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
		return m
	}
	return "GET"
}

func cleanHTMLFormAction(baseURL, action string) (fullURL, cleanPath string, ok bool) {
	s := strings.TrimSpace(action)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "?") {
		return "", "", false
	}
	low := strings.ToLower(s)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") && !strings.HasPrefix(s, "/") {
		if strings.Contains(s, ":") {
			return "", "", false
		}
		if s = resolveRelativeURL(baseURL, s); s == "" {
			return "", "", false
		}
	}
	return cleanDiscoveredCandidate(baseURL, s)
}

func extractRequestPayloadKeys(contentType string, body []byte) []string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	switch {
	case strings.Contains(ct, "json") || trimmed[0] == '{' || trimmed[0] == '[':
		var v any
		if json.Unmarshal(trimmed, &v) == nil {
			var keys []string
			collectJSONKeys(v, 0, make(map[string]bool), &keys)
			return keys
		}
	case strings.Contains(ct, "multipart/form-data"):
		if _, params, err := mime.ParseMediaType(contentType); err == nil && params["boundary"] != "" {
			mr, seen := multipart.NewReader(bytes.NewReader(body), params["boundary"]), make(map[string]bool)
			var keys []string
			for range 128 {
				p, err := mr.NextPart()
				if err == io.EOF || err != nil {
					break
				}
				name := strings.TrimSpace(p.FormName())
				_ = p.Close()
				if low := strings.ToLower(name); name != "" && !seen[low] {
					seen[low] = true
					keys = append(keys, name)
				}
			}
			return keys
		}
	case strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && trimmed[0] != '<' && bytes.ContainsRune(trimmed, '=')):
		if vals, err := url.ParseQuery(string(trimmed)); err == nil && len(vals) > 0 {
			keys := make([]string, 0, len(vals))
			for k := range vals {
				if strings.TrimSpace(k) != "" {
					if keys = append(keys, k); len(keys) >= maxHTMLBodyKeysCount {
						break
					}
				}
			}
			slices.Sort(keys)
			return keys
		}
	}
	return nil
}

func collectJSONKeys(v any, depth int, seen map[string]bool, out *[]string) {
	if depth >= maxHTMLBodyKeysDepth || len(*out) >= maxHTMLBodyKeysCount || v == nil {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if len(*out) >= maxHTMLBodyKeysCount {
				return
			}
			if low := strings.ToLower(strings.TrimSpace(k)); low != "" && !seen[low] {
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
	out := slices.Sorted(maps.Values(m))
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}
