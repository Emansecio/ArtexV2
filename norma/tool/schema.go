package tool

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ValidateInput checks a raw JSON input against a practical subset of JSON
// Schema: object type, required properties, enum values, numeric bounds
// (minimum/maximum), and per-property primitive types. On failure, it appends a
// compact expected-parameter signature so LLM callers can self-correct in one
// turn without re-querying tool schemas.
func ValidateInput(schema map[string]any, raw json.RawMessage) error {
	if schema == nil {
		return nil
	}
	var v any
	if len(raw) == 0 {
		v = map[string]any{}
	} else if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("input is not valid JSON: %w", err)
	}
	if err := validateValue(schema, v, ""); err != nil {
		if hint := FormatCompactSchema(schema); hint != "" {
			return fmt.Errorf("%w | expected params: %s", err, hint)
		}
		return err
	}
	return nil
}

func validateValue(schema map[string]any, v any, path string) error {
	typ, _ := schema["type"].(string)
	switch typ {
	case "object", "":
		m, ok := v.(map[string]any)
		if !ok {
			if typ == "" {
				return nil
			}
			return fmt.Errorf("%s: expected object", at(path))
		}
		for _, req := range toStrings(schema["required"]) {
			if _, present := m[req]; !present {
				return fmt.Errorf("%s: missing required property %q", at(path), req)
			}
		}
		props, _ := schema["properties"].(map[string]any)
		for key, val := range m {
			ps, ok := props[key].(map[string]any)
			if !ok {
				continue // unknown property — tolerate
			}
			if err := validateValue(ps, val, join(path, key)); err != nil {
				return err
			}
		}
	case "string":
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s: expected string", at(path))
		}
		if err := validateEnum(schema, s, path); err != nil {
			return err
		}
	case "integer":
		f, ok := v.(float64)
		if !ok || f != float64(int64(f)) {
			return fmt.Errorf("%s: expected integer", at(path))
		}
		if err := validateNumberBounds(schema, f, path); err != nil {
			return err
		}
		if err := validateEnum(schema, f, path); err != nil {
			return err
		}
	case "number":
		f, ok := v.(float64)
		if !ok {
			return fmt.Errorf("%s: expected number", at(path))
		}
		if err := validateNumberBounds(schema, f, path); err != nil {
			return err
		}
		if err := validateEnum(schema, f, path); err != nil {
			return err
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s: expected boolean", at(path))
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array", at(path))
		}
		if items, ok := schema["items"].(map[string]any); ok {
			for i, el := range arr {
				if err := validateValue(items, el, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateEnum(schema map[string]any, val any, path string) error {
	rawEnum, exists := schema["enum"]
	if !exists {
		return nil
	}
	var allowed []any
	switch e := rawEnum.(type) {
	case []any:
		allowed = e
	case []string:
		for _, s := range e {
			allowed = append(allowed, s)
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	for _, opt := range allowed {
		if fmt.Sprint(opt) == fmt.Sprint(val) {
			return nil
		}
	}
	parts := make([]string, 0, len(allowed))
	for _, opt := range allowed {
		parts = append(parts, fmt.Sprintf("%q", fmt.Sprint(opt)))
	}
	return fmt.Errorf("%s: invalid value %v (allowed: %s)", at(path), val, strings.Join(parts, ", "))
}

func validateNumberBounds(schema map[string]any, val float64, path string) error {
	if minV, ok := toFloat(schema["minimum"]); ok && val < minV {
		return fmt.Errorf("%s: value %v below minimum %v", at(path), val, minV)
	}
	if maxV, ok := toFloat(schema["maximum"]); ok && val > maxV {
		return fmt.Errorf("%s: value %v exceeds maximum %v", at(path), val, maxV)
	}
	return nil
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}

// FormatCompactSchema renders a concise one-line parameter signature for error
// messages, e.g. `{query*: string, focus?: "exploit"|"bounty", limit?: integer}`.
func FormatCompactSchema(schema map[string]any) string {
	props, ok := schema["properties"].(map[string]any)
	if !ok || len(props) == 0 {
		return ""
	}
	reqSet := map[string]bool{}
	for _, r := range toStrings(schema["required"]) {
		reqSet[r] = true
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		ps, _ := props[k].(map[string]any)
		typ, _ := ps["type"].(string)
		if typ == "" {
			typ = "any"
		}
		if rawEnum, hasEnum := ps["enum"]; hasEnum {
			var opts []string
			switch e := rawEnum.(type) {
			case []any:
				for _, o := range e {
					opts = append(opts, fmt.Sprintf("%q", fmt.Sprint(o)))
				}
			case []string:
				for _, o := range e {
					opts = append(opts, fmt.Sprintf("%q", o))
				}
			}
			if len(opts) > 0 && len(opts) <= 6 {
				typ = strings.Join(opts, "|")
			}
		}
		mark := "?"
		if reqSet[k] {
			mark = "*"
		}
		parts = append(parts, k+mark+": "+typ)
	}
	out := "{" + strings.Join(parts, ", ") + "}"
	if len(out) > 320 {
		return out[:317] + "...}"
	}
	return out
}

// SuggestToolNames returns up to limit closest tool names for an unknown or
// typoed tool invocation (handling missing mcp__<server>__ prefixes, substring
// matches, and small Levenshtein edit distances).
func SuggestToolNames(unknown string, available []string, limit int) []string {
	q := strings.ToLower(strings.TrimSpace(unknown))
	if q == "" || len(available) == 0 || limit <= 0 {
		return nil
	}
	type cand struct {
		name  string
		score int
	}
	var cands []cand
	for _, name := range available {
		ln := strings.ToLower(name)
		short := ln
		if strings.HasPrefix(ln, "mcp__") {
			rest := strings.TrimPrefix(ln, "mcp__")
			if _, toolPart, ok := strings.Cut(rest, "__"); ok && toolPart != "" {
				short = toolPart
			}
		}
		switch {
		case short == q || strings.HasSuffix(ln, "__"+q):
			cands = append(cands, cand{name: name, score: 0})
		case strings.Contains(short, q) || strings.Contains(q, short):
			cands = append(cands, cand{name: name, score: 1})
		default:
			d1 := levenshtein(q, ln)
			d2 := levenshtein(q, short)
			d := d1
			if d2 < d {
				d = d2
			}
			maxDist := 3
			if len(q) <= 4 {
				maxDist = 2
			}
			if d <= maxDist {
				cands = append(cands, cand{name: name, score: 2 + d})
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score < cands[j].score
		}
		return cands[i].name < cands[j].name
	})
	if len(cands) > limit {
		cands = cands[:limit]
	}
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		out = append(out, c.name)
	}
	return out
}

func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	prev := make([]int, len(a)+1)
	cur := make([]int, len(a)+1)
	for i := range prev {
		prev[i] = i
	}
	for j := 1; j <= len(b); j++ {
		cur[0] = j
		for i := 1; i <= len(a); i++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			del := prev[i] + 1
			ins := cur[i-1] + 1
			sub := prev[i-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			cur[i] = m
		}
		prev, cur = cur, prev
	}
	return prev[len(a)]
}

func toStrings(v any) []string {
	switch arr := v.(type) {
	case []string:
		return arr
	case []any:
		out := make([]string, 0, len(arr))
		for _, e := range arr {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func at(path string) string {
	if path == "" {
		return "input"
	}
	return strings.TrimPrefix(path, ".")
}
