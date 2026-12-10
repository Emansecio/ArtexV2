package traffic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
)

var soft404CanaryLengths = []int{6, 11, 16}

const soft404Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// Soft404Signature captures the normalized response profile of a dynamic
// catch-all / soft-404 handler learned from varied-length canary probes.
type Soft404Signature struct {
	Status        int
	RedirectLoc   string
	NormBodyHash  string
	LenMin        int
	LenMax        int
	WordMin       int
	WordMax       int
	AllowFuzzyLen bool
}

// Soft404Learner probes varied-length random canaries before fuzzing to detect
// and absorb dynamic catch-all responses into the baseline cluster.
type Soft404Learner struct {
	sigs []Soft404Signature
}

type canaryObservation struct {
	canary      string
	status      int
	redirectLoc string
	normHash    string
	normLen     int
	normWords   int
}

// Learn sends up to 3 random canary probes of lengths [6, 11, 16] against the
// primary path/query target, respecting egress.LaneFuzz, and records any
// consistent soft-404 catch-all signature.
func (l *Soft404Learner) Learn(ctx context.Context, client *http.Client, prototype ReplayRequest, targets []fuzzTarget, hostKey string, taskID int64) bool {
	if l == nil || client == nil || len(targets) == 0 {
		return false
	}
	tgt, ok := pickSoft404Target(targets, prototype.URL)
	if !ok {
		return false
	}

	gov := egress.Current()
	var obs []canaryObservation
	for _, n := range soft404CanaryLengths {
		if ctx.Err() != nil {
			break
		}
		canary := randomCanary(n)
		probe := cloneReplayRequest(prototype)
		payload := buildSoft404CanaryPayload(probe.URL, tgt, canary)
		if err := applyFuzzPayload(&probe, tgt, payload); err != nil {
			continue
		}

		var release func()
		if gov != nil {
			rel, err := gov.Admit(ctx, egress.AdmitReq{
				Host:   hostKey,
				TaskID: taskID,
				Lane:   egress.LaneFuzz,
			})
			if err != nil {
				break
			}
			release = rel
		}

		reqCtx, cancel := context.WithTimeout(ctx, fuzzRequestTimeout)
		if probe.RefreshCSRF {
			probe = refreshReplayCSRFWithClient(reqCtx, probe, client, ReplayHeader{})
		}
		resp, err := fuzzHTTPDo(reqCtx, client, probe)
		cancel()
		if release != nil {
			release()
		}
		if gov != nil {
			if err != nil {
				if isTimeoutError(err) {
					gov.ObserveResponse(hostKey, 0, nil, time.Duration(resp.ms)*time.Millisecond, true)
				}
			} else {
				gov.ObserveResponse(hostKey, resp.status, resp.header, time.Duration(resp.ms)*time.Millisecond, false)
			}
		}
		if err != nil {
			continue
		}
		obs = append(obs, buildCanaryObservation(canary, payload, resp.status, resp.header, resp.body))
	}

	if len(obs) < 2 {
		return false
	}

	type groupKey struct {
		status      int
		redirectLoc string
	}
	groups := make(map[groupKey][]canaryObservation)
	for _, o := range obs {
		k := groupKey{status: o.status, redirectLoc: o.redirectLoc}
		groups[k] = append(groups[k], o)
	}

	l.sigs = nil
	for k, grp := range groups {
		if len(grp) < 2 {
			continue
		}
		minLen, maxLen := grp[0].normLen, grp[0].normLen
		minWords, maxWords := grp[0].normWords, grp[0].normWords
		allSameHash := true
		firstHash := grp[0].normHash
		for _, g := range grp[1:] {
			minLen = min(minLen, g.normLen)
			maxLen = max(maxLen, g.normLen)
			minWords = min(minWords, g.normWords)
			maxWords = max(maxWords, g.normWords)
			if g.normHash != firstHash {
				allSameHash = false
			}
		}
		fuzzyTolerance := max(128, maxLen/10)
		if !allSameHash && (maxLen-minLen > fuzzyTolerance) && (maxWords-minWords > 16) {
			continue
		}
		sig := Soft404Signature{
			Status:        k.status,
			RedirectLoc:   k.redirectLoc,
			LenMin:        minLen,
			LenMax:        maxLen,
			WordMin:       minWords,
			WordMax:       maxWords,
			AllowFuzzyLen: true,
		}
		if allSameHash {
			sig.NormBodyHash = firstHash
		}
		l.sigs = append(l.sigs, sig)
	}
	return len(l.sigs) > 0
}

// Matches reports whether r matches any learned soft-404 catch-all signature.
func (l *Soft404Learner) Matches(r *fuzzResult) bool {
	if l == nil || len(l.sigs) == 0 || r == nil {
		return false
	}
	normBody := normalizeSoft404Text(string(r.body), r.payloads...)
	normHash := sha256HexString(normBody)
	normLen := len(normBody)
	normWords := countWordsBytes([]byte(normBody))
	redir := normalizeRedirectLoc(r.respHeaders.Get("Location"), r.payloads...)

	for _, sig := range l.sigs {
		if r.status != sig.Status || redir != sig.RedirectLoc {
			continue
		}
		if sig.NormBodyHash != "" && normHash == sig.NormBodyHash {
			return true
		}
		if sig.AllowFuzzyLen &&
			normLen >= sig.LenMin-64 && normLen <= sig.LenMax+64 &&
			normWords >= sig.WordMin-8 && normWords <= sig.WordMax+8 {
			return true
		}
	}
	return false
}

// Signatures returns a copy of learned soft-404 signatures (useful in tests/inspection).
func (l *Soft404Learner) Signatures() []Soft404Signature {
	if l == nil || len(l.sigs) == 0 {
		return nil
	}
	return append([]Soft404Signature(nil), l.sigs...)
}

func pickSoft404Target(targets []fuzzTarget, rawURL string) (fuzzTarget, bool) {
	for _, tgt := range targets {
		if tgt.kind == "path" {
			return tgt, true
		}
	}
	for _, tgt := range targets {
		if tgt.kind == "marker" && isMarkerInURLPath(rawURL, tgt.marker) {
			return tgt, true
		}
	}
	for _, tgt := range targets {
		if tgt.kind == "query" {
			return tgt, true
		}
	}
	return fuzzTarget{}, false
}

func isMarkerInURLPath(rawURL, marker string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	esc := url.PathEscape(marker)
	return strings.Contains(u.Path, marker) || strings.Contains(u.EscapedPath(), marker) || (esc != marker && strings.Contains(u.EscapedPath(), esc))
}

func buildSoft404CanaryPayload(rawURL string, tgt fuzzTarget, canary string) string {
	if tgt.kind != "path" {
		return canary
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "/" + canary
	}
	dir := path.Dir(u.Path)
	if dir == "." || dir == "" {
		dir = "/"
	}
	ext := path.Ext(u.Path)
	joined := path.Join(dir, canary)
	if ext != "" && len(ext) <= 10 && !strings.Contains(ext, "/") {
		joined += ext
	}
	if !strings.HasPrefix(joined, "/") {
		joined = "/" + joined
	}
	return joined
}

func buildCanaryObservation(canary, payload string, status int, hdr http.Header, body []byte) canaryObservation {
	norm := normalizeSoft404Text(string(body), canary, payload)
	return canaryObservation{
		canary:      canary,
		status:      status,
		redirectLoc: normalizeRedirectLoc(hdr.Get("Location"), canary, payload),
		normHash:    sha256HexString(norm),
		normLen:     len(norm),
		normWords:   countWordsBytes([]byte(norm)),
	}
}

func normalizeSoft404Text(s string, needles ...string) string {
	for _, n := range needles {
		n = strings.TrimSpace(n)
		if n == "" || n == "/" {
			continue
		}
		trimmed := strings.TrimPrefix(n, "/")
		s = strings.ReplaceAll(s, n, "<CANARY>")
		if trimmed != "" && trimmed != n {
			s = strings.ReplaceAll(s, trimmed, "<CANARY>")
		}
		if esc := url.QueryEscape(n); esc != n {
			s = strings.ReplaceAll(s, esc, "<CANARY>")
		}
	}
	return NormalizeDynamicNoise(s)
}

func normalizeRedirectLoc(loc string, needles ...string) string {
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return ""
	}
	return normalizeSoft404Text(loc, needles...)
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomCanary(length int) string {
	var buf [32]byte
	_, _ = rand.Read(buf[:])
	var b strings.Builder
	b.Grow(length)
	for i := 0; i < length; i++ {
		b.WriteByte(soft404Alphabet[int(buf[i%len(buf)])%len(soft404Alphabet)])
	}
	return b.String()
}

var (
	semanticUUIDRE   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	semanticJWTRE    = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*$`)
	semanticIntRE    = regexp.MustCompile(`^-?\d{1,18}$`)
	semanticEmailRE  = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	semanticBase64RE = regexp.MustCompile(`^[A-Za-z0-9+/]{12,}={0,2}$`)
	semanticDigitsRE = regexp.MustCompile(`^\d{13,19}$`)
)

// ClassifyParamSemantic inspects a parameter name and sample value, returning
// matching semantic vulnerability/type classifications across 20+ categories.
func ClassifyParamSemantic(name, sampleVal string) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(tags ...string) {
		for _, t := range tags {
			if t != "" && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}

	lowName := strings.ToLower(strings.TrimSpace(name))
	tokens := splitIdentifierTokens(lowName)
	hasTok := func(cands ...string) bool {
		for _, c := range cands {
			if lowName == c {
				return true
			}
			if slices.Contains(tokens, c) {
				return true
			}
		}
		return false
	}

	// Name-based semantic classes (15+ classes).
	if hasTok("id", "uid", "uuid", "user", "account", "org", "tenant", "order", "doc", "invoice", "member", "customer", "profile") && (lowName == "id" || strings.HasSuffix(lowName, "id") || hasTok("uuid", "uid")) {
		add("idor", "sqli_fast")
	}
	if hasTok("url", "uri", "link", "href", "src", "dest", "destination", "callback", "webhook", "endpoint", "proxy", "feed", "site", "avatar") {
		add("ssrf_schemes")
	}
	if hasTok("next", "redirect", "return", "continue", "goto", "target", "back", "rurl", "redir") {
		add("open_redirect", "ssrf_schemes")
	}
	if hasTok("file", "filename", "filepath", "path", "dir", "folder", "doc", "document", "include", "load", "read", "download", "attachment") {
		add("path_traversal")
	}
	if hasTok("template", "tpl", "view", "layout", "render", "theme", "subject", "greeting") {
		add("ssti_polyglot")
	}
	if hasTok("cmd", "command", "exec", "run", "shell", "ping", "ip", "host", "cli", "args", "domain") {
		add("cmdi")
	}
	if hasTok("q", "query", "search", "filter", "sort", "order", "col", "column", "field", "where", "select", "table", "keyword") {
		add("sqli_fast")
	}
	if hasTok("name", "title", "bio", "comment", "content", "html", "body", "text", "label", "desc", "description", "message", "msg", "note") {
		add("xss")
	}
	if hasTok("role", "admin", "permission", "scope", "group", "privilege", "auth", "token", "key", "secret", "password", "pass") {
		add("auth_bypass_headers")
	}
	if hasTok("graphql", "gql") {
		add("graphql", "sqli_fast")
	}
	if hasTok("json", "jsonp") {
		add("json_payload", "xss")
	}
	if hasTok("email", "mail") {
		add("email", "xss", "sqli_fast")
	}
	if hasTok("amount", "price", "qty", "quantity", "total", "balance", "credit", "discount", "count", "num") {
		add("int_boundary", "idor")
	}
	if hasTok("page", "limit", "offset", "cursor", "size", "per") {
		add("pagination", "int_boundary")
	}
	if hasTok("date", "from", "to", "start", "end", "timestamp", "since", "until") {
		add("date_time", "sqli_fast")
	}
	if hasTok("xml", "svg", "rss", "soap") {
		add("xxe")
	}
	if hasTok("format", "type", "mode", "output", "export") {
		add("format", "path_traversal", "ssti_polyglot")
	}

	// Value-based semantic classes.
	val := strings.TrimSpace(sampleVal)
	if val != "" {
		lowVal := strings.ToLower(val)
		switch {
		case semanticJWTRE.MatchString(val):
			add("jwt", "auth_bypass_headers")
		case semanticUUIDRE.MatchString(val):
			add("uuid", "idor")
		case strings.HasPrefix(lowVal, "http://") || strings.HasPrefix(lowVal, "https://"):
			add("ssrf_schemes", "open_redirect")
		case semanticEmailRE.MatchString(val):
			add("email", "sqli_fast")
		case semanticDigitsRE.MatchString(val) && passesLuhn(val):
			add("luhn_card", "idor")
		case semanticIntRE.MatchString(val):
			add("int_boundary", "idor", "sqli_fast")
		case (strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}")) || (strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]")):
			add("json_payload", "sqli_fast")
		case strings.Contains(val, "/") || strings.Contains(lowVal, ".json") || strings.Contains(lowVal, ".xml") || strings.Contains(lowVal, ".txt") || strings.Contains(lowVal, ".php"):
			add("file_ext", "path_traversal")
		case semanticBase64RE.MatchString(val):
			if dec, err := base64.StdEncoding.DecodeString(val); err == nil && len(dec) > 0 {
				add("base64", "ssti_polyglot", "sqli_fast")
			}
		}
	}

	if len(out) == 0 {
		add("sqli_fast", "xss")
	}
	return out
}

func passesLuhn(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum > 0 && sum%10 == 0
}

var semanticExtraPayloads = map[string][]string{
	"idor":          {"0", "1", "2", "-1", "999999", "00000000-0000-0000-0000-000000000001"},
	"open_redirect": {"https://evil.example/", "//evil.example/", "/\\evil.example/", "https://evil.example/%2f.."},
	"cmdi":          {";id", "|id", "$(id)", "`id`", "127.0.0.1;id"},
	"xss":           {`"<script>alert(1)</script>`, `'"><img src=x onerror=alert(1)>`, `javascript:alert(1)`},
	"int_boundary":  {"0", "-1", "2147483647", "-2147483648", "9999999999"},
	"xxe":           {`<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>`},
	"jwt":           {"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwiYWRtaW4iOnRydWV9."},
}

func resolveAutoPresetValues(prototype ReplayRequest, targets []fuzzTarget, targetPos int) []string {
	var name, sample string
	if targetPos >= 0 && targetPos < len(targets) {
		name, sample = extractTargetNameAndSample(prototype, targets[targetPos])
	}
	classes := ClassifyParamSemantic(name, sample)
	seen := make(map[string]bool)
	var out []string
	addAll := func(vals []string) {
		for _, v := range vals {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
				if len(out) >= FuzzHardMaxRequests {
					return
				}
			}
		}
	}
	for _, cls := range classes {
		if p, ok := fuzzPresets[cls]; ok {
			addAll(p)
		}
		if extra, ok := semanticExtraPayloads[cls]; ok {
			addAll(extra)
		}
		if len(out) >= FuzzHardMaxRequests {
			break
		}
	}
	if len(out) == 0 {
		addAll(fuzzPresets["sqli_fast"])
	}
	return out
}

func extractTargetNameAndSample(prototype ReplayRequest, tgt fuzzTarget) (name, sample string) {
	switch tgt.kind {
	case "query":
		name = tgt.name
		if u, err := url.Parse(prototype.URL); err == nil {
			sample = u.Query().Get(tgt.name)
		}
	case "header":
		name = tgt.name
		sample = replayHeaderValue(prototype.Headers, tgt.name)
	case "body_json":
		name = tgt.name
		if idx := strings.LastIndexByte(tgt.name, '.'); idx >= 0 {
			name = tgt.name[idx+1:]
		}
		sample = extractJSONDotSample(prototype.Body, tgt.name)
	case "path":
		name = "path"
		if u, err := url.Parse(prototype.URL); err == nil {
			sample = u.Path
		}
	case "body":
		name = "body"
		sample = string(prototype.Body)
	case "marker":
		if u, err := url.Parse(prototype.URL); err == nil {
			for k, vs := range u.Query() {
				for _, v := range vs {
					if strings.Contains(v, tgt.marker) {
						return k, v
					}
				}
			}
			if strings.Contains(u.Path, tgt.marker) {
				return "path", u.Path
			}
		}
		for _, h := range prototype.Headers {
			if strings.Contains(h.Value, tgt.marker) {
				return h.Name, h.Value
			}
		}
		if len(prototype.Body) > 0 {
			if mName, ok := findJSONKeyContainingMarker(prototype.Body, tgt.marker); ok {
				return mName, ""
			}
		}
	}
	return name, sample
}

func extractJSONDotSample(body []byte, dotPath string) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return ""
	}
	var cur any = root
	for _, seg := range strings.Split(dotPath, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur, ok = m[seg]
		if !ok {
			return ""
		}
	}
	if cur == nil {
		return ""
	}
	return fmt.Sprint(cur)
}

func findJSONKeyContainingMarker(body []byte, marker string) (string, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return "", false
	}
	var root any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return "", false
	}
	var walk func(v any, key string) (string, bool)
	walk = func(v any, key string) (string, bool) {
		switch node := v.(type) {
		case map[string]any:
			for k, val := range node {
				if found, ok := walk(val, k); ok {
					return found, true
				}
			}
		case []any:
			for _, item := range node {
				if found, ok := walk(item, key); ok {
					return found, true
				}
			}
		case string:
			if strings.Contains(node, marker) && key != "" {
				return key, true
			}
		}
		return "", false
	}
	return walk(root, "")
}

// AnomalyScorer computes rarity-weighted anomaly scores Σ(weight/freq)*10000
// across observed fuzz responses to rank outliers by signal rarity.
type AnomalyScorer struct {
	freq     map[string]int
	medianMS float64
	madMS    float64
}

type anomalyAttr struct {
	key    string
	weight float64
}

// NewAnomalyScorer builds frequency tables and robust median/MAD latency stats
// over observed responses.
func NewAnomalyScorer(observed []*fuzzResult) *AnomalyScorer {
	s := &AnomalyScorer{
		freq: make(map[string]int, len(observed)*4),
	}
	if len(observed) > 0 {
		durs := make([]float64, 0, len(observed))
		for _, r := range observed {
			if r != nil {
				durs = append(durs, float64(r.durationMS))
			}
		}
		if len(durs) > 0 {
			s.medianMS = medianFloat64(durs)
			devs := make([]float64, len(durs))
			for i, d := range durs {
				devs[i] = math.Abs(d - s.medianMS)
			}
			s.madMS = math.Max(medianFloat64(devs), 25.0)
		}
	}
	for _, r := range observed {
		for _, attr := range s.extractAttrs(r) {
			s.freq[attr.key]++
		}
	}
	return s
}

func medianFloat64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	slices.Sort(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2.0
}

// Score computes Σ(weight/freq)*10000 for r.
func (s *AnomalyScorer) Score(r *fuzzResult) float64 {
	if s == nil || r == nil {
		return 0
	}
	var sum float64
	for _, attr := range s.extractAttrs(r) {
		f := s.freq[attr.key]
		if f < 1 {
			f = 1
		}
		sum += (attr.weight / float64(f)) * 10000.0
	}
	return math.Round(sum*100) / 100
}

// IsTimingOutlier reports whether r's latency exceeds the robust median+MAD threshold.
func (s *AnomalyScorer) IsTimingOutlier(r *fuzzResult) bool {
	return s != nil && r != nil && s.madMS > 0 && float64(r.durationMS) > s.medianMS+math.Max(5*s.madMS, 500)
}

func (s *AnomalyScorer) extractAttrs(r *fuzzResult) []anomalyAttr {
	attrs := extractAnomalyAttrs(r)
	if r == nil {
		return attrs
	}
	timingOutlier := s.IsTimingOutlier(r)
	timingWeight := 0.25
	if timingOutlier {
		timingWeight = 3.5
	}
	oobWeight := 0.25
	if r.oobHit {
		oobWeight = 5.0
	}
	attrs = append(attrs,
		anomalyAttr{key: "timing_outlier:" + strconv.FormatBool(timingOutlier), weight: timingWeight},
		anomalyAttr{key: "oob_hit:" + strconv.FormatBool(r.oobHit), weight: oobWeight},
	)
	return attrs
}
func extractAnomalyAttrs(r *fuzzResult) []anomalyAttr {
	if r == nil {
		return nil
	}
	ct := ""
	if r.respHeaders != nil {
		ct, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(r.respHeaders.Get("Content-Type"))), ";")
	}
	grepWeight := 0.25
	if r.grepHit {
		grepWeight = 4.0
	}
	dbmsErr := hasFuzzDBMSErrorHint(r.body)
	dbmsWeight := 0.25
	if dbmsErr {
		dbmsWeight = 4.0
	}
	return []anomalyAttr{
		{key: "status:" + strconv.Itoa(r.status), weight: 3.0},
		{key: "len_bucket:" + strconv.Itoa(len(r.body)/fuzzLenBucketDivisor), weight: 1.5},
		{key: "word_bucket:" + strconv.Itoa(countWordsBytes(r.body)/fuzzWordBucketDivisor), weight: 1.0},
		{key: "content_type:" + ct, weight: 2.0},
		{key: "grep_hit:" + strconv.FormatBool(r.grepHit), weight: grepWeight},
		{key: "dbms_error:" + strconv.FormatBool(dbmsErr), weight: dbmsWeight},
	}
}

func hasFuzzDBMSErrorHint(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	low := strings.ToLower(string(body[:min(len(body), 8192)]))
	for _, pat := range errorMarkerPatterns[:min(6, len(errorMarkerPatterns))] {
		if strings.Contains(low, pat.substr) {
			return true
		}
	}
	return false
}
