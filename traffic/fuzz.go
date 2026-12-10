package traffic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/toolbox"
)

const (
	// FuzzHardMaxRequests is the absolute number of probes one fuzz call may send.
	FuzzHardMaxRequests = 250
	// FuzzHardMaxConcurrency is the absolute number of probes in flight.
	FuzzHardMaxConcurrency = 10
	// FuzzCircuitErrorStreak aborts a campaign after this many consecutive failures.
	FuzzCircuitErrorStreak = 5

	fuzzDefaultMaxRequests = 100
	fuzzDefaultConcurrency = 4
	fuzzCallTimeout        = 45 * time.Second
	fuzzRequestTimeout     = 8 * time.Second
	fuzzCircuitErrorRatio  = 0.40
	fuzzCircuitMinAttempts = 10
	fuzzLenBucketDivisor   = 64
	fuzzWordBucketDivisor  = 8
	fuzzGrepSnippetMax     = 240
	fuzzOOBSettleWindow    = 300 * time.Millisecond

	fuzzModeSniper       = "sniper"
	fuzzModeBatteringRam = "battering_ram"
	fuzzModePitchfork    = "pitchfork"
	fuzzModeClusterBomb  = "cluster_bomb"
)

// FuzzClusterKey groups responses that look identical at a glance.
type FuzzClusterKey struct {
	Status     int
	LenBucket  int // response bytes rounded down to a multiple of 64
	WordBucket int // response words rounded down to a multiple of 8
	GrepHit    bool
}

// FuzzOutlier is one response that does not belong to the baseline cluster.
type FuzzOutlier struct {
	TrafficID  string   `json:"traffic_id"`
	Payloads   []string `json:"payloads"`
	Status     int      `json:"status"`
	RespLen    int      `json:"len"`
	DurationMS int64    `json:"ms"`
	GrepMatch  string   `json:"grep_match,omitempty"`
	OOBHit     bool     `json:"oob_hit,omitempty"`
	OOBCorrID  string   `json:"oob_corr_id,omitempty"`
	Reason     string   `json:"reason"`
	Score      float64  `json:"score,omitempty"`
}

// FuzzCluster summarizes one group of interchangeable responses.
type FuzzCluster struct {
	Status          int    `json:"status"`
	LenBucket       int    `json:"len_bucket"`
	WordBucket      int    `json:"word_bucket"`
	GrepHit         bool   `json:"grep_hit,omitempty"`
	Count           int    `json:"count"`
	SampleTrafficID string `json:"sample_traffic_id,omitempty"`
}

// FuzzReport is the compact, outlier-oriented result of one fuzzing campaign.
type FuzzReport struct {
	Mode                string               `json:"mode"`
	Generated           int                  `json:"generated"`
	Sent                int                  `json:"sent"`
	Errors              int                  `json:"errors,omitempty"`
	AbortedReason       string               `json:"aborted_reason,omitempty"`
	Clusters            []FuzzCluster        `json:"clusters"`
	Outliers            []FuzzOutlier        `json:"outliers"`
	RouteRealityWarning *RouteRealityWarning `json:"route_reality_warning,omitempty"`
}

// FuzzPayloadSet is one generator of payload strings.
type FuzzPayloadSet struct {
	Type   string   `json:"type"` // list | int_range | preset | wordlist
	Values []string `json:"values,omitempty"`
	From   int      `json:"from,omitempty"`
	To     int      `json:"to,omitempty"`
	Preset string   `json:"preset,omitempty"`
	Name   string   `json:"name,omitempty"`
	Offset int      `json:"offset,omitempty"`
	Limit  int      `json:"limit,omitempty"`
}

// FuzzSpec configures one stateful fuzzing campaign.
type FuzzSpec struct {
	FromID       string           `json:"from_id"`
	Profile      string           `json:"profile,omitempty"`
	Mode         string           `json:"mode"`
	Targets      []string         `json:"targets"`
	PayloadSets  []FuzzPayloadSet `json:"payload_sets"`
	GrepRegex    string           `json:"grep_regex,omitempty"`
	RefreshCSRF  bool             `json:"refresh_csrf,omitempty"`
	ForceUnsafe  bool             `json:"force_unsafe,omitempty"`
	LearnSoft404 bool             `json:"learn_soft404,omitempty"`
	Concurrency  int              `json:"concurrency,omitempty"`
	MaxRequests  int              `json:"max_requests,omitempty"`
	TaskID       string           `json:"task_id,omitempty"`
}

var fuzzPresets = map[string][]string{
	"sqli_fast":           {"'", `"`, `' OR '1'='1`, `1 OR 1=1--`, `1' AND SLEEP(0)--`},
	"ssti_polyglot":       {"${7*7}", "{{7*7}}", "<%= 7*7 %>", "#{7*7}", "{{7*'7'}}"},
	"ssrf_schemes":        {"http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd", "gopher://127.0.0.1:6379/_INFO", "dict://127.0.0.1:11211/stat"},
	"path_traversal":      {"../../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd", "....//....//etc/passwd", "/etc/passwd"},
	"auth_bypass_headers": {"127.0.0.1", "localhost", "admin", "true", "/admin"},
}

func (s FuzzPayloadSet) resolve() ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(s.Type)) {
	case "list":
		if len(s.Values) == 0 {
			return nil, errors.New("list payload set has no values")
		}
		return append([]string(nil), s.Values...), nil
	case "int_range":
		if s.To < s.From {
			return nil, fmt.Errorf("int_range requires to >= from (from=%d, to=%d)", s.From, s.To)
		}
		span := uint64(s.To) - uint64(s.From)
		count := FuzzHardMaxRequests
		if span < uint64(FuzzHardMaxRequests) {
			count = int(span) + 1
		}
		out := make([]string, 0, count)
		for i := 0; i < count; i++ {
			out = append(out, strconv.Itoa(s.From+i))
		}
		return out, nil
	case "preset":
		preset := strings.ToLower(strings.TrimSpace(s.Preset))
		if preset == "auto" {
			return append([]string(nil), fuzzPresets["sqli_fast"]...), nil
		}
		values, ok := fuzzPresets[preset]
		if !ok {
			return nil, fmt.Errorf("unknown preset %q", s.Preset)
		}
		return append([]string(nil), values...), nil
	case "wordlist":
		if s.Offset < 0 {
			return nil, fmt.Errorf("wordlist offset must be >= 0 (got %d)", s.Offset)
		}
		if s.Limit < 0 {
			return nil, fmt.Errorf("wordlist limit must be >= 0 (got %d)", s.Limit)
		}
		lines, err := toolbox.ReadWordlist(s.Name)
		if err != nil {
			return nil, err
		}
		if s.Offset >= len(lines) {
			return nil, fmt.Errorf("wordlist %q offset %d exceeds length %d", s.Name, s.Offset, len(lines))
		}
		limit := s.Limit
		if limit <= 0 {
			limit = FuzzHardMaxRequests
		}
		limit = min(limit, FuzzHardMaxRequests)
		end := min(len(lines), s.Offset+limit)
		return append([]string(nil), lines[s.Offset:end]...), nil
	}
	return nil, fmt.Errorf("unsupported payload set type %q (expected list, int_range, preset, or wordlist)", s.Type)
}

func (s FuzzPayloadSet) isAutoPreset() bool {
	return strings.EqualFold(strings.TrimSpace(s.Type), "preset") &&
		strings.EqualFold(strings.TrimSpace(s.Preset), "auto")
}

// fuzzTarget is one location in the baseline request a payload can replace.
type fuzzTarget struct {
	kind   string // marker | header | query | path | body | body_json
	name   string
	marker string
}

var fuzzMarkerPattern = regexp.MustCompile(`^\{\{FUZZ_[0-9]+\}\}$`)

func parseFuzzTarget(raw string) (fuzzTarget, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fuzzTarget{}, errors.New("targets cannot contain an empty location")
	}
	if fuzzMarkerPattern.MatchString(s) {
		return fuzzTarget{kind: "marker", marker: s}, nil
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "header:"):
		name := strings.TrimSpace(s[len("header:"):])
		if name == "" {
			return fuzzTarget{}, fmt.Errorf("target %q: header name is empty", raw)
		}
		if strings.EqualFold(name, "Host") {
			return fuzzTarget{}, fmt.Errorf("target %q: fuzzing the Host header is not allowed; edit the URL host instead", raw)
		}
		return fuzzTarget{kind: "header", name: name}, nil
	case strings.HasPrefix(lower, "query:"):
		name := strings.TrimSpace(s[len("query:"):])
		if name == "" {
			return fuzzTarget{}, fmt.Errorf("target %q: query parameter name is empty", raw)
		}
		return fuzzTarget{kind: "query", name: name}, nil
	case strings.HasPrefix(lower, "body:"):
		path := strings.TrimSpace(s[len("body:"):])
		if path == "" {
			return fuzzTarget{}, fmt.Errorf("target %q: body JSON path is empty", raw)
		}
		return fuzzTarget{kind: "body_json", name: path}, nil
	case lower == "path":
		return fuzzTarget{kind: "path"}, nil
	case lower == "body":
		return fuzzTarget{kind: "body"}, nil
	}
	return fuzzTarget{}, fmt.Errorf("unsupported target %q (use {{FUZZ_N}}, header:Name, query:name, path, body, or body:dot.path)", raw)
}

type fuzzSlot struct {
	target  int
	payload string
}

type fuzzCombo struct {
	slots []fuzzSlot
}

func (c fuzzCombo) payloads() []string {
	out := make([]string, len(c.slots))
	for i, s := range c.slots {
		out[i] = s.payload
	}
	return out
}

func buildFuzzCombos(mode string, targetCount int, sets [][]string, max int) ([]fuzzCombo, error) {
	setFor := func(pos int) []string { return sets[min(pos, len(sets)-1)] }
	var combos []fuzzCombo
	add := func(c fuzzCombo) bool {
		combos = append(combos, c)
		return len(combos) >= max
	}

	switch mode {
	case fuzzModeSniper:
		for pos := 0; pos < targetCount; pos++ {
			for _, payload := range setFor(pos) {
				if add(fuzzCombo{slots: []fuzzSlot{{target: pos, payload: payload}}}) {
					return combos, nil
				}
			}
		}
	case fuzzModeBatteringRam:
		payloads := sets[0]
		for _, payload := range payloads {
			slots := make([]fuzzSlot, targetCount)
			for pos := range slots {
				slots[pos] = fuzzSlot{target: pos, payload: payload}
			}
			if add(fuzzCombo{slots: slots}) {
				return combos, nil
			}
		}
	case fuzzModePitchfork:
		n := len(setFor(0))
		for pos := 0; pos < targetCount; pos++ {
			n = min(n, len(setFor(pos)))
		}
		for i := 0; i < n; i++ {
			slots := make([]fuzzSlot, targetCount)
			for pos := range slots {
				slots[pos] = fuzzSlot{target: pos, payload: setFor(pos)[i]}
			}
			if add(fuzzCombo{slots: slots}) {
				return combos, nil
			}
		}
	case fuzzModeClusterBomb:
		var walk func(pos int, slots []fuzzSlot) bool
		walk = func(pos int, slots []fuzzSlot) bool {
			if pos == targetCount {
				return add(fuzzCombo{slots: slices.Clone(slots)})
			}
			for _, payload := range setFor(pos) {
				if walk(pos+1, append(slots, fuzzSlot{target: pos, payload: payload})) {
					return true
				}
			}
			return false
		}
		walk(0, make([]fuzzSlot, 0, targetCount))
	default:
		return nil, fmt.Errorf("invalid mode %q (expected sniper, battering_ram, pitchfork, or cluster_bomb)", mode)
	}
	return combos, nil
}

func applyFuzzPayload(req *ReplayRequest, tgt fuzzTarget, payload string) error {
	switch tgt.kind {
	case "marker":
		found := false
		escapedMarker := url.PathEscape(tgt.marker)
		if strings.Contains(req.URL, tgt.marker) {
			req.URL = strings.ReplaceAll(req.URL, tgt.marker, payload)
			found = true
		}
		if escapedMarker != tgt.marker && strings.Contains(req.URL, escapedMarker) {
			req.URL = strings.ReplaceAll(req.URL, escapedMarker, payload)
			found = true
		}
		for i := range req.Headers {
			if strings.Contains(req.Headers[i].Value, tgt.marker) {
				req.Headers[i].Value = strings.ReplaceAll(req.Headers[i].Value, tgt.marker, payload)
				found = true
			}
		}
		if len(req.Body) > 0 && bytes.Contains(req.Body, []byte(tgt.marker)) {
			req.Body = bytes.ReplaceAll(req.Body, []byte(tgt.marker), []byte(payload))
			found = true
		}
		if !found {
			return fmt.Errorf("marker %s does not appear in the baseline request", tgt.marker)
		}
	case "header":
		if strings.EqualFold(strings.TrimSpace(tgt.name), "Host") {
			return errors.New("fuzzing the Host header is not allowed; edit the URL host instead")
		}
		for i := range req.Headers {
			if strings.EqualFold(strings.TrimSpace(req.Headers[i].Name), tgt.name) {
				req.Headers[i].Value = payload
				return nil
			}
		}
		req.Headers = append(req.Headers, ReplayHeader{Name: tgt.name, Value: payload})
	case "query":
		u, err := url.Parse(req.URL)
		if err != nil {
			return fmt.Errorf("parse url: %w", err)
		}
		q := u.Query()
		q.Set(tgt.name, payload)
		u.RawQuery = q.Encode()
		req.URL = u.String()
	case "path":
		u, err := url.Parse(req.URL)
		if err != nil {
			return fmt.Errorf("parse url: %w", err)
		}
		if !strings.HasPrefix(payload, "/") {
			payload = "/" + payload
		}
		u.Path, u.RawPath = payload, ""
		req.URL = u.String()
	case "body":
		req.Body = []byte(payload)
	case "body_json":
		var root map[string]any
		dec := json.NewDecoder(bytes.NewReader(req.Body))
		dec.UseNumber()
		if err := dec.Decode(&root); err != nil {
			return fmt.Errorf("target %q needs a JSON object request body: %w", "body:"+tgt.name, err)
		}
		if root == nil {
			return fmt.Errorf("target %q needs a JSON object request body (got null)", "body:"+tgt.name)
		}
		if err := setFuzzJSONPath(root, tgt.name, payload); err != nil {
			return err
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(root); err != nil {
			return err
		}
		req.Body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	default:
		return fmt.Errorf("unsupported target kind %q", tgt.kind)
	}
	return nil
}

func setFuzzJSONPath(root map[string]any, path, value string) error {
	segments := strings.Split(path, ".")
	if slices.Contains(segments, "") {
		return fmt.Errorf("invalid JSON path %q", path)
	}
	cur := root
	for _, seg := range segments[:len(segments)-1] {
		next, ok := cur[seg].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[seg] = next
		}
		cur = next
	}
	cur[segments[len(segments)-1]] = value
	return nil
}

func cloneReplayRequest(req ReplayRequest) ReplayRequest {
	out := req
	out.Headers = append([]ReplayHeader(nil), req.Headers...)
	if req.Body != nil {
		out.Body = append([]byte(nil), req.Body...)
	}
	return out
}

type fuzzResult struct {
	payloads    []string
	method      string
	url         string
	reqHeaders  []ReplayHeader
	reqBody     []byte
	status      int
	respHeaders http.Header
	body        []byte
	durationMS  int64
	err         error
	grepHit     bool
	grepMatch   string
	trafficID   string
	oobCorrID   string
	oobHit      bool
}

func countWordsBytes(b []byte) int {
	words := 0
	inWord := false
	for _, ch := range b {
		isSpace := ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f'
		if !isSpace {
			if !inWord {
				words++
				inWord = true
			}
		} else {
			inWord = false
		}
	}
	return words
}

func (r *fuzzResult) clusterKey() FuzzClusterKey {
	return FuzzClusterKey{
		Status:     r.status,
		LenBucket:  len(r.body) / fuzzLenBucketDivisor,
		WordBucket: countWordsBytes(r.body) / fuzzWordBucketDivisor,
		GrepHit:    r.grepHit,
	}
}

type fuzzCircuit struct {
	mu          sync.Mutex
	cancel      context.CancelFunc
	consecutive int
	attempts    int
	errors      int
	tripped     bool
	reason      string
}

func (c *fuzzCircuit) success() {
	c.mu.Lock()
	c.attempts++
	c.consecutive = 0
	c.mu.Unlock()
}

func (c *fuzzCircuit) fail() {
	c.mu.Lock()
	c.attempts++
	c.errors++
	c.consecutive++
	if !c.tripped {
		ratio := float64(c.errors) / float64(c.attempts)
		if c.consecutive >= FuzzCircuitErrorStreak || (c.attempts >= fuzzCircuitMinAttempts && ratio > fuzzCircuitErrorRatio) {
			c.tripped = true
			c.reason = "rate_limited_or_waf_circuit_open"
			if c.cancel != nil {
				c.cancel()
			}
		}
	}
	c.mu.Unlock()
}

func (c *fuzzCircuit) snapshot() (errCount int, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.errors, c.reason
}

func fuzzRunContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := fuzzCallTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < timeout {
			timeout = remaining
		}
	}
	return context.WithTimeout(ctx, timeout)
}

func (t *Traffic) fuzzHTTPClient(dialCtx func(context.Context, string, string) (net.Conn, error)) *http.Client {
	if dialCtx == nil || (t != nil && t.upstream.Load() != nil) {
		dialCtx = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	tr := &http.Transport{
		DialContext:         dialCtx,
		Proxy:               t.upstreamProxyFunc(),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // matches the MITM proxy posture for authorized targets
		DisableCompression:  true,
		MaxIdleConnsPerHost: FuzzHardMaxConcurrency,
	}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type fuzzHTTPResponse struct {
	status int
	header http.Header
	body   []byte
	ms     int64
}

func fuzzHTTPDo(ctx context.Context, client *http.Client, req ReplayRequest) (fuzzHTTPResponse, error) {
	target, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil {
		return fuzzHTTPResponse{}, fmt.Errorf("url: %w", err)
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return fuzzHTTPResponse{}, errors.New("url must be absolute http or https")
	}
	if target.Host == "" {
		return fuzzHTTPResponse{}, errors.New("url has no host")
	}

	header := http.Header{}
	host := ""
	for _, h := range req.Headers {
		name := strings.TrimSpace(h.Name)
		if name == "" || !validHeaderName(name) || strings.ContainsAny(h.Value, "\r\n\x00") {
			continue
		}
		canonical := http.CanonicalHeaderKey(name)
		switch {
		case canonical == "Host":
			host = strings.TrimSpace(h.Value)
		case replayDropped[canonical]:
		default:
			header.Add(canonical, h.Value)
		}
	}

	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	hreq, err := http.NewRequestWithContext(ctx, req.Method, target.String(), body)
	if err != nil {
		return fuzzHTTPResponse{}, err
	}
	hreq.Header = header
	if host != "" {
		hreq.Host = host
	}

	start := time.Now()
	resp, err := client.Do(hreq)
	if err != nil {
		return fuzzHTTPResponse{ms: time.Since(start).Milliseconds()}, err
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse))
	_ = resp.Body.Close()
	ms := time.Since(start).Milliseconds()
	if readErr != nil {
		return fuzzHTTPResponse{ms: ms}, readErr
	}
	return fuzzHTTPResponse{status: resp.StatusCode, header: resp.Header, body: data, ms: ms}, nil
}

// RunFuzz executes a bounded fuzzing campaign against one captured exchange,
// grouping responses into clusters and recording only outlier bodies.
func (t *Traffic) RunFuzz(ctx context.Context, spec FuzzSpec, opts ToolOptions) (FuzzReport, error) {
	if t == nil || t.db == nil {
		return FuzzReport{}, errors.New("traffic store unavailable")
	}
	if strings.TrimSpace(spec.FromID) == "" {
		return FuzzReport{}, errors.New("from_id is required")
	}
	mode := strings.ToLower(strings.TrimSpace(spec.Mode))
	switch mode {
	case fuzzModeSniper, fuzzModeBatteringRam, fuzzModePitchfork, fuzzModeClusterBomb:
	default:
		return FuzzReport{}, fmt.Errorf("invalid mode %q (expected sniper, battering_ram, pitchfork, or cluster_bomb)", spec.Mode)
	}
	if len(spec.Targets) == 0 {
		return FuzzReport{}, errors.New("targets is required")
	}
	if len(spec.PayloadSets) == 0 {
		return FuzzReport{}, errors.New("payload_sets is required")
	}

	maxRequests := spec.MaxRequests
	if maxRequests <= 0 {
		maxRequests = fuzzDefaultMaxRequests
	}
	maxRequests = min(maxRequests, FuzzHardMaxRequests)

	concurrency := spec.Concurrency
	if concurrency <= 0 {
		concurrency = fuzzDefaultConcurrency
	}
	concurrency = min(max(concurrency, 1), FuzzHardMaxConcurrency)

	sets := make([][]string, len(spec.PayloadSets))
	hasAuto := false
	for i, ps := range spec.PayloadSets {
		if ps.isAutoPreset() {
			hasAuto = true
			continue
		}
		values, err := ps.resolve()
		if err != nil {
			return FuzzReport{}, fmt.Errorf("payload_sets[%d]: %w", i, err)
		}
		sets[i] = values
	}

	targets := make([]fuzzTarget, len(spec.Targets))
	for i, raw := range spec.Targets {
		tgt, err := parseFuzzTarget(raw)
		if err != nil {
			return FuzzReport{}, fmt.Errorf("targets[%d]: %w", i, err)
		}
		targets[i] = tgt
	}

	var grepRe *regexp.Regexp
	if raw := strings.TrimSpace(spec.GrepRegex); raw != "" {
		re, err := regexp.Compile(raw)
		if err != nil {
			return FuzzReport{}, fmt.Errorf("invalid grep_regex: %w", err)
		}
		grepRe = re
	}

	runCtx, cancel := fuzzRunContext(ctx)
	defer cancel()

	taskIDNum, taskIDStr := opts.resolveTaskID(ctx, spec.TaskID)
	baseReq, _, err := t.loadExchangeSnapshots(spec.FromID)
	if err != nil {
		return FuzzReport{}, err
	}
	prototype, err := ApplyStructuredReplayMutations(baseReq, StructuredReplayInput{
		FromID:      spec.FromID,
		TaskID:      taskIDStr,
		RefreshCSRF: spec.RefreshCSRF,
	})
	if err != nil {
		return FuzzReport{}, err
	}
	prototype.SourceTool = "fuzz"
	prototype.TaskID = taskIDStr
	prototype.CheckURL = opts.CheckURL
	prototype.DialContext = opts.DialContext

	if hasAuto {
		for i, ps := range spec.PayloadSets {
			if ps.isAutoPreset() {
				sets[i] = resolveAutoPresetValues(prototype, targets, min(i, len(targets)-1))
			}
		}
	}

	if profile := strings.TrimSpace(spec.Profile); profile != "" {
		if opts.Session == nil {
			return FuzzReport{}, fmt.Errorf("session profile %q requested, but session manager is unavailable", profile)
		}
		if err := opts.Session.ApplyProfile(runCtx, taskIDNum, profile, &prototype); err != nil {
			return FuzzReport{}, fmt.Errorf("apply session profile %q: %w", profile, err)
		}
	}

	if opts.CheckURL != nil {
		if err := opts.CheckURL(runCtx, "traffic_fuzz", prototype.URL); err != nil {
			return FuzzReport{}, err
		}
	}

	var routeWarning *RouteRealityWarning
	bypassRouteReality := (opts.IsDiscoveryIntent != nil && opts.IsDiscoveryIntent(ctx)) ||
		hasPathFuzzTarget(targets, prototype.URL)
	if !bypassRouteReality && opts.CheckRouteReality != nil {
		if w := opts.CheckRouteReality(runCtx, taskIDNum, "traffic_fuzz", prototype.Method, prototype.URL); w != nil && !w.Known {
			routeWarning = w
		}
	}

	if !spec.ForceUnsafe {
		if verdict := ClassifyReplaySafety(prototype.Method, prototype.URL, prototype.Headers, prototype.Body, nil); !verdict.Safe {
			return FuzzReport{}, fmt.Errorf("%w: %s (set force_unsafe=true to fuzz it anyway)", ErrReplayUnsafe, verdict.Reason)
		}
	}

	for i, tgt := range targets {
		probe := cloneReplayRequest(prototype)
		if err := applyFuzzPayload(&probe, tgt, "artex-probe"); err != nil {
			return FuzzReport{}, fmt.Errorf("targets[%d]: %w", i, err)
		}
	}

	combos, err := buildFuzzCombos(mode, len(targets), sets, maxRequests)
	if err != nil {
		return FuzzReport{}, err
	}
	if len(combos) == 0 {
		return FuzzReport{}, errors.New("no requests generated from the given targets and payload sets")
	}

	comboCorrIDs := make(map[int]string)
	var fuzzIntentID int64
	if opts.RunContextFrom != nil && ctx != nil {
		_, fuzzIntentID = opts.RunContextFrom(ctx)
	}
	for i := range combos {
		oobTargetIdx := -1
		for _, sl := range combos[i].slots {
			if strings.Contains(sl.payload, "{{OOB}}") {
				oobTargetIdx = sl.target
				break
			}
		}
		if oobTargetIdx < 0 {
			continue
		}
		if opts.OOB == nil {
			return FuzzReport{}, errors.New("OOB provider unavailable for {{OOB}} placeholder")
		}
		paramName := ""
		if oobTargetIdx < len(targets) {
			paramName = targets[oobTargetIdx].name
		} else if len(targets) > 0 {
			paramName = targets[0].name
		}
		corrID, fqdn, merr := opts.OOB.Mint(runCtx, taskIDNum, fuzzIntentID, fmt.Sprintf("fuzz-%d", i), spec.FromID, paramName, "fuzz_oob")
		if merr != nil {
			return FuzzReport{}, fmt.Errorf("mint OOB token: %w", merr)
		}
		comboCorrIDs[i] = corrID
		for j := range combos[i].slots {
			combos[i].slots[j].payload = strings.ReplaceAll(combos[i].slots[j].payload, "{{OOB}}", fqdn)
		}
	}

	hostURL, err := url.Parse(prototype.URL)
	if err != nil {
		return FuzzReport{}, fmt.Errorf("parse url: %w", err)
	}
	hostKey := egress.HostKey(hostURL)

	client := t.fuzzHTTPClient(opts.DialContext)
	if tr, ok := client.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}

	var learner *Soft404Learner
	if shouldRunSoft404Learner(spec, targets, prototype.URL, len(combos)) {
		l := &Soft404Learner{}
		if l.Learn(runCtx, client, prototype, targets, hostKey, taskIDNum) {
			learner = l
		}
	}

	circuit := &fuzzCircuit{cancel: cancel}
	results := make([]*fuzzResult, len(combos))
	jobs := make(chan int, len(combos))
	for i := range combos {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for worker := 0; worker < concurrency; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if runCtx.Err() != nil {
					continue
				}
				results[idx] = t.runFuzzProbe(runCtx, client, prototype, targets, combos[idx], circuit, hostKey, taskIDNum, opts.CheckURL, !spec.ForceUnsafe)
			}
		}()
	}
	wg.Wait()
	if len(comboCorrIDs) > 0 && opts.OOB != nil && (ctx == nil || ctx.Err() == nil) {
		pollBase := ctx
		if pollBase == nil {
			pollBase = context.Background()
		}
		if fuzzOOBSettleWindow > 0 {
			timer := time.NewTimer(fuzzOOBSettleWindow)
			select {
			case <-timer.C:
			case <-pollBase.Done():
				timer.Stop()
			}
		}
		hitCorr := map[string]bool{}
		if pollBase.Err() == nil {
			corrSet := make(map[string]bool, len(comboCorrIDs))
			corrList := make([]string, 0, len(comboCorrIDs))
			for _, cid := range comboCorrIDs {
				if cid != "" && !corrSet[cid] {
					corrSet[cid] = true
					corrList = append(corrList, cid)
				}
			}
			slices.Sort(corrList)
			pollCtx, pollCancel := context.WithTimeout(pollBase, 3*time.Second)
			type corrBatchPoller interface {
				PollCorrIDs(ctx context.Context, taskID int64, corrIDs []string, onlyUnconsumed bool) ([]OOBInteraction, error)
			}
			if cp, ok := opts.OOB.(corrBatchPoller); ok {
				if hits, perr := cp.PollCorrIDs(pollCtx, taskIDNum, corrList, true); perr == nil {
					for _, h := range hits {
						if corrSet[h.CorrID] {
							hitCorr[h.CorrID] = true
						}
					}
				}
			} else if len(corrList) == 1 {
				if hits, perr := opts.OOB.Poll(pollCtx, taskIDNum, corrList[0], true); perr == nil {
					for _, h := range hits {
						if corrSet[h.CorrID] {
							hitCorr[h.CorrID] = true
						}
					}
				}
			} else if len(corrList) > 1 {
				if hits, perr := opts.OOB.Poll(pollCtx, taskIDNum, "", false); perr == nil {
					var matched []string
					for _, h := range hits {
						if corrSet[h.CorrID] && !hitCorr[h.CorrID] {
							hitCorr[h.CorrID] = true
							matched = append(matched, h.CorrID)
						}
					}
					for _, cid := range matched {
						_, _ = opts.OOB.Poll(pollCtx, taskIDNum, cid, true)
					}
				}
			}
			pollCancel()
		}
		for idx, corrID := range comboCorrIDs {
			if idx >= 0 && idx < len(results) && results[idx] != nil {
				results[idx].oobCorrID = corrID
				if hitCorr[corrID] {
					results[idx].oobHit = true
				}
			}
		}
	}

	report := FuzzReport{
		Mode:                mode,
		Generated:           len(combos),
		RouteRealityWarning: routeWarning,
	}
	var observed []*fuzzResult
	for _, r := range results {
		if r == nil {
			continue
		}
		report.Sent++
		if r.err != nil {
			continue
		}
		if grepRe != nil {
			if match := grepRe.Find(r.body); len(match) > 0 {
				r.grepHit = true
				r.grepMatch = truncateUTF8(match, fuzzGrepSnippetMax)
			}
		}
		observed = append(observed, r)
	}
	errCount, abortReason := circuit.snapshot()
	if abortReason == "" && runCtx.Err() != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			abortReason = "timeout"
		} else {
			abortReason = "canceled"
		}
	}
	report.Errors = errCount
	report.AbortedReason = abortReason

	report.Clusters, report.Outliers = t.summarizeFuzz(ctx, observed, taskIDStr, learner)
	if opts.OnFuzzComplete != nil {
		var intentID int64
		if opts.RunContextFrom != nil && ctx != nil {
			_, intentID = opts.RunContextFrom(ctx)
		}
		urlTmpl := "/"
		if hostURL != nil && hostURL.EscapedPath() != "" {
			urlTmpl = db.TemplatePath(hostURL.EscapedPath())
		}
		opts.OnFuzzComplete(ctx, taskIDNum, intentID, spec, prototype.Method, urlTmpl, report)
	}
	return report, nil
}

func hasPathFuzzTarget(targets []fuzzTarget, rawURL string) bool {
	for _, tgt := range targets {
		if tgt.kind == "path" {
			return true
		}
		if tgt.kind == "marker" && isMarkerInURLPath(rawURL, tgt.marker) {
			return true
		}
	}
	return false
}

func shouldRunSoft404Learner(spec FuzzSpec, targets []fuzzTarget, rawURL string, comboCount int) bool {
	if spec.LearnSoft404 {
		return true
	}
	hasWordlist := false
	for _, ps := range spec.PayloadSets {
		if strings.EqualFold(strings.TrimSpace(ps.Type), "wordlist") {
			hasWordlist = true
			break
		}
	}
	for _, tgt := range targets {
		if tgt.kind == "path" {
			return true
		}
		if tgt.kind == "marker" && isMarkerInURLPath(rawURL, tgt.marker) && (hasWordlist || comboCount >= 4) {
			return true
		}
		if tgt.kind == "query" && hasWordlist {
			return true
		}
	}
	return false
}

func (t *Traffic) runFuzzProbe(runCtx context.Context, client *http.Client, prototype ReplayRequest, targets []fuzzTarget, combo fuzzCombo, circuit *fuzzCircuit, hostKey string, taskIDNum int64, checkURL func(context.Context, string, string) error, enforceSafety bool) *fuzzResult {
	req := cloneReplayRequest(prototype)
	res := &fuzzResult{payloads: combo.payloads()}
	for _, slot := range combo.slots {
		if err := applyFuzzPayload(&req, targets[slot.target], slot.payload); err != nil {
			res.err = err
			res.method, res.url = req.Method, req.URL
			return res
		}
	}
	if checkURL != nil {
		if err := checkURL(runCtx, "traffic_fuzz", req.URL); err != nil {
			res.err = err
			res.method, res.url = req.Method, req.URL
			circuit.fail()
			return res
		}
	}
	if enforceSafety {
		if verdict := ClassifyReplaySafety(req.Method, req.URL, req.Headers, req.Body, nil); !verdict.Safe {
			res.err = fmt.Errorf("%w: %s", ErrReplayUnsafe, verdict.Reason)
			res.method, res.url = req.Method, req.URL
			circuit.fail()
			return res
		}
	}

	// Refresh CSRF before acquiring LaneFuzz because refreshReplayCSRFUsingClient
	// acquires its own egress slot (LaneActive); holding LaneFuzz across it would
	// self-deadlock when the dynamic per-host limit is <= 2.
	if req.RefreshCSRF {
		csrfCtx, csrfCancel := context.WithTimeout(runCtx, fuzzRequestTimeout)
		req = t.refreshReplayCSRFUsingClient(csrfCtx, req, client)
		csrfCancel()
		if runCtx.Err() != nil {
			return nil
		}
	}

	gov := egress.Current()
	var release func()
	if gov != nil {
		rel, err := gov.Admit(runCtx, egress.AdmitReq{
			Host:   hostKey,
			TaskID: taskIDNum,
			Lane:   egress.LaneFuzz,
		})
		if err != nil {
			if runCtx.Err() != nil {
				return nil
			}
			res.err = err
			res.method, res.url = req.Method, req.URL
			circuit.fail()
			return res
		}
		release = rel
	}

	reqCtx, cancel := context.WithTimeout(runCtx, fuzzRequestTimeout)
	res.method, res.url = req.Method, req.URL
	res.reqHeaders = append([]ReplayHeader(nil), req.Headers...)
	if req.Body != nil {
		res.reqBody = append([]byte(nil), req.Body...)
	}

	resp, err := fuzzHTTPDo(reqCtx, client, req)
	cancel()
	if release != nil {
		release()
	}
	res.durationMS = resp.ms
	if gov != nil {
		if err != nil {
			if isTimeoutError(err) {
				gov.ObserveResponse(hostKey, 0, nil, time.Duration(resp.ms)*time.Millisecond, true)
			}
		} else {
			gov.ObserveResponseWithBody(hostKey, resp.status, resp.header, resp.body, time.Duration(resp.ms)*time.Millisecond, false)
		}
	}
	if err != nil {
		if runCtx.Err() != nil {
			return nil
		}
		res.err = err
		circuit.fail()
		return res
	}
	res.status, res.respHeaders, res.body = resp.status, resp.header, resp.body
	if resp.status == http.StatusTooManyRequests || resp.status == http.StatusServiceUnavailable {
		circuit.fail()
	} else {
		circuit.success()
	}
	return res
}

type fuzzClusterAcc struct {
	count  int
	sample *fuzzResult
}

func (t *Traffic) summarizeFuzz(ctx context.Context, observed []*fuzzResult, taskID string, learner *Soft404Learner) ([]FuzzCluster, []FuzzOutlier) {
	if len(observed) == 0 {
		return []FuzzCluster{}, []FuzzOutlier{}
	}

	keys := make([]FuzzClusterKey, len(observed))
	soft404Matched := make([]bool, len(observed))
	var soft404Key FuzzClusterKey
	hasSoft404Key := false
	accs := make(map[FuzzClusterKey]*fuzzClusterAcc, len(observed))
	order := make([]FuzzClusterKey, 0, len(observed))
	for i, r := range observed {
		key := r.clusterKey()
		if learner != nil && !r.grepHit && learner.Matches(r) {
			soft404Matched[i] = true
			if !hasSoft404Key {
				soft404Key = key
				hasSoft404Key = true
			} else {
				key = soft404Key
			}
		}
		keys[i] = key
		acc, ok := accs[key]
		if !ok {
			acc = &fuzzClusterAcc{sample: r}
			accs[key] = acc
			order = append(order, key)
		}
		acc.count++
	}

	baseline := order[0]
	for _, key := range order {
		if accs[key].count > accs[baseline].count {
			baseline = key
		}
	}
	var baselineAvgMS float64
	var timed int
	for i, r := range observed {
		if keys[i] == baseline || soft404Matched[i] {
			baselineAvgMS += float64(r.durationMS)
			timed++
		}
	}
	if timed > 0 {
		baselineAvgMS /= float64(timed)
	}
	scorer := NewAnomalyScorer(observed)
	isTimingSpike := func(r *fuzzResult) bool {
		if scorer.IsTimingOutlier(r) {
			return true
		}
		return baselineAvgMS > 0 && float64(r.durationMS) > 3*baselineAvgMS && r.durationMS >= 250
	}

	for start := 0; start < len(observed); start += recordBatchMax {
		end := min(start+recordBatchMax, len(observed))
		notifiers := make([]*recordResultNotifier, end-start)
		for i := start; i < end; i++ {
			headersOnly := (keys[i] == baseline || soft404Matched[i]) && !isTimingSpike(observed[i]) && !observed[i].oobHit
			notifiers[i-start] = t.enqueueFuzzResult(observed[i], taskID, headersOnly)
		}
		for i, n := range notifiers {
			if n == nil {
				continue
			}
			select {
			case observed[start+i].trafficID = <-n.ch:
			case <-ctx.Done():
			case <-t.closed:
			}
		}
	}

	clusters := make([]FuzzCluster, 0, len(order))
	outliers := make([]FuzzOutlier, 0)
	for _, key := range order {
		acc := accs[key]
		clusters = append(clusters, FuzzCluster{
			Status:          key.Status,
			LenBucket:       key.LenBucket,
			WordBucket:      key.WordBucket,
			GrepHit:         key.GrepHit,
			Count:           acc.count,
			SampleTrafficID: acc.sample.trafficID,
		})
	}
	for i, r := range observed {
		key := keys[i]
		isBase := key == baseline || soft404Matched[i]
		if isBase && !isTimingSpike(r) && !r.oobHit {
			continue
		}
		reasonKey := key
		if isBase {
			reasonKey = baseline
		}
		outliers = append(outliers, FuzzOutlier{
			TrafficID:  r.trafficID,
			Payloads:   r.payloads,
			Status:     r.status,
			RespLen:    len(r.body),
			DurationMS: r.durationMS,
			GrepMatch:  r.grepMatch,
			OOBHit:     r.oobHit,
			OOBCorrID:  r.oobCorrID,
			Reason:     fuzzOutlierReason(reasonKey, baseline, r, baselineAvgMS, scorer),
			Score:      scorer.Score(r),
		})
	}
	slices.SortStableFunc(outliers, func(a, b FuzzOutlier) int {
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return 0
	})
	slices.SortFunc(clusters, func(a, b FuzzCluster) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		if a.Status != b.Status {
			return a.Status - b.Status
		}
		return a.LenBucket - b.LenBucket
	})
	return clusters, outliers
}

func fuzzOutlierReason(key, baseline FuzzClusterKey, r *fuzzResult, baselineAvgMS float64, scorer *AnomalyScorer) string {
	switch {
	case r != nil && r.oobHit:
		return "oob_hit"
	case key == baseline:
		return "timing_spike"
	case key.GrepHit && !baseline.GrepHit:
		return "grep_match"
	case key.Status != baseline.Status:
		return "unique_status"
	case key.LenBucket != baseline.LenBucket || key.WordBucket != baseline.WordBucket:
		return "len_outlier"
	case r != nil && (scorer.IsTimingOutlier(r) || (baselineAvgMS > 0 && float64(r.durationMS) > 3*baselineAvgMS)):
		return "timing_spike"
	}
	return "outlier"
}

func (t *Traffic) enqueueFuzzResult(r *fuzzResult, taskID string, headersOnly bool) *recordResultNotifier {
	u, err := url.Parse(r.url)
	if err != nil || u.Host == "" {
		return nil
	}
	reqHdr := http.Header{}
	for _, h := range r.reqHeaders {
		if name := strings.TrimSpace(h.Name); name != "" {
			reqHdr.Add(name, h.Value)
		}
	}
	notifier := newRecordResultNotifier()
	t.recordViewsWithMeta(
		requestView{method: r.method, url: u, proto: "HTTP/1.1", header: reqHdr, body: r.reqBody},
		responseView{status: r.status, header: r.respHeaders, body: r.body},
		nil,
		recordMeta{taskID: taskID, isReplay: true, sourceTool: "fuzz", headersOnly: headersOnly, notifier: notifier},
	)
	return notifier
}
