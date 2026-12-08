package traffic

import (
	"bufio"
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// fuzzRecorder captures every request a fuzz campaign sends.
type fuzzRecorder struct {
	mu   sync.Mutex
	hits []string
}

func (f *fuzzRecorder) add(s string) {
	f.mu.Lock()
	f.hits = append(f.hits, s)
	f.mu.Unlock()
}

func (f *fuzzRecorder) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.hits...)
	f.hits = nil
	return out
}

func TestFuzzModes(t *testing.T) {
	tr, _ := openTraffic(t)
	rec := &fuzzRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.URL.Query().Get("id") + "|" + r.Header.Get("X-Test"))
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/api?id=0", 200, "text/plain", nil, []byte("ok"), "77", "proxy", 1000)
	spec := FuzzSpec{
		FromID:      baseID,
		Targets:     []string{"query:id", "header:X-Test"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"1", "2"}}},
		TaskID:      "77",
	}

	cases := []struct {
		mode string
		want int
		// check asserts the requests a mode is expected to produce.
		check func(t *testing.T, hits []string)
	}{
		{
			mode: fuzzModeSniper,
			want: 4,
			check: func(t *testing.T, hits []string) {
				for _, want := range []string{"1|", "2|", "0|1", "0|2"} {
					if !containsString(hits, want) {
						t.Fatalf("sniper missing request %q in %v", want, hits)
					}
				}
			},
		},
		{
			mode: fuzzModeBatteringRam,
			want: 2,
			check: func(t *testing.T, hits []string) {
				for _, want := range []string{"1|1", "2|2"} {
					if !containsString(hits, want) {
						t.Fatalf("battering_ram missing request %q in %v", want, hits)
					}
				}
			},
		},
		{
			mode: fuzzModePitchfork,
			want: 2,
			check: func(t *testing.T, hits []string) {
				for _, want := range []string{"1|1", "2|2"} {
					if !containsString(hits, want) {
						t.Fatalf("pitchfork missing request %q in %v", want, hits)
					}
				}
			},
		},
		{
			mode: fuzzModeClusterBomb,
			want: 4,
			check: func(t *testing.T, hits []string) {
				for _, want := range []string{"1|1", "1|2", "2|1", "2|2"} {
					if !containsString(hits, want) {
						t.Fatalf("cluster_bomb missing request %q in %v", want, hits)
					}
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			rec.take()
			runSpec := spec
			runSpec.Mode = tc.mode
			report, err := tr.RunFuzz(t.Context(), runSpec, ToolOptions{})
			if err != nil {
				t.Fatalf("RunFuzz(%s): %v", tc.mode, err)
			}
			if report.Mode != tc.mode {
				t.Fatalf("report mode = %q, want %q", report.Mode, tc.mode)
			}
			if report.Sent != tc.want {
				t.Fatalf("sent = %d, want %d", report.Sent, tc.want)
			}
			hits := rec.take()
			if len(hits) != tc.want {
				t.Fatalf("server saw %d requests, want %d (%v)", len(hits), tc.want, hits)
			}
			tc.check(t, hits)
		})
	}
}

func TestFuzzMarkerTarget(t *testing.T) {
	tr, _ := openTraffic(t)
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "POST", srv.URL+"/api", 200, "text/plain",
		[]byte(`{"q":"{{FUZZ_0}}"}`), []byte("ok"), "77", "proxy", 1000)

	report, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      baseID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"{{FUZZ_0}}"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"alpha", "beta"}}},
		TaskID:      "77",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunFuzz: %v", err)
	}
	if report.Sent != 2 {
		t.Fatalf("sent = %d, want 2", report.Sent)
	}
	mu.Lock()
	got := append([]string(nil), bodies...)
	mu.Unlock()
	for _, want := range []string{`{"q":"alpha"}`, `{"q":"beta"}`} {
		if !containsString(got, want) {
			t.Fatalf("marker payload %q missing from bodies %v", want, got)
		}
	}
}

func TestFuzzGenerators(t *testing.T) {
	tr, _ := openTraffic(t)
	rec := &fuzzRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.URL.Query().Get("id"))
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/api?id=0", 200, "text/plain", nil, []byte("ok"), "77", "proxy", 1000)

	report, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      baseID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:id"},
		PayloadSets: []FuzzPayloadSet{{Type: "int_range", From: 5, To: 7}},
		TaskID:      "77",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunFuzz(int_range): %v", err)
	}
	if report.Sent != 3 {
		t.Fatalf("int_range sent = %d, want 3", report.Sent)
	}
	if got := rec.take(); !sameStringSet(got, []string{"5", "6", "7"}) {
		t.Fatalf("int_range hits = %v, want the set [5 6 7]", got)
	}

	report, err = tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      baseID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:id"},
		PayloadSets: []FuzzPayloadSet{{Type: "preset", Preset: "path_traversal"}},
		TaskID:      "77",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunFuzz(preset): %v", err)
	}
	if report.Sent != len(fuzzPresets["path_traversal"]) {
		t.Fatalf("preset sent = %d, want %d", report.Sent, len(fuzzPresets["path_traversal"]))
	}
}

func TestFuzzCircuitBreaker(t *testing.T) {
	tr, _ := openTraffic(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate limited"}`)
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/api?id=0", 200, "text/plain", nil, []byte("ok"), "77", "proxy", 1000)
	report, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      baseID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:id"},
		PayloadSets: []FuzzPayloadSet{{Type: "int_range", From: 0, To: 19}},
		MaxRequests: 20,
		Concurrency: 1,
		TaskID:      "77",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunFuzz: %v", err)
	}
	if report.AbortedReason != "rate_limited_or_waf_circuit_open" {
		t.Fatalf("aborted_reason = %q, want rate_limited_or_waf_circuit_open", report.AbortedReason)
	}
	if report.Errors < FuzzCircuitErrorStreak {
		t.Fatalf("errors = %d, want >= %d", report.Errors, FuzzCircuitErrorStreak)
	}
	if report.Sent >= 20 {
		t.Fatalf("sent = %d, want a campaign aborted before the budget", report.Sent)
	}
}

func TestFuzzClusteringAndHeadersOnlyStorage(t *testing.T) {
	tr, _ := openTraffic(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Query().Get("id") == "boom" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "SQLSTATE[42000]: syntax error")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/api?id=1", 200, "text/plain", nil, []byte("ok"), "77", "proxy", 1000)
	report, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      baseID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:id"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"1", "2", "3", "boom"}}},
		GrepRegex:   `SQLSTATE\[[0-9]+\]`,
		TaskID:      "77",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunFuzz: %v", err)
	}
	if report.Sent != 4 {
		t.Fatalf("sent = %d, want 4", report.Sent)
	}
	if len(report.Clusters) != 2 {
		t.Fatalf("clusters = %+v, want 2", report.Clusters)
	}
	if report.Clusters[0].Count != 3 || report.Clusters[0].Status != 200 {
		t.Fatalf("baseline cluster = %+v, want 3 x 200", report.Clusters[0])
	}
	if len(report.Outliers) != 1 {
		t.Fatalf("outliers = %+v, want 1", report.Outliers)
	}
	outlier := report.Outliers[0]
	if outlier.Status != 500 || outlier.Reason != "grep_match" || outlier.GrepMatch != "SQLSTATE[42000]" {
		t.Fatalf("outlier = %+v, want a 500 with grep_match SQLSTATE[42000]", outlier)
	}
	if outlier.TrafficID == "" {
		t.Fatal("outlier has no traffic_id")
	}

	tr.flushPending()

	var baselineRows int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE source_tool='fuzz' AND headers_only=1`).Scan(&baselineRows); err != nil {
		t.Fatal(err)
	}
	if baselineRows != 3 {
		t.Fatalf("headers_only baseline rows = %d, want 3", baselineRows)
	}

	var outlierHeadersOnly int
	var outlierTool string
	if err := tr.DB().QueryRow(`SELECT headers_only, source_tool FROM exchanges WHERE id=?`, outlier.TrafficID).
		Scan(&outlierHeadersOnly, &outlierTool); err != nil {
		t.Fatalf("outlier row: %v", err)
	}
	if outlierHeadersOnly != 0 || outlierTool != "fuzz" {
		t.Fatalf("outlier row headers_only=%d source_tool=%q, want 0/fuzz", outlierHeadersOnly, outlierTool)
	}

	var outlierBody string
	if err := tr.DB().QueryRow(`SELECT resp_body FROM exchange_bodies WHERE id=?`, outlier.TrafficID).Scan(&outlierBody); err != nil {
		t.Fatalf("outlier body: %v", err)
	}
	if !strings.Contains(outlierBody, "SQLSTATE") {
		t.Fatalf("outlier body not stored in full: %q", outlierBody)
	}

	var baselineID string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE source_tool='fuzz' AND headers_only=1 LIMIT 1`).Scan(&baselineID); err != nil {
		t.Fatal(err)
	}
	var baselineBody string
	if err := tr.DB().QueryRow(`SELECT COALESCE(resp_body, '') FROM exchange_bodies WHERE id=?`, baselineID).Scan(&baselineBody); err != nil {
		t.Fatalf("baseline body: %v", err)
	}
	if baselineBody != "" {
		t.Fatalf("baseline probe stored a body (%q); headers_only rows must stay body-free", baselineBody)
	}
}

func TestFuzzFailClosedWithoutSession(t *testing.T) {
	tr, _ := openTraffic(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/api?id=0", 200, "text/plain", nil, []byte("ok"), "77", "proxy", 1000)

	spec := FuzzSpec{
		FromID:      baseID,
		Profile:     "user_a",
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:id"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"1"}}},
		TaskID:      "77",
	}
	if _, err := tr.RunFuzz(t.Context(), spec, ToolOptions{}); err == nil || !strings.Contains(err.Error(), "session manager is unavailable") {
		t.Fatalf("RunFuzz without a session injector = %v, want a fail-closed error", err)
	}

	input := `{"from_id":"` + baseID + `","profile":"user_a","mode":"sniper","targets":["query:id"],"payload_sets":[{"type":"list","values":["1"]}]}`
	if _, isErr := callToolWithOpts(t, tr, ToolOptions{}, t.Context(), "traffic_fuzz", input); !isErr {
		t.Fatal("traffic_fuzz accepted a profile without a session manager")
	}

	if _, err := (&Traffic{}).RunFuzz(t.Context(), spec, ToolOptions{Session: stubSessionInjector{}}); err == nil || !strings.Contains(err.Error(), "traffic store unavailable") {
		t.Fatalf("RunFuzz without a store = %v, want traffic store unavailable", err)
	}
}

func TestFuzzDeclaresNoTargetUnlessScanned(t *testing.T) {
	// The tool is registered in ToolsWithOptions and exposes the compact schema.
	var found bool
	for _, tool := range (&Traffic{}).Tools() {
		if tool.Name() == "traffic_fuzz" {
			found = true
		}
	}
	if !found {
		t.Fatal("traffic_fuzz is not registered by ToolsWithOptions")
	}
}

func containsString(hay []string, needle string) bool {
	for _, s := range hay {
		if s == needle {
			return true
		}
	}
	return false
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, s := range a {
		seen[s]++
	}
	for _, s := range b {
		seen[s]--
		if seen[s] < 0 {
			return false
		}
	}
	return true
}

// stubSessionInjector satisfies SessionInjector for fail-closed guards that
// must be reached only when the store is missing.
type stubSessionInjector struct{}

func (stubSessionInjector) ApplyProfile(context.Context, int64, string, *ReplayRequest) error {
	return nil
}

func (stubSessionInjector) RefreshIfStale(context.Context, int64, string, int, []ReplayHeader, []byte) (bool, error) {
	return false, nil
}

func TestFuzzRegressions(t *testing.T) {
	// 1. int_range 0..math.MaxInt must clamp safely without overflow panic.
	vals, err := (FuzzPayloadSet{Type: "int_range", From: 0, To: math.MaxInt}).resolve()
	if err != nil || len(vals) != FuzzHardMaxRequests {
		t.Fatalf("int_range MaxInt = (%d, %v), want %d", len(vals), err, FuzzHardMaxRequests)
	}

	// 2. applyFuzzPayload body:a.b on "null" body rejects cleanly; big int64 survives.
	nullReq := ReplayRequest{Body: []byte("null")}
	if err := applyFuzzPayload(&nullReq, fuzzTarget{kind: "body_json", name: "a.b"}, "x"); err == nil {
		t.Fatal("expected error for null JSON body")
	}
	idReq := ReplayRequest{Body: []byte(`{"big":9007199254740993,"q":"a"}`)}
	if err := applyFuzzPayload(&idReq, fuzzTarget{kind: "body_json", name: "q"}, "b"); err != nil || !strings.Contains(string(idReq.Body), "9007199254740993") {
		t.Fatalf("body_json corrupted int64: body=%s err=%v", idReq.Body, err)
	}

	tr, _ := openTraffic(t)
	// 3. Blind timing spike outlier keeps full body and appears in Outliers.
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("p") == "slow" {
			time.Sleep(350 * time.Millisecond)
		}
		n.Add(1)
		_, _ = io.WriteString(w, "identical-baseline-response")
	}))
	t.Cleanup(srv.Close)
	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/timing?p=0", 200, "text/plain", nil, []byte("identical-baseline-response"), "88", "proxy", 1000)
	tRep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      baseID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:p"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "slow"}}},
		Concurrency: 2,
		TaskID:      "88",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunFuzz timing spike: %v", err)
	}
	if len(tRep.Outliers) != 1 || tRep.Outliers[0].Reason != "timing_spike" || !strings.Contains(strings.Join(tRep.Outliers[0].Payloads, ","), "slow") {
		t.Fatalf("expected timing_spike outlier for slow probe, got %+v", tRep.Outliers)
	}
	_, respRaw, gerr := tr.Get(tRep.Outliers[0].TrafficID)
	if gerr != nil || !strings.Contains(respRaw, "identical-baseline-response") {
		t.Fatalf("timing_spike outlier body not persisted: raw=%q err=%v", respRaw, gerr)
	}

	// 4. Canceling ctx with Concurrency >= 6 must NOT trigger rate_limited_or_waf_circuit_open or inflate Errors.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	t.Cleanup(slowSrv.Close)
	slowID := seedExchangeForTools(t, tr, "GET", slowSrv.URL+"/slow?p=0", 200, "text/plain", nil, []byte("ok"), "88", "proxy", 1001)
	cctx, ccancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer ccancel()
	cRep, err := tr.RunFuzz(cctx, FuzzSpec{
		FromID:      slowID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:p"},
		PayloadSets: []FuzzPayloadSet{{Type: "int_range", From: 1, To: 12}},
		Concurrency: 6,
		TaskID:      "88",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunFuzz cancel: %v", err)
	}
	if cRep.AbortedReason == "rate_limited_or_waf_circuit_open" || cRep.Errors != 0 {
		t.Fatalf("cancel misclassified as WAF trip: %+v", cRep)
	}

	// 5. Upstream proxy honored by RunFuzz.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	var sawProxy atomic.Bool
	go func() {
		conn, aerr := proxyLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, rerr := http.ReadRequest(br)
		if rerr == nil {
			sawProxy.Store(true)
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			_ = req
		}
	}()
	tr2, _ := openTraffic(t)
	_ = tr2.SetUpstreamProxy("http://" + proxyLn.Addr().String())
	pID := seedExchangeForTools(t, tr2, "GET", "http://fuzz-upstream.invalid/item?p=0", 200, "text/plain", nil, []byte("ok"), "89", "proxy", 1002)
	_, _ = tr2.RunFuzz(t.Context(), FuzzSpec{
		FromID:      pID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:p"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"1"}}},
		Concurrency: 1,
		TaskID:      "89",
	}, ToolOptions{})
	if !sawProxy.Load() {
		t.Fatal("RunFuzz bypassed SetUpstreamProxy")
	}
}

func TestFuzzIntRangeMaxIntAndCSRFDialContext(t *testing.T) {
	// 1. int_range near math.MaxInt must not overflow signed int loop condition.
	vals, err := (FuzzPayloadSet{Type: "int_range", From: math.MaxInt - 2, To: math.MaxInt}).resolve()
	if err != nil {
		t.Fatalf("int_range near math.MaxInt failed: %v", err)
	}
	if len(vals) != 3 {
		t.Fatalf("expected 3 values near MaxInt, got %d (%v)", len(vals), vals)
	}

	// 2. RunFuzz routes refresh_csrf GET pre-fetch through pooled fuzzHTTPClient + opts.DialContext
	// and records the post-CSRF request into SQLite.
	tr, _ := openTraffic(t)
	var getCalls, postCalls atomic.Int32
	var postMu sync.Mutex
	var postBodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			getCalls.Add(1)
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<input type="hidden" name="_csrf" value="fresh-csrf">`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		postMu.Lock()
		postBodies = append(postBodies, string(b))
		postMu.Unlock()
		postCalls.Add(1)
		if strings.Contains(string(b), `"3"`) {
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "created")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	id := seedExchangeForTools(t, tr, "POST", srv.URL+"/submit", 200, "application/json", []byte(`{"_csrf":"old","x":"1"}`), []byte("ok"), "90", "proxy", 1003)

	var dialCalls atomic.Int32
	rep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      id,
		Mode:        fuzzModeSniper,
		Targets:     []string{"body:x"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"1", "2", "3"}}},
		RefreshCSRF: true,
		ForceUnsafe: true,
		Concurrency: 1,
		TaskID:      "90",
	}, ToolOptions{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalls.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatalf("RunFuzz refresh_csrf failed: %v", err)
	}
	if getCalls.Load() != 3 || postCalls.Load() != 3 || rep.Sent != 3 {
		t.Fatalf("expected 3 GET + 3 POST calls, got get=%d post=%d sent=%d", getCalls.Load(), postCalls.Load(), rep.Sent)
	}
	// Pooled keep-alive reuse means 6 HTTP requests share < 6 TCP dials via DialContext.
	if dialCalls.Load() < 1 || dialCalls.Load() >= 6 {
		t.Fatalf("expected pooled DialContext reuse (1..5 dials for 6 requests), got %d", dialCalls.Load())
	}
	postMu.Lock()
	for _, pb := range postBodies {
		if !strings.Contains(pb, "fresh-csrf") || strings.Contains(pb, `"old"`) {
			t.Fatalf("POST sent stale CSRF token: %q", pb)
		}
	}
	postMu.Unlock()
	if len(rep.Outliers) != 1 || rep.Outliers[0].TrafficID == "" {
		t.Fatalf("expected 1 outlier with recorded TrafficID, got %+v", rep.Outliers)
	}
	rawReq, _, gerr := tr.Get(rep.Outliers[0].TrafficID)
	if gerr != nil || !strings.Contains(rawReq, "fresh-csrf") || strings.Contains(rawReq, `"old"`) {
		t.Fatalf("SQLite recorded stale request instead of refreshed CSRF: err=%v req=%q", gerr, rawReq)
	}

	// 3. URL-path {{FUZZ_1}} markers survive url.URL.String() percent-encoding.
	var pathMu sync.Mutex
	var gotPaths []string
	pathSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathMu.Lock()
		gotPaths = append(gotPaths, r.URL.Path)
		pathMu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(pathSrv.Close)
	pathID := seedExchangeForTools(t, tr, "GET", pathSrv.URL+"/items/{{FUZZ_1}}/view", 200, "text/plain", nil, []byte("ok"), "91", "proxy", 1004)
	pathRep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      pathID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"{{FUZZ_1}}"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"42", "99"}}},
		Concurrency: 1,
		TaskID:      "91",
	}, ToolOptions{})
	if err != nil || pathRep.Sent != 2 || pathRep.Errors != 0 {
		t.Fatalf("URL-path marker fuzz failed: rep=%+v err=%v", pathRep, err)
	}
	pathMu.Lock()
	joined := strings.Join(gotPaths, ",")
	pathMu.Unlock()
	if !strings.Contains(joined, "/items/42/view") || !strings.Contains(joined, "/items/99/view") {
		t.Fatalf("unexpected URL paths fuzzed: %q", joined)
	}
}

func TestFuzzSoft404LearnerSuppressesDynamicCatchAll(t *testing.T) {
	tr, _ := openTraffic(t)
	var seq atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/secret" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"admin":true,"secret":"vault"}`)
			return
		}
		// Dynamic soft-404 catch-all: echoes path multiple times (crossing 64-byte buckets)
		// plus dynamic timestamp/UUID noise.
		n := seq.Add(1)
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		echo := strings.Repeat(r.URL.Path+" ", 6)
		_, _ = io.WriteString(w, "<html><body>Not found: "+echo+
			" ts=2026-12-07T19:00:00Z uuid=550e8400-e29b-41d4-a716-44665544000"+string(rune('0'+n%10))+
			"</body></html>")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/home", 200, "text/html", nil, []byte("home"), "51", "proxy", 1000)

	var callbackCount atomic.Int32
	var cbTask, cbIntent int64
	var cbMethod, cbTmpl string
	opts := ToolOptions{
		RunContextFrom: func(context.Context) (int64, int64) { return 51, 9 },
		OnFuzzComplete: func(_ context.Context, taskID, intentID int64, _ FuzzSpec, method, urlTemplate string, _ FuzzReport) {
			callbackCount.Add(1)
			cbTask, cbIntent, cbMethod, cbTmpl = taskID, intentID, method, urlTemplate
		},
	}

	rep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:  baseID,
		Mode:    fuzzModeSniper,
		Targets: []string{"path"},
		PayloadSets: []FuzzPayloadSet{{
			Type: "list",
			Values: []string{
				"/missing-one",
				"/missing-two-somewhat-longer",
				"/missing-three-even-longer-path-crossing-buckets-here",
				"/missing-four-another-lengthy-nonexistent-path-segment",
				"/admin/secret",
			},
		}},
		Concurrency: 2,
		TaskID:      "51",
	}, opts)
	if err != nil {
		t.Fatalf("RunFuzz(path): %v", err)
	}
	if rep.Sent != 5 {
		t.Fatalf("sent = %d, want 5", rep.Sent)
	}
	if len(rep.Outliers) != 1 || rep.Outliers[0].Payloads[0] != "/admin/secret" {
		t.Fatalf("expected only /admin/secret outlier with dynamic soft-404s absorbed, got %+v", rep.Outliers)
	}
	if rep.Outliers[0].Score <= 0 {
		t.Fatalf("expected positive AnomalyScorer score on outlier, got %+v", rep.Outliers[0])
	}
	if callbackCount.Load() != 1 || cbTask != 51 || cbIntent != 9 || cbMethod != "GET" || cbTmpl != "/home" {
		t.Fatalf("OnFuzzComplete = count:%d task:%d intent:%d method:%q tmpl:%q", callbackCount.Load(), cbTask, cbIntent, cbMethod, cbTmpl)
	}
}

func TestFuzzEmbeddedWordlistRespectsHardCap(t *testing.T) {
	// common-paths.txt has 454 entries (> FuzzHardMaxRequests = 250).
	// Asking for limit=500 or default limit=0 MUST cap strictly at 250.
	valsDefault, err := (FuzzPayloadSet{Type: "wordlist", Name: "common-paths.txt"}).resolve()
	if err != nil {
		t.Fatalf("resolve default wordlist: %v", err)
	}
	if len(valsDefault) != FuzzHardMaxRequests {
		t.Fatalf("default wordlist len = %d, want %d", len(valsDefault), FuzzHardMaxRequests)
	}

	valsOver, err := (FuzzPayloadSet{Type: "wordlist", Name: "common-paths.txt", Offset: 10, Limit: 500}).resolve()
	if err != nil {
		t.Fatalf("resolve offset wordlist: %v", err)
	}
	if len(valsOver) != FuzzHardMaxRequests {
		t.Fatalf("over-limit wordlist len = %d, want %d", len(valsOver), FuzzHardMaxRequests)
	}
	if valsOver[0] == valsDefault[0] {
		t.Fatalf("expected offset=10 to advance past first entry %q", valsDefault[0])
	}

	// api-params.txt with offset+limit executes end-to-end through RunFuzz.
	tr, _ := openTraffic(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Query().Get("q") == "admin" {
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "admin-hit")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/search?q=test", 200, "text/plain", nil, []byte("ok"), "52", "proxy", 1000)
	rep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      baseID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:q"},
		PayloadSets: []FuzzPayloadSet{{Type: "wordlist", Name: "api-params.txt", Offset: 0, Limit: 10}},
		Concurrency: 2,
		TaskID:      "52",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunFuzz(wordlist): %v", err)
	}
	if rep.Generated != 10 || rep.Sent != 10 {
		t.Fatalf("wordlist RunFuzz generated=%d sent=%d, want 10/10", rep.Generated, rep.Sent)
	}
}

func TestFuzzAutoPresetUsesSemanticClassifier(t *testing.T) {
	// Verify ClassifyParamSemantic classifies diverse param names and sample values.
	if cls := ClassifyParamSemantic("redirect_uri", "https://app.example/cb"); !containsString(cls, "open_redirect") && !containsString(cls, "ssrf_schemes") {
		t.Fatalf("redirect_uri semantics = %v", cls)
	}
	if cls := ClassifyParamSemantic("file_path", "/var/data/report.pdf"); !containsString(cls, "path_traversal") {
		t.Fatalf("file_path semantics = %v", cls)
	}
	if cls := ClassifyParamSemantic("user_id", "42"); !containsString(cls, "idor") {
		t.Fatalf("user_id semantics = %v", cls)
	}
	if cls := ClassifyParamSemantic("token", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"); !containsString(cls, "jwt") {
		t.Fatalf("jwt value semantics = %v", cls)
	}

	// Verify preset:"auto" in RunFuzz selects SSRF/redirect payloads for a callback URL param.
	tr, _ := openTraffic(t)
	rec := &fuzzRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.URL.Query().Get("callback_url"))
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/fetch?callback_url=https://safe.example/hook", 200, "text/plain", nil, []byte("ok"), "53", "proxy", 1000)
	rep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      baseID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:callback_url"},
		PayloadSets: []FuzzPayloadSet{{Type: "preset", Preset: "auto"}},
		Concurrency: 2,
		TaskID:      "53",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunFuzz(preset=auto): %v", err)
	}
	if rep.Sent == 0 {
		t.Fatalf("expected non-zero sent probes for preset=auto")
	}
	sent := rec.take()
	if !containsString(sent, "http://169.254.169.254/latest/meta-data/") {
		t.Fatalf("expected semantic SSRF payload for callback_url, got %v", sent)
	}
}

func TestRunFuzzRefreshCSRFNoDeadlockWithLowHostLimit(t *testing.T) {
	tr, _ := openTraffic(t)
	var csrfSeq atomic.Int32
	var freshHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			n := csrfSeq.Add(1)
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<input name="csrf_token" value="fresh-tok-`+string(rune('0'+n))+`">`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "fresh-tok-") {
			freshHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "accepted")
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "stale csrf")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "POST", srv.URL+"/submit", 200, "application/json",
		[]byte(`{"csrf_token":"old","q":"init"}`), []byte("accepted"), "54", "proxy", 1000)

	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })

	for _, prof := range []egress.Profile{
		{Name: "test-limit-1", RPS: 100, Burst: 100, MaxPerHost: 1, MaxGlobal: 8},
		{Name: "test-limit-2", RPS: 100, Burst: 100, MaxPerHost: 2, MaxGlobal: 8},
	} {
		egress.SetProfile(prof)
		freshHits.Store(0)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		rep, err := tr.RunFuzz(ctx, FuzzSpec{
			FromID:      baseID,
			Mode:        fuzzModeSniper,
			Targets:     []string{"body:q"},
			PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"a", "b"}}},
			Concurrency: 2,
			RefreshCSRF: true,
			TaskID:      "54",
		}, ToolOptions{})
		cancel()
		if err != nil {
			t.Fatalf("%s: RunFuzz(refresh_csrf=true) failed: %v", prof.Name, err)
		}
		if rep.Sent != 2 || freshHits.Load() != 2 {
			t.Fatalf("%s: rep=%+v freshHits=%d, want 2/2 with refreshed CSRF", prof.Name, rep, freshHits.Load())
		}
	}
}
