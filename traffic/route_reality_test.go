package traffic

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestRouteRealityFilterFlagsHallucinatedEndpointAndBypassesDiscovery(t *testing.T) {
	checker := NewRouteRealityChecker()
	checker.SeedKnownRoutes([]string{
		"https://app.example/api/v1/users",
		"https://app.example/api/v1/users/42",
		"https://app.example/api/v1/orders",
	})
	for i := range 9 {
		checker.RecordObservedRoute("GET", "https://app.example/catalog/slug-"+string(rune('a'+i))+"/details")
	}

	// Known exact & template & collapsed-slug routes pass with Known=true.
	if w := checker.Check("GET", "https://app.example/api/v1/users/999"); !w.Known {
		t.Fatalf("expected /api/v1/users/999 to match /api/v1/users/{id}, got %+v", w)
	}
	if w := checker.Check("GET", "https://app.example/catalog/new-item/details"); !w.Known {
		t.Fatalf("expected collapsed slug route to match, got %+v", w)
	}

	// Hallucinated endpoint is flagged with Known=false and closest siblings.
	warn := checker.Check("POST", "https://app.example/api/v1/backdoor_export")
	if warn.Known || len(warn.Closest) == 0 || !slices.Contains(warn.Closest, "/api/v1/orders") {
		t.Fatalf("expected hallucinated route warning with closest siblings, got %+v", warn)
	}

	// Tool integration: traffic_replay (when url overrides baseline) emits advisory route_reality_warning,
	// while traffic_fuzz bypasses CheckRouteReality on path fuzzing and discovery intents.
	tr, _, _ := startProxy(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	checker.SeedKnownRoutes([]string{srv.URL + "/api/v1/users", srv.URL + "/api/v1/orders"})
	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/api/v1/users", 200, "text/plain", nil, []byte("ok"), "55", "proxy", 1000)

	var checkCalls int
	opts := ToolOptions{
		RunContextFrom: func(context.Context) (int64, int64) { return 55, 1 },
		CheckRouteReality: func(_ context.Context, _ int64, _ string, method, rawURL string) *RouteRealityWarning {
			checkCalls++
			w := checker.Check(method, rawURL)
			return &w
		},
	}

	// 1. traffic_replay with overridden hallucinated URL includes route_reality_warning without blocking replay.
	out, isErr := callToolWithOpts(t, tr, opts, t.Context(), "traffic_replay",
		`{"from_id":"`+baseID+`","url":"`+srv.URL+`/api/v1/hallucinated"}`)
	if isErr {
		t.Fatalf("traffic_replay should remain non-blocking, got err: %s", out)
	}
	var replayOut struct {
		Status              int                  `json:"status"`
		RouteRealityWarning *RouteRealityWarning `json:"route_reality_warning"`
	}
	if err := json.Unmarshal([]byte(out), &replayOut); err != nil {
		t.Fatalf("unmarshal replay output %q: %v", out, err)
	}
	if replayOut.Status != 200 || replayOut.RouteRealityWarning == nil || replayOut.RouteRealityWarning.Known {
		t.Fatalf("expected non-blocking replay with route_reality_warning, got %+v", replayOut)
	}

	// 2. traffic_fuzz with target="path" MUST auto-bypass CheckRouteReality.
	checkCallsBefore := checkCalls
	fuzzPathRep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      baseID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"path"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"/api/v1/users", "/api/v1/orders"}}},
		TaskID:      "55",
	}, opts)
	if err != nil {
		t.Fatalf("RunFuzz(path): %v", err)
	}
	if checkCalls != checkCallsBefore || fuzzPathRep.RouteRealityWarning != nil {
		t.Fatalf("expected path fuzzing to bypass CheckRouteReality, calls=%d->%d warn=%+v", checkCallsBefore, checkCalls, fuzzPathRep.RouteRealityWarning)
	}

	// 3. traffic_fuzz with {{FUZZ_0}} in URL path MUST auto-bypass CheckRouteReality.
	markerID := seedExchangeForTools(t, tr, "GET", srv.URL+"/api/{{FUZZ_0}}/items", 200, "text/plain", nil, []byte("ok"), "55", "proxy", 1001)
	fuzzMarkerRep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      markerID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"{{FUZZ_0}}"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"v1", "v2"}}},
		TaskID:      "55",
	}, opts)
	if err != nil {
		t.Fatalf("RunFuzz({{FUZZ_0}}): %v", err)
	}
	if checkCalls != checkCallsBefore || fuzzMarkerRep.RouteRealityWarning != nil {
		t.Fatalf("expected path-marker fuzzing to bypass CheckRouteReality, calls=%d->%d warn=%+v", checkCallsBefore, checkCalls, fuzzMarkerRep.RouteRealityWarning)
	}

	// 4. Discovery intent bypasses CheckRouteReality even on query fuzzing.
	hallucinatedID := seedExchangeForTools(t, tr, "GET", srv.URL+"/api/v1/missing?q=1", 200, "text/plain", nil, []byte("ok"), "55", "proxy", 1002)
	discOpts := opts
	discOpts.IsDiscoveryIntent = func(context.Context) bool { return true }
	discRep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      hallucinatedID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:q"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"a"}}},
		TaskID:      "55",
	}, discOpts)
	if err != nil {
		t.Fatalf("RunFuzz(discovery): %v", err)
	}
	if checkCalls != checkCallsBefore || discRep.RouteRealityWarning != nil {
		t.Fatalf("expected discovery intent to bypass CheckRouteReality, calls=%d->%d warn=%+v", checkCallsBefore, checkCalls, discRep.RouteRealityWarning)
	}

	// 5. Non-discovery query fuzzing on hallucinated endpoint attaches RouteRealityWarning non-blockingly.
	warnRep, err := tr.RunFuzz(t.Context(), FuzzSpec{
		FromID:      hallucinatedID,
		Mode:        fuzzModeSniper,
		Targets:     []string{"query:q"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"a"}}},
		TaskID:      "55",
	}, opts)
	if err != nil {
		t.Fatalf("RunFuzz(non-discovery query): %v", err)
	}
	if warnRep.RouteRealityWarning == nil || warnRep.RouteRealityWarning.Known || !strings.Contains(warnRep.RouteRealityWarning.Message, "/api/v1/missing") {
		t.Fatalf("expected advisory route_reality_warning on hallucinated query fuzz, got %+v", warnRep.RouteRealityWarning)
	}
}
