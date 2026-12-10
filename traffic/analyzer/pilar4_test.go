package analyzer

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestAnalyzeStreamFrameDetectsSecretsPrivOpAndIDs(t *testing.T) {
	ex := traffic.ObservedExchange{
		TaskID: "1",
		ID:     "ws-1",
		Host:   "app.example.com",
		URL:    "wss://app.example.com/ws",
		Method: "WS_FRAME",
		Status: 200,
	}
	payload := []byte(`{"action":"delete_user","role":"admin","user_id":42,"aws_key":"AKIA9X7K2M4P8Q1R3S5T"}`)
	sigs := analyzeStreamFrame(ex, "/ws", payload)
	seen := map[string]bool{}
	for _, s := range sigs {
		seen[s.RuleID] = true
	}
	for _, want := range []string{"stream_secret_leak", "stream_privileged_op", "stream_idor_surface"} {
		if !seen[want] {
			t.Fatalf("expected signal %q in %+v", want, sigs)
		}
	}
}

func TestJSMinerTemplateLiteralsBaseURLConcatAndDOMSinks(t *testing.T) {
	jsCode := []byte(`
		const API_BASE = "/api/v2";
		function loadUser(id) {
			fetch(API_BASE + "/admin/users");
			const u = ` + "`/api/v1/orders/${id}/items`" + `;
			window.addEventListener("message", (ev) => {
				document.body.innerHTML = location.hash + ev.data;
			});
			return u;
		}
	`)
	ex := traffic.ObservedExchange{
		TaskID: "1",
		ID:     "js-1",
		Host:   "app.example.com",
		URL:    "https://app.example.com/static/app.js",
		Method: "GET",
		Status: 200,
	}
	sigs, routes, _ := analyzeJSExchange(context.Background(), ex, "/static/app.js", jsCode, NewHostPathNormalizer())
	var sawTemplate, sawConcat bool
	for _, r := range routes {
		if strings.Contains(r.URL, "/api/v1/orders/:var/items") {
			sawTemplate = true
		}
		if strings.Contains(r.URL, "/api/v2/admin/users") {
			sawConcat = true
		}
	}
	if !sawTemplate || !sawConcat {
		t.Fatalf("expected template and concat routes, got template=%v concat=%v routes=%+v", sawTemplate, sawConcat, routes)
	}
	seenSig := map[string]bool{}
	for _, s := range sigs {
		seenSig[s.RuleID] = true
	}
	if !seenSig["js_postmessage_no_origin_check"] || !seenSig["js_dom_xss_sink"] {
		t.Fatalf("expected postMessage and DOM XSS sink signals, got %+v", sigs)
	}
}

func TestOpenAPISynthesizesCallTemplatesForUntestedRoutes(t *testing.T) {
	specJSON := []byte(`{
		"openapi": "3.0.0",
		"paths": {
			"/api/admin/users": {
				"post": {
					"security": [],
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"properties": {
										"role": {"type": "string", "readOnly": true}
									}
								}
							}
						}
					}
				}
			}
		}
	}`)
	norm := NewHostPathNormalizer()
	spec, ok := parseOpenAPIStructural(specJSON, norm, "api.example.com")
	if !ok {
		t.Fatal("parseOpenAPIStructural returned false")
	}
	tr := newHostSurfaceTracker()
	ex := traffic.ObservedExchange{
		TaskID: "1", Host: "api.example.com", URL: "https://api.example.com/openapi.json", Method: "GET", Status: 200,
	}
	sigs, _ := tr.setSpecAndDiff(ex, spec, "/openapi.json")
	var found bool
	for _, s := range sigs {
		if s.RuleID == "openapi_untested_privileged_routes" {
			if tpls, ok := s.Metadata["call_templates"].([]map[string]any); ok && len(tpls) == 1 && tpls[0]["method"] == "POST" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("expected call_templates in openapi_untested_privileged_routes, got %+v", sigs)
	}
}

func TestAnalyzeReplayAnomaliesDetects200StackTraceSSTIAndTokens(t *testing.T) {
	ex := traffic.ObservedExchange{
		TaskID:     "1",
		ID:         "rep-1",
		Host:       "app.example.com",
		URL:        "https://app.example.com/render",
		Method:     "POST",
		Status:     200,
		IsReplay:   true,
		RespHeader: http.Header{"Set-Cookie": {"session_id=abc123; HttpOnly"}},
		RespBody:   []byte("Traceback (most recent call last):\n  File \"app.py\", line 12\njinja2.exceptions.TemplateSyntaxError"),
	}
	res, ok := AnalyzeReplayAnomalies(ex)
	if !ok {
		t.Fatal("expected AnalyzeReplayAnomalies to detect signals on 200 OK replay")
	}
	seen := map[string]bool{}
	for _, s := range res.Signals {
		seen[s.RuleID] = true
	}
	for _, want := range []string{"replay_backend_stacktrace", "replay_injection_error_leak", "replay_unexpected_token_issued"} {
		if !seen[want] {
			t.Fatalf("expected %q in %+v", want, res.Signals)
		}
	}
	for _, s := range res.Signals {
		if s.RuleID == "replay_unexpected_token_issued" && strings.Contains(s.EvidencePreview, "abc123") {
			t.Fatalf("raw session cookie value leaked into EvidencePreview: %q", s.EvidencePreview)
		}
	}
}
