package analyzer

import (
	"sync"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestEngineStatsCountStreamFrames(t *testing.T) {
	var mu sync.Mutex
	var all ResultsCollector
	eng := New(Config{Workers: 1}, all.Collect(&mu))
	eng.Start()

	eng.Observe(traffic.ObservedExchange{
		TaskID:   "1",
		ID:       "ws-stat-1",
		Host:     "app.example.com",
		URL:      "wss://app.example.com/ws",
		Method:   "WS_FRAME",
		Status:   200,
		RespBody: []byte(`{"role":"admin","user_id":42,"aws_key":"AKIA9X7K2M4P8Q1R3S5T"}`),
	})
	eng.Observe(traffic.ObservedExchange{
		TaskID:   "1",
		ID:       "sse-stat-1",
		Host:     "app.example.com",
		URL:      "https://app.example.com/events",
		Method:   "SSE_EVENT",
		Status:   200,
		RespBody: []byte(`hello plain event`),
	})
	eng.Close()

	if got := eng.Stats().Analyzed.Load(); got != 2 {
		t.Fatalf("Analyzed = %d, want 2", got)
	}
	if got := eng.Stats().SignalsEmitted.Load(); got < 3 {
		t.Fatalf("SignalsEmitted = %d, want >= 3", got)
	}
}

func TestOpenAPISynthesizesMethodCallTemplatesForNormalCRUDRoutes(t *testing.T) {
	specJSON := []byte(`{
		"openapi": "3.0.0",
		"paths": {
			"/api/items/{id}": {
				"get": {
					"responses": {"200": {"description": "ok"}}
				},
				"put": {
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"properties": {
										"title": {"type": "string"},
										"qty": {"type": "integer"}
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
	tr.recordObserved("1", "api.example.com", "GET", "/api/items/{id}")
	ex := traffic.ObservedExchange{
		TaskID: "1", Host: "api.example.com", URL: "https://api.example.com/openapi.json", Method: "GET", Status: 200,
	}
	sigs, _ := tr.setSpecAndDiff(ex, spec, "/openapi.json")
	var found bool
	for _, s := range sigs {
		if s.RuleID == "openapi_untested_http_methods" {
			if tpls, ok := s.Metadata["call_templates"].([]map[string]any); ok && len(tpls) == 1 {
				if tpls[0]["method"] == "PUT" && tpls[0]["body"] != nil {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("expected call_templates in openapi_untested_http_methods for normal CRUD route, got %+v", sigs)
	}
}
