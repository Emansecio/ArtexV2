package analyzer

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

func TestAnalyzerSkipsReplayAndBinaryAndDeduplicatesSHA256(t *testing.T) {
	var mu sync.Mutex
	var results []Result
	eng := New(Config{Workers: 2, QueueSize: 16, MaxAPIBodyBytes: 4096}, func(r Result) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	})
	eng.Start()
	defer eng.Close()

	// 1. Replay traffic MUST be skipped completely to prevent self-loops.
	eng.Observe(traffic.ObservedExchange{
		ID:          "replay-1",
		Host:        "app.example",
		Method:      "GET",
		URL:         "https://app.example/api/debug",
		Status:      200,
		ContentType: "application/json",
		IsReplay:    true,
		RespBody:    []byte(`goroutine 1 [running]: panic`),
	})

	// 2. Binary / CSS Content-Type MUST be skipped.
	eng.Observe(traffic.ObservedExchange{
		ID:          "img-1",
		Host:        "app.example",
		Method:      "GET",
		URL:         "https://app.example/logo.png",
		Status:      200,
		ContentType: "image/png",
		RespBody:    []byte(`AKIA1234567890ABCDEF`),
	})

	// 3. Zip-bomb gzip payload MUST be safely truncated by io.LimitReader.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(bytes.Repeat([]byte("A"), 64*1024))
	_ = zw.Close()

	dec := decodeLimitedBody(gz.Bytes(), "gzip", 4096)
	if len(dec) != 4096 {
		t.Fatalf("decodeLimitedBody size = %d, want 4096", len(dec))
	}

	// 4. Duplicate JS body MUST hit SHA-256 LRU cache on second observation.
	jsBody := []byte(`const api = "/api/v1/users"; fetch("/api/v1/admin/export");`)
	for i := range 2 {
		eng.Observe(traffic.ObservedExchange{
			ID:          fmt.Sprintf("js-%d", i),
			Host:        "app.example",
			Method:      "GET",
			URL:         "https://app.example/app.js",
			Status:      200,
			ContentType: "application/javascript",
			RespBody:    jsBody,
		})
	}
	eng.Close()

	if eng.Stats().DedupHits.Load() != 1 {
		t.Fatalf("DedupHits = %d, want 1", eng.Stats().DedupHits.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(results) != 1 {
		t.Fatalf("results len = %d, want 1 (replay+img skipped, duplicate JS deduped): %+v", len(results), results)
	}
}

func TestJSAndSourceMapMining(t *testing.T) {
	var mu sync.Mutex
	var all ResultsCollector
	eng := New(Config{Workers: 2}, all.Collect(&mu))
	eng.Start()

	// Vendor chunk should skip AST/route mining cleanly.
	eng.Observe(traffic.ObservedExchange{
		ID:          "vendor-1",
		Host:        "app.example",
		Method:      "GET",
		URL:         "https://app.example/static/vendor.chunk.js",
		Status:      200,
		ContentType: "application/javascript",
		RespBody:    []byte(`fetch("/api/v1/admin/users");`),
	})

	// First-party JS with fetch, axios, RBAC gating, BOPLA fields, and noise MIME strings.
	jsSrc := `
		const mime = "application/json";
		const img = "/logo.png";
		function saveUser(u) {
			if (hasRole("admin")) {
				axios.post("/api/v2/admin/roles", { role: u.role, tenantId: u.tenantId, balance: 100 });
			}
			return fetch("/api/v1/users/profile", { method: "PATCH", body: JSON.stringify({ isAdmin: true, plan: "enterprise" }) });
		}
		//# sourceMappingURL=/app.js.map
	`
	eng.Observe(traffic.ObservedExchange{
		ID:          "app-1",
		TaskID:      "9",
		Host:        "app.example",
		Method:      "GET",
		URL:         "https://app.example/assets/main.js",
		Status:      200,
		ContentType: "application/javascript",
		RespBody:    []byte(jsSrc),
	})

	// SourceMap v3 with sourcesContent and internal path.
	smPayload, _ := json.Marshal(map[string]any{
		"version":        3,
		"sources":        []string{"webpack:///src/admin/impersonate.ts", "webpack:///node_modules/react/index.js"},
		"names":          []string{"impersonateUser"},
		"mappings":       "AAAA;AACA;",
		"sourcesContent": []string{`fetch("/api/internal/impersonate", { method: "POST" });`, `fetch("/should-skip-node-modules");`},
	})
	eng.Observe(traffic.ObservedExchange{
		ID:          "map-1",
		TaskID:      "9",
		Host:        "app.example",
		Method:      "GET",
		URL:         "https://app.example/app.js.map",
		Status:      200,
		ContentType: "application/json",
		RespBody:    smPayload,
	})
	eng.Close()

	mu.Lock()
	defer mu.Unlock()

	if !all.HasRule("js_bopla_client_schema") {
		t.Fatalf("missing js_bopla_client_schema signal; got rules=%v", all.Rules())
	}
	if !all.HasRule("js_client_rbac_gating") {
		t.Fatalf("missing js_client_rbac_gating signal; got rules=%v", all.Rules())
	}
	if !all.HasRule("js_hidden_privileged_routes") {
		t.Fatalf("missing js_hidden_privileged_routes signal; got rules=%v", all.Rules())
	}
	if !all.HasRule("sourcemap_internal_sources_exposed") {
		t.Fatalf("missing sourcemap_internal_sources_exposed signal; got rules=%v", all.Rules())
	}
	for _, r := range all.Routes() {
		if strings.Contains(r.URL, "application/json") || strings.Contains(r.URL, "/logo.png") || strings.Contains(r.URL, "should-skip-node-modules") {
			t.Fatalf("hygiene filter allowed invalid/vendor route: %+v", r)
		}
	}
	if !all.HasRoutePath("/api/internal/impersonate") || !all.HasRoutePath("/api/v2/admin/roles") {
		t.Fatalf("expected mined JS/SourceMap routes missing, got: %v", all.Routes())
	}
}

func TestSecretClassifierAndRedaction(t *testing.T) {
	// Assemble synthetic test tokens dynamically so static secret scanners do not flag test fixtures.
	rawStripe := strings.Join([]string{"sk", "live", "9999888877776666AAAAbbbbCCCC"}, "_")
	rawAWS := "AKIA" + "9876543210ZYXWVU"
	rawPub := strings.Join([]string{"pk", "live", "1234567890abcdefABCDEF123456"}, "_")
	rawHighEnt := "X9$kL2#mP8qR4vZ7wN3bT6yH5jD1fG0sA"

	payload := fmt.Sprintf(`{
		"aws": "%s",
		"placeholder": "AKIAIOSFODNN7EXAMPLE",
		"stripe_secret": "%s",
		"stripe_pub": "%s",
		"client_secret": "%s"
	}`, rawAWS, rawStripe, rawPub, rawHighEnt)

	sigs := scanSecrets([]byte(payload), true)
	if len(sigs) < 3 {
		t.Fatalf("expected AWS, Stripe, and Tier-2 secret signals, got %+v", sigs)
	}
	for _, s := range sigs {
		for _, raw := range []string{rawStripe, rawAWS, rawHighEnt} {
			if strings.Contains(s.EvidencePreview, raw) || strings.Contains(s.Detail, raw) || strings.Contains(s.Title, raw) {
				t.Fatalf("raw secret %q leaked unredacted in signal %+v", raw, s)
			}
		}
		if strings.Contains(s.EvidencePreview, "pk_live_") || strings.Contains(s.EvidencePreview, "EXAMPLE") {
			t.Fatalf("placeholder or public key flagged: %+v", s)
		}
	}
}

func TestOpenAPIStructuralParserAndDiff(t *testing.T) {
	// Start an unreachable/asserting server to prove external $ref is NEVER fetched!
	externalRefHit := false
	trapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalRefHit = true
		w.WriteHeader(200)
	}))
	t.Cleanup(trapSrv.Close)

	specYAML := fmt.Sprintf(`openapi: 3.0.3
info:
  title: Test API
paths:
  /api/v1/users:
    get:
      responses:
        "200":
          description: ok
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/UserInput"
  /api/v1/admin/export:
    get:
      security: []
      responses:
        "200":
          description: ok
  /api/v1/external-ref-test:
    post:
      requestBody:
        $ref: "%s/ssrf-metadata"
  /api/v1/file-ref-test:
    post:
      requestBody:
        $ref: "file:///etc/passwd"
components:
  schemas:
    UserInput:
      type: object
      properties:
        name:
          type: string
        role:
          type: string
          readOnly: true
`, trapSrv.URL)

	var mu sync.Mutex
	var all ResultsCollector
	eng := New(Config{Workers: 1}, all.Collect(&mu))
	eng.Start()

	// Observed traffic: GET /api/v1/users (known) + GET /api/v1/shadow/secret (undocumented in spec!)
	eng.Observe(traffic.ObservedExchange{
		ID: "ex-1", Host: "api.example", Method: "GET", URL: "https://api.example/api/v1/users", Status: 200, ContentType: "application/json",
	})
	eng.Observe(traffic.ObservedExchange{
		ID: "ex-2", Host: "api.example", Method: "GET", URL: "https://api.example/api/v1/shadow/secret", Status: 200, ContentType: "application/json",
	})
	// Wait briefly before OpenAPI arrives so observed routes are populated first.
	time.Sleep(40 * time.Millisecond)

	eng.Observe(traffic.ObservedExchange{
		ID: "ex-oai", Host: "api.example", Method: "GET", URL: "https://api.example/openapi.yaml", Status: 200, ContentType: "application/yaml", RespBody: []byte(specYAML),
	})
	eng.Close()

	if externalRefHit {
		t.Fatal("external $ref triggered outbound HTTP request (SSRF invariant violated)")
	}
	mu.Lock()
	defer mu.Unlock()

	for _, wantRule := range []string{
		"openapi_untested_privileged_routes",
		"openapi_untested_http_methods",
		"openapi_shadow_api_routes",
		"openapi_bopla_readonly_fields",
	} {
		if !all.HasRule(wantRule) {
			t.Fatalf("OpenAPI 4-way diff missing %s; got %v", wantRule, all.Rules())
		}
	}
}

func TestGraphQLMining(t *testing.T) {
	var mu sync.Mutex
	var all ResultsCollector
	eng := New(Config{Workers: 1}, all.Collect(&mu))
	eng.Start()

	eng.Observe(traffic.ObservedExchange{
		ID:          "gql-1",
		Host:        "api.example",
		Method:      "POST",
		URL:         "https://api.example/graphql",
		Status:      200,
		ContentType: "application/json",
		ReqHeader:   http.Header{"Authorization": {"Bearer dummy"}},
		ReqBody:     []byte(`[{"query":"mutation { promoteUser(id: \"1\") { id } }"},{"query":"query { user(id: \"2\") { email } }"}]`),
		RespBody:    []byte(`{"errors":[{"message":"Cannot query field \"rolee\" on type \"User\". Did you mean \"role\"?"}],"data":{"__schema":{"mutationType":{"name":"Mutation"},"types":[{"name":"Mutation","fields":[{"name":"deleteAllUsers","args":[{"name":"orgId"}]}]}]}}}`),
	})
	eng.Close()

	mu.Lock()
	defer mu.Unlock()
	for _, wantRule := range []string{
		"graphql_batching_enabled",
		"graphql_sensitive_operation_discovered",
		"graphql_introspection_exposed",
		"graphql_field_suggestions",
	} {
		if !all.HasRule(wantRule) {
			t.Fatalf("missing GraphQL rule %s; got %v", wantRule, all.Rules())
		}
	}
}

func TestWebPassiveSignalsAndAntiSlop(t *testing.T) {
	var mu sync.Mutex
	var all ResultsCollector
	eng := New(Config{Workers: 2}, all.Collect(&mu))
	eng.Start()

	// Construct alg=none JWT without exp.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"../../etc/passwd","jku":"https://evil.test/jwks.json"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"42","password":"should-not-be-here"}`))
	badJWT := hdr + "." + pl + "."

	// 1. Authenticated endpoint with credentialed reflected CORS, bad JWT, OAuth Referer leak, PII + Cache-Control: public.
	eng.Observe(traffic.ObservedExchange{
		ID:          "web-bad",
		Host:        "app.example",
		Method:      "GET",
		URL:         "https://app.example/oauth/authorize?client_id=abc&redirect_uri=https://app.example/cb",
		Status:      200,
		ContentType: "application/json",
		ReqHeader: http.Header{
			"Origin":        {"https://attacker.test"},
			"Authorization": {"Bearer " + badJWT},
			"Referer":       {"https://evil-idp.test/cb?code=secret123"},
		},
		RespHeader: http.Header{
			"Access-Control-Allow-Origin":      {"https://attacker.test"},
			"Access-Control-Allow-Credentials": {"true"},
			"Cache-Control":                    {"public, max-age=3600"},
			"Server":                           {"nginx/1.25.0"},
		},
		RespBody: []byte(`{"email":"alice@app.example"}`),
	})

	// 2. Public endpoint missing CSP/HSTS/XFO and returning ACAO: * MUST produce ZERO medium+ signals!
	eng.Observe(traffic.ObservedExchange{
		ID:          "web-slop",
		Host:        "static.example",
		Method:      "GET",
		URL:         "https://static.example/public/health",
		Status:      200,
		ContentType: "application/json",
		RespHeader: http.Header{
			"Access-Control-Allow-Origin": {"*"},
			"Server":                      {"cloudflare"},
		},
		RespBody: []byte(`{"status":"ok"}`),
	})
	eng.Close()

	mu.Lock()
	defer mu.Unlock()
	for _, want := range []string{
		"cors_credentialed_origin_reflection",
		"oauth_missing_state",
		"oauth_token_referer_leak",
		"jwt_alg_none",
		"jwt_jku_header",
		"jwt_suspicious_kid",
		"jwt_missing_exp",
		"jwt_sensitive_claim",
		"pii_cache_control_public",
	} {
		if !all.HasRule(want) {
			t.Fatalf("missing high-ROI web signal %s; got %v", want, all.Rules())
		}
	}
	for _, r := range all.items {
		if r.Host == "static.example" && len(r.Signals) > 0 {
			t.Fatalf("anti-slop violation: public host generated signals: %+v", r.Signals)
		}
	}
}

func TestAdaptiveRouteTrie(t *testing.T) {
	n := NewHostPathNormalizer()
	for i := range 9 {
		_ = n.Normalize("shop.example", fmt.Sprintf("/products/item-%d/reviews", i))
	}
	got := n.Normalize("shop.example", "/products/another-brand-new-slug/reviews")
	if got != "/products/{slug}/reviews" {
		t.Fatalf("got %q, want /products/{slug}/reviews after >8 slugs", got)
	}
}

type ResultsCollector struct {
	items []Result
}

func (c *ResultsCollector) Collect(mu *sync.Mutex) Sink {
	return func(r Result) {
		mu.Lock()
		c.items = append(c.items, r)
		mu.Unlock()
	}
}

func (c *ResultsCollector) Rules() []string {
	var out []string
	for _, it := range c.items {
		for _, s := range it.Signals {
			out = append(out, s.RuleID)
		}
	}
	return out
}

func (c *ResultsCollector) HasRule(id string) bool {
	for _, it := range c.items {
		for _, s := range it.Signals {
			if s.RuleID == id {
				return true
			}
		}
	}
	return false
}

func (c *ResultsCollector) Routes() []DiscoveredRoute {
	var out []DiscoveredRoute
	for _, it := range c.items {
		out = append(out, it.Routes...)
	}
	return out
}

func (c *ResultsCollector) HasRoutePath(suffix string) bool {
	for _, it := range c.items {
		for _, r := range it.Routes {
			if strings.HasSuffix(r.URL, suffix) {
				return true
			}
		}
	}
	return false
}

func TestAuthObservationFilteringAndJWTExp(t *testing.T) {
	var mu sync.Mutex
	var all ResultsCollector
	eng := New(Config{Workers: 2}, all.Collect(&mu))
	eng.Start()

	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1","exp":1893456000}`))
	goodJWT := hdr + "." + pl + ".sig"

	// 1. Valid authenticated 200 non-stale exchange with TaskID emits AuthObservation (and no raw token in Signals).
	eng.Observe(traffic.ObservedExchange{
		ID:          "auth-ok",
		TaskID:      "17",
		Host:        "spa.example",
		Method:      "GET",
		URL:         "https://spa.example/api/me",
		Status:      200,
		ContentType: "application/json",
		ReqHeader: http.Header{
			"Authorization": {"Bearer " + goodJWT},
			"Cookie":        {"session=sess-123"},
		},
		RespHeader: http.Header{
			"Set-Cookie": {"session=sess-456; Path=/; HttpOnly"},
		},
		RespBody: []byte(`{"id":1,"name":"alice"}`),
	})

	// 2. TaskID == "" MUST NOT emit AuthObservation.
	eng.Observe(traffic.ObservedExchange{
		ID:          "auth-no-task",
		TaskID:      "",
		Host:        "spa.example",
		Method:      "GET",
		URL:         "https://spa.example/api/me",
		Status:      200,
		ContentType: "application/json",
		ReqHeader:   http.Header{"Authorization": {"Bearer " + goodJWT}},
		RespBody:    []byte(`{"ok":true}`),
	})

	// 3. 401 MUST NOT emit AuthObservation.
	eng.Observe(traffic.ObservedExchange{
		ID:          "auth-401",
		TaskID:      "17",
		Host:        "spa.example",
		Method:      "GET",
		URL:         "https://spa.example/api/me",
		Status:      401,
		ContentType: "application/json",
		ReqHeader:   http.Header{"Authorization": {"Bearer " + goodJWT}},
		RespBody:    []byte(`{"error":"unauthorized"}`),
	})

	// 4. Stale 200 login form MUST NOT emit AuthObservation.
	eng.Observe(traffic.ObservedExchange{
		ID:          "auth-stale",
		TaskID:      "17",
		Host:        "spa.example",
		Method:      "GET",
		URL:         "https://spa.example/dashboard",
		Status:      200,
		ContentType: "text/html",
		ReqHeader:   http.Header{"Cookie": {"session=stale"}},
		RespBody:    []byte(`<html><body><form action="/login"><input type="password"/></form>Sign in</body></html>`),
	})

	// 5. IsReplay MUST NOT emit AuthObservation.
	eng.Observe(traffic.ObservedExchange{
		ID:          "auth-replay",
		TaskID:      "17",
		Host:        "spa.example",
		Method:      "GET",
		URL:         "https://spa.example/api/me",
		Status:      200,
		IsReplay:    true,
		ContentType: "application/json",
		ReqHeader:   http.Header{"Authorization": {"Bearer " + goodJWT}},
		RespBody:    []byte(`{"ok":true}`),
	})

	eng.Close()

	mu.Lock()
	defer mu.Unlock()
	var obs []AuthObservation
	for _, it := range all.items {
		obs = append(obs, it.AuthObservations...)
		for _, s := range it.Signals {
			if strings.Contains(s.Detail, goodJWT) || strings.Contains(s.EvidencePreview, goodJWT) {
				t.Fatalf("raw JWT leaked into signal: %+v", s)
			}
		}
	}
	if len(obs) != 1 {
		t.Fatalf("expected exactly 1 AuthObservation, got %d (%+v)", len(obs), obs)
	}
	got := obs[0]
	if got.TaskID != "17" || got.ExchangeID != "auth-ok" || got.JWTExp != 1893456000 {
		t.Fatalf("unexpected AuthObservation: %+v", got)
	}
	if got.Cookies["session"] != "sess-456" || got.Headers["Authorization"] != "Bearer "+goodJWT {
		t.Fatalf("unexpected cookies/headers in AuthObservation: %+v", got)
	}
}
