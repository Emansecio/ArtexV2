package enrich

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
)

func directTestEnrichEngine(ctx context.Context) *Engine {
	tr := &http.Transport{DisableKeepAlives: true}
	return &Engine{
		client: &http.Client{
			Transport: tr,
			Timeout:   5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		tr:     tr,
		ctx:    ctx,
		closed: make(chan struct{}),
	}
}

func TestRunPreReconExtractsTechRoutesOpenAPIAndMasksSecrets(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/":
			w.Header().Set("Server", "nginx/1.25")
			w.Header().Add("Set-Cookie", "connect.sid=s%3Aabc; Path=/; HttpOnly")
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>Acme Portal</title></head><body>`+
				`<script src="/_next/static/app.js"></script>`+
				`<script src="https://cdn.thirdparty.invalid/evil.js"></script>`+
				`<form action="/api/v1/transfer"><input name="account_id"><input name="redirect_uri"></form>`+
				`</body></html>`)
		case "/_next/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, `
				fetch("/api/v1/users/" + userId);
				fetch("/admin/export?org_id=1");
				const key = "AKIAIOSFODNN7EXAMPLE";
			`)
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "User-agent: *\nDisallow: /internal/metrics\n")
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"openapi":"3.0.1","paths":{"/v1/invoices/{id}":{},"\/auth\/token":{}}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	e := directTestEnrichEngine(context.Background())
	rep := e.RunPreRecon(context.Background(), 7, []PreReconTarget{{AssetID: 11, URL: srv.URL + "/"}})
	if len(rep.Sites) != 1 {
		t.Fatalf("expected 1 site report, got %d (%+v)", len(rep.Sites), rep)
	}
	s := rep.Sites[0]
	if s.PageTitle != "Acme Portal" {
		t.Fatalf("PageTitle = %q, want Acme Portal", s.PageTitle)
	}
	for _, wantTech := range []string{"nginx/1.25", "Express/Node.js", "Next.js"} {
		if !slices.Contains(s.Technologies, wantTech) {
			t.Fatalf("missing technology %q in %v", wantTech, s.Technologies)
		}
	}
	for _, wantEP := range []string{"/api/v1/transfer", "/api/v1/users/", "/admin/export", "/internal/metrics", "/v1/invoices/{id}"} {
		if !slices.ContainsFunc(s.Endpoints, func(ep string) bool { return strings.HasPrefix(ep, wantEP) }) {
			t.Fatalf("missing endpoint %q in %v", wantEP, s.Endpoints)
		}
	}
	for _, wantParam := range []string{"account_id", "redirect_uri", "org_id"} {
		if !slices.Contains(s.Params, wantParam) {
			t.Fatalf("missing param %q in %v", wantParam, s.Params)
		}
	}
	if !slices.Contains(s.OpenAPISpecs, "/openapi.json") {
		t.Fatalf("missing OpenAPI spec in %v", s.OpenAPISpecs)
	}
	if len(s.SecretHits) != 1 || strings.Contains(s.SecretHits[0], "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(s.SecretHits[0], "AKIA...") {
		t.Fatalf("expected 1 masked secret hit (AKIA...), got %v", s.SecretHits)
	}
	if len(rep.RankedSurface) == 0 || rep.RankedSurface[0].Class != "js_secrets" {
		t.Fatalf("expected js_secrets prioritized first, got %+v", rep.RankedSurface)
	}
	summary := rep.SummaryMarkdown()
	if summary == "" || len(summary) > preReconSummaryMax || strings.Contains(summary, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("invalid SummaryMarkdown: len=%d summary=%q", len(summary), summary)
	}
}

func TestRunPreReconRespectsTargetGateFailClosed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "should-not-be-reached")
	}))
	defer srv.Close()

	client, tr := buildClient(nil)
	defer tr.CloseIdleConnections()
	e := &Engine{client: client, tr: tr, closed: make(chan struct{})}

	gatedCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID:  "42",
		Enabled: func() bool { return true },
	})
	rep := e.RunPreRecon(gatedCtx, 42, []PreReconTarget{{AssetID: 1, URL: srv.URL + "/"}})
	if hits.Load() != 0 {
		t.Fatalf("target_gate fail-closed violated: server received %d requests", hits.Load())
	}
	if len(rep.Sites) != 0 {
		t.Fatalf("expected 0 site reports when gate blocks, got %+v", rep.Sites)
	}
}

func TestRunPreReconRespectsContextBudgetAndCaps(t *testing.T) {
	var jsHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/js/") {
			jsHits.Add(1)
			_, _ = io.WriteString(w, `fetch("/api/v1/ping");`)
			return
		}
		if r.URL.Path == "/" {
			var b strings.Builder
			for i := 1; i <= 12; i++ {
				b.WriteString(`<script src="/js/app`)
				b.WriteByte('a' + byte(i))
				b.WriteString(`.js"></script>`)
			}
			_, _ = io.WriteString(w, b.String())
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	e := directTestEnrichEngine(context.Background())
	rep := e.RunPreRecon(context.Background(), 9, []PreReconTarget{{AssetID: 5, URL: srv.URL + "/"}})
	if len(rep.Sites) != 1 {
		t.Fatalf("expected 1 site, got %d", len(rep.Sites))
	}
	if jsHits.Load() > preReconMaxJSPerSite {
		t.Fatalf("fetched %d JS files, exceeds cap %d", jsHits.Load(), preReconMaxJSPerSite)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	jsHits.Store(0)
	rep2 := e.RunPreRecon(canceledCtx, 9, []PreReconTarget{{AssetID: 5, URL: srv.URL + "/"}})
	if jsHits.Load() != 0 || len(rep2.Sites) != 0 {
		t.Fatalf("expected immediate stop on canceled ctx, got hits=%d sites=%d", jsHits.Load(), len(rep2.Sites))
	}
}

func TestPreReconBootstrapHandlesRootDomainAndCIDRRespectingTargetGate(t *testing.T) {
	var netHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		netHits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><title>Boot</title></head><body><a href="/api/v1/health">health</a></body></html>`)
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fail-closed under target_gate: 0 external runner calls and 0 network hits.
	var toolCalls atomic.Int32
	failIfCalledRunner := func(ctx context.Context, tool string, args []string, stdinLines []string) ([]string, error) {
		toolCalls.Add(1)
		return []string{"https://should-not-run.example.com"}, nil
	}

	gatedCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID:  "42",
		Enabled: func() bool { return true },
	})
	seeds := []BootstrapSeed{
		{AssetID: 1, Kind: "root_domain", Value: "example.com"},
		{AssetID: 2, Kind: "subdomain", Value: "portal.example.com"},
		{AssetID: 3, Kind: "ip", Value: srvURL.Host},
		{Kind: "cidr", Value: "192.0.2.0/30"},
	}

	if got := BootstrapPreReconTargets(gatedCtx, seeds, failIfCalledRunner); len(got) != 0 {
		t.Fatalf("expected nil/empty targets when gated, got %+v", got)
	}
	client, tr := buildClient(nil)
	defer tr.CloseIdleConnections()
	e := &Engine{client: client, tr: tr, closed: make(chan struct{})}
	if got := e.BootstrapPreReconTargets(gatedCtx, 42, seeds, nil); len(got) != 0 {
		t.Fatalf("expected nil/empty engine targets when gated, got %+v", got)
	}
	if toolCalls.Load() != 0 {
		t.Fatalf("target_gate fail-closed violated: tool runner called %d times", toolCalls.Load())
	}
	if netHits.Load() != 0 {
		t.Fatalf("target_gate fail-closed violated: server received %d network hits", netHits.Load())
	}

	// 2. Ungated mock runner: verifies root_domain + subdomain + ip + CIDR expansion and bounds.
	var seenSubfinder, seenDNSX, seenHTTPX, seenKatana bool
	var katanaArgs []string
	var httpxInputs []string
	mockRunner := func(ctx context.Context, tool string, args []string, stdinLines []string) ([]string, error) {
		switch tool {
		case "subfinder":
			seenSubfinder = true
			out := make([]string, 0, 30)
			out = append(out, "app.example.com", "api.example.com")
			for i := 0; i < 30; i++ {
				out = append(out, fmt.Sprintf("sub%d.example.com", i))
			}
			return out, nil
		case "dnsx":
			seenDNSX = true
			if len(stdinLines) > preReconBootstrapMaxSubdomains+2 {
				t.Fatalf("subfinder cap violated: dnsx got %d domains", len(stdinLines))
			}
			return []string{"app.example.com", "api.example.com", "portal.example.com"}, nil
		case "httpx":
			seenHTTPX = true
			httpxInputs = slices.Clone(stdinLines)
			return []string{
				"https://app.example.com",
				"https://api.example.com",
				"http://192.0.2.1",
				"http://203.0.113.5",
			}, nil
		case "katana":
			seenKatana = true
			katanaArgs = slices.Clone(args)
			out := make([]string, 0, 50)
			out = append(out,
				"https://evil.invalid/out-of-scope",
				"https://app.example.com/login",
				"http://192.0.2.2/status",
			)
			for i := 0; i < 50; i++ {
				out = append(out, fmt.Sprintf("https://api.example.com/v1/item/%d", i))
			}
			return out, nil
		default:
			return nil, fmt.Errorf("unexpected tool %q", tool)
		}
	}

	ungatedCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID:  "42",
		Enabled: func() bool { return false },
	})
	mockSeeds := []BootstrapSeed{
		{AssetID: 10, Kind: "root_domain", Value: "example.com"},
		{AssetID: 11, Kind: "subdomain", Value: "portal.example.com"},
		{AssetID: 12, Kind: "ip", Value: "203.0.113.5"},
		{Kind: "cidr", Value: "192.0.2.0/30"},
	}
	targets := BootstrapPreReconTargets(ungatedCtx, mockSeeds, mockRunner)
	if !seenSubfinder || !seenDNSX || !seenHTTPX || !seenKatana {
		t.Fatalf("expected all 4 stages to run: subfinder=%v dnsx=%v httpx=%v katana=%v", seenSubfinder, seenDNSX, seenHTTPX, seenKatana)
	}
	if !slices.Contains(httpxInputs, "192.0.2.1") || !slices.Contains(httpxInputs, "192.0.2.2") {
		t.Fatalf("expected CIDR 192.0.2.0/30 expanded into 192.0.2.1 and 192.0.2.2, got %v", httpxInputs)
	}
	if slices.Contains(httpxInputs, "192.0.2.0") || slices.Contains(httpxInputs, "192.0.2.3") {
		t.Fatalf("did not expect network/broadcast CIDR addresses in %v", httpxInputs)
	}
	if !slices.Contains(katanaArgs, "-d") || !slices.Contains(katanaArgs, "2") {
		t.Fatalf("expected katana depth 2 args, got %v", katanaArgs)
	}
	// 4 httpx roots + 40 capped katana URLs = 44 max.
	if len(targets) != 4+preReconBootstrapMaxKatanaURLs {
		t.Fatalf("expected 4 roots + %d capped katana URLs = %d targets, got %d", preReconBootstrapMaxKatanaURLs, 4+preReconBootstrapMaxKatanaURLs, len(targets))
	}
	for _, tgt := range targets {
		if strings.Contains(tgt.URL, "evil.invalid") {
			t.Fatalf("out-of-scope katana URL leaked into targets: %s", tgt.URL)
		}
	}
	if targets[0].URL != "https://app.example.com" || targets[2].URL != "http://192.0.2.1" || targets[3].URL != "http://203.0.113.5" {
		t.Fatalf("unexpected root target ordering: %+v", targets[:4])
	}
	if targets[3].AssetID != 12 {
		t.Fatalf("expected IP target to inherit seed AssetID 12, got %d", targets[3].AssetID)
	}

	// 3. Ungated Engine fallback via e.client (PinnedDialer + egress) when httpx isn't on PATH.
	t.Setenv("PATH", t.TempDir())
	netHits.Store(0)
	clientTargets := e.BootstrapPreReconTargets(ungatedCtx, 42, []BootstrapSeed{
		{AssetID: 99, Kind: "ip", Value: srvURL.Host},
	}, nil)
	if len(clientTargets) != 1 || clientTargets[0].AssetID != 99 || !strings.HasPrefix(clientTargets[0].URL, "http://"+srvURL.Host) {
		t.Fatalf("expected e.client fallback target for %s, got %+v", srvURL.Host, clientTargets)
	}
	if netHits.Load() == 0 {
		t.Fatalf("expected e.client fallback to probe server")
	}
	rep := e.RunPreRecon(ungatedCtx, 42, clientTargets)
	if len(rep.Sites) != 1 || rep.Sites[0].PageTitle != "Boot" {
		t.Fatalf("expected RunPreRecon to scan bootstrapped target, got %+v", rep.Sites)
	}
}

func TestDoHTTPPreArmsEgressOnCDNAndWAFVendors(t *testing.T) {
	prev := egress.Current().Profile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	t.Setenv("ARTEX_EGRESS_ADAPTIVE", "1")

	cases := []struct {
		name      string
		headers   http.Header
		body      string
		wantLimit int
	}{
		{
			name:      "cloudflare",
			headers:   http.Header{"CF-Ray": {"8a1b2c3d-GRU"}},
			wantLimit: 2,
		},
		{
			name:      "akamai",
			headers:   http.Header{"X-Akamai-Transformed": {"9 - 0 pmb=mRUM,1"}},
			wantLimit: 2,
		},
		{
			name:      "imperva",
			headers:   http.Header{"Set-Cookie": {"reese84=tok; Path=/"}},
			wantLimit: 2,
		},
		{
			name:      "aws_waf_plus_cloudfront",
			headers:   http.Header{"X-Amz-Cf-Id": {"cf123"}, "X-Amzn-Waf-Action": {"BLOCK"}},
			wantLimit: 2,
		},
		{
			name:      "sucuri",
			headers:   http.Header{"X-Sucuri-ID": {"12001"}},
			wantLimit: 2,
		},
		{
			name:      "datadome",
			headers:   http.Header{"X-DataDome": {"protected"}},
			wantLimit: 2,
		},
		{
			name:      "fastly_cdn",
			headers:   http.Header{"X-Fastly-Request-ID": {"fastly-req-1"}},
			wantLimit: 4,
		},
		{
			name:      "cloudfront_cdn",
			headers:   http.Header{"X-Amz-Cf-Id": {"cf-only-123"}},
			wantLimit: 4,
		},
		{
			name:      "plain_nginx",
			headers:   http.Header{"Server": {"nginx/1.25"}},
			wantLimit: 16,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, vs := range tc.headers {
					for _, v := range vs {
						w.Header().Add(k, v)
					}
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()

			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			hostKey := egress.HostKey(u)

			e := directTestEnrichEngine(context.Background())
			e.doHTTP(context.Background(), 1, srv.URL+"/")

			if got := egress.Current().HostLimit(hostKey); got != tc.wantLimit {
				t.Fatalf("%s: egress HostLimit(%q) = %d, want %d", tc.name, hostKey, got, tc.wantLimit)
			}
		})
	}
}
