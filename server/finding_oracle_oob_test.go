package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestDeterministicOOBOracleNormalization(t *testing.T) {
	cases := []struct {
		vulnClass string
		name      string
		want      string
	}{
		{"SSRF", "Server-side fetch", "oob"},
		{"Server-Side Request Forgery", "Webhook proxy", "oob"},
		{"Blind XXE", "XML parser external entity", "oob"},
		{"Blind RCE", "OS command callback", "oob"},
		{"OOB", "Out-of-band DNS/HTTP probe", "oob"},
		{"Business Logic", "Noob mistake in foobar", ""},
		{"Open Redirect", "SSRF via redirect", "open_redirect"},
	}
	for _, tc := range cases {
		if got := normalizeOracleClass(tc.vulnClass, tc.name); got != tc.want {
			t.Errorf("normalizeOracleClass(%q, %q) = %q, want %q", tc.vulnClass, tc.name, got, tc.want)
		}
	}
}

func TestDeterministicOOBOracleProvenSyncAsyncAndParamInjection(t *testing.T) {
	var seenCallbackURL atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ssrf-sync":
			cb := r.URL.Query().Get("url")
			seenCallbackURL.Store(cb)
			resp, err := http.Get(cb) //nolint:gosec // test loopback callback
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_ = resp.Body.Close()
			w.WriteHeader(http.StatusOK)
		case "/ssrf-async":
			cb := r.URL.Query().Get("target")
			if cb == "" {
				cb = r.URL.Query().Get("url")
			}
			seenCallbackURL.Store(cb)
			go func(target string) {
				time.Sleep(50 * time.Millisecond)
				req, err := http.NewRequest(http.MethodPost, strings.Split(target, "/artex-oob-")[0]+"/hit", strings.NewReader("payload"))
				if err != nil {
					return
				}
				if idx := strings.Index(target, "artex-oob-"); idx >= 0 {
					req.Header.Set("X-OOB-Nonce", target[idx:])
				}
				resp, err := http.DefaultClient.Do(req)
				if err == nil {
					_ = resp.Body.Close()
				}
			}(cb)
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	// 1. Placeholder substitution + synchronous HTTP callback.
	syncRes := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "SSRF",
		Name:      "Sync SSRF with placeholder",
		Evidence:  fmt.Sprintf("GET %s/ssrf-sync?url={{OOB_URL}}", srv.URL),
	}, nil)
	if syncRes.Verdict != OracleProven || syncRes.PoE != 3 || syncRes.Class != "oob" {
		t.Fatalf("expected OOB OracleProven (PoE 3), got %+v", syncRes)
	}
	cbStr, _ := seenCallbackURL.Load().(string)
	if !strings.Contains(cbStr, "/artex-oob-") {
		t.Fatalf("expected cryptographic artex-oob-<hex> nonce in callback URL, got %q", cbStr)
	}

	// 2. Existing parameter replacement + asynchronous header-borne nonce callback.
	asyncRes := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Blind RCE",
		Name:      "Async OOB callback",
		Evidence:  fmt.Sprintf("GET %s/ssrf-async?target=http://internal.invalid/probe", srv.URL),
	}, nil)
	if asyncRes.Verdict != OracleProven || asyncRes.PoE != 3 {
		t.Fatalf("expected async OOB OracleProven (PoE 3), got %+v", asyncRes)
	}

	// 3. Fallback query parameter injection when URL has neither placeholder nor URL param.
	injectRes := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Blind XXE",
		Name:      "No-param OOB injection",
		Evidence:  fmt.Sprintf("GET %s/ssrf-sync", srv.URL),
	}, nil)
	if injectRes.Verdict != OracleProven || injectRes.PoE != 3 {
		t.Fatalf("expected fallback parameter injection OracleProven, got %+v", injectRes)
	}
}

func TestDeterministicOOBOracleGuardsAndInconclusive(t *testing.T) {
	var hitCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		switch r.URL.Path {
		case "/wrong-nonce":
			cb := r.URL.Query().Get("url")
			if i := strings.Index(cb, "/artex-oob-"); i >= 0 {
				wrong := cb[:i] + "/artex-oob-0000000000000000"
				if resp, err := http.Get(wrong); err == nil { //nolint:gosec // test loopback callback
					_ = resp.Body.Close()
				}
			}
			w.WriteHeader(http.StatusOK)
		case "/no-callback":
			w.WriteHeader(http.StatusOK)
		case "/logout":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. Public target without ARTEX_OOB_CALLBACK_URL returns OracleInconclusive immediately.
	t.Setenv(oobEnvCallbackURL, "")
	sNoLoop := &Server{oracleAllowLoopback: false}
	pubRes := sNoLoop.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "SSRF",
		Name:      "Public SSRF without callback URL",
		Evidence:  "GET https://93.184.216.34/fetch?url={{OOB_URL}}",
	}, nil)
	if pubRes.Verdict != OracleInconclusive {
		t.Fatalf("expected OracleInconclusive for public target without ARTEX_OOB_CALLBACK_URL, got %+v", pubRes)
	}

	// 2. SSRF guard blocks loopback target when oracleAllowLoopback is false.
	loopBlocked := sNoLoop.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "SSRF",
		Name:      "Loopback SSRF blocked",
		Evidence:  fmt.Sprintf("GET %s/no-callback?url={{OOB_URL}}", srv.URL),
	}, nil)
	if loopBlocked.Verdict != OracleInconclusive || hitCount.Load() != 0 {
		t.Fatalf("expected SSRF guard to block loopback target, got %+v (hits=%d)", loopBlocked, hitCount.Load())
	}

	// 3. ClassifyReplaySafety blocks unsafe endpoint before sending.
	sLoop := &Server{oracleAllowLoopback: true}
	unsafeRes := sLoop.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "SSRF",
		Name:      "Unsafe logout path",
		Evidence:  fmt.Sprintf("GET %s/logout?url={{OOB_URL}}", srv.URL),
	}, nil)
	if unsafeRes.Verdict != OracleInconclusive || hitCount.Load() != 0 {
		t.Fatalf("expected ClassifyReplaySafety to block /logout, got %+v (hits=%d)", unsafeRes, hitCount.Load())
	}

	// 4. target_gate blocks live replay when enabled on task.
	sWithTask, _, _ := trafficEvidenceServer(t)
	sWithTask.oracleAllowLoopback = true
	task, err := sWithTask.m.CreateTask("oob-gate-test", "verify target_gate", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = sWithTask.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = sWithTask.m.pg.DeleteTask(tid)
	})
	task.targetGate.Store(true)
	gatedRes := sWithTask.runDeterministicOracle(context.Background(), &db.DBFinding{
		TaskID:    &tid,
		VulnClass: "SSRF",
		Name:      "Gated OOB",
		Evidence:  fmt.Sprintf("GET %s/no-callback?url={{OOB_URL}}", srv.URL),
	}, nil)
	if gatedRes.Verdict != OracleInconclusive || gatedRes.Oracle != "target_gate" || hitCount.Load() != 0 {
		t.Fatalf("expected target_gate OracleInconclusive without hitting target, got %+v", gatedRes)
	}

	// 5. Wrong nonce does not prove finding; context timeout / 3s wait returns OracleInconclusive cleanly.
	shortCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	wrongNonceRes := sLoop.runDeterministicOracle(shortCtx, &db.DBFinding{
		VulnClass: "SSRF",
		Name:      "Wrong nonce callback",
		Evidence:  fmt.Sprintf("GET %s/wrong-nonce?url={{OOB_URL}}", srv.URL),
	}, nil)
	if wrongNonceRes.Verdict != OracleInconclusive {
		t.Fatalf("expected wrong-nonce callback to stay OracleInconclusive, got %+v", wrongNonceRes)
	}
}

func TestDeterministicOOBOracleEnvCallbackURLAndBodyPlaceholder(t *testing.T) {
	// Reserve a free loopback port so ARTEX_OOB_CALLBACK_URL can bind it directly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	t.Setenv(oobEnvCallbackURL, "http://"+addr+"/cb")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xxe":
			cb := r.URL.Query().Get("url")
			if cb == "" {
				b, _ := io.ReadAll(r.Body)
				cb = string(b)
			}
			if !strings.HasPrefix(cb, "http://"+addr+"/cb/artex-oob-") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			resp, err := http.Get(cb) //nolint:gosec // test loopback callback
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_ = resp.Body.Close()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "Blind XXE",
		Name:      "External callback base",
		Evidence:  fmt.Sprintf("GET %s/xxe?url={{CALLBACK_URL}}", srv.URL),
	}, nil)
	if res.Verdict != OracleProven || res.PoE != 3 {
		t.Fatalf("expected ARTEX_OOB_CALLBACK_URL OracleProven, got %+v", res)
	}

	// Also verify JSON and XML body placeholder / parameter injection helpers.
	jsonReq := traffic.ReplayRequest{
		Method:  http.MethodPost,
		URL:     srv.URL + "/webhook",
		Headers: []traffic.ReplayHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"event":"test","webhook":"https://old.example/hook"}`),
	}
	mutJSON := injectOOBCallback(jsonReq, "http://127.0.0.1:9999/artex-oob-abc")
	if !strings.Contains(string(mutJSON.Body), `"webhook":"http://127.0.0.1:9999/artex-oob-abc"`) {
		t.Fatalf("expected JSON webhook field replaced, got %s", string(mutJSON.Body))
	}

	xmlReq := traffic.ReplayRequest{
		Method:  http.MethodPost,
		URL:     srv.URL + "/xml",
		Headers: []traffic.ReplayHeader{{Name: "Content-Type", Value: "application/xml"}},
		Body:    []byte(`<!DOCTYPE x [<!ENTITY dtd SYSTEM "{{OOB_URL}}">]><r>&dtd;</r>`),
	}
	mutXML := injectOOBCallback(xmlReq, "http://127.0.0.1:9999/artex-oob-xyz")
	if !strings.Contains(string(mutXML.Body), `SYSTEM "http://127.0.0.1:9999/artex-oob-xyz"`) {
		t.Fatalf("expected XML OOB_URL placeholder replaced, got %s", string(mutXML.Body))
	}
}

func TestInjectOOBCallbackCommandInjectionPreservesShellWrapper(t *testing.T) {
	cmdReq := traffic.ReplayRequest{
		Method: http.MethodGet,
		URL:    "https://target.example/ping?target=127.0.0.1%3Bcurl%20http%3A%2F%2Fold.oast.fun%2Fhit",
	}
	mut := injectOOBCallback(cmdReq, "http://fresh.oast.pro/cb1")
	u, err := url.Parse(mut.URL)
	if err != nil {
		t.Fatal(err)
	}
	gotTarget := u.Query().Get("target")
	if !strings.HasPrefix(gotTarget, "127.0.0.1;curl ") || !strings.Contains(gotTarget, "http://fresh.oast.pro/cb1") {
		t.Fatalf("expected shell wrapper preserved with replaced URL, got target=%q (url=%s)", gotTarget, mut.URL)
	}
	if u.Query().Get("url") != "" {
		t.Fatalf("should not append fallback ?url when embedded URL was replaced, got %s", mut.URL)
	}
}

func TestInjectOOBCallbackBareDNSHostReplacement(t *testing.T) {
	dnsReq := traffic.ReplayRequest{
		Method:  http.MethodPost,
		URL:     "https://target.example/diag",
		Headers: []traffic.ReplayHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"host":"127.0.0.1; nslookup old123.oast.me"}`),
	}
	mut := injectOOBCallback(dnsReq, "http://new456.interact.sh")
	if !strings.Contains(string(mut.Body), `127.0.0.1; nslookup new456.interact.sh`) {
		t.Fatalf("expected bare OOB host replaced inside command, got %s", string(mut.Body))
	}
}

func TestOracleSendRefreshesRotatingCSRF(t *testing.T) {
	var seq atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			n := seq.Add(1)
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, `<input type="hidden" name="_csrf" value="fresh-%d">`, n)
		case http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			if r.Header.Get("X-CSRF-Token") != "fresh-1" || !strings.Contains(string(b), `"_csrf":"fresh-1"`) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"bad csrf"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	res, err := s.oracleSend(context.Background(), traffic.ReplayRequest{
		Method: http.MethodPost,
		URL:    srv.URL + "/api/action",
		Headers: []traffic.ReplayHeader{
			{Name: "X-CSRF-Token", Value: "stale"},
			{Name: "Content-Type", Value: "application/json"},
		},
		Body: []byte(`{"_csrf":"stale","action":"probe"}`),
	})
	if err != nil {
		t.Fatalf("oracleSend failed: %v", err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("expected 200 after automatic CSRF refresh, got %d (%s)", res.Status, string(res.Body))
	}
}

func TestDeterministicOOBOracleAuthorizedInternalTargetInProdMode(t *testing.T) {
	t.Setenv(oobEnvCallbackURL, "")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		cb := r.URL.Query().Get("url")
		if cb != "" {
			if resp, err := http.Get(cb); err == nil { //nolint:gosec // test loopback callback
				_ = resp.Body.Close()
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Production mode: oracleAllowLoopback is false.
	s := &Server{oracleAllowLoopback: false}
	ctx := context.Background()

	// 1. Authorized internal target (declared in task scope/description) succeeds via local OOB.
	authRes := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass:       "SSRF",
		Name:            "Authorized internal SSRF",
		TaskDescription: "Assess internal service at " + srv.URL,
		Evidence:        fmt.Sprintf("GET %s/fetch?url={{OOB_URL}}", srv.URL),
	}, nil)
	if authRes.Verdict != OracleProven || authRes.PoE != 3 || hits.Load() != 1 {
		t.Fatalf("authorized internal target should prove via local OOB: res=%+v hits=%d", authRes, hits.Load())
	}

	// 2. Unrelated internal host (e.g. cloud metadata) MUST remain blocked even when another internal target is authorized.
	blockedRes := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass:       "SSRF",
		Name:            "Unauthorized metadata SSRF",
		TaskDescription: "Assess internal service at " + srv.URL,
		Evidence:        "GET http://169.254.169.254/latest/meta-data/?url={{OOB_URL}}",
	}, nil)
	if blockedRes.Verdict != OracleInconclusive || !strings.Contains(blockedRes.Summary, "blocked non-public") {
		t.Fatalf("unrelated internal host must stay blocked: res=%+v", blockedRes)
	}
}
