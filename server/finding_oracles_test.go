package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestDeterministicOpenRedirectOracle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			next := r.URL.Query().Get("next")
			http.Redirect(w, r, next, http.StatusFound)
		case "/dashboard":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("welcome home"))
		case "/login":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("please log in"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	proven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Open Redirect",
		Name:      "Unvalidated next parameter",
		Evidence:  fmt.Sprintf("GET %s/redir?next=https://evil.example/phish", srv.URL),
	}, nil)
	if proven.Verdict != OracleProven || proven.PoE != 3 {
		t.Fatalf("expected OracleProven with PoE 3, got %+v", proven)
	}

	disproved := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Open Redirect",
		Name:      "Same-origin redirect",
		Evidence:  fmt.Sprintf("GET %s/redir?next=/dashboard", srv.URL),
	}, nil)
	if disproved.Verdict != OracleDisproved {
		t.Fatalf("expected OracleDisproved for same-origin redirect, got %+v", disproved)
	}

	authStale := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Open Redirect",
		Name:      "Redirect to login",
		Evidence:  fmt.Sprintf("GET %s/redir?next=/login", srv.URL),
	}, nil)
	if authStale.Verdict != OracleInconclusive || !authStale.AuthStale {
		t.Fatalf("expected OracleInconclusive + AuthStale for /login redirect, got %+v", authStale)
	}
}

func TestDeterministicSQLiOracle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("id")
		switch {
		case strings.Contains(q, "'"):
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual"))
		case strings.Contains(q, "AND 1=1"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"user":"alice","role":"member"}`))
		case strings.Contains(q, "AND 1=2"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"user":null}`))
		case strings.Contains(q, "OR 1=1") || strings.Contains(q, "OR 1=2"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"uniform-static-page","ts":"2026-12-02T10:00:00Z"}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"user":"alice","role":"member"}`))
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	errProven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQLi",
		Evidence:  fmt.Sprintf("GET %s/item?id=1'", srv.URL),
	}, nil)
	if errProven.Verdict != OracleProven || errProven.PoE != 3 {
		t.Fatalf("expected error-based SQLi OracleProven, got %+v", errProven)
	}

	boolProven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "SQLi",
		Name:      "Boolean SQLi",
	}, []db.FindingTrafficBinding{
		{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{Method: http.MethodGet, URL: srv.URL + "/item?id=1 AND 1=1"}},
	})
	if boolProven.Verdict != OracleProven || boolProven.PoE != 3 {
		t.Fatalf("expected boolean SQLi OracleProven, got %+v", boolProven)
	}

	boolDisproved := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "SQLi",
		Name:      "Uniform response FP",
	}, []db.FindingTrafficBinding{
		{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{Method: http.MethodGet, URL: srv.URL + "/item?id=1 OR 1=1"}},
	})
	if boolDisproved.Verdict != OracleDisproved {
		t.Fatalf("expected boolean uniform response OracleDisproved, got %+v", boolDisproved)
	}
}

func TestDeterministicIDORTriadOracle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/users/101":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":101,"email":"victim@acme.test","plan":"enterprise"}`))
		case "/api/users/999999991":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case "/api/soft/101", "/api/soft/999999991":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"items":[],"timestamp":"2026-12-02T12:00:00Z"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	proven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "IDOR",
		Name:      "BOLA on user endpoint",
		Evidence:  fmt.Sprintf("Proof: GET %s/api/users/101", srv.URL),
	}, nil)
	if proven.Verdict != OracleProven || proven.PoE != 3 {
		t.Fatalf("expected IDOR OracleProven with PoE 3, got %+v", proven)
	}

	soft200 := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "IDOR",
		Name:      "Soft-200 FP",
		Evidence:  fmt.Sprintf("Proof: GET %s/api/soft/101", srv.URL),
	}, nil)
	if soft200.Verdict != OracleDisproved {
		t.Fatalf("expected soft-200 IDOR OracleDisproved, got %+v", soft200)
	}
}

func withFastSQLiTiming(t *testing.T) {
	t.Helper()
	if sqliTimingLowWantSec != 1.5 || sqliTimingHighWantSec != 3.5 || sqliTimingFlatFloorMS != 800.0 {
		t.Fatalf("unexpected default SQLi timing thresholds: low=%v high=%v flat=%v",
			sqliTimingLowWantSec, sqliTimingHighWantSec, sqliTimingFlatFloorMS)
	}
	origLow, origHigh, origFlat := sqliTimingLowWantSec, sqliTimingHighWantSec, sqliTimingFlatFloorMS
	sqliTimingLowWantSec, sqliTimingHighWantSec, sqliTimingFlatFloorMS = 0.08, 0.18, 40.0
	t.Cleanup(func() {
		sqliTimingLowWantSec = origLow
		sqliTimingHighWantSec = origHigh
		sqliTimingFlatFloorMS = origFlat
	})
}

func writeFakeXSSOracleScript(t *testing.T) string {
	t.Helper()
	script := `#!/usr/bin/env node
async function main() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  const input = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
  const resp = await fetch(input.url);
  const body = await resp.text();
  const ct = resp.headers.get('content-type') || '';
  const headers = Object.fromEntries(resp.headers.entries());
  const executed = ct.includes('text/html') && body.includes("<script>alert('artex-xss')</script>");
  process.stdout.write(JSON.stringify({
    executed,
    trigger: executed ? 'window.alert' : '',
    message: executed ? 'artex-xss' : '',
    status: resp.status,
    content_type: ct,
    final_url: resp.url || input.url,
    headers,
  }) + '\n');
}
main().catch((err) => {
  process.stdout.write(JSON.stringify({ executed: false, error: String(err && err.message || err) }) + '\n');
});
`
	p := filepath.Join(t.TempDir(), "fake-xss-oracle.mjs")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDeterministicXSSOracleContentTypeAndDOM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch r.URL.Path {
		case "/xss":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(w, "<html><body>Hello %s</body></html>", q)
		case "/escaped":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			safe := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(q)
			_, _ = fmt.Fprintf(w, "<html><body>Hello %s</body></html>", safe)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := &Server{
		oracleAllowLoopback:     true,
		xssOracleScriptOverride: writeFakeXSSOracleScript(t),
	}
	ctx := context.Background()

	jsonRejected := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "XSS",
		Name:      "Reflected payload in JSON API",
	}, []db.FindingTrafficBinding{
		{
			Role: "proof",
			Snapshot: db.TrafficEvidenceSnapshot{
				Method:      http.MethodGet,
				URL:         srv.URL + "/api?q=<script>alert(1)</script>",
				ContentType: "application/json",
				RespHead:    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
			},
		},
	})
	if jsonRejected.Verdict != OracleDisproved || jsonRejected.ControlsUsed != 0 {
		t.Fatalf("expected instant OracleDisproved for application/json binding, got %+v", jsonRejected)
	}

	domProven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Reflected XSS",
		Name:      "XSS in search query",
		Evidence:  fmt.Sprintf("GET %s/xss?q=<script>alert('artex-xss')</script>", srv.URL),
	}, nil)
	if domProven.Verdict != OracleProven || domProven.PoE != 3 {
		t.Fatalf("expected DOM XSS OracleProven via Patchright, got %+v", domProven)
	}

	domDisproved := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Reflected XSS",
		Name:      "Escaped reflection FP",
		Evidence:  fmt.Sprintf("GET %s/escaped?q=<script>alert('artex-xss')</script>", srv.URL),
	}, nil)
	if domDisproved.Verdict != OracleDisproved {
		t.Fatalf("expected escaped XSS OracleDisproved, got %+v", domDisproved)
	}
}

func TestDeterministicXSSOraclePatchrightLive(t *testing.T) {
	if os.Getenv("ARTEX_TEST_PATCHRIGHT") != "1" {
		t.Skip("set ARTEX_TEST_PATCHRIGHT=1 to run live Patchright Chromium XSS oracle test")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch r.URL.Path {
		case "/xss":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(w, "<html><body>Hello %s</body></html>", q)
		case "/escaped":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			safe := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(q)
			_, _ = fmt.Fprintf(w, "<html><body>Hello %s</body></html>", safe)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	domProven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Reflected XSS",
		Name:      "XSS in search query",
		Evidence:  fmt.Sprintf("GET %s/xss?q=<script>alert('artex-xss')</script>", srv.URL),
	}, nil)
	if domProven.Verdict != OracleProven || domProven.PoE != 3 {
		t.Fatalf("expected DOM XSS OracleProven via Patchright, got %+v", domProven)
	}

	domDisproved := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Reflected XSS",
		Name:      "Escaped reflection FP",
		Evidence:  fmt.Sprintf("GET %s/escaped?q=<script>alert('artex-xss')</script>", srv.URL),
	}, nil)
	if domDisproved.Verdict != OracleDisproved {
		t.Fatalf("expected escaped XSS OracleDisproved, got %+v", domDisproved)
	}
}

func TestDeterministicCORSOracleAndPublicIDORGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cors-vuln":
			if origin := r.Header.Get("Origin"); origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/cors-safe":
			w.Header().Set("Access-Control-Allow-Origin", "https://trusted.example.com")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/catalog/101":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":101,"title":"Public Catalog Item","price":29}`))
		case "/err-envelope/101":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"error","message":"resource not found"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	corsProven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "CORS Misconfiguration",
		Name:      "Arbitrary origin reflected with credentials",
		Evidence:  fmt.Sprintf("GET %s/cors-vuln", srv.URL),
	}, nil)
	if corsProven.Class != "cors" || corsProven.Oracle != "cors_reflection" || corsProven.Verdict != OracleProven || corsProven.PoE != 3 {
		t.Fatalf("expected CORS OracleProven PoE 3, got %+v", corsProven)
	}

	corsSafe := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "CORS Misconfiguration",
		Name:      "Strict origin",
		Evidence:  fmt.Sprintf("GET %s/cors-safe", srv.URL),
	}, nil)
	if corsSafe.Class != "cors" || corsSafe.Oracle != "cors_reflection" || corsSafe.Verdict != OracleDisproved {
		t.Fatalf("expected strict CORS OracleDisproved, got %+v", corsSafe)
	}

	// Unauthenticated public catalog JSON must NOT auto-promote to IDOR OracleProven.
	publicCatalog := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "IDOR",
		Name:      "Catalog item lookup",
		Evidence:  fmt.Sprintf("GET %s/catalog/101", srv.URL),
	}, nil)
	if publicCatalog.Verdict != OracleInconclusive {
		t.Fatalf("expected public catalog IDOR to stay OracleInconclusive, got %+v", publicCatalog)
	}

	// Multi-key error envelope must NOT satisfy structured-data check or auto-promote to OracleProven.
	if hasStructuredDataKeys([]byte(`{"status":"error","message":"resource not found"}`)) {
		t.Fatal("expected multi-key error envelope to fail hasStructuredDataKeys")
	}
	errEnv := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "IDOR",
		Name:      "Error envelope soft-200",
		Evidence:  fmt.Sprintf("GET %s/err-envelope/101", srv.URL),
	}, nil)
	if errEnv.Verdict == OracleProven {
		t.Fatalf("expected multi-key error envelope IDOR to never auto-promote to OracleProven, got %+v", errEnv)
	}
}

func TestOracleSendAutoRefreshesStaleSessionOnce(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	s.oracleAllowLoopback = true
	if err := s.m.pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTask("oracle auto refresh", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })

	var loginCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			loginCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"fresh-tok-999"}`))
		case "/secret":
			if r.Header.Get("Authorization") == "Bearer fresh-tok-999" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"secret":"ok","email":"a@b.test"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"expired"}`))
		}
	}))
	defer srv.Close()

	seed, err := s.m.traffic.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodPost, URL: srv.URL + "/login", PreserveRawFraming: true,
	})
	if err != nil || seed.ExchangeID == "" {
		t.Fatalf("seed login: res=%+v err=%v", seed, err)
	}
	loginCalls.Store(0)

	s.m.sessions = newSessionManager(s.m.pg, s.m.traffic, nil)
	s.m.sessions.replayFn = func(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
		req.PreserveRawFraming = true
		return s.m.traffic.Replay(ctx, req)
	}
	if _, err := s.m.pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
		TaskID:        tid,
		Name:          "user_a",
		Role:          "user",
		Domain:        "127.0.0.1",
		Headers:       map[string]string{"Authorization": "Bearer expired-tok-111"},
		RefreshRecipe: json.RawMessage(`{"login_from_id":"` + seed.ExchangeID + `","extract_token_json_path":"token"}`),
		Status:        "valid",
	}); err != nil {
		t.Fatal(err)
	}

	res, err := s.oracleSend(context.Background(), traffic.ReplayRequest{
		TaskID:  strconv.FormatInt(tid, 10),
		Method:  http.MethodGet,
		URL:     srv.URL + "/secret",
		Headers: []traffic.ReplayHeader{{Name: "Authorization", Value: "Bearer expired-tok-111"}},
	})
	if err != nil {
		t.Fatalf("oracleSend error: %v", err)
	}
	if res.Status != http.StatusOK || res.AuthStale {
		t.Fatalf("expected 200 after auto-refresh, got status=%d auth_stale=%v body=%s", res.Status, res.AuthStale, string(res.Body))
	}
	if loginCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 refresh login call, got %d", loginCalls.Load())
	}
}

func TestIDOROracleMultiRoleStaffAndJSONBody(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	s.oracleAllowLoopback = true
	if err := s.m.pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTask("idor multi-role json", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/order/get" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		auth := r.Header.Get("Authorization")
		if auth != "Bearer staff-a" && auth != "Bearer staff-b" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), `"order_id":999999991`) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"missing"}`))
			return
		}
		if strings.Contains(string(body), `"order_id":42`) {
			_, _ = w.Write([]byte(`{"order_id":42,"email":"victim@acme.test","total":500}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	for _, prof := range []db.TaskAuthProfile{
		{TaskID: tid, Name: "staff_a", Role: "staff", Domain: "127.0.0.1", Headers: map[string]string{"Authorization": "Bearer staff-a"}, Status: "valid"},
		{TaskID: tid, Name: "staff_b", Role: "staff", Domain: "127.0.0.1", Headers: map[string]string{"Authorization": "Bearer staff-b"}, Status: "valid"},
	} {
		if _, err := s.m.pg.UpsertTaskAuthProfile(prof); err != nil {
			t.Fatal(err)
		}
	}

	req, mutated := synthesizeNonexistentResourceReq(traffic.ReplayRequest{
		Method:  http.MethodPost,
		URL:     srv.URL + "/api/order/get",
		Headers: []traffic.ReplayHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "Authorization", Value: "Bearer staff-a"}},
		Body:    []byte(`{"order_id":42}`),
	})
	if !mutated || !strings.Contains(string(req.Body), `"order_id":999999991`) {
		t.Fatalf("expected JSON order_id mutated, got mutated=%v body=%s", mutated, string(req.Body))
	}
	recEx, rErr := s.m.traffic.Replay(context.Background(), traffic.ReplayRequest{
		Method:             http.MethodPost,
		URL:                srv.URL + "/api/order/get",
		Headers:            []traffic.ReplayHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "Authorization", Value: "Bearer staff-a"}},
		Body:               []byte(`{"order_id":42}`),
		PreserveRawFraming: true,
	})
	if rErr != nil || recEx.ExchangeID == "" {
		t.Fatalf("seed POST exchange: %+v err=%v", recEx, rErr)
	}
	recF, fErr := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExpID, Worker: "w", VulnClass: "BOLA", Name: "JSON IDOR", Severity: "high", Summary: "s", Evidence: "e",
	}, []db.TrafficRef{{TrafficID: recEx.ExchangeID, Role: "proof"}})
	if fErr != nil {
		t.Fatal(fErr)
	}
	ft, _ := s.m.pg.GetFindingTraffic(context.Background(), recF.FindingID)
	proven := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		ID: recF.FindingID, TaskID: &tid, VulnClass: "BOLA", Name: "JSON IDOR",
	}, ft.Bindings)
	if proven.Verdict != OracleProven || proven.PoE != 3 || !strings.Contains(proven.Summary, "staff_b") {
		t.Fatalf("expected multi-role staff JSON IDOR OracleProven, got %+v", proven)
	}
}

func TestIDOROraclePureBFLAPrivilegedVsPublicGuard(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	s.oracleAllowLoopback = true
	if err := s.m.pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTask("pure bfla vs public", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/admin/export":
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"login required"}`))
				return
			}
			_, _ = w.Write([]byte(`{"users":[{"email":"ceo@acme.test","role":"admin"}]}`))
		case "/api/public/catalog":
			_, _ = w.Write([]byte(`{"items":[{"sku":"book-1","title":"Handbook"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	for _, prof := range []db.TaskAuthProfile{
		{TaskID: tid, Name: "admin_p", Role: "admin", Domain: "127.0.0.1", Headers: map[string]string{"Authorization": "Bearer adm"}, Status: "valid"},
		{TaskID: tid, Name: "user_p", Role: "user", Domain: "127.0.0.1", Headers: map[string]string{"Authorization": "Bearer usr"}, Status: "valid"},
	} {
		if _, err := s.m.pg.UpsertTaskAuthProfile(prof); err != nil {
			t.Fatal(err)
		}
	}

	bflaRes := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		TaskID: &tid, VulnClass: "BFLA", Name: "Admin export accessible to normal user",
	}, []db.FindingTrafficBinding{{
		Role:     "proof",
		Snapshot: db.TrafficEvidenceSnapshot{Method: http.MethodGet, URL: srv.URL + "/api/admin/export", ReqHead: "GET /api/admin/export HTTP/1.1\r\nAuthorization: Bearer adm\r\n"},
	}})
	if bflaRes.Verdict != OracleProven || bflaRes.PoE != 3 {
		t.Fatalf("expected pure BFLA OracleProven, got %+v", bflaRes)
	}

	pubRes := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		TaskID: &tid, VulnClass: "BFLA", Name: "Catalog endpoint",
	}, []db.FindingTrafficBinding{{
		Role:     "proof",
		Snapshot: db.TrafficEvidenceSnapshot{Method: http.MethodGet, URL: srv.URL + "/api/public/catalog", ReqHead: "GET /api/public/catalog HTTP/1.1\r\nAuthorization: Bearer usr\r\n"},
	}})
	if pubRes.Verdict == OracleProven {
		t.Fatalf("public endpoint without ID must not promote to OracleProven, got %+v", pubRes)
	}
}

func TestDeterministicLFIOracle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("file")
		switch {
		case strings.Contains(f, "../") && r.URL.Path == "/read":
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"))
		case r.URL.Path == "/reflect":
			_, _ = w.Write([]byte("Echoing parameter: " + f))
		case r.URL.Path == "/safe":
			_, _ = w.Write([]byte(`{"ok":true,"file":"missing"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	proven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "LFI", Name: "Path traversal",
		Evidence: fmt.Sprintf("GET %s/read?file=../../../../etc/passwd", srv.URL),
	}, nil)
	if proven.Class != "lfi" || proven.Verdict != OracleProven || proven.PoE != 3 {
		t.Fatalf("expected LFI OracleProven, got %+v", proven)
	}

	reflected := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Path Traversal", Name: "Reflected input",
		Evidence: fmt.Sprintf("GET %s/reflect?file=root:x:0:0:root:/etc/passwd", srv.URL),
	}, nil)
	if reflected.Verdict == OracleProven {
		t.Fatalf("reflected input must not prove LFI, got %+v", reflected)
	}

	disproved := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "LFI", Name: "Uniform safe response",
		Evidence: fmt.Sprintf("GET %s/safe?file=../../../../etc/passwd", srv.URL),
	}, nil)
	if disproved.Verdict != OracleDisproved {
		t.Fatalf("expected uniform LFI FP to be OracleDisproved, got %+v", disproved)
	}
}

func TestDeterministicSSTIOracleDualCanary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("name")
		switch r.URL.Path {
		case "/eval":
			switch q {
			case "{{191*197}}":
				_, _ = w.Write([]byte("Hello 37627"))
			case "{{193*199}}":
				_, _ = w.Write([]byte("Hello 38407"))
			default:
				_, _ = w.Write([]byte("Hello " + q))
			}
		case "/echo":
			_, _ = w.Write([]byte("Hello " + q))
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	proven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "SSTI", Name: "Jinja template injection",
		Evidence: fmt.Sprintf("GET %s/eval?name={{7*7}}", srv.URL),
	}, nil)
	if proven.Class != "ssti" || proven.Verdict != OracleProven || proven.PoE != 3 {
		t.Fatalf("expected SSTI OracleProven, got %+v", proven)
	}

	disproved := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "Server-Side Template Injection", Name: "Literal echo",
		Evidence: fmt.Sprintf("GET %s/echo?name={{7*7}}", srv.URL),
	}, nil)
	if disproved.Verdict != OracleDisproved {
		t.Fatalf("expected literal echo SSTI to be OracleDisproved, got %+v", disproved)
	}
}

func TestDeterministicCRLFOracle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.RawQuery
		switch r.URL.Path {
		case "/split":
			if idx := strings.Index(strings.ToLower(raw), "%0d%0ax-artex-crlf:%20"); idx >= 0 {
				rest := raw[idx+len("%0d%0ax-artex-crlf:%20"):]
				if end := strings.Index(strings.ToLower(rest), "%0d%0a"); end >= 0 {
					rest = rest[:end]
				}
				w.Header().Set("X-Artex-CRLF", rest)
			}
			w.WriteHeader(http.StatusOK)
		case "/safe":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("X-Artex-CRLF: body-only-reflection"))
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	proven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "CRLF Injection", Name: "Header splitting",
		Evidence: fmt.Sprintf("GET %s/split?next=home%%0d%%0aSet-Cookie:a=b", srv.URL),
	}, nil)
	if proven.Class != "crlf" || proven.Verdict != OracleProven || proven.PoE != 3 {
		t.Fatalf("expected CRLF OracleProven, got %+v", proven)
	}

	disproved := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "HTTP Response Splitting", Name: "Body reflection only",
		Evidence: fmt.Sprintf("GET %s/safe?next=home%%0d%%0aSet-Cookie:a=b", srv.URL),
	}, nil)
	if disproved.Verdict != OracleDisproved {
		t.Fatalf("expected body-only reflection CRLF to be OracleDisproved, got %+v", disproved)
	}
}

func TestDiagnosticDiffOracleNeverDisprovesOrProves(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"uniform":1}`))
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "Business Logic",
		Name:      "Workflow invariant",
		Evidence:  fmt.Sprintf("GET %s/checkout", srv.URL),
	}, []db.FindingTrafficBinding{
		{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{Method: http.MethodGet, URL: srv.URL + "/checkout?step=2"}},
		{Role: "baseline", Snapshot: db.TrafficEvidenceSnapshot{Method: http.MethodGet, URL: srv.URL + "/checkout?step=1"}},
	})
	if res.Oracle != "diagnostic_diff" || res.Verdict != OracleInconclusive || res.PoE != 0 {
		t.Fatalf("diagnostic_diff must only return OracleInconclusive PoE 0, got %+v", res)
	}
	if !strings.Contains(res.Details, `"body_changed":false`) {
		t.Fatalf("expected structured diff metadata in Details, got %q", res.Details)
	}
}

func TestIDOROracleUnauthBFLANestedSensitiveJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"email":"ceo@acme.test","role":"admin"}]}`))
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "BFLA", Name: "Unauthenticated admin export",
	}, []db.FindingTrafficBinding{{
		Role:     "proof",
		Snapshot: db.TrafficEvidenceSnapshot{Method: http.MethodGet, URL: srv.URL + "/api/admin/export", ReqHead: "GET /api/admin/export HTTP/1.1\r\nAuthorization: Bearer tok\r\n"},
	}})
	if res.Verdict != OracleProven || res.PoE != 3 {
		t.Fatalf("expected nested sensitive JSON unauth BFLA to prove, got %+v", res)
	}
}

func TestDeterministicLFIOraclePreservesPathRoutePrefix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "etc/passwd"):
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash\n"))
		case r.URL.Path == "/download/artex-nonexistent-file-999991.txt":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("file not found"))
		default:
			// If /download/ prefix were dropped, target returns 500 or wrong handler.
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("route prefix missing"))
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "Path Traversal", Name: "Path-based LFI",
		Evidence: fmt.Sprintf("GET %s/download/../../../../etc/passwd", srv.URL),
	}, nil)
	if res.Verdict != OracleProven || res.PoE != 3 {
		t.Fatalf("expected path-based LFI preserving /download/ prefix to prove, got %+v", res)
	}
}

func TestDeterministicSSTIOracleMixedDelimitersConsistentFamily(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("name")
		switch q {
		case "${191*197}":
			_, _ = w.Write([]byte("Hi 37627"))
		case "${193*199}":
			_, _ = w.Write([]byte("Hi 38407"))
		default:
			_, _ = w.Write([]byte("Hi " + q))
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	// First parameter uses {{...}} (which appeared earlier in sstiExprREs) or ${...} on separate param:
	// query key "a" has ${7*7} and key "b" has {{noop}}; both must stay consistent in the matched family.
	res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "SSTI", Name: "Mixed delimiter SSTI",
		Evidence: fmt.Sprintf("GET %s/eval?name=${7*7}&note={{safe}}", srv.URL),
	}, nil)
	if res.Verdict != OracleProven || res.PoE != 3 {
		t.Fatalf("expected consistent SSTI family replacement to prove, got %+v", res)
	}
}

func TestDeterministicOraclesRunOnPinnedTargetUnderTargetGate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
		case "/cors":
			if origin := r.Header.Get("Origin"); origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/sqli":
			if strings.Contains(r.URL.Query().Get("id"), "'") {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual"))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	s, _, _ := trafficEvidenceServer(t)
	s.oracleAllowLoopback = true
	task, err := s.m.CreateTask("oracle-pinned-gate", "verify pinned target under target_gate", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM target_pins WHERE task_id=$1`, tid)
		_, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = s.m.pg.DeleteTask(tid)
	})
	task.targetGate.Store(true)

	hostPort := strings.TrimPrefix(srv.URL, "http://")
	host, portStr, _ := strings.Cut(hostPort, ":")
	port, _ := strconv.Atoi(portStr)
	if _, err := s.m.pg.Exec(`INSERT INTO target_pins(task_id, host, port, version, pinned_ips, resolver, decided_by, decided_from)
		VALUES ($1, $2, $3, 1, $4::text[], 'test', 'operator', '127.0.0.1')`,
		tid, host, port, fmt.Sprintf("{%s}", host)); err != nil {
		t.Fatal(err)
	}

	redirRes := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		TaskID:    &tid,
		VulnClass: "Open Redirect",
		Name:      "Pinned open redirect",
		Evidence:  fmt.Sprintf("GET %s/redir?next=https://evil.example/pwn", srv.URL),
	}, nil)
	if redirRes.Verdict != OracleProven || redirRes.PoE != 3 {
		t.Fatalf("expected pinned Open Redirect to prove under target_gate, got %+v", redirRes)
	}

	corsRes := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		TaskID:    &tid,
		VulnClass: "CORS Misconfiguration",
		Name:      "Pinned CORS",
		Evidence:  fmt.Sprintf("GET %s/cors", srv.URL),
	}, nil)
	if corsRes.Verdict != OracleProven || corsRes.PoE != 3 {
		t.Fatalf("expected pinned CORS to prove under target_gate, got %+v", corsRes)
	}

	sqliRes := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		TaskID:    &tid,
		VulnClass: "SQL Injection",
		Name:      "Pinned SQLi",
		Evidence:  fmt.Sprintf("GET %s/sqli?id=1'", srv.URL),
	}, nil)
	if sqliRes.Verdict != OracleProven || sqliRes.PoE != 3 {
		t.Fatalf("expected pinned SQLi to prove under target_gate, got %+v", sqliRes)
	}
}

func TestDeterministicOraclesStayBlockedOnUnpinnedTargetUnderTargetGate(t *testing.T) {
	var hitCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s, _, _ := trafficEvidenceServer(t)
	s.oracleAllowLoopback = true
	s.xssOracleScriptOverride = "/nonexistent/xss-oracle.mjs"
	task, err := s.m.CreateTask("oracle-unpinned-gate", "block unpinned target under target_gate", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, tid)
		_, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = s.m.pg.DeleteTask(tid)
	})
	task.targetGate.Store(true)

	cases := []struct {
		vulnClass string
		evidence  string
	}{
		{"Open Redirect", fmt.Sprintf("GET %s/redir?next=https://evil.example/pwn", srv.URL)},
		{"SQL Injection", fmt.Sprintf("GET %s/sqli?id=1'", srv.URL)},
		{"IDOR", fmt.Sprintf("GET %s/api/users/101", srv.URL)},
		{"CORS", fmt.Sprintf("GET %s/cors", srv.URL)},
		{"LFI", fmt.Sprintf("GET %s/read?file=../../../../etc/passwd", srv.URL)},
		{"SSTI", fmt.Sprintf("GET %s/eval?name={{7*7}}", srv.URL)},
		{"CRLF", fmt.Sprintf("GET %s/split?next=a%%0d%%0aSet-Cookie:a=b", srv.URL)},
		{"XSS", fmt.Sprintf("GET %s/xss?q=<script>alert(1)</script>", srv.URL)},
	}
	for _, tc := range cases {
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			TaskID:    &tid,
			VulnClass: tc.vulnClass,
			Name:      "Unpinned " + tc.vulnClass,
			Evidence:  tc.evidence,
		}, nil)
		if res.Verdict != OracleInconclusive || res.Oracle != "target_gate" {
			t.Fatalf("%s: expected OracleInconclusive with oracle=target_gate, got %+v", tc.vulnClass, res)
		}
	}
	if hitCount.Load() != 0 {
		t.Fatalf("expected 0 network hits to unpinned target under target_gate, got %d", hitCount.Load())
	}
}

func TestSQLiTimingOracleScaledDelayConfirmedAndRejectsFixedSlowEndpoint(t *testing.T) {
	withFastSQLiTiming(t)
	var seenQueries atomic.Value
	seenQueries.Store([]string{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/scaled":
			q := r.URL.Query().Get("id")
			if strings.Contains(q, "05)") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("corrupted 05) payload"))
				return
			}
			if _, _, sec, _, ok := extractDelayTemplate(q); ok && sec > 0 {
				time.Sleep(time.Duration(sec * float64(time.Second)))
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/fixed-slow":
			time.Sleep(95 * time.Millisecond)
			_, _ = w.Write([]byte(`{"ok":true,"slow":true}`))
		case "/fixed-tarpit":
			q := r.URL.Query().Get("id")
			if _, _, sec, _, ok := extractDelayTemplate(q); ok && sec > 0 {
				time.Sleep(120 * time.Millisecond)
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	ctx := context.Background()

	// 1. SLEEP(05) must not corrupt into 05) and ScaledDelayConfirmed proves proportional delay.
	proven := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "SQL Injection",
		Name:      "Time-based MySQL SLEEP(05)",
		Evidence:  fmt.Sprintf("GET %s/scaled?id=1'%%20AND%%20SLEEP(05)--", srv.URL),
	}, nil)
	if proven.Verdict != OracleProven || proven.PoE != 3 || proven.Oracle != "sqli_timing" {
		t.Fatalf("expected ScaledDelayConfirmed OracleProven PoE 3, got %+v", proven)
	}
	if !strings.Contains(proven.Summary, "ScaledDelayConfirmed") {
		t.Fatalf("expected ScaledDelayConfirmed in summary, got %q", proven.Summary)
	}

	// 2. Fixed slow endpoint (1800ms on both ctrl=0 and sleep=1.5/3.5) must be rejected.
	fixedSlow := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "SQLi",
		Name:      "Fixed slow endpoint FP",
		Evidence:  fmt.Sprintf("GET %s/fixed-slow?id=1'%%20AND%%20SLEEP(5)--", srv.URL),
	}, nil)
	if fixedSlow.Verdict == OracleProven {
		t.Fatalf("fixed slow endpoint must never prove SQLi timing, got %+v", fixedSlow)
	}

	// 3. Fixed non-scaling tarpit (same 2200ms delay regardless of 1.5s vs 3.5s) must not prove.
	tarpit := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "SQLi",
		Name:      "Fixed tarpit FP",
		Evidence:  fmt.Sprintf("GET %s/fixed-tarpit?id=1'%%20AND%%20SLEEP(5)--", srv.URL),
	}, nil)
	if tarpit.Verdict == OracleProven {
		t.Fatalf("non-scaling tarpit must not prove SQLi timing, got %+v", tarpit)
	}
}

func TestSQLiTimingOracleHandlesJSONBodyAndWaitfor(t *testing.T) {
	withFastSQLiTiming(t)
	for _, tc := range []struct {
		raw      string
		wantKind string
		wantSec  float64
	}{
		{"1' AND SLEEP(05)--", "mysql_sleep", 5},
		{"1'; SELECT pg_sleep(5)--", "postgres_sleep", 5},
		{"1';WAITFOR%20DELAY%20'0:0:5'--", "mssql_waitfor", 5},
		{"1';WAITFOR+DELAY+'00:00:05'--", "mssql_waitfor", 5},
		{"1' AND DBMS_LOCK.SLEEP(5)=1--", "oracle_sleep", 5},
	} {
		kind, prefix, sec, suffix, ok := extractDelayTemplate(tc.raw)
		if !ok || kind != tc.wantKind || sec != tc.wantSec {
			t.Fatalf("extractDelayTemplate(%q) = (%q, %q, %v, %q, %v), want kind=%q sec=%v", tc.raw, kind, prefix, sec, suffix, ok, tc.wantKind, tc.wantSec)
		}
		if rebuilt := prefix + "0" + suffix; strings.Contains(rebuilt, "05)") {
			t.Fatalf("rebuilt control corrupted with 05): %q", rebuilt)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			var body struct {
				User string `json:"user"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if _, _, sec, _, ok := extractDelayTemplate(body.User); ok && sec > 0 {
				time.Sleep(time.Duration(sec * float64(time.Second)))
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/waitfor":
			q := r.URL.RawQuery
			if _, _, sec, _, ok := extractDelayTemplate(q); ok && sec > 0 {
				time.Sleep(time.Duration(sec * float64(time.Second)))
			} else if _, _, sec, _, ok := extractDelayTemplate(r.URL.Query().Get("q")); ok && sec > 0 {
				time.Sleep(time.Duration(sec * float64(time.Second)))
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/form":
			_ = r.ParseForm()
			if _, _, sec, _, ok := extractDelayTemplate(r.FormValue("id")); ok && sec > 0 {
				time.Sleep(time.Duration(sec * float64(time.Second)))
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s, _, _ := trafficEvidenceServer(t)
	s.oracleAllowLoopback = true
	ctx := context.Background()

	// 1. JSON body with PostgreSQL pg_sleep(5)
	jsonBody := []byte(`{"user":"admin'; SELECT pg_sleep(5)--"}`)
	jsonEx, err := s.m.traffic.Replay(ctx, traffic.ReplayRequest{
		Method:             http.MethodPost,
		URL:                srv.URL + "/json",
		Headers:            []traffic.ReplayHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:               jsonBody,
		PreserveRawFraming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTask("sqli-json-waitfor", "verify json and waitfor", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = s.m.pg.DeleteFindingsByTask(tid)
		_, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = s.m.pg.DeleteTask(tid)
	})
	recF, err := s.evidenceStore().Record(ctx, db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExpID, Worker: "w",
		VulnClass: "SQLi", Name: "JSON pg_sleep", Severity: "high", Summary: "s", Evidence: "e",
	}, []db.TrafficRef{{TrafficID: jsonEx.ExchangeID, Role: "proof"}})
	if err != nil {
		t.Fatal(err)
	}
	ft, _ := s.m.pg.GetFindingTraffic(ctx, recF.FindingID)
	jsonRes := s.runDeterministicOracle(ctx, &db.DBFinding{
		ID: recF.FindingID, TaskID: &tid, VulnClass: "SQLi", Name: "JSON pg_sleep",
	}, ft.Bindings)
	if jsonRes.Verdict != OracleProven || jsonRes.PoE != 3 {
		t.Fatalf("expected JSON pg_sleep timing SQLi OracleProven, got %+v", jsonRes)
	}

	// 2. MSSQL WAITFOR%20DELAY%20'0:0:5' in query
	waitforRes := s.runDeterministicOracle(ctx, &db.DBFinding{
		VulnClass: "SQL Injection",
		Name:      "MSSQL WAITFOR DELAY",
		Evidence:  fmt.Sprintf("GET %s/waitfor?q=1';WAITFOR%%20DELAY%%20'0:0:5'--", srv.URL),
	}, nil)
	if waitforRes.Verdict != OracleProven || waitforRes.PoE != 3 {
		t.Fatalf("expected WAITFOR DELAY timing SQLi OracleProven, got %+v", waitforRes)
	}

	// 3. Form body with Oracle DBMS_LOCK.SLEEP(5)
	// Inject body directly via Replay binding so OpenBody reads form body.
	formEx, err := s.m.traffic.Replay(ctx, traffic.ReplayRequest{
		Method:             http.MethodPost,
		URL:                srv.URL + "/form",
		Headers:            []traffic.ReplayHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:               []byte("id=1'+AND+DBMS_LOCK.SLEEP(5)=1--"),
		PreserveRawFraming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	recForm, err := s.evidenceStore().Record(ctx, db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExpID, Worker: "w",
		VulnClass: "SQLi", Name: "Form DBMS_LOCK.SLEEP", Severity: "high", Summary: "s", Evidence: "e",
	}, []db.TrafficRef{{TrafficID: formEx.ExchangeID, Role: "proof"}})
	if err != nil {
		t.Fatal(err)
	}
	ftForm, _ := s.m.pg.GetFindingTraffic(ctx, recForm.FindingID)
	formRes := s.runDeterministicOracle(ctx, &db.DBFinding{
		ID: recForm.FindingID, TaskID: &tid, VulnClass: "SQLi", Name: "Form DBMS_LOCK.SLEEP",
	}, ftForm.Bindings)
	if formRes.Verdict != OracleProven || formRes.PoE != 3 {
		t.Fatalf("expected Form DBMS_LOCK.SLEEP timing SQLi OracleProven, got %+v", formRes)
	}
}

func TestOracleDirectSendPreservesCustomHostHeader(t *testing.T) {
	var gotHost atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost.Store(r.Host)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	res, err := s.oracleDirectSend(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet,
		URL:    srv.URL + "/vhost",
		Headers: []traffic.ReplayHeader{
			{Name: "Host", Value: "admin.internal.example"},
			{Name: "X-Custom", Value: "1"},
		},
	})
	if err != nil {
		t.Fatalf("oracleDirectSend failed: %v", err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.Status)
	}
	if got, _ := gotHost.Load().(string); got != "admin.internal.example" {
		t.Fatalf("server saw Host=%q, want admin.internal.example", got)
	}
}
