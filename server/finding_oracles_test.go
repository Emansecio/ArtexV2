package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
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

	s := &Server{oracleAllowLoopback: true}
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
