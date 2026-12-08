package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

var testJWTSig = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5A}, 32))

func makeTestJWT(t *testing.T, alg string, payload map[string]any, sig string) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]any{"alg": alg, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	pl, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pl) + "." + sig
}

func extractTestToken(r *http.Request) (string, bool) {
	if auth := r.Header.Get("Authorization"); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			return strings.TrimSpace(auth[7:]), true
		}
		return "", false
	}
	if c, err := r.Cookie("session"); err == nil && c.Value != "" {
		return c.Value, true
	}
	return "", false
}

func classifyTestToken(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "malformed"
	}
	hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "malformed"
	}
	var h map[string]any
	if json.Unmarshal(hdr, &h) != nil {
		return "malformed"
	}
	if alg, _ := h["alg"].(string); alg == "none" {
		return "none"
	}
	if parts[2] == testJWTSig {
		return "valid"
	}
	return "badsig"
}

func authBinding(role, method, url, authHead string) db.FindingTrafficBinding {
	return db.FindingTrafficBinding{
		Role: role,
		Snapshot: db.TrafficEvidenceSnapshot{
			Method:  method,
			URL:     url,
			ReqHead: method + " " + url + " HTTP/1.1\r\n" + authHead + "\r\n",
		},
	}
}

func TestNormalizeOracleClassAuthBypassAndPrecedence(t *testing.T) {
	cases := []struct {
		vulnClass string
		name      string
		want      string
	}{
		{"Auth Bypass", "Missing session check", "auth_bypass"},
		{"Authentication Bypass", "Protected API reachable anonymously", "auth_bypass"},
		{"Missing Authentication", "Admin export", "auth_bypass"},
		{"Unauthenticated Access", "Internal dashboard", "auth_bypass"},
		{"Broken Authentication", "Weak session validation", "auth_bypass"},
		{"JWT Signature Bypass", "Signature not verified", "auth_bypass"},
		{"JWT alg:none", "Unsigned token accepted", "auth_bypass"},
		{"Authorization Bypass", "Cross-tenant read", "idor"},
		{"IDOR", "Object reference", "idor"},
		{"BFLA", "Function level access", "idor"},
		{"SSRF via JWT jku", "Remote key fetch", "oob"},
		{"XSS via JWT cookie", "Reflected payload", "xss"},
		{"Open Redirect in auth login", "next parameter", "open_redirect"},
	}
	for _, tc := range cases {
		if got := normalizeOracleClass(tc.vulnClass, tc.name); got != tc.want {
			t.Errorf("normalizeOracleClass(%q, %q) = %q, want %q", tc.vulnClass, tc.name, got, tc.want)
		}
	}
}

func TestJWTLocationAndMutationHelpers(t *testing.T) {
	token := makeTestJWT(t, "HS256", map[string]any{"sub": "42", "role": "admin"}, testJWTSig)

	authHeaders := []traffic.ReplayHeader{{Name: "Authorization", Value: "Bearer " + token}}
	loc, ok := findJWTInHeaders(authHeaders)
	if !ok || loc.headerIndex != 0 || loc.cookieName != "" || loc.prefix != "Bearer " || loc.raw != token || loc.alg != "hs256" {
		t.Fatalf("unexpected Authorization JWT location: %+v ok=%v", loc, ok)
	}

	cookieHeaders := []traffic.ReplayHeader{
		{Name: "Cookie", Value: "theme=dark; session=" + token + "; lang=pt"},
	}
	cookieLoc, ok := findJWTInHeaders(cookieHeaders)
	if !ok || cookieLoc.cookieName != "session" || cookieLoc.raw != token {
		t.Fatalf("unexpected Cookie JWT location: %+v ok=%v", cookieLoc, ok)
	}

	replaced := replaceJWTInHeaders(cookieHeaders, cookieLoc, "NEWTOKEN")
	got := replaced[0].Value
	for _, want := range []string{"theme=dark", "session=NEWTOKEN", "lang=pt"} {
		if !strings.Contains(got, want) {
			t.Fatalf("replaced cookie header %q lost %q", got, want)
		}
	}
	if cookieHeaders[0].Value != "theme=dark; session="+token+"; lang=pt" {
		t.Fatalf("replaceJWTInHeaders mutated the original slice: %q", cookieHeaders[0].Value)
	}

	badSig, ok := corruptJWTSignature(loc)
	if !ok {
		t.Fatal("corruptJWTSignature returned false for a valid signature")
	}
	badParts := strings.Split(badSig, ".")
	if len(badParts) != 3 || badParts[0] != loc.headerB64 || badParts[1] != loc.payloadB64 {
		t.Fatalf("corruptJWTSignature changed header/payload: %q", badSig)
	}
	if badParts[2] == loc.sigB64 {
		t.Fatalf("corruptJWTSignature left the signature untouched: %q", badSig)
	}
	origDecoded, okOrig := decodeBase64URL(loc.sigB64)
	badDecoded, okBad := decodeBase64URL(badParts[2])
	if !okOrig || !okBad || bytes.Equal(origDecoded, badDecoded) {
		t.Fatalf("corruptJWTSignature did not change the decoded signature (okOrig=%v okBad=%v)", okOrig, okBad)
	}

	noneTok, ok := forgeAlgNoneJWT(loc, "none")
	if !ok {
		t.Fatal("forgeAlgNoneJWT returned false")
	}
	noneParts := strings.Split(noneTok, ".")
	if len(noneParts) != 3 || noneParts[2] != "" || noneParts[1] != loc.payloadB64 {
		t.Fatalf("unexpected alg:none token shape: %q", noneTok)
	}
	noneHdr, err := base64.RawURLEncoding.DecodeString(noneParts[0])
	if err != nil {
		t.Fatal(err)
	}
	var hdr map[string]any
	if json.Unmarshal(noneHdr, &hdr) != nil {
		t.Fatal(err)
	}
	if alg, _ := hdr["alg"].(string); alg != "none" {
		t.Fatalf("forged header alg = %v, want none", hdr["alg"])
	}
	if typ, _ := hdr["typ"].(string); typ != "JWT" {
		t.Fatalf("forged header lost typ: %v", hdr)
	}

	for _, reject := range []string{"a.b.c", "1.2.3", "", "not-a-jwt", token + ".extra"} {
		if _, _, _, _, ok := parseRawJWT(reject); ok {
			t.Fatalf("parseRawJWT(%q) accepted a non-JWT string", reject)
		}
	}

	empty := jwtLocation{headerB64: loc.headerB64, payloadB64: loc.payloadB64}
	if _, ok := corruptJWTSignature(empty); ok {
		t.Fatal("corruptJWTSignature accepted an empty signature")
	}
}

func TestAuthBypassOracleProvenCases(t *testing.T) {
	sensitive := `{"email":"admin@example.com","role":"admin"}`
	token := makeTestJWT(t, "HS256", map[string]any{"sub": "1", "role": "admin"}, testJWTSig)

	t.Run("unauthenticated access to sensitive endpoint", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(sensitive))
		}))
		defer srv.Close()

		s := &Server{oracleAllowLoopback: true}
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "Auth Bypass", Name: "Admin export reachable anonymously",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srv.URL+"/api/admin/export", "Authorization: Bearer "+token)})
		if res.Verdict != OracleProven || res.PoE != 3 {
			t.Fatalf("expected OracleProven PoE 3, got %+v", res)
		}
	})

	t.Run("corrupted JWT signature accepted", func(t *testing.T) {
		body := `{"widget":"alpha","count":7}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			tok, ok := extractTestToken(r)
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"missing token"}`))
				return
			}
			switch classifyTestToken(tok) {
			case "valid", "badsig":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			default:
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid token"}`))
			}
		}))
		defer srv.Close()

		s := &Server{oracleAllowLoopback: true}
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "JWT Signature Bypass", Name: "Signature is never verified",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srv.URL+"/api/widgets/detail", "Authorization: Bearer "+token)})
		if res.Verdict != OracleProven || res.PoE != 3 {
			t.Fatalf("expected OracleProven PoE 3 for corrupted signature, got %+v", res)
		}
	})

	for _, via := range []string{"authorization", "cookie"} {
		t.Run("alg none accepted via "+via, func(t *testing.T) {
			body := `{"widget":"alpha","count":7}`
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				tok, ok := extractTestToken(r)
				if !ok {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"missing token"}`))
					return
				}
				switch classifyTestToken(tok) {
				case "valid", "none":
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(body))
				default:
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"invalid token"}`))
				}
			}))
			defer srv.Close()

			head := "Authorization: Bearer " + token
			if via == "cookie" {
				head = "Cookie: theme=dark; session=" + token + "; lang=pt"
			}
			s := &Server{oracleAllowLoopback: true}
			res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
				VulnClass: "JWT alg:none", Name: "Unsigned token accepted",
			}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srv.URL+"/api/widgets/detail", head)})
			if res.Verdict != OracleProven || res.PoE != 3 {
				t.Fatalf("expected OracleProven PoE 3 for alg:none via %s, got %+v", via, res)
			}
		})
	}
}

func TestAuthBypassOracleDisprovedAndSafetyCases(t *testing.T) {
	token := makeTestJWT(t, "HS256", map[string]any{"sub": "1"}, testJWTSig)
	noneToken := makeTestJWT(t, "none", map[string]any{"sub": "1"}, "")

	t.Run("protected endpoint disproves the claim", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			tok, ok := extractTestToken(r)
			if !ok || classifyTestToken(tok) != "valid" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"email":"user@example.com","role":"user"}`))
		}))
		defer srv.Close()

		s := &Server{oracleAllowLoopback: true}
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "Auth Bypass", Name: "Endpoint does not enforce authentication",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srv.URL+"/api/account/me", "Authorization: Bearer "+token)})
		if res.Verdict != OracleDisproved {
			t.Fatalf("expected OracleDisproved, got %+v", res)
		}
		if res.ControlsUsed != 4 {
			t.Fatalf("expected ControlsUsed 4 (baseline+unauth+badsig+algnone), got %d", res.ControlsUsed)
		}
	})

	t.Run("public endpoint does not produce a false positive", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"items":[1,2,3]}`))
		}))
		defer srv.Close()

		s := &Server{oracleAllowLoopback: true}
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "Auth Bypass", Name: "Catalog endpoint",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srv.URL+"/api/catalog", "Authorization: Bearer "+token)})
		if res.Verdict != OracleInconclusive {
			t.Fatalf("expected OracleInconclusive for a public soft-200 endpoint, got %+v", res)
		}
	})

	t.Run("expired baseline session reports auth stale", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"token expired"}`))
		}))
		defer srv.Close()

		s := &Server{oracleAllowLoopback: true}
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "Auth Bypass", Name: "Endpoint does not enforce authentication",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srv.URL+"/api/account/me", "Authorization: Bearer "+token)})
		if res.Verdict != OracleInconclusive || !res.AuthStale {
			t.Fatalf("expected OracleInconclusive with AuthStale, got %+v", res)
		}
	})

	for _, vulnClass := range []string{"JWT RS256 to HS256 key confusion", "JWT jwk header injection"} {
		t.Run("advanced vector stays inconclusive: "+vulnClass, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				tok, ok := extractTestToken(r)
				if !ok || classifyTestToken(tok) != "valid" {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"email":"user@example.com","role":"user"}`))
			}))
			defer srv.Close()

			s := &Server{oracleAllowLoopback: true}
			res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
				VulnClass: vulnClass, Name: "Advanced JWT attack",
			}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srv.URL+"/api/account/me", "Authorization: Bearer "+token)})
			if res.Verdict != OracleInconclusive {
				t.Fatalf("expected OracleInconclusive for an advanced JWT vector, got %+v", res)
			}
		})
	}

	t.Run("mutating method sends no probes", func(t *testing.T) {
		var hits int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt64(&hits, 1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		s := &Server{oracleAllowLoopback: true}
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "Auth Bypass", Name: "POST endpoint",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodPost, srv.URL+"/api/account/update", "Authorization: Bearer "+token)})
		if res.Verdict != OracleInconclusive || res.ControlsUsed != 0 {
			t.Fatalf("expected OracleInconclusive with 0 controls, got %+v", res)
		}
		if got := atomic.LoadInt64(&hits); got != 0 {
			t.Fatalf("expected no probes for a mutating method, server saw %d requests", got)
		}
	})

	t.Run("unsafe auth endpoint sends no probes", func(t *testing.T) {
		var hits int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt64(&hits, 1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		s := &Server{oracleAllowLoopback: true}
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "Auth Bypass", Name: "Logout endpoint",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srv.URL+"/api/auth/logout", "Authorization: Bearer "+token)})
		if res.Verdict != OracleInconclusive || res.ControlsUsed != 0 {
			t.Fatalf("expected OracleInconclusive with 0 controls, got %+v", res)
		}
		if got := atomic.LoadInt64(&hits); got != 0 {
			t.Fatalf("expected no probes for an unsafe endpoint, server saw %d requests", got)
		}
	})

	t.Run("tampered proof binding falls back to the authenticated baseline binding", func(t *testing.T) {
		body := `{"email":"admin@example.com","role":"admin"}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			tok, ok := extractTestToken(r)
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"missing token"}`))
				return
			}
			switch classifyTestToken(tok) {
			case "valid", "none":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			default:
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid token"}`))
			}
		}))
		defer srv.Close()

		s := &Server{oracleAllowLoopback: true}
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "JWT alg:none", Name: "Unsigned token accepted",
		}, []db.FindingTrafficBinding{
			authBinding("proof", http.MethodGet, srv.URL+"/api/admin/export", "Authorization: Bearer "+noneToken),
			authBinding("baseline", http.MethodGet, srv.URL+"/api/admin/export", "Authorization: Bearer "+token),
		})
		if res.Verdict != OracleProven || res.PoE != 3 {
			t.Fatalf("expected OracleProven using the authenticated baseline binding, got %+v", res)
		}
	})

	t.Run("non-bypass JWT finding is never disproved", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			tok, ok := extractTestToken(r)
			if !ok || classifyTestToken(tok) != "valid" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"email":"user@example.com","role":"user"}`))
		}))
		defer srv.Close()

		s := &Server{oracleAllowLoopback: true}
		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "JWT Token Leakage", Name: "Session token logged in plaintext",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srv.URL+"/api/account/me", "Authorization: Bearer "+token)})
		if res.Verdict != OracleInconclusive {
			t.Fatalf("expected OracleInconclusive for a non-bypass JWT finding, got %+v", res)
		}
	})
}

func TestAuthBypassOracleIsHTTPDifferentialClass(t *testing.T) {
	if !isHTTPDifferentialOracleClass("auth_bypass") {
		t.Fatal("isHTTPDifferentialOracleClass(\"auth_bypass\") = false, want true")
	}
}
