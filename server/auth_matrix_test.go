package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestAuthMatrixSafeDefaultOrderingAndSoft200Detection(t *testing.T) {
	pg := openScratchPGForServerTest(t, "auth_matrix")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("auth matrix test", "verify access control matrix", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	var orderMu sync.Mutex
	var deleteOrder []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/invoices/9001":
			// Vulnerable BOLA: returns owner's invoice to ANY authenticated user, denies unauth with 401.
			if auth == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"invoice_id":9001,"email":"victim@acme.test","total":4200,"ssn":"123-45-6789"}`))
		case "/api/soft-denied":
			// Properly enforced via soft-200 denial page when not admin.
			if auth == "Bearer admin-tok" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"admin_panel":true,"secret_cfg":"enabled"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","message":"Please contact support for access","page":"guest_notice"}`))
		case "/api/denied-baseline":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","message":"Please contact support for access","page":"guest_notice"}`))
		case "/api/orders/55":
			if r.Method == http.MethodDelete {
				orderMu.Lock()
				switch auth {
				case "":
					deleteOrder = append(deleteOrder, "unauth")
				case "Bearer user-b-tok":
					deleteOrder = append(deleteOrder, "user_b")
				case "Bearer admin-tok":
					deleteOrder = append(deleteOrder, "admin")
				}
				orderMu.Unlock()
				if auth != "Bearer admin-tok" {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"error":"forbidden"}`))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"deleted":true,"order_id":55}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	t.Cleanup(srv.Close)

	seedExchange := func(method, path, auth string) string {
		var hdrs []traffic.ReplayHeader
		if auth != "" {
			hdrs = append(hdrs, traffic.ReplayHeader{Name: "Authorization", Value: auth})
		}
		res, rerr := tr.Replay(context.Background(), traffic.ReplayRequest{
			Method:             method,
			URL:                srv.URL + path,
			Headers:            hdrs,
			PreserveRawFraming: true,
		})
		if rerr != nil || res.ExchangeID == "" {
			t.Fatalf("seed %s %s: res=%+v err=%v", method, path, res, rerr)
		}
		return res.ExchangeID
	}

	invoiceID := seedExchange(http.MethodGet, "/api/invoices/9001", "Bearer admin-tok")
	softDeniedID := seedExchange(http.MethodGet, "/api/soft-denied", "Bearer admin-tok")
	deniedBaseID := seedExchange(http.MethodGet, "/api/denied-baseline", "")
	deleteOrderID := seedExchange(http.MethodDelete, "/api/orders/55", "Bearer admin-tok")
	deleteOrder = nil // reset after seed

	for _, p := range []db.TaskAuthProfile{
		{TaskID: task.ID, Name: "admin", Role: "admin", Headers: map[string]string{"Authorization": "Bearer admin-tok"}, Status: "valid"},
		{TaskID: task.ID, Name: "user_b", Role: "user", Headers: map[string]string{"Authorization": "Bearer user-b-tok"}, Status: "valid"},
		{TaskID: task.ID, Name: "unauth", Role: "unauth", Status: "valid"},
	} {
		if _, err := pg.UpsertTaskAuthProfile(p); err != nil {
			t.Fatal(err)
		}
	}

	sm := newSessionManager(pg, tr, nil)
	sm.replayFn = func(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
		req.PreserveRawFraming = true
		return tr.Replay(ctx, req)
	}
	s := &Server{
		m:                   &Manager{dir: t.TempDir(), pg: pg, traffic: tr, sessions: sm, trafficOn: true},
		oracleAllowLoopback: true,
	}

	// 1. Default safe_methods_only=true skips DELETE, catches BOLA on user_b, and filters soft-200 via denied_baseline_id.
	rep, err := s.RunAuthMatrix(context.Background(), task.ID, AuthMatrixSpec{
		RequestIDs:       []string{invoiceID, softDeniedID, deleteOrderID},
		OwnerProfile:     "admin",
		TestProfiles:     []string{"unauth", "user_b"},
		DeniedBaselineID: deniedBaseID,
	})
	if err != nil {
		t.Fatalf("RunAuthMatrix: %v", err)
	}
	if rep.SkippedMutating != 1 {
		t.Fatalf("expected 1 skipped mutating request, got %d", rep.SkippedMutating)
	}
	if len(deleteOrder) != 0 {
		t.Fatalf("DELETE must not run under safe_methods_only default, got %v", deleteOrder)
	}
	if len(rep.AnomalousCandidate) != 1 {
		t.Fatalf("expected exactly 1 anomalous candidate (user_b on /api/invoices/9001), got %+v", rep.AnomalousCandidate)
	}
	c := rep.AnomalousCandidate[0]
	if c.BaseID != invoiceID || c.Profile != "user_b" || c.Verdict != VerdictLikelyBypass || c.ReplayID == "" {
		t.Fatalf("unexpected candidate: %+v", c)
	}
	if rep.EnforcedCount != 3 { // invoice unauth (401) + soft-denied unauth & user_b (matched denied_baseline)
		t.Fatalf("expected 3 enforced pairs, got %d (report=%+v)", rep.EnforcedCount, rep)
	}

	// 2. Explicit safe_methods_only=false on DELETE must order unauth & user_b BEFORE admin (owner).
	unsafe := false
	_, err = s.RunAuthMatrix(context.Background(), task.ID, AuthMatrixSpec{
		RequestIDs:      []string{deleteOrderID},
		OwnerProfile:    "admin",
		TestProfiles:    []string{"admin", "user_b", "unauth"}, // intentionally reversed input
		SafeMethodsOnly: &unsafe,
	})
	if err != nil {
		t.Fatalf("RunAuthMatrix unsafe: %v", err)
	}
	wantOrder := []string{"unauth", "user_b", "admin"}
	if !slices.Equal(deleteOrder, wantOrder) {
		t.Fatalf("mutating profile execution order = %v, want %v", deleteOrder, wantOrder)
	}

	// 3. Verify runIDOROracle uses SessionManager secondary profile to prove cross-user IDOR.
	tid := task.ID
	finding := &db.DBFinding{
		ID:        1,
		TaskID:    &tid,
		VulnClass: "idor",
		Name:      "Invoice IDOR",
	}
	bindings := []db.FindingTrafficBinding{
		{
			Role: "proof",
			Snapshot: db.TrafficEvidenceSnapshot{
				Method:  http.MethodGet,
				URL:     srv.URL + "/api/invoices/9001",
				ReqHead: "GET /api/invoices/9001 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer admin-tok\r\n",
			},
		},
	}
	res := s.runIDOROracle(context.Background(), finding, bindings)
	if res.Verdict != OracleProven {
		b, _ := json.Marshal(res)
		t.Fatalf("expected runIDOROracle to prove cross-user IDOR via secondary profile, got %s", b)
	}
}

func TestAuthMatrixStaleSessionUnauthRoleAndIDOROracleHardening(t *testing.T) {
	pg := openScratchPGForServerTest(t, "auth_matrix_reg")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("auth matrix reg", "stale vs enforced + idor fp check", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	// Mutual ID swaps must swap cleanly in single simultaneous pass.
	if got := applyObjectIDSwaps("/users/1001/docs/1002", map[string]string{"1001": "1002", "1002": "1001"}); got != "/users/1002/docs/1001" {
		t.Fatalf("applyObjectIDSwaps mutual swap = %q, want /users/1002/docs/1001", got)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/only-401":
			if r.Header.Get("Authorization") == "Bearer valid-a" {
				_, _ = w.Write([]byte(`{"id":1,"owner":"alice"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/api/login-redir":
			if r.Header.Get("Authorization") == "Bearer valid-a" {
				_, _ = w.Write([]byte(`{"id":1}`))
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/api/plain-403":
			if r.Header.Get("Authorization") == "Bearer valid-a" {
				_, _ = w.Write([]byte(`{"id":1}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		case "/api/user-resource/1":
			// Strictly allows user_a or staff; rejects user_b and unauth.
			cookie := r.Header.Get("Cookie")
			if strings.Contains(cookie, "sid=alice") || r.Header.Get("Authorization") == "Bearer staff-tok" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"account_id":1,"email":"alice@test","balance":900}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		case "/api/session-token-only/1":
			if r.Header.Get("X-Session-Token") == "sess-alice" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"account_id":1,"email":"alice@test","balance":900}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	seed := func(path string) string {
		res, rerr := tr.Replay(context.Background(), traffic.ReplayRequest{
			Method: http.MethodGet, URL: srv.URL + path,
			Headers:            []traffic.ReplayHeader{{Name: "Authorization", Value: "Bearer valid-a"}},
			PreserveRawFraming: true,
		})
		if rerr != nil || res.ExchangeID == "" {
			t.Fatalf("seed %s: %v", path, rerr)
		}
		return res.ExchangeID
	}
	id401 := seed("/api/only-401")
	idRedir := seed("/api/login-redir")
	id403 := seed("/api/plain-403")

	for _, p := range []db.TaskAuthProfile{
		{TaskID: task.ID, Name: "anon", Role: "unauth", Status: "valid"},
		{TaskID: task.ID, Name: "user_b", Role: "user", Headers: map[string]string{"Authorization": "Bearer expired-b"}, Status: "valid"},
		{TaskID: task.ID, Name: "user_a", Role: "user", Cookies: map[string]string{"sid": "alice", "z": "1"}, Status: "valid"},
		{TaskID: task.ID, Name: "staff_u", Role: "staff", Headers: map[string]string{"Authorization": "Bearer staff-tok"}, Status: "valid"},
	} {
		if _, err := pg.UpsertTaskAuthProfile(p); err != nil {
			t.Fatal(err)
		}
	}

	sm := newSessionManager(pg, tr, nil)
	sm.replayFn = func(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
		req.PreserveRawFraming = true
		return tr.Replay(ctx, req)
	}
	s := &Server{
		m:                   &Manager{dir: t.TempDir(), pg: pg, traffic: tr, sessions: sm, trafficOn: true},
		oracleAllowLoopback: true,
	}

	// Expired user_b getting 401 and 302 -> /login MUST surface as VerdictAuthStale (not VerdictEnforced),
	// while anon (role=unauth) 401/302 and user_b plain 403 MUST remain VerdictEnforced.
	rep, err := s.RunAuthMatrix(context.Background(), task.ID, AuthMatrixSpec{
		RequestIDs:   []string{id401, idRedir, id403},
		TestProfiles: []string{"anon", "user_b"},
	})
	if err != nil {
		t.Fatalf("RunAuthMatrix: %v", err)
	}
	if rep.EnforcedCount != 4 {
		t.Fatalf("EnforcedCount = %d, want 4 (anon x3 + user_b 403); report=%+v", rep.EnforcedCount, rep)
	}
	if len(rep.AnomalousCandidate) != 2 {
		t.Fatalf("AnomalousCandidate = %+v, want 2 VerdictAuthStale for user_b", rep.AnomalousCandidate)
	}
	for _, c := range rep.AnomalousCandidate {
		if c.Profile != "user_b" || c.Verdict != VerdictAuthStale {
			t.Fatalf("expected user_b VerdictAuthStale, got %+v", c)
		}
	}

	// runIDOROracle: unsorted proof cookies + X-CSRF-Token matching user_a + staff profile must NOT false-positive.
	tid := task.ID
	finding := &db.DBFinding{ID: 2, TaskID: &tid, VulnClass: "idor"}
	idorBindings := []db.FindingTrafficBinding{{
		Role: "proof",
		Snapshot: db.TrafficEvidenceSnapshot{
			Method:  http.MethodGet,
			URL:     srv.URL + "/api/user-resource/1",
			ReqHead: "GET /api/user-resource/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: z=1; sid=alice\r\nX-CSRF-Token: csrf123\r\n",
		},
	}}
	idorRes := s.runIDOROracle(context.Background(), finding, idorBindings)
	if idorRes.Verdict == OracleProven {
		b, _ := json.Marshal(idorRes)
		t.Fatalf("runIDOROracle false-positived on secure user_a-only resource: %s", b)
	}

	// X-Session-Token must be recognized as an auth header so unauth control runs (no unauth FP).
	sessBindings := []db.FindingTrafficBinding{{
		Role: "proof",
		Snapshot: db.TrafficEvidenceSnapshot{
			Method:  http.MethodGet,
			URL:     srv.URL + "/api/session-token-only/1",
			ReqHead: "GET /api/session-token-only/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Session-Token: sess-alice\r\n",
		},
	}}
	sessRes := s.runIDOROracle(context.Background(), finding, sessBindings)
	if sessRes.Verdict == OracleProven {
		b, _ := json.Marshal(sessRes)
		t.Fatalf("runIDOROracle skipped unauth check for X-Session-Token: %s", b)
	}
}
