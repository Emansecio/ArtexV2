package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
)

func TestPilar5VerifySemaphoresBoundsAndCancellation(t *testing.T) {
	s := &Server{}
	s.initVerifySemaphores()
	if cap(s.oracleSem) != oracleSemSlots || cap(s.xssDomSem) != xssDomSemSlots || cap(s.autoVerifySem) != autoVerifySemSlots {
		t.Fatalf("unexpected semaphore capacities: oracle=%d xss=%d auto=%d", cap(s.oracleSem), cap(s.xssDomSem), cap(s.autoVerifySem))
	}

	// Fill all 3 auto_verify slots and verify 4th acquire respects context deadline.
	releases := make([]func(), 0, autoVerifySemSlots)
	for i := 0; i < autoVerifySemSlots; i++ {
		rel, ok := s.acquireAutoVerifySlot(context.Background())
		if !ok || rel == nil {
			t.Fatalf("acquireAutoVerifySlot #%d failed", i)
		}
		releases = append(releases, rel)
	}
	shortCtx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, ok := s.acquireAutoVerifySlot(shortCtx); ok {
		t.Fatalf("expected 4th auto_verify acquire to block and time out")
	}
	// Release once (and confirm double-release is idempotent via sync.Once).
	releases[0]()
	releases[0]()
	rel4, ok := s.acquireAutoVerifySlot(context.Background())
	if !ok {
		t.Fatalf("expected acquire after release to succeed")
	}
	rel4()
	for _, r := range releases[1:] {
		r()
	}

	// Confirm xssDomSem enforces 2-slot cap.
	s.xssDomSem <- struct{}{}
	s.xssDomSem <- struct{}{}
	shortXSS, cancelXSS := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancelXSS()
	if s.withXSSDomSlot(shortXSS, func() { t.Error("should not run when xssDomSem full") }) {
		t.Fatalf("expected withXSSDomSlot to fail when saturated")
	}
	<-s.xssDomSem
	<-s.xssDomSem
}

func TestPilar5BulkVerifySkipsDismissedAndRespectsInFlight(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("bulk verify test", "verify findings", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	fFP, err := pg.AddFinding(task.ID, 0, "cors", "Dismissed CORS", "low", "summary", "proof", "w1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ApplyFindingVerificationDecisionForce(context.Background(), fFP, db.VerificationFalsePositive, 0, "already dismissed", nil, db.FindingFalsePositive); err != nil {
		t.Fatal(err)
	}

	fBusy, err := pg.AddFinding(task.ID, 0, "cors", "InFlight CORS", "low", "summary", "proof", "w1", nil)
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{
		m:              &Manager{pg: pg, dir: t.TempDir()},
		verifyInFlight: map[int64]bool{fBusy: true},
	}

	body, _ := json.Marshal(map[string]any{
		"ids":  []int64{fFP, fBusy},
		"mode": "oracle",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/verify-bulk", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.bulkVerifyFindings(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("bulkVerifyFindings status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Skipped int `json:"skipped"`
		Failed  int `json:"failed"`
		Results []struct {
			ID      int64  `json:"id"`
			OK      bool   `json:"ok"`
			Skipped bool   `json:"skipped"`
			Error   string `json:"error"`
		} `json:"results"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Skipped != 1 || resp.Failed != 1 {
		t.Fatalf("expected skipped=1 failed=1, got %+v", resp)
	}
	if !resp.Results[0].Skipped || !strings.Contains(resp.Results[1].Error, "in flight") {
		t.Fatalf("unexpected bulk results: %+v", resp.Results)
	}

	// With include_dismissed=true, the dismissed finding is NOT skipped.
	body2, _ := json.Marshal(map[string]any{
		"ids":               []int64{fFP},
		"mode":              "oracle",
		"include_dismissed": true,
	})
	req2 := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/verify-bulk", bytes.NewReader(body2))
	w2 := httptest.NewRecorder()
	s.bulkVerifyFindings(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("bulkVerifyFindings include_dismissed status=%d body=%s", w2.Code, w2.Body.String())
	}
	var resp2 struct {
		Skipped int `json:"skipped"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	if resp2.Skipped != 0 {
		t.Fatalf("expected skipped=0 when include_dismissed=true, got %d", resp2.Skipped)
	}
}

func TestPilar5VerificationBlockedStatusAndMetrics(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	ctx := context.Background()
	task, err := pg.CreateTask("blocked metrics test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	fid, err := pg.AddFinding(task.ID, 0, "cors", "Blocked CORS", "medium", "summary", "proof", "w1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ApplyFindingVerificationDecisionForce(ctx, fid, db.VerificationCandidate, 0, "", nil, ""); err != nil {
		t.Fatal(err)
	}
	f, err := pg.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg, dir: t.TempDir()}}
	blockedRes := OracleResult{
		Class:   "cors",
		Oracle:  "target_gate",
		Verdict: OracleInconclusive,
		Summary: intercept.TargetApprovalPending + ": host awaits operator approval",
	}
	_, _, _, handled, err := s.applyOracleResultDecision(ctx, f, nil, blockedRes, []string{db.VerificationCandidate}, false)
	if err != nil || !handled {
		t.Fatalf("applyOracleResultDecision blocked: handled=%v err=%v", handled, err)
	}
	updated, err := pg.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if updated.VerificationStatus != db.VerificationBlocked {
		t.Fatalf("expected verification_status=%q, got %q", db.VerificationBlocked, updated.VerificationStatus)
	}

	// Verify verification pipeline metrics appear in TaskOutcome.
	_ = pg.RecordVerificationPipelineEvent(ctx, db.VerificationPipelineEvent{
		TaskID:    task.ID,
		FindingID: fid,
		Stage:     "s1_downgrade",
		VulnClass: "cors",
		Verdict:   "reproduced",
		Reason:    "missing quote",
	})
	_ = pg.RecordVerificationPipelineEvent(ctx, db.VerificationPipelineEvent{
		TaskID:    task.ID,
		FindingID: fid,
		Stage:     "consensus",
		VulnClass: "cors",
		Verdict:   "round_2",
		Reason:    "critical_reproduced_consensus",
	})
	_ = pg.RecordVerificationPipelineEvent(ctx, db.VerificationPipelineEvent{
		TaskID:       task.ID,
		FindingID:    fid,
		Stage:        "auto_verify",
		VulnClass:    "cors",
		Verdict:      "completed",
		DurationMS:   1234,
		InputTokens:  500,
		OutputTokens: 200,
	})

	outcome, err := pg.TaskOutcome(ctx, task.ID)
	if err != nil {
		t.Fatalf("TaskOutcome: %v", err)
	}
	v := outcome.Verification
	if v.S1Downgrades != 1 || v.ConsensusRounds != 1 || v.AutoVerifyRuns != 1 || v.AutoVerifyDurationMS != 1234 || v.AutoVerifyInputTokens != 500 || v.AutoVerifyOutputTokens != 200 {
		t.Fatalf("unexpected verification metrics: %+v", v)
	}
	if len(v.OracleVerdicts) != 1 || v.OracleVerdicts[0].Blocked != 1 {
		t.Fatalf("expected 1 blocked oracle stat, got %+v", v.OracleVerdicts)
	}
}

func TestPilar5PostCommitFastPathAndKBOutcomesSync(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	ctx := context.Background()
	task, err := pg.CreateTask("fast path cors", "verify cors fast path", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	es := pg.Exploration(task.ExplorationID)
	intentID, err := es.AddIntent(map[string]any{
		"summary": "Check CORS reflection",
		"kb_refs": []string{"42:7"},
	}, 5, nil, "wide")
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if orig := r.Header.Get("Origin"); orig != "" {
			w.Header().Set("Access-Control-Allow-Origin", orig)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"email":"alice@example.com","balance":500}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	s := &Server{
		m:                   &Manager{pg: pg, assets: pg.Assets(), dir: dir},
		oracleAllowLoopback: true,
	}
	recF, err := s.evidenceStore().Record(ctx, db.RecordFindingInput{
		TaskID:                    task.ID,
		ExplorationID:             task.ExplorationID,
		IntentID:                  intentID,
		VulnClass:                 "cors",
		Name:                      "Credentialed CORS Origin Reflection",
		Severity:                  db.SeverityHigh,
		Summary:                   "Reflects arbitrary Origin with credentials",
		Evidence:                  "GET " + srv.URL + "/api/me with Origin: https://evil.example",
		Worker:                    "worker-1",
		InitialVerificationStatus: db.VerificationCandidate,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Record KB outcome manually as RecordWithFastOracle would, then run post-commit fast oracle.
	s.recordFindingKBOutcomes(ctx, db.RecordFindingInput{
		TaskID:                    task.ID,
		ExplorationID:             task.ExplorationID,
		IntentID:                  intentID,
		InitialVerificationStatus: db.VerificationCandidate,
	}, recF.FindingID)

	fb, handled := s.runPostCommitFastOracle(ctx, recF.FindingID)
	if !handled || fb == nil || fb.Verdict != string(OracleProven) {
		t.Fatalf("expected post-commit fast oracle to prove CORS immediately, got handled=%v fb=%+v", handled, fb)
	}

	// Verify kb_outcomes row was created and automatically synchronized to 'verified'.
	rows, err := pg.ListKBOutcomesByTask(ctx, task.ID, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListKBOutcomesByTask: len=%d err=%v", len(rows), err)
	}
	if rows[0].KBDocID != "42" || rows[0].SectionID != "7" || rows[0].VerificationStatus != db.VerificationVerified {
		t.Fatalf("unexpected synced kb_outcome: %+v", rows[0])
	}

	// Also verify XSS Content-Type fast-reject without launching Chromium.
	fXSS := &db.DBFinding{ID: 999, VulnClass: "xss", Name: "Reflected XSS"}
	resXSS, ranXSS := s.runFastReadOnlyOracle(ctx, fXSS, []db.FindingTrafficBinding{
		{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{
			Method:      http.MethodGet,
			URL:         srv.URL + "/api/search?q=test",
			ContentType: "application/json",
			RespHead:    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
		}},
	})
	if !ranXSS || resXSS.Verdict != OracleDisproved || !resXSS.FastPathCompleted {
		t.Fatalf("expected XSS JSON Content-Type fast-reject, got ran=%v res=%+v", ranXSS, resXSS)
	}
}

func TestPilar5DeterministicReproducerQuotingAndRedaction(t *testing.T) {
	dir := t.TempDir()
	store := evidence.New(nil, nil, dir)
	b := db.FindingTrafficBinding{
		ID:   11,
		Role: "proof",
		Snapshot: db.TrafficEvidenceSnapshot{
			Method:      http.MethodPost,
			URL:         "https://app.example.test/api/v1/profile?q=O'Reilly&token=secret",
			ContentType: "application/json",
			ReqHead:     "POST /api/v1/profile HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer super_secret_token_abc123\r\nCookie: sid=live_cookie_xyz987\r\nContent-Type: application/json\r\nX-Custom: it's-safe\r\n",
			RespHead:    "HTTP/1.1 200 OK\r\nSet-Cookie: sid=fresh_secret_cookie_555; HttpOnly\r\nContent-Type: application/json\r\n",
		},
	}
	repro := RenderDeterministicReproducer(store, b)
	if repro.RedactedCount == 0 {
		t.Fatalf("expected secrets to be redacted, got %+v", repro)
	}
	for _, secret := range []string{"super_secret_token_abc123", "live_cookie_xyz987", "fresh_secret_cookie_555"} {
		if strings.Contains(repro.Curl, secret) || strings.Contains(repro.RawHTTPRequest, secret) || strings.Contains(repro.RawHTTPResponse, secret) {
			t.Fatalf("secret %q leaked in reproducer: %+v", secret, repro)
		}
	}
	if !strings.Contains(repro.Curl, `'\''`) {
		t.Fatalf("expected POSIX single-quote escaping in curl command, got: %s", repro.Curl)
	}
}

func TestPilar5S1QuoteUnescapeAndCaseInsensitiveHeaders(t *testing.T) {
	bodies := []boundBody{
		{
			text:     normalizeEvidenceText(`<div>user&apos;s &quot;admin&quot; &lt;script&gt;alert(1)&lt;/script&gt;</div>`),
			headText: normalizeEvidenceText("HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'\r\nX-Custom-Auth: ok\r\n"),
			isHTML:   true,
		},
	}
	if !quoteInBodies(normalizeEvidenceText(`user's "admin"`), bodies) {
		t.Fatalf("expected non-XSS HTML-unescaped text quote to match")
	}
	if quoteInBodies(normalizeEvidenceText(`<script>alert(1)</script>`), bodies) {
		t.Fatalf("escaped XSS tag in HTML response must NOT pass S1 quote check")
	}
	if !quoteInBodies(normalizeEvidenceText(`content-security-policy: default-src 'self'`), bodies) {
		t.Fatalf("expected case-insensitive header name quote to match")
	}
	if quoteInBodies(normalizeEvidenceText(`definitely-absent-marker-999`), bodies) {
		t.Fatalf("unexpected match for absent quote")
	}
}

func TestPilar5SelectiveCriticalConsensusDecision(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	ctx := context.Background()

	p1, err := pg.SaveProfile(&db.LLMProfile{Name: "cons-anthropic-" + t.Name(), Format: "anthropic", BaseURL: "http://a.invalid", APIKey: "k1", Model: "claude-sonnet-4", Priority: 10})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteProfile(p1) })
	p2, err := pg.SaveProfile(&db.LLMProfile{Name: "cons-openai-" + t.Name(), Format: "openai", BaseURL: "http://b.invalid", APIKey: "k2", Model: "gpt-4o", Priority: 5})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteProfile(p2) })

	task, err := pg.CreateTaskWithOptions("critical consensus", "goal", db.TaskCreateOptions{LLMProfileIDs: []int64{p1, p2}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	// Critical non-differential finding with inconclusive oracle + 2 distinct families -> consensus required.
	fid, err := pg.AddFinding(task.ID, 0, "business_logic", "Critical Coupon Logic Flaw", db.SeverityCritical, "summary", "proof", "w1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ApplyFindingVerificationDecisionForce(ctx, fid, db.VerificationCandidate, 0, "", nil, ""); err != nil {
		t.Fatal(err)
	}
	retest, _, created, err := pg.CreateAutoVerificationRunWithProfile(ctx, fid, nil, "notes", &p1)
	if err != nil || !created {
		t.Fatalf("CreateAutoVerificationRunWithProfile: created=%v err=%v", created, err)
	}

	s := &Server{m: &Manager{pg: pg, dir: t.TempDir()}}
	opts := s.retestFinishOptions(retest.ID)
	if !opts.RequireCriticalReproducedConsensus {
		t.Fatalf("expected RequireCriticalReproducedConsensus=true for critical finding with 2 distinct model families")
	}

	// If oracle already proved the finding, consensus is NOT required.
	provenRaw := OracleResult{Oracle: "sqli", Verdict: OracleProven, PoE: 3}.RawJSON()
	if _, err := pg.Exec(`UPDATE findings SET oracle_result=$2::jsonb WHERE id=$1`, fid, string(provenRaw)); err != nil {
		t.Fatal(err)
	}
	optsProven := s.retestFinishOptions(retest.ID)
	if optsProven.RequireCriticalReproducedConsensus {
		t.Fatalf("expected RequireCriticalReproducedConsensus=false when oracle already proved finding")
	}
}

func TestPilar5DeterministicValidators(t *testing.T) {
	s := &Server{oracleAllowLoopback: true}

	t.Run("race_toctou proven and disproved", func(t *testing.T) {
		var count int64
		srvVuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := atomic.AddInt64(&count, 1)
			if n <= 3 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"redeemed":true}`))
				return
			}
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"already redeemed"}`))
		}))
		defer srvVuln.Close()

		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "race_condition", Name: "Coupon double spend TOCTOU",
		}, []db.FindingTrafficBinding{
			authBinding("proof", http.MethodPost, srvVuln.URL+"/api/coupons/redeem", "Content-Type: application/json"),
		})
		if res.Verdict != OracleProven || res.PoE != 3 || res.Oracle != "race_toctou" {
			t.Fatalf("expected race_toctou OracleProven PoE 3, got %+v", res)
		}

		var safeCount int64
		srvSafe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if atomic.AddInt64(&safeCount, 1) == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"redeemed":true}`))
				return
			}
			w.WriteHeader(http.StatusConflict)
		}))
		defer srvSafe.Close()

		resSafe := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "race_condition", Name: "Coupon atomic",
		}, []db.FindingTrafficBinding{
			authBinding("proof", http.MethodPost, srvSafe.URL+"/api/coupons/redeem", "Content-Type: application/json"),
		})
		if resSafe.Verdict != OracleDisproved {
			t.Fatalf("expected race_toctou OracleDisproved, got %+v", resSafe)
		}
	})

	t.Run("csrf_token proven, disproved by token, and disproved by bearer auth", func(t *testing.T) {
		srvVuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(r.Header.Get("Cookie"), "session=ok") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"updated":true}`))
		}))
		defer srvVuln.Close()

		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "csrf", Name: "Profile update CSRF",
		}, []db.FindingTrafficBinding{
			authBinding("proof", http.MethodPost, srvVuln.URL+"/api/profile", "Cookie: session=ok\r\nX-CSRF-Token: tok123"),
		})
		if res.Verdict != OracleProven || res.Oracle != "csrf_token" {
			t.Fatalf("expected csrf_token OracleProven, got %+v", res)
		}

		srvSafe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-CSRF-Token") != "tok123" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srvSafe.Close()

		resSafe := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "csrf", Name: "Profile update CSRF",
		}, []db.FindingTrafficBinding{
			authBinding("proof", http.MethodPost, srvSafe.URL+"/api/profile", "Cookie: session=ok\r\nX-CSRF-Token: tok123"),
		})
		if resSafe.Verdict != OracleDisproved {
			t.Fatalf("expected csrf_token OracleDisproved, got %+v", resSafe)
		}

		resBearer := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "csrf", Name: "API Bearer CSRF",
		}, []db.FindingTrafficBinding{
			authBinding("proof", http.MethodPost, srvVuln.URL+"/api/profile", "Authorization: Bearer abc"),
		})
		if resBearer.Verdict != OracleDisproved {
			t.Fatalf("expected bearer-only endpoint CSRF disproved, got %+v", resBearer)
		}
	})

	t.Run("graphql_authz proven vs fake 200 errors disproved", func(t *testing.T) {
		srvVuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"adminUsers":[{"email":"boss@example.com"}]}}`))
		}))
		defer srvVuln.Close()

		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "graphql_authz", Name: "GraphQL unauthenticated adminUsers",
		}, []db.FindingTrafficBinding{
			authBinding("proof", http.MethodPost, srvVuln.URL+"/graphql", "Authorization: Bearer tok\r\nContent-Type: application/json"),
		})
		if res.Verdict != OracleProven || res.Oracle != "graphql_authz" {
			t.Fatalf("expected graphql_authz OracleProven, got %+v", res)
		}

		srvFake200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("Authorization") == "" {
				_, _ = w.Write([]byte(`{"data":{"adminUsers":null},"errors":[{"message":"Forbidden: unauthorized"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"adminUsers":[{"email":"boss@example.com"}]}}`))
		}))
		defer srvFake200.Close()

		resSafe := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "graphql_authz", Name: "GraphQL unauth adminUsers",
		}, []db.FindingTrafficBinding{
			authBinding("proof", http.MethodPost, srvFake200.URL+"/graphql", "Authorization: Bearer tok\r\nContent-Type: application/json"),
		})
		if resSafe.Verdict != OracleDisproved {
			t.Fatalf("expected fake 200 GraphQL errors to be disproved, got %+v", resSafe)
		}
	})

	t.Run("mass_assignment proven vs ignored disproved", func(t *testing.T) {
		dir := t.TempDir()
		srvVuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			resp := map[string]any{"name": m["name"], "is_admin": false}
			if v, ok := m["is_admin"]; ok {
				resp["is_admin"] = v
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer srvVuln.Close()

		reqBody := []byte(`{"name":"alice","is_admin":true}`)
		sum := sha256.Sum256(reqBody)
		reqHash := hex.EncodeToString(sum[:])
		blobPath := filepath.Join(dir, "evidence", "blobs", reqHash[:2], reqHash+".bin")
		if err := os.MkdirAll(filepath.Dir(blobPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(blobPath, reqBody, 0o600); err != nil {
			t.Fatal(err)
		}
		snap := db.TrafficEvidenceSnapshot{
			Method:      http.MethodPatch,
			URL:         srvVuln.URL + "/api/user",
			ReqHead:     "PATCH /api/user HTTP/1.1\r\nContent-Type: application/json\r\n",
			ContentType: "application/json",
			ReqHash:     reqHash,
			ReqLen:      int64(len(reqBody)),
		}

		sStore := &Server{m: &Manager{dir: dir}, oracleAllowLoopback: true}
		res := sStore.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "mass_assignment", Name: "Privilege escalation via is_admin",
		}, []db.FindingTrafficBinding{{Role: "proof", Snapshot: snap}})
		if res.Verdict != OracleProven || res.Oracle != "mass_assignment" {
			t.Fatalf("expected mass_assignment OracleProven, got %+v", res)
		}
	})

	t.Run("sensitive_exposure proven for .git and disproved for SPA fallback", func(t *testing.T) {
		srvGit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.git/config" {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srvGit.Close()

		resGit := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "sensitive_exposure", Name: "Exposed .git/config",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srvGit.URL+"/.git/config", "")})
		if resGit.Verdict != OracleProven || resGit.Oracle != "sensitive_exposure" {
			t.Fatalf("expected sensitive_exposure OracleProven for .git/config, got %+v", resGit)
		}

		srvSPA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body><div id='root'>SPA</div></body></html>"))
		}))
		defer srvSPA.Close()

		resSPA := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "sensitive_exposure", Name: "Exposed .env",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srvSPA.URL+"/.env", "")})
		if resSPA.Verdict != OracleDisproved {
			t.Fatalf("expected SPA catch-all to be disproved, got %+v", resSPA)
		}
	})

	t.Run("host_header_canary proven vs unreflected disproved", func(t *testing.T) {
		srvVuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
				w.Header().Set("Location", "https://"+xfh+"/reset")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srvVuln.Close()

		res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "host_header", Name: "Host header injection in password reset",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srvVuln.URL+"/reset", "")})
		if res.Verdict != OracleProven || res.Oracle != "host_header_canary" {
			t.Fatalf("expected host_header_canary OracleProven, got %+v", res)
		}

		srvSafe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		defer srvSafe.Close()

		resSafe := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "host_header", Name: "Host header injection",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srvSafe.URL+"/reset", "")})
		if resSafe.Verdict != OracleDisproved {
			t.Fatalf("expected host_header_canary OracleDisproved, got %+v", resSafe)
		}
	})

	t.Run("jwt_advanced expired exp, invalid kid, and RS256-to-HS256 JWKS confusion", func(t *testing.T) {
		// 1. Expired exp accepted while unauth rejected.
		expiredTok := makeTestJWT(t, "HS256", map[string]any{"sub": "1", "exp": time.Now().Add(-2 * time.Hour).Unix()}, testJWTSig)
		srvExp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, ok := extractTestToken(r)
			if !ok || tok != expiredTok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"email":"user@example.com","role":"user"}`))
		}))
		defer srvExp.Close()

		resExp := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "JWT expired token bypass", Name: "Expired JWT exp claim accepted",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srvExp.URL+"/api/account/me", "Authorization: Bearer "+expiredTok)})
		if resExp.Verdict != OracleProven || resExp.Oracle != "jwt_advanced" {
			t.Fatalf("expected jwt_advanced OracleProven for expired exp, got %+v", resExp)
		}

		// 2. Invalid kid path traversal accepted.
		validTok := makeTestJWT(t, "HS256", map[string]any{"sub": "1"}, testJWTSig)
		srvKid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, ok := extractTestToken(r)
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			parts := strings.Split(tok, ".")
			if len(parts) == 3 {
				hb, _ := decodeBase64URL(parts[0])
				if tok == validTok || strings.Contains(string(hb), "/dev/null") {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"email":"user@example.com","role":"user"}`))
					return
				}
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srvKid.Close()

		resKid := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "JWT kid injection", Name: "JWT kid path traversal bypass",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srvKid.URL+"/api/account/me", "Authorization: Bearer "+validTok)})
		if resKid.Verdict != OracleProven || resKid.Oracle != "jwt_advanced" {
			t.Fatalf("expected jwt_advanced OracleProven for kid traversal, got %+v", resKid)
		}

		// 3. RS256 -> HS256 algorithm confusion using JWKS public key.
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
		jwksJSON, _ := json.Marshal(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "k1",
				"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
			}},
		})
		rsTok := makeTestJWT(t, "RS256", map[string]any{"sub": "42"}, testJWTSig)
		srvConf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/jwks.json" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(jwksJSON)
				return
			}
			tok, ok := extractTestToken(r)
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if tok == rsTok {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"email":"admin@example.com","role":"admin"}`))
				return
			}
			// Vulnerable verifier: verifies HS256 using the RSA public key PEM!
			parts := strings.Split(tok, ".")
			if len(parts) == 3 {
				hb, _ := decodeBase64URL(parts[0])
				if strings.Contains(string(hb), `"HS256"`) {
					mac := hmac.New(sha256.New, pubPEM)
					_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
					wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
					if parts[2] == wantSig {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"email":"admin@example.com","role":"admin"}`))
						return
					}
				}
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srvConf.Close()

		resConf := s.runDeterministicOracle(context.Background(), &db.DBFinding{
			VulnClass: "JWT RS256 to HS256 algorithm confusion", Name: "JWKS key confusion",
		}, []db.FindingTrafficBinding{authBinding("proof", http.MethodGet, srvConf.URL+"/api/account/me", "Authorization: Bearer "+rsTok)})
		if resConf.Verdict != OracleProven || resConf.Oracle != "jwt_advanced" {
			t.Fatalf("expected jwt_advanced OracleProven for RS256->HS256 JWKS confusion, got %+v", resConf)
		}
	})
}

func TestPilar5LateOOBReconciliationPromotesNeedsReviewToVerified(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	ctx := context.Background()
	task, err := pg.CreateTask("late oob reconcile", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	fid, err := pg.AddFinding(task.ID, 0, "blind_ssrf", "Blind SSRF in webhook", db.SeverityHigh, "summary", "proof", "w1", nil)
	if err != nil {
		t.Fatal(err)
	}
	corrID := "oob-corr-late-98765"
	incRaw := OracleResult{
		Class:     "oob",
		Oracle:    "oob_callback",
		Verdict:   OracleInconclusive,
		OOBCorrID: corrID,
		Summary:   "awaiting delayed callback",
	}.RawJSON()
	if _, err := pg.ApplyFindingVerificationDecisionForce(ctx, fid, db.VerificationNeedsReview, 0, "awaiting callback", incRaw, ""); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg, assets: pg.Assets(), dir: t.TempDir()}}
	promoted := s.reconcileLateOOBHits(ctx, task.ID, []db.OOBInteraction{
		{
			TaskID:     task.ID,
			CorrID:     corrID,
			Protocol:   "dns",
			RemoteAddr: "198.51.100.10",
			Summary:    "DNS A query received",
		},
	})
	if promoted != 1 {
		t.Fatalf("expected promoted=1 from late OOB hit, got %d", promoted)
	}
	updated, err := pg.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if updated.VerificationStatus != db.VerificationVerified || updated.PoELevel != 3 {
		t.Fatalf("expected finding promoted to verified PoE 3, got status=%s poe=%d", updated.VerificationStatus, updated.PoELevel)
	}
}

func TestPilar5BlindVerifierNotesWireKBRefsOnlyWhenSecragEnabled(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	assetID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:          "https://gql.example.test",
		Technologies: []string{"GraphQL", "Next.js"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Assets().DeleteByIDs([]int64{assetID}) })

	s := &Server{m: &Manager{pg: pg, assets: pg.Assets(), dir: t.TempDir()}}
	f := &db.DBFinding{
		ID:        501,
		VulnClass: "graphql_authz",
		Name:      "GraphQL authz bypass",
		Severity:  db.SeverityHigh,
		Summary:   "secret-worker-cot-should-not-drive-kb-refs",
		AssetIDs:  []int64{assetID},
	}

	// Ensure secrag is disabled -> no KB refs block.
	var secragExisting *db.MCPServer
	if existing, err := pg.ListMCP(); err == nil {
		for _, m := range existing {
			if m != nil && m.Name == "secrag" {
				cp := *m
				secragExisting = &cp
				m.Enabled = false
				_, _ = pg.SaveMCP(m)
				t.Cleanup(func() { _, _ = pg.SaveMCP(secragExisting) })
			}
		}
	}
	notesOff := s.buildBlindVerificationNotes(f, nil, OracleResult{})
	if strings.Contains(notesOff, "Blind KB references") {
		t.Fatalf("expected no Blind KB references when secrag disabled, got:\n%s", notesOff)
	}

	// Enable secrag -> KB refs appear derived strictly from vuln_class + asset stack.
	if secragExisting != nil {
		en := *secragExisting
		en.Enabled = true
		if _, err := pg.SaveMCP(&en); err != nil {
			t.Fatal(err)
		}
	} else {
		id, err := pg.SaveMCP(&db.MCPServer{Name: "secrag", Transport: "stdio", Command: "true", Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	}

	notesOn := s.buildBlindVerificationNotes(f, nil, OracleResult{})
	if !strings.Contains(notesOn, "Blind KB references") {
		t.Fatalf("expected Blind KB references when secrag enabled, got:\n%s", notesOn)
	}
	if strings.Contains(notesOn, "secret-worker-cot-should-not-drive-kb-refs") {
		t.Fatalf("worker CoT leaked into blind verification notes:\n%s", notesOn)
	}
}
