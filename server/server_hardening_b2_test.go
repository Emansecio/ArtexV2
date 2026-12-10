package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/rewrite"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestB2_OOBManagerPollCorrIDsOnlyConsumesOwnCampaign(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	task, err := pg.CreateTask("oob corr isolation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	for _, cid := range []string{"camp-1", "camp-2", "other-worker"} {
		if _, err := pg.CreateOOBCorrelation(db.OOBCorrelation{
			TaskID: task.ID, CorrID: cid, FQDN: cid + ".oob.test", VulnClass: "ssrf",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.RecordOOBInteraction(db.OOBInteraction{
			TaskID: task.ID, CorrID: cid, Protocol: "dns", RemoteAddr: "198.51.100.1", Summary: "hit " + cid,
		}); err != nil {
			t.Fatal(err)
		}
	}

	mgr := newOOBManager(pg)
	defer mgr.Close()
	hits, err := mgr.PollCorrIDs(ctx, task.ID, []string{"camp-1", "camp-2"}, true)
	if err != nil {
		t.Fatalf("PollCorrIDs: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 hits for campaign corrIDs, got %d (%+v)", len(hits), hits)
	}
	for _, h := range hits {
		if h.CorrID == "other-worker" {
			t.Fatalf("PollCorrIDs returned unrelated corrID: %+v", h)
		}
	}

	remaining, err := pg.ListOOBInteractions(task.ID, "", true, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0].CorrID != "other-worker" {
		t.Fatalf("expected only other-worker unconsumed, got %+v", remaining)
	}
}

func TestB2_NormalizeOracleClassRoutingPrecedence(t *testing.T) {
	cases := []struct {
		vulnClass string
		name      string
		want      string
	}{
		{"lfi", "Read /.env via path traversal", "lfi"},
		{"jwt", "Authorization bypass via weak secret", "auth_bypass"},
		{"JWT Authorization Bypass", "Cross-tenant admin", "auth_bypass"},
		{"xss", "Stored XSS in CSRF token form", "xss"},
		{"ssrf", "Blind SSRF via Host header", "oob"},
		{"misconfiguration", "Exposed .git/config", "sensitive_exposure"},
		{"", "Reflected XSS in search", "xss"},
		{"business_logic", "Coupon CSRF or SSRF", ""},
	}
	for _, tc := range cases {
		if got := normalizeOracleClass(tc.vulnClass, tc.name); got != tc.want {
			t.Errorf("normalizeOracleClass(%q, %q) = %q, want %q", tc.vulnClass, tc.name, got, tc.want)
		}
	}
}

func TestB2_RaceTOCTOUOracleUsesPinnedDialerAndPreservesErrorsAndSkipsCSRFinBarrier(t *testing.T) {
	// 1. PinnedDialer blocks loopback in RunRace when oracleAllowLoopback is false.
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ex, err := tr.Replay(context.Background(), traffic.ReplayRequest{
		Method:             http.MethodPost,
		URL:                srv.URL + "/redeem",
		PreserveRawFraming: true,
	})
	if err != nil {
		t.Fatalf("seed Replay: %v", err)
	}
	hitsBefore := atomic.LoadInt64(&hits)

	sNoLoop := &Server{
		m:                   &Manager{traffic: tr, dir: t.TempDir()},
		oracleAllowLoopback: false,
	}
	resBlocked := sNoLoop.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "race_toctou", Name: "Loopback race",
	}, []db.FindingTrafficBinding{{
		Role: "proof",
		Snapshot: db.TrafficEvidenceSnapshot{
			Method:          http.MethodPost,
			URL:             srv.URL + "/redeem",
			SourceTrafficID: ex.ExchangeID,
		},
	}})
	if resBlocked.Verdict != OracleInconclusive {
		t.Fatalf("expected OracleInconclusive when oracleAllowLoopback=false, got %+v", resBlocked)
	}
	if atomic.LoadInt64(&hits) != hitsBefore {
		t.Fatalf("expected 0 hits to loopback when oracleAllowLoopback=false, got %d", atomic.LoadInt64(&hits)-hitsBefore)
	}

	// 2. Fallback barrier burst skips RefreshCSRF (no GET requests during burst) and preserves errors.
	var csrfGetCount, postCount int64
	srvRace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			atomic.AddInt64(&csrfGetCount, 1)
			w.WriteHeader(http.StatusOK)
			return
		}
		if atomic.AddInt64(&postCount, 1) <= 3 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
	}))
	defer srvRace.Close()

	sLoop := &Server{oracleAllowLoopback: true}
	resRace := sLoop.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "race_toctou", Name: "Barrier no-CSRF",
	}, []db.FindingTrafficBinding{
		authBinding("proof", http.MethodPost, srvRace.URL+"/api/redeem", "X-CSRF-Token: tok123"),
	})
	if resRace.Verdict != OracleProven {
		t.Fatalf("expected OracleProven, got %+v", resRace)
	}
	if atomic.LoadInt64(&csrfGetCount) != 0 {
		t.Fatalf("expected 0 CSRF GET refreshes inside race barrier, got %d", atomic.LoadInt64(&csrfGetCount))
	}

	// 3. Fallback preserves underlying target_gate error when controlsUsed == 0.
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("race error preserve", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	tid := task.ID
	ic := intercept.New(pg)
	tk := &Task{ID: strconv.FormatInt(tid, 10), ExpID: task.ExplorationID}
	tk.targetGate.Store(true)
	sGate := &Server{
		m: &Manager{
			pg:          pg,
			interceptor: ic,
			tasks:       map[string]*Task{tk.ID: tk},
			dir:         t.TempDir(),
		},
		oracleAllowLoopback: true,
	}
	resGate := sGate.runDeterministicOracle(context.Background(), &db.DBFinding{
		TaskID: &tid, VulnClass: "race_toctou", Name: "Gated race",
	}, []db.FindingTrafficBinding{
		authBinding("proof", http.MethodPost, srvRace.URL+"/api/redeem", ""),
	})
	if resGate.Verdict != OracleInconclusive || resGate.Oracle != "target_gate" {
		t.Fatalf("expected OracleInconclusive/target_gate preserved, got %+v", resGate)
	}
}

func TestB2_HostHeaderAndSensitiveExposureInconclusiveEdges(t *testing.T) {
	s := &Server{oracleAllowLoopback: true}

	// A13: password reset poisoning with no synchronous reflection -> OracleInconclusive.
	srvSilent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"sent":true}`))
	}))
	defer srvSilent.Close()

	resReset := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "host_header", Name: "Password reset poisoning via Host header",
	}, []db.FindingTrafficBinding{
		authBinding("proof", http.MethodPost, srvSilent.URL+"/api/reset", ""),
	})
	if resReset.Verdict != OracleInconclusive {
		t.Fatalf("expected OracleInconclusive for password reset poisoning without sync reflection, got %+v", resReset)
	}

	// A13: 0 probes completed (probe requests fail after control succeeds) -> OracleInconclusive.
	var calls int64
	srvFlaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt64(&calls, 1) == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
	}))
	defer srvFlaky.Close()

	resZero := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "host_header", Name: "Host header injection",
	}, []db.FindingTrafficBinding{
		authBinding("proof", http.MethodGet, srvFlaky.URL+"/login", ""),
	})
	if resZero.Verdict != OracleInconclusive {
		t.Fatalf("expected OracleInconclusive when 0 host probes completed, got %+v", resZero)
	}

	// A22: sensitive_exposure outside .git/.env/Index of / -> OracleInconclusive (not false_positive).
	srvSQL := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/backup.sql" {
			w.Header().Set("Content-Type", "application/sql")
			_, _ = w.Write([]byte("-- MySQL dump\nCREATE TABLE users (id INT, password_hash TEXT);\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvSQL.Close()

	resExp := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		VulnClass: "sensitive_exposure", Name: "Exposed SQL dump",
	}, []db.FindingTrafficBinding{
		authBinding("proof", http.MethodGet, srvSQL.URL+"/backup.sql", ""),
	})
	if resExp.Verdict != OracleInconclusive {
		t.Fatalf("expected OracleInconclusive for backup.sql outside 3 fixed signatures, got %+v", resExp)
	}
}

func TestB2_CSRFPropagatesTaskIDAndAuthStale(t *testing.T) {
	var probeCount int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt64(&probeCount, 1) == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"token expired"}`))
	}))
	defer srv.Close()

	tid := int64(4242)
	s := &Server{oracleAllowLoopback: true}
	res := s.runDeterministicOracle(context.Background(), &db.DBFinding{
		TaskID:    &tid,
		VulnClass: "csrf",
		Name:      "Profile CSRF",
	}, []db.FindingTrafficBinding{
		authBinding("proof", http.MethodPost, srv.URL+"/api/profile", "Cookie: sid=live"),
	})
	if res.Verdict != OracleInconclusive || !res.AuthStale {
		t.Fatalf("expected AuthStale=true from Control 2, got %+v", res)
	}
}

func TestB2_XSSSanitizeURLStripsFragmentAndCookiesDoNotClobber(t *testing.T) {
	san, changed := sanitizeXSSQueryURL("https://app.example.com/view#<img src=x onerror=alert(1)>")
	if !changed {
		t.Fatal("expected fragment-only XSS URL to be marked changed")
	}
	u, err := url.Parse(san)
	if err != nil || u.Fragment != "" {
		t.Fatalf("expected empty fragment in %q (err=%v)", san, err)
	}

	san2, changed2 := sanitizeXSSQueryURL("https://app.example.com/view?q=<script>alert(1)</script>#frag")
	if !changed2 {
		t.Fatal("expected query+fragment URL to be changed")
	}
	if u2, err := url.Parse(san2); err != nil || u2.Fragment != "" || strings.Contains(san2, "<script>") {
		t.Fatalf("unexpected sanitized URL: %q (err=%v)", san2, err)
	}

	s := &Server{}
	cookies, _, _, hdrs := s.collectXSSSessionState(&db.DBFinding{}, traffic.ReplayRequest{
		Method:  http.MethodGet,
		URL:     "https://app.example.com/search?q=1",
		Headers: []traffic.ReplayHeader{{Name: "Cookie", Value: "sid=abc"}, {Name: "Authorization", Value: "Bearer tok"}},
	})
	if len(cookies) != 1 || cookies[0].Name != "sid" {
		t.Fatalf("unexpected cookies: %+v", cookies)
	}
	for _, h := range hdrs {
		if strings.EqualFold(h.Name, "Cookie") {
			t.Fatalf("Cookie header should be stripped when cookies slice is populated: %+v", hdrs)
		}
	}

	// Verify xss-oracle.mjs syntax and DOM sink behavior if node is installed.
	if _, err := exec.LookPath("node"); err == nil {
		if out, err := exec.Command("node", "--check", filepath.Join("..", "tools", "patchright-mcp", "xss-oracle.mjs")).CombinedOutput(); err != nil {
			t.Fatalf("node --check failed: %v\n%s", err, out)
		}
		scriptBytes, rerr := os.ReadFile(filepath.Join("..", "tools", "patchright-mcp", "xss-oracle.mjs"))
		if rerr != nil {
			t.Fatal(rerr)
		}
		src := string(scriptBytes)
		if !strings.Contains(src, "hasExplicitCookies") || !strings.Contains(src, "execMarkupDOMSinkRE") {
			t.Fatalf("xss-oracle.mjs missing A23 cookie/DOM sink guards")
		}
	}
}

func TestB2_RetestProbeExclusionDifferentialClassesAndAuthMatrixDocs(t *testing.T) {
	for _, ro := range []string{"traffic_signals", "bounty_program_lookup", "Compress"} {
		if isActiveRetestProbeTool(ro) {
			t.Fatalf("isActiveRetestProbeTool(%q) = true, want false", ro)
		}
	}
	for _, cls := range []string{"race_toctou", "csrf", "graphql_authz", "mass_assignment", "sensitive_exposure", "host_header"} {
		if !isHTTPDifferentialOracleClass(cls) {
			t.Fatalf("isHTTPDifferentialOracleClass(%q) = false, want true", cls)
		}
	}
	if !strings.Contains(trafficAuthMatrixDescription, "GraphQL") || !strings.Contains(trafficAuthMatrixDescription, "shared_json_keys") {
		t.Fatalf("trafficAuthMatrixDescription missing GraphQL/JSON diff docs: %s", trafficAuthMatrixDescription)
	}
}

func TestB2_OOBKeepsPollerAliveOnStoppedTaskAndPersistsCorrID(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	ctx := context.Background()
	task, err := pg.CreateTask("stopped oob poller", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	// Bind a fake stopped task and fast-deadline OOB manager.
	mgr := newOOBManager(pg)
	mgr.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return &fakeInteractshBackend{domain: "oob.test"}, "interactsh", nil
	}
	defer mgr.Close()

	srvTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srvTarget.Close()

	tid := task.ID
	fid, err := pg.AddFinding(tid, 0, "ssrf", "Blind SSRF", db.SeverityHigh, "s", "GET "+srvTarget.URL+"/hook?url={{OOB_URL}}", "w1", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pg.ApplyFindingVerificationDecisionForce(ctx, fid, db.VerificationCandidate, 0, "", nil, "")
	f, _ := pg.GetFinding(fid)

	// Mark task stopped/terminal in manager.
	stoppedTask := &Task{ID: strconv.FormatInt(tid, 10), Status: "done"}
	s := &Server{
		m: &Manager{
			pg:    pg,
			oob:   mgr,
			tasks: map[string]*Task{stoppedTask.ID: stoppedTask},
			dir:   t.TempDir(),
		},
		oracleAllowLoopback: true,
	}

	prevWait := oobInteractshWaitTimeout
	oobInteractshWaitTimeout = 40 * time.Millisecond
	t.Cleanup(func() { oobInteractshWaitTimeout = prevWait })

	proofReq, _ := s.buildProofRequest(f, nil)
	res, ok := s.runInteractshOOBCheck(ctx, mgr, f, proofReq)
	if !ok || res.Verdict != OracleInconclusive || res.OOBCorrID == "" {
		t.Fatalf("expected OracleInconclusive with OOBCorrID, got ok=%v res=%+v", ok, res)
	}
	if st := mgr.Status(tid); !st.Active {
		t.Fatalf("expected OOB poller for stopped task %d to remain active for late reconciliation, got %+v", tid, st)
	}

	// Even when a pending retest already exists (!created), launchAutoVerifyConvExcluding must persist oracle_result.oob_corr_id.
	_, _, created, err := pg.CreateAutoVerificationRun(ctx, fid, json.RawMessage(`{}`), "existing retest")
	if err != nil || !created {
		t.Fatalf("CreateAutoVerificationRun: created=%v err=%v", created, err)
	}
	if _, err := s.launchAutoVerifyConvExcluding(ctx, f, nil, res, res.RawJSON()); err != nil {
		t.Fatalf("launchAutoVerifyConvExcluding: %v", err)
	}
	updated, _ := pg.GetFinding(fid)
	var saved OracleResult
	if err := json.Unmarshal(updated.OracleResult, &saved); err != nil || saved.OOBCorrID != res.OOBCorrID {
		t.Fatalf("expected persisted oob_corr_id=%q in findings.oracle_result, got %s (err=%v)", res.OOBCorrID, string(updated.OracleResult), err)
	}
}

type fakeInteractshBackend struct {
	domain string
}

func (b *fakeInteractshBackend) Mint(_ context.Context, tag string) (string, string, error) {
	return "corr-" + tag, tag + "." + b.domain, nil
}
func (b *fakeInteractshBackend) Poll(context.Context) ([]traffic.RawOOBInteraction, error) {
	return nil, nil
}
func (b *fakeInteractshBackend) Close() error { return nil }

func TestB2_VerifyFindingReleasesOracleSemAndTracksCancelsAndKBOutcomesAndAutoVerifyLIFO(t *testing.T) {
	s, fid := newRetestServer(t)
	pg := s.m.pg
	ctx := context.Background()

	// Create task + exploration + intent with kb_refs to test A35 & A40.
	task, err := pg.CreateTask("b2 verify task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	es := pg.Exploration(task.ExplorationID)
	intentID, err := es.AddIntent(map[string]any{
		"summary": "Test B2 intent",
		"kb_refs": []string{"10:1"},
	}, 5, nil, "wide")
	if err != nil {
		t.Fatal(err)
	}
	tid := task.ID

	// A35: RecordWithFastOracle records kb_refs, then worker updates payload.kb_refs and merges on dedup without duplicating 10:1.
	t.Setenv("ARTEX_AUTO_VERIFY", "0")
	recStore := &serverFindingRecorder{s: s, store: s.evidenceStore()}
	rec1, _, err := recStore.RecordWithFastOracle(ctx, db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExplorationID, IntentID: intentID,
		VulnClass: "business_logic", Name: "KB merge test", Severity: db.SeverityMedium,
		Summary: "Initial finding", Evidence: "GET /api/x", Worker: "w1",
		InitialVerificationStatus: db.VerificationUnverified,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(rec1.FindingID) })

	// Simulate worker adding a second kb_ref ("22:3") to intent payload.kb_refs before dedup/bind.
	if err := es.UpdateNodePayload(intentID, map[string]any{
		"summary": "Test B2 intent",
		"kb_refs": []string{"10:1", "22:3"},
	}); err != nil {
		t.Fatal(err)
	}
	// Trigger recordFindingKBOutcomes again (as dedup merge / bind would).
	s.recordFindingKBOutcomes(ctx, db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExplorationID, IntentID: intentID,
		InitialVerificationStatus: db.VerificationUnverified,
	}, rec1.FindingID)
	kbRows, err := pg.ListKBOutcomesByTask(ctx, tid, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(kbRows) != 2 {
		t.Fatalf("expected 2 deduplicated kb_outcomes rows (10:1 and 22:3), got %d: %+v", len(kbRows), kbRows)
	}

	// A16: verifyFinding releases oracleSem BEFORE calling launchAutoVerifyConv.
	// Saturate all 3 autoVerifySem slots so launchAutoVerifyConv blocks waiting for a slot,
	// then verify that all 6 oracleSem slots remain acquirable!
	s.initVerifySemaphores()
	releases := make([]func(), 0, autoVerifySemSlots)
	for i := 0; i < autoVerifySemSlots; i++ {
		rel, ok := s.acquireAutoVerifySlot(ctx)
		if !ok {
			t.Fatal("acquireAutoVerifySlot failed")
		}
		releases = append(releases, rel)
	}

	// Mock chatAgent that exits without saving retest conclusion (tests A40 LIFO defer order!).
	setRetestProvider(s, retestProvider{
		complete: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("no conclusion saved")}}, "stop", llm.Usage{InputTokens: 11, OutputTokens: 7}, nil
		},
	})

	doneCh := make(chan int, 1)
	go func() {
		w := retestRequest(s.verifyFinding, http.MethodPost, fid, `{"mode":"full"}`)
		doneCh <- w.Code
	}()

	// Wait until verifyInFlight[fid] is active (meaning oracle phase finished and it's blocked on autoVerifySem).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.verifyMu.Lock()
		inFlight := s.verifyInFlight[fid]
		_, hasTask := s.verifyTaskIDs[fid]
		_, hasCancel := s.verifyCancels[fid]
		s.verifyMu.Unlock()
		if inFlight && hasTask && hasCancel {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Give runManualFindingVerification a brief moment to release oracleSem and enter acquireAutoVerifySlot.
	time.Sleep(40 * time.Millisecond)
	acquiredAllOracle := true
	for i := 0; i < oracleSemSlots; i++ {
		select {
		case s.oracleSem <- struct{}{}:
		default:
			acquiredAllOracle = false
		}
	}
	for i := 0; i < oracleSemSlots; i++ {
		select {
		case <-s.oracleSem:
		default:
		}
	}
	if !acquiredAllOracle {
		for _, r := range releases {
			r()
		}
		t.Fatal("verifyFinding held oracleSem while blocked in acquireAutoVerifySlot")
	}
	// Release autoVerifySem so verifyFinding completes and launches auto_verify conversation.
	for _, r := range releases {
		r()
	}
	if code := <-doneCh; code != http.StatusOK {
		t.Fatalf("verifyFinding status = %d, want 200", code)
	}
	waitRetestIdle(t, s)

	// A40: Verify that RecordVerificationPipelineEvent ran AFTER finishRetest normalized verdict-less run to "failed".
	var evVerdict string
	if err := pg.QueryRow(`SELECT verdict FROM verification_pipeline_events WHERE finding_id=$1 AND stage='auto_verify' ORDER BY id DESC LIMIT 1`, fid).Scan(&evVerdict); err != nil {
		t.Fatalf("query verification_pipeline_events: %v", err)
	}
	if evVerdict != "failed" {
		t.Fatalf("auto_verify pipeline event verdict = %q, want 'failed' (LIFO defer order)", evVerdict)
	}

	// Ensure unused imports stay clean.
	_ = actool.CoreTool(nil)
	_ = bytes.Buffer{}
	_ = egress.Current()
}

func TestB2_OracleDirectSendForwardsWAFBodyPreviewAndConsensusRespectsSCtx(t *testing.T) {
	t.Setenv("ARTEX_EGRESS_ADAPTIVE", "1")
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "test", RPS: 100, Burst: 10, MaxPerHost: 4, MaxGlobal: 16})
	egress.Current().SetAIMDCooldownForTest(0)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html><title>Attention Required! | Cloudflare</title></html>"))
	}))
	defer srv.Close()

	s := &Server{oracleAllowLoopback: true}
	if _, err := s.oracleDirectSend(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet,
		URL:    srv.URL + "/waf",
	}); err != nil {
		t.Fatalf("oracleDirectSend: %v", err)
	}
	u, _ := url.Parse(srv.URL)
	host := egress.HostKey(u)
	if got := egress.Current().HostLimit(host); got != 2 {
		t.Fatalf("HostLimit(%s) = %d, want 2 after oracleDirectSend Cloudflare 403", host, got)
	}
	var vendor string
	for _, h := range egress.Current().Snapshot() {
		if h.Host == host {
			vendor = h.WAFVendor
		}
	}
	if vendor != "cloudflare" {
		t.Fatalf("WAFVendor = %q, want cloudflare", vendor)
	}

	// A32e: launchConsensusVerificationRound uses s.ctx and falls back cleanly if cancelled.
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("consensus ctx b2", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "logic", "Critical", db.SeverityCritical, "s", "p", "w1", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pg.ApplyFindingVerificationDecisionForce(context.Background(), fid, db.VerificationCandidate, 0, "", nil, "")
	shutCtx, shutCancel := context.WithCancel(context.Background())
	shutCancel()
	sShut := &Server{ctx: shutCtx, m: &Manager{pg: pg, dir: t.TempDir()}}
	sShut.launchConsensusVerificationRound(fid, "critical_reproduced")
	got, _ := pg.GetFinding(fid)
	if got.VerificationStatus != db.VerificationNeedsReview {
		t.Fatalf("expected cancelled s.ctx consensus round to fallback to needs_review, got %q", got.VerificationStatus)
	}
}

func TestB2_A20_TaskHookCircuitBreakerWiring(t *testing.T) {
	t.Setenv("ARTEX_TAMPER_HOOKS_ENABLED", "1")
	t.Setenv("ARTEX_TASK_TAMPER_HOOKS_ENABLED", "1")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer m.traffic.Close()

	task, err := m.CreateTask("a20 hook circuit", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	slowSrc := `package hook
func OnRequest(req *Request) error {
	for i := 0; i < 10000000; i++ {
		req.SetHeader("X-Loop", "1")
	}
	return nil
}`
	created, err := m.pg.CreateTaskTamperHook(taskID, db.TrafficTamperHook{
		CreatedBy: "agent",
		Name:      "slow-breaker-hook",
		Enabled:   true,
		Phase:     "request",
		Priority:  1,
		Matchers:  json.RawMessage(`{}`),
		Source:    slowSrc,
	})
	if err != nil {
		t.Fatal(err)
	}

	var trippedNotified atomic.Int32
	m.SetOnHookCircuitTrip(func(_ *Task, _ traffic.HookTripNotice) {
		trippedNotified.Add(1)
	})
	m.syncTaskRewriteOverlay(taskID)

	hs := m.taskHookSet(taskID)
	if hs == nil {
		t.Fatal("expected compiled taskHookSet after syncTaskRewriteOverlay")
	}
	hs.SetTimeoutsForTest(time.Nanosecond, 50*time.Millisecond)
	u, _ := url.Parse("https://a20-breaker.example/test")
	in := rewrite.Input{Request: rewrite.Request{Method: "GET", URL: u, Header: http.Header{}}}
	for i := 0; i < 4; i++ {
		_ = hs.Apply("request", in, nil)
	}
	if !hs.IsTripped(created.ID) {
		t.Fatalf("expected hook %d to trip after 4 timeouts", created.ID)
	}
	if trippedNotified.Load() != 1 {
		t.Fatalf("onHookTrip count = %d, want 1", trippedNotified.Load())
	}

	// Verify hint was persisted on the task exploration graph.
	th, ok := m.Task(task.ID)
	if !ok || th == nil || th.Store == nil {
		t.Fatal("expected live task store")
	}
	hints, err := th.Store.ListByKind(db.KindHint, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundHint := false
	for _, h := range hints {
		if strings.Contains(string(h.Payload), "circuit breaker open") {
			foundHint = true
			break
		}
	}
	if !foundHint {
		t.Fatalf("expected circuit breaker hint on task graph, got %+v", hints)
	}

	// Verify trafficOverviewForTask drains TripNotices into ActiveRewrites.
	s := &Server{m: m}
	ov := s.trafficOverviewForTask(context.Background(), taskID)
	if ov.ActiveRewrites == nil || len(ov.ActiveRewrites.TripNotices) != 1 {
		t.Fatalf("expected 1 TripNotice in trafficOverviewForTask, got %+v", ov.ActiveRewrites)
	}
	// Second overview read sees drained notices empty.
	ov2 := s.trafficOverviewForTask(context.Background(), taskID)
	if ov2.ActiveRewrites != nil && len(ov2.ActiveRewrites.TripNotices) != 0 {
		t.Fatalf("expected drained TripNotices to be empty, got %+v", ov2.ActiveRewrites.TripNotices)
	}

	// Verify traffic_rewrite_rule action=list reports tripped: true.
	res, err := s.toolTrafficRewriteRule().Call(context.Background(), json.RawMessage(`{"action":"list","task_id":"`+task.ID+`"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("traffic_rewrite_rule list failed: err=%v res=%+v", err, res)
	}
	if !strings.Contains(res.Flatten(), `"tripped":true`) {
		t.Fatalf("expected tripped:true in list output, got %s", res.Flatten())
	}
}
