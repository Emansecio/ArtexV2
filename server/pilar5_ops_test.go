package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
)

func makePilar5PNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	for y := range 4 {
		for x := range 4 {
			img.Set(x, y, color.RGBA{R: 12, G: 120, B: 220, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPilar5ScreenshotExportUntrustedComplementary(t *testing.T) {
	t.Setenv("ARTEX_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	pg := openTestPGForAutonomous(t)
	if err := pg.InitSecrets(""); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}
	ctx := context.Background()
	store := evidence.New(pg, nil, t.TempDir())

	task, err := pg.CreateTask("pilar5 screenshot export", "verify untrusted visual evidence export", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	fid, err := pg.AddFinding(task.ID, 0, "xss", "DOM XSS in profile", "high", "summary", "Authorization: Bearer supersecret_token_99999\nCookie: session=secret_cookie_val_8888", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	pngBytes := makePilar5PNG(t)
	binding, err := store.AttachScreenshot(ctx, fid, bytes.NewReader(pngBytes), "image/png", "Alert with Bearer caption_secret_tok_12345 and Cookie: sid=caption_cookie_777", map[string]any{
		"url":    "https://app.example/profile",
		"header": "Authorization: Bearer meta_secret_tok_67890",
		"cookie": "Cookie: sid=meta_cookie_54321",
	})
	if err != nil {
		t.Fatalf("AttachScreenshot: %v", err)
	}

	// Bind a traffic snapshot containing live Bearer + Cookie credentials so we also verify request.http/response.http redaction.
	reqBody := []byte(`{"token":"Bearer body_secret_tok_11111"}`)
	respBody := []byte(`{"ok":true,"session":"Bearer resp_secret_tok_22222"}`)
	writeTestBlob := func(b []byte) string {
		h := sha256.Sum256(b)
		hx := hex.EncodeToString(h[:])
		p := filepath.Join(store.Dir, "blobs", hx[:2], hx+".bin")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return hx
	}
	reqHash := writeTestBlob(reqBody)
	respHash := writeTestBlob(respBody)
	snap := db.TrafficEvidenceSnapshot{
		SourceTrafficID: "tr-pilar5-redact",
		CapturedAt:      time.Now().Unix(),
		URL:             "https://app.example/profile",
		Method:          "POST",
		Status:          200,
		ContentType:     "application/json",
		ReqHead:         "POST /profile HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer http_head_secret_33333\r\nCookie: session=http_cookie_44444",
		RespHead:        "HTTP/1.1 200 OK\r\nSet-Cookie: session=set_cookie_55555; HttpOnly",
		ReqHash:         reqHash,
		RespHash:        respHash,
		ReqLen:          int64(len(reqBody)),
		RespLen:         int64(len(respBody)),
	}.Normalize()
	snap.ID = db.TrafficSnapshotID(snap)
	if err := pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, fid, []db.PreparedTrafficEvidence{{
			Ref:      db.TrafficRef{TrafficID: snap.SourceTrafficID, Role: "proof", Note: "Captured with Bearer note_secret_66666"},
			Snapshot: snap,
		}})
	}); err != nil {
		t.Fatalf("AddFindingTrafficTx: %v", err)
	}

	finding, err := pg.GetFinding(fid)
	if err != nil || finding == nil {
		t.Fatalf("GetFinding: finding=%+v err=%v", finding, err)
	}
	findings := []*db.DBFinding{finding}

	var zipBuf bytes.Buffer
	if err := WriteFindingsEvidenceZipWithScreenshots(ctx, store, &zipBuf, findings, t.TempDir(), time.Now().UTC()); err != nil {
		t.Fatalf("WriteFindingsEvidenceZipWithScreenshots: %v", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBuf.Bytes()), int64(zipBuf.Len()))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	secrets := []string{
		"supersecret_token_99999", "secret_cookie_val_8888",
		"caption_secret_tok_12345", "caption_cookie_777",
		"meta_secret_tok_67890", "meta_cookie_54321",
		"http_head_secret_33333", "http_cookie_44444",
		"set_cookie_55555", "body_secret_tok_11111", "resp_secret_tok_22222", "note_secret_66666",
	}
	assertNoSecretLeak := func(entryName, text string) {
		t.Helper()
		for _, sec := range secrets {
			if strings.Contains(text, sec) {
				t.Fatalf("ZIP entry %s leaked unredacted secret %q: %s", entryName, sec, text)
			}
		}
	}
	var foundMD, foundManifest, foundBlob, foundReqHTTP, foundRespHTTP bool
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.HasSuffix(f.Name, ".md"):
			foundMD = true
			text := string(data)
			if !strings.Contains(text, ScreenshotS1Disclaimer) || !strings.Contains(text, binding.BlobSHA256) {
				t.Fatalf("finding markdown missing screenshot disclaimer or sha256: %s", text)
			}
			assertNoSecretLeak(f.Name, text)
		case strings.HasSuffix(f.Name, "/screenshots/manifest.json"):
			foundManifest = true
			assertNoSecretLeak(f.Name, string(data))
			var manifest ExportedScreenshotManifest
			if err := json.Unmarshal(data, &manifest); err != nil {
				t.Fatalf("decode screenshot manifest: %v", err)
			}
			if manifest.TrustLevel != ScreenshotTrustLevel || manifest.ReplacesS1Proof {
				t.Fatalf("unexpected screenshot manifest trust fields: %+v", manifest)
			}
			if len(manifest.Items) != 1 || manifest.Items[0].BlobSHA256 != binding.BlobSHA256 {
				t.Fatalf("unexpected screenshot manifest items: %+v", manifest.Items)
			}
		case strings.HasSuffix(f.Name, "/manifest.json"):
			assertNoSecretLeak(f.Name, string(data))
		case strings.HasSuffix(f.Name, "/request.http"):
			foundReqHTTP = true
			assertNoSecretLeak(f.Name, string(data))
		case strings.HasSuffix(f.Name, "/response.http"):
			foundRespHTTP = true
			assertNoSecretLeak(f.Name, string(data))
		case strings.HasSuffix(f.Name, ".png"):
			foundBlob = true
			if !bytes.Equal(data, pngBytes) {
				t.Fatal("exported screenshot blob bytes mismatch")
			}
		}
	}
	if !foundMD || !foundManifest || !foundBlob || !foundReqHTTP || !foundRespHTTP {
		t.Fatalf("missing zip entries: md=%v manifest=%v blob=%v reqHTTP=%v respHTTP=%v", foundMD, foundManifest, foundBlob, foundReqHTTP, foundRespHTTP)
	}
}

func TestPilar5QuotaReopenLadderCeilingAndPermanentBillingGuard(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("pilar5 quota reopen", "verify quota reopen ladder", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{}}
	e := NewEngine(m)
	reg := llmpool.NewRegistry(nil, nil)
	e.SetLLMHealth(reg)

	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
	pid1, pid2 := int64(101), int64(102)
	th.setLLMStateLocked(&pid1, &pid1, []int64{pid1, pid2}, 1, "", "", nil, nil)

	iid, err := th.Store.AddIntent(map[string]any{"summary": "quota probe"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	blockIntent := func(age time.Duration) {
		t.Helper()
		if _, err := pg.Exec(`UPDATE exploration_nodes SET state='blocked', blocked_reason=$1, completed_at=$2 WHERE id=$3`,
			db.IntentBlockedLLMQuota, time.Now().UTC().Add(-age), iid); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Both profiles open -> must NOT reopen even past first cooldown.
	reg.Restore(pid1, llmpool.State{Trips: 1, OpenUntil: time.Now().Add(5 * time.Minute), LastError: "rate limit exceeded"})
	reg.Restore(pid2, llmpool.State{Trips: 1, OpenUntil: time.Now().Add(5 * time.Minute), LastError: "rate limit exceeded"})
	blockIntent(10 * time.Minute)
	if got := e.reopenQuotaBlockedIntents(th); got != 0 {
		t.Fatalf("reopened %d intent(s) while all profiles were open, want 0", got)
	}

	// 2. Permanent billing/credit error on profiles -> NEVER reopen even if cooldown expired.
	reg.Restore(pid1, llmpool.State{Trips: 1, OpenUntil: time.Now().Add(-time.Minute), LastError: "insufficient_quota: credit balance is too low"})
	reg.Restore(pid2, llmpool.State{Trips: 1, OpenUntil: time.Now().Add(-time.Minute), LastError: "HTTP 402 Payment Required: billing hard limit reached"})
	if got := e.reopenQuotaBlockedIntentsNow(th); got != 0 {
		t.Fatalf("reopened %d intent(s) on permanent billing error, want 0", got)
	}

	// 3. Permanent billing error recorded directly on the intent -> NEVER reopen even when profile recovers,
	// and resetAutoRecoverForTask must cleanly evict quotaBlockErr even though it was never reopened.
	reg.Pass(pid1)
	e.recordQuotaBlockError(th.ID, iid, errors.New("account_deactivated: please check your plan and billing"))
	if got := e.reopenQuotaBlockedIntentsNow(th); got != 0 {
		t.Fatalf("reopened %d intent(s) with permanent billing intent error, want 0", got)
	}
	e.resetAutoRecoverForTask(th.ID)
	if got := e.quotaBlockError(th.ID, iid); got != "" {
		t.Fatalf("quotaBlockErr leaked after resetAutoRecoverForTask: %q", got)
	}

	// 4. Recovered healthy profile -> respects longer quota backoff ladder (3m -> 10m -> 30m) and ceiling (3).
	reg.Pass(pid1)
	blockIntent(1 * time.Minute) // < 3m first rung
	if got := e.reopenQuotaBlockedIntents(th); got != 0 {
		t.Fatalf("reopened prematurely before 3m quota ladder rung: %d", got)
	}
	blockIntent(4 * time.Minute) // >= 3m rung 1
	if got := e.reopenQuotaBlockedIntents(th); got != 1 {
		t.Fatalf("expected reopen on rung 1 (>=3m), got %d", got)
	}

	blockIntent(5 * time.Minute) // < 10m rung 2
	if got := e.reopenQuotaBlockedIntents(th); got != 0 {
		t.Fatalf("reopened prematurely before 10m rung 2: %d", got)
	}
	blockIntent(11 * time.Minute) // >= 10m rung 2
	if got := e.reopenQuotaBlockedIntents(th); got != 1 {
		t.Fatalf("expected reopen on rung 2 (>=10m), got %d", got)
	}

	blockIntent(31 * time.Minute) // >= 30m rung 3
	if got := e.reopenQuotaBlockedIntents(th); got != 1 {
		t.Fatalf("expected reopen on rung 3 (>=30m), got %d", got)
	}

	// Attempt 4 exceeds maxQuotaAutoReopenPerIntent (3) -> must NOT reopen even with force.
	blockIntent(2 * time.Hour)
	if got := e.reopenQuotaBlockedIntentsNow(th); got != 0 {
		t.Fatalf("exceeded quota reopen ceiling (%d): reopened %d", maxQuotaAutoReopenPerIntent, got)
	}
}

func TestPilar5WatchdogRecoversChainBeforeReopeningQuota(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("pilar5 watchdog order", "recover chain before quota reopen", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{}}
	e := NewEngine(m)
	reg := llmpool.NewRegistry(nil, nil)
	e.SetLLMHealth(reg)

	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
	pid1 := int64(201)
	// Start with chain exhausted (ActiveID == nil).
	th.setLLMStateLocked(&pid1, nil, []int64{pid1}, 1, "chain_exhausted", "rate limit", nil, nil)

	iid, err := th.Store.AddIntent(map[string]any{"summary": "quota blocked task"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := th.Store.SetIntentBlockedReason(iid, db.IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}

	// Watchdog must call recoverTaskChain BEFORE attempting quota reopen; when
	// recoverTaskChain restores ActiveID, the intent is reopened in the same pass.
	var sawBlockedDuringRecover bool
	e.SetTaskChainRecovery(func(target *Task) bool {
		n, _ := target.Store.GetNode(iid)
		sawBlockedDuringRecover = n != nil && n.State == "blocked"
		target.setLLMStateLocked(&pid1, &pid1, []int64{pid1}, 2, "", "", nil, nil)
		return true
	})

	e.recoverStalledTaskOnce(th, 12*time.Minute, 1)

	if !sawBlockedDuringRecover {
		t.Fatal("watchdog reopened quota-blocked intent BEFORE calling recoverTaskChain")
	}
	node, err := th.Store.GetNode(iid)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("expected quota-blocked intent to be reopened after chain recovery, got node=%+v err=%v", node, err)
	}
}

func TestPilar5TerminalCleanupAllExitPathsNoLoop(t *testing.T) {
	pg := openTestPGForAutonomous(t)

	for _, exitKind := range []string{"timeout", "budget", "stop_loss", "goalless"} {
		t.Run(exitKind, func(t *testing.T) {
			task, err := pg.CreateTask("pilar5 cleanup "+exitKind, "cleanup test", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

			ic := intercept.New(pg)
			m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{}}
			e := NewEngine(m)
			e.terminalCleanupReserveOverride = 2 * time.Second

			th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
			th.SetEngagementCharter(db.EngagementCharter{CleanupOnFinish: true})

			if _, err := th.Store.AddNode(db.KindFact, map[string]any{
				"summary":       "Planted test artifact",
				"artifact_kind": "temp_file",
				"host":          "app.example",
				"location":      "/tmp/artex_probe",
				"cleanup_cmd":   "rm /tmp/artex_probe",
				"status":        "active",
			}, 8, "confirmed", "planted_artifact", nil); err != nil {
				t.Fatal(err)
			}

			if exitKind == "goalless" {
				// Goalless path schedules cleanup once, holds open while active, then allows close without looping.
				if !e.maybeScheduleAutonomousCleanup(th) {
					t.Fatal("goalless: expected cleanup intent scheduled")
				}
				ci, err := th.Store.FindLatestNodeByOrigin(db.KindIntent, "autonomous_cleanup")
				if err != nil || ci == nil || ci.State != "open" {
					t.Fatalf("goalless: unexpected cleanup intent: %+v err=%v", ci, err)
				}
				if err := th.Store.SetIntentState(ci.ID, "done"); err != nil {
					t.Fatal(err)
				}
				if e.maybeScheduleAutonomousCleanup(th) {
					t.Fatal("goalless: cleanup looped after finishing")
				}
			} else {
				// Timeout / budget / stop_loss call runTerminalAutonomousCleanup (even with cancelled parentCtx for stop_loss).
				parentCtx, cancel := context.WithCancel(context.Background())
				if exitKind == "stop_loss" {
					cancel()
				} else {
					defer cancel()
				}
				if !e.runTerminalAutonomousCleanup(parentCtx, th, exitKind) {
					t.Fatalf("%s: expected runTerminalAutonomousCleanup to schedule cleanup", exitKind)
				}
				// Must NOT loop on a second call.
				if e.runTerminalAutonomousCleanup(parentCtx, th, exitKind) {
					t.Fatalf("%s: runTerminalAutonomousCleanup looped on second call", exitKind)
				}
			}

			// Because the test artifact remained active, a warning fact must be persisted.
			warn, err := th.Store.FindLatestNodeByOrigin(db.KindFact, "autonomous_cleanup_warning")
			if err != nil || warn == nil {
				t.Fatalf("%s: expected autonomous_cleanup_warning fact, got %+v err=%v", exitKind, warn, err)
			}
		})
	}
}

func TestPilar5SideProviderUsesLLMPoolFailover(t *testing.T) {
	f := newSideHTTPFixture(t)
	prevPool, hadPool, _ := f.m.pg.GetSetting(settingLLMPoolOn)
	t.Cleanup(func() {
		if hadPool {
			_ = f.m.pg.SetSetting(settingLLMPoolOn, prevPool)
		} else {
			_, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingLLMPoolOn)
		}
	})
	if err := f.m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}

	p1 := &db.LLMProfile{Name: "btw-pool-primary-" + t.Name(), Format: "openai", BaseURL: "http://fixture1.invalid", APIKey: "k1", Model: "m1", Streaming: true, Priority: 10}
	id1, err := f.m.pg.SaveProfile(p1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteProfile(id1) })

	p2 := &db.LLMProfile{Name: "btw-pool-backup-" + t.Name(), Format: "openai", BaseURL: "http://fixture2.invalid", APIKey: "k2", Model: "m2", Streaming: true, Priority: 5}
	id2, err := f.m.pg.SaveProfile(p2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteProfile(id2) })

	cfg1, ok1 := f.s.loadProfileConfig(id1)
	cfg2, ok2 := f.s.loadProfileConfig(id2)
	if !ok1 || !ok2 {
		t.Fatalf("loadProfileConfig failed: ok1=%v ok2=%v", ok1, ok2)
	}
	f.s.provByProfile = map[int64]*provEntry{
		id1: {prov: f.provider, cfg: cfg1},
		id2: {prov: f.provider, cfg: cfg2},
	}

	got, err := f.s.sideProvider(sideModel(cfg1, id1, p1.Name))
	if err != nil {
		t.Fatalf("sideProvider: %v", err)
	}
	pool, ok := got.(*llmpool.Pool)
	if !ok {
		t.Fatalf("expected *llmpool.Pool from sideProvider when LLMPoolEnabled, got %T", got)
	}
	if len(pool.Members()) < 2 || pool.Members()[0].ID != id1 {
		t.Fatalf("unexpected pool members: %+v", pool.Members())
	}
}

func TestPilar5WorkerStallHookAntiStagnationAndTimeoutSafety(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("pilar5 anti-stagnation", "verify zeroGain>=4 sidequestion steering", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{}}
	e := NewEngine(m)
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)

	iid, err := th.Store.AddIntent(map[string]any{"summary": "stalled worker"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	workCtx, workCancel := context.WithCancelCause(context.Background())
	defer workCancel(nil)
	e.registerWork(th.ID, iid, workCancel)
	defer e.detachWork(iid)

	var advisorCalls atomic.Int32
	advisorDone := make(chan struct{}, 2)
	e.SetAntiStagnationAdvisor(func(_ context.Context, _ *Task, gotIID int64) (string, error) {
		advisorCalls.Add(1)
		defer func() { advisorDone <- struct{}{} }()
		if gotIID != iid {
			return "", errors.New("wrong intent id")
		}
		return "Switch to POST /api/v2/orders with a secondary user token to test BOLA.", nil
	})

	steer := steerHooks{drain: func() (string, bool) { return e.drainSteer(iid) }}
	hook := newWorkerStallHook(steer)
	hook.onAntiStagnation = func(_ context.Context, turns int) {
		e.triggerWorkerAntiStagnation(workCtx, th, iid, turns)
	}

	// 3 non-writing probes must NOT trigger yet.
	for i := 1; i <= 3; i++ {
		hook.PostToolUse(workCtx, "Bash", []byte(`{"cmd":"probe `+string(rune('0'+i))+`"}`), nil, false)
	}
	if advisorCalls.Load() != 0 {
		t.Fatalf("triggered anti-stagnation too early at 3 probes: %d", advisorCalls.Load())
	}

	// 4th non-writing probe (zeroGain == 4) triggers internal sidequestion -> SteerWork.
	hook.PostToolUse(workCtx, "Bash", []byte(`{"cmd":"probe 4"}`), nil, false)
	select {
	case <-advisorDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for anti-stagnation advisor")
	}

	// Wait briefly for SteerWork injection after advisorDone.
	var steered string
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		block, msg, _ := hook.PreToolUse(workCtx, "Bash", []byte(`{"cmd":"next"}`))
		if block && strings.Contains(msg, "[Anti-stagnation second opinion]") {
			steered = msg
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(steered, "Switch to POST /api/v2/orders") {
		t.Fatalf("expected anti-stagnation hypothesis injected via steerWork, got %q", steered)
	}

	// 5th probe in the same streak must NOT re-trigger.
	hook.PostToolUse(workCtx, "Bash", []byte(`{"cmd":"probe 5"}`), nil, false)
	time.Sleep(30 * time.Millisecond)
	if advisorCalls.Load() != 1 {
		t.Fatalf("anti-stagnation re-triggered in same streak: calls=%d", advisorCalls.Load())
	}

	// Timeout/failure safety: a slow advisor must obey antiStagnationTimeoutOverride and never hang PostToolUse.
	e.antiStagnationTimeoutOverride = 40 * time.Millisecond
	var mu sync.Mutex
	var timedOut bool
	e.SetAntiStagnationAdvisor(func(ctx context.Context, _ *Task, _ int64) (string, error) {
		<-ctx.Done()
		mu.Lock()
		timedOut = true
		mu.Unlock()
		return "", ctx.Err()
	})

	// Productive write resets streak, then 4 more probes trigger the slow advisor safely.
	hook.PostToolUse(workCtx, "record_fact", []byte(`{"summary":"reset"}`), nil, false)
	start := time.Now()
	for i := range 4 {
		hook.PostToolUse(workCtx, "Bash", []byte(`{"cmd":"slow `+string(rune('a'+i))+`"}`), nil, false)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("PostToolUse blocked on slow anti-stagnation advisor: %v", elapsed)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	gotTimedOut := timedOut
	mu.Unlock()
	if !gotTimedOut {
		t.Fatal("expected slow anti-stagnation advisor context to time out cleanly")
	}
}

func TestPilar5AdvisorySurfaceMemoryReadOnlyAndIsolated(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	ctx := context.Background()

	coA, _, err := pg.Companies().UpsertCompany("AdvisoryCoA-"+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(coA) })

	coB, _, err := pg.Companies().UpsertCompany("AdvisoryCoB-"+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(coB) })

	taskA, err := pg.CreateTaskWithOptions("advisory task A", "goal A", db.TaskCreateOptions{CompanyIDs: []int64{coA}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskA.ID) })

	now := time.Now().UTC().Truncate(time.Second)
	if _, err := pg.UpsertCompanySurfaceMemory(ctx, db.SurfaceMemoryEntry{
		CompanyID:  coA,
		TaskID:     &taskA.ID,
		Host:       "portal.coa.example",
		Endpoint:   "/api/v1/export",
		Method:     "POST",
		AuthRole:   "analyst",
		Summary:    "Accepts template param",
		LastSeenAt: now.Add(-24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.UpsertCompanySurfaceMemory(ctx, db.SurfaceMemoryEntry{
		CompanyID:  coB,
		Host:       "portal.cob.example",
		Endpoint:   "/api/v1/secret",
		Method:     "GET",
		AuthRole:   "admin",
		Summary:    "Other company secret",
		LastSeenAt: now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	adv, err := AdvisoryCompanySurfaceMemoryAt(ctx, pg, taskA.ID, now, 10)
	if err != nil || adv == nil {
		t.Fatalf("AdvisoryCompanySurfaceMemoryAt: adv=%+v err=%v", adv, err)
	}
	if !adv.ReadOnly || !adv.AdvisoryOnly || adv.SuppressTests || adv.MarksClean || adv.CompanyID != coA {
		t.Fatalf("advisory metadata violated read-only/non-suppression contract: %+v", adv)
	}
	if len(adv.Entries) != 1 || adv.Entries[0].Host != "portal.coa.example" {
		t.Fatalf("unexpected advisory entries (cross-company leak?): %+v", adv.Entries)
	}
	rendered := RenderSurfaceMemoryAdvisoryBlock(adv)
	if !strings.Contains(rendered, "NEVER mark any endpoint as clean") || strings.Contains(rendered, "portal.cob.example") {
		t.Fatalf("unexpected rendered advisory block: %s", rendered)
	}

	_ = agent.Config{}
	_ = llm.CompletionRequest{}
	_ = sidequestion.Parent{}
}
