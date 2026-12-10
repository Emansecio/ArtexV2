package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func b3TestPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 255, G: 0, B: 0, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestB3A04AndA15FindingScreenshotsExportAndRedaction(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	ctx := context.Background()
	dataDir := t.TempDir()
	m := &Manager{pg: pg, assets: pg.Assets(), dir: dataDir, tasks: map[string]*Task{}}
	s := &Server{m: m}

	task, err := pg.CreateTask("b3-a04-a15", "screenshots & redaction", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	fID, err := pg.AddFinding(task.ID, 0, "xss", "Admin XSS", db.SeverityHigh, "Leak "+jwt, "Bearer "+jwt, "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	pngB64 := base64.StdEncoding.EncodeToString(b3TestPNG(t))
	inBytes, _ := json.Marshal(map[string]any{
		"finding_id":   fID,
		"image_base64": "data:image/png;base64," + pngB64,
		"caption":      "alert dialog",
	})
	res, err := s.toolBindFindingScreenshot().Call(ctx, inBytes, nil)
	if err != nil || res.IsError {
		t.Fatalf("bind_finding_screenshot failed: err=%v out=%s", err, res.Flatten())
	}

	reqMD := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/exploration/findings/export?format=md-single&scope=selected&ids=%d", fID), nil)
	recMD := httptest.NewRecorder()
	s.findingsExport(recMD, reqMD)
	if recMD.Code != http.StatusOK {
		t.Fatalf("md-single export status=%d body=%s", recMD.Code, recMD.Body.String())
	}
	mdBody := recMD.Body.String()
	if strings.Contains(mdBody, jwt) {
		t.Fatalf("md-single leaked JWT: %s", mdBody)
	}
	if !strings.Contains(mdBody, "alert dialog") {
		t.Fatalf("md-single missing screenshot binding: %s", mdBody)
	}

	reqJSON := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/exploration/findings/export?format=json&scope=selected&ids=%d", fID), nil)
	recJSON := httptest.NewRecorder()
	s.findingsExport(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK {
		t.Fatalf("json export status=%d", recJSON.Code)
	}
	if strings.Contains(recJSON.Body.String(), jwt) || !strings.Contains(recJSON.Body.String(), "alert dialog") {
		t.Fatalf("json export redaction or screenshot check failed: %s", recJSON.Body.String())
	}

	largeText := []byte(strings.Repeat("x", (2<<20)+16) + " " + jwt)
	zipText, omitText, isText, err := prepareExportBodyForZip(bytes.NewReader(largeText), int64(len(largeText)))
	if err != nil || !isText || omitText != "" || bytes.Contains(zipText, []byte(jwt)) {
		t.Fatalf("expected >2MiB textual body to redact cleanly (err=%v isText=%v omit=%q)", err, isText, omitText)
	}
	cleanBin := []byte{0x00, 0x01, 0x02, 0x03, 0xff}
	_, omitClean, isTextClean, err := prepareExportBodyForZip(bytes.NewReader(cleanBin), int64(len(cleanBin)))
	if err != nil || isTextClean || omitClean != "" {
		t.Fatalf("clean binary payload should remain untouched (err=%v isText=%v omit=%q)", err, isTextClean, omitClean)
	}
	sensBin := append([]byte{0x00, 0x01, 0x02}, []byte("Authorization: Bearer "+jwt)...)
	_, omitSens, _, err := prepareExportBodyForZip(bytes.NewReader(sensBin), int64(len(sensBin)))
	if err != nil || omitSens == "" {
		t.Fatalf("sensitive binary payload must be omitted (err=%v omit=%q)", err, omitSens)
	}

	reqZip := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/exploration/findings/export?format=md-zip&scope=selected&ids=%d", fID), nil)
	recZip := httptest.NewRecorder()
	s.findingsExport(recZip, reqZip)
	if recZip.Code != http.StatusOK {
		t.Fatalf("md-zip export status=%d body=%s", recZip.Code, recZip.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(recZip.Body.Bytes()), int64(recZip.Body.Len()))
	if err != nil {
		t.Fatalf("invalid zip returned: %v", err)
	}
	hasShot := false
	for _, f := range zr.File {
		if strings.Contains(f.Name, "screenshots/") {
			hasShot = true
		}
		if rc, rerr := f.Open(); rerr == nil {
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			if bytes.Contains(b, []byte(jwt)) {
				t.Fatalf("zip entry %s leaked unredacted JWT", f.Name)
			}
		}
	}
	if !hasShot {
		t.Fatal("expected screenshot file in md-zip export")
	}
}

func TestB3A05SurfaceMemoryProducerAndGC(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	coID, _, _, _, _, err := pg.Assets().Companies().CreateCompanyWithScope(
		fmt.Sprintf("b3-a05-co-%d", time.Now().UnixNano()),
		"",
		[]db.ScopeInput{{Kind: "root_domain", Value: "a05.example"}},
		"test",
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Assets().DeleteByCompanyID(coID)
		_, _ = pg.Exec(`DELETE FROM companies WHERE id=$1`, coID)
	})

	task, err := pg.CreateTaskWithOptions("b3-a05-task", "surface memory producer", db.TaskCreateOptions{
		CompanyIDs: []int64{coID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	if _, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://api.a05.example/v1/users",
		Auth:   []map[string]any{{"role": "member"}},
		TaskID: task.ID,
	}); err != nil {
		t.Fatal(err)
	}

	m := &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}}
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), intercept.New(pg))
	m.tasks[th.ID] = th
	if err := m.SetTaskStatus(th.ID, "done"); err != nil {
		t.Fatalf("SetTaskStatus: %v", err)
	}

	s := &Server{m: m}
	adv, err := s.AdvisoryCompanySurfaceMemoryForTask(ctx, task.ID, 10)
	if err != nil || adv == nil || len(adv.Entries) == 0 {
		t.Fatalf("expected recorded advisory surface memory, got adv=%+v err=%v", adv, err)
	}
	if adv.MarksClean || adv.SuppressTests {
		t.Fatalf("surface memory must never mark clean or suppress tests: %+v", adv)
	}

	if _, err := pg.Exec(`UPDATE company_surface_memory SET last_seen_at = NOW() - INTERVAL '10 days' WHERE company_id=$1`, coID); err != nil {
		t.Fatal(err)
	}
	s.pruneExpiredSurfaceMemory(ctx)
	var rem int
	if err := pg.QueryRow(`SELECT count(*) FROM company_surface_memory WHERE company_id=$1`, coID).Scan(&rem); err != nil {
		t.Fatal(err)
	}
	if rem != 0 {
		t.Fatalf("expected expired surface memory rows to be pruned, remaining=%d", rem)
	}
}

func TestB3A10TerminalCleanupContextAndNilGuard(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	ctx := context.Background()

	task, err := pg.CreateTask("b3-a10-cleanup", "cleanup context & nil guard", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, dir: t.TempDir(), tasks: map[string]*Task{}}
	e := NewEngine(m)
	e.terminalCleanupReserveOverride = 2 * time.Second

	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
	th.Guard = nil
	th.SetEngagementCharter(db.EngagementCharter{CleanupOnFinish: true})
	if _, err := th.Store.AddNode(db.KindFact, map[string]any{
		"summary":       "Planted test artifact",
		"artifact_kind": "temp_file",
		"host":          "app.example",
		"location":      "/tmp/artex_a10",
		"cleanup_cmd":   "rm /tmp/artex_a10",
		"status":        "active",
	}, 8, "confirmed", "planted_artifact", nil); err != nil {
		t.Fatal(err)
	}

	var sawScope bool
	e.SetAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		w := agent.NewWorker(retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			if sc, ok := intercept.TargetScopeFromContext(ctx); ok && sc.TaskID == th.ID {
				sawScope = true
			}
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}}, "test", m.dir, nil, 0, 1)
		w.SetNonStreaming(func() bool { return true })
		return &agent.Planner{}, w
	})

	if !e.runTerminalAutonomousCleanup(ctx, th, "timeout") {
		t.Fatal("expected runTerminalAutonomousCleanup to execute cleanup intent cleanly even with t.Guard == nil")
	}
	if !sawScope {
		t.Fatalf("expected cleanCtx to carry intercept.TargetScope")
	}
}

func TestB3A21AndA26SecragParseCacheAndTrafficDoc(t *testing.T) {
	desc := (&Server{}).toolGetFindingTraffic().Description()
	if !strings.Contains(desc, "reproducers") || !strings.Contains(desc, "reproducer") {
		t.Fatalf("get_finding_traffic description missing reproducer docs: %q", desc)
	}

	raw := "### Verified Matches\nCVE-2024-11111 in pkg\n- ref: `doc_id=1`, `section_id=2`\n\n## Unparsed / Indeterminate Ranges\nCVE-2025-99999 should be ignored\n"
	adv, _, ok := parseSecragCVEOutput(raw)
	if !ok || len(adv) != 1 || adv[0] != "CVE-2024-11111" {
		t.Fatalf("unexpected parsed advisories: ok=%v adv=%v", ok, adv)
	}

	pg := openTestPGForAutonomous(t)
	m := &Manager{pg: pg, tasks: map[string]*Task{}}
	s := &Server{m: m}
	s.triggerSecragPackageEnrich(123, 0, []string{"express@4.18.0"})
	s.bgWG.Wait()
	if _, cached := s.secragPkgSeen.Load("123\x00express\x004.18.0"); cached {
		t.Fatal("secragPkgSeen must NOT cache failed MCP lookup")
	}

	task, err := pg.CreateTask("b3-a21-kb", "kb outcomes endpoint", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if _, err := pg.RecordKBOutcome(context.Background(), db.KBOutcome{
		KBDocID: "doc-a21", SectionID: "sec-1", TaskID: &task.ID, VerificationStatus: db.VerificationVerified,
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%d/kb-outcomes", task.ID), nil)
	req.SetPathValue("id", strconv.FormatInt(task.ID, 10))
	rec := httptest.NewRecorder()
	s.taskKBOutcomes(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "doc-a21") {
		t.Fatalf("taskKBOutcomes unexpected status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestB3A27AndA28PatchrightAndBrowserOutCleanup(t *testing.T) {
	dataDir := t.TempDir()
	dstDir := filepath.Join(dataDir, "patchright-mcp")
	if got := resolveBrowserClientCollector(dataDir); got != "" {
		if _, err := os.Stat(filepath.Join(dstDir, "client-collector.js")); err != nil {
			t.Fatalf("expected materialized client-collector.js in %s: %v", dstDir, err)
		}
		if _, err := os.Stat(filepath.Join(dstDir, "xss-oracle.mjs")); err != nil {
			t.Fatalf("expected materialized xss-oracle.mjs in %s: %v", dstDir, err)
		}
	}

	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("b3-a28-browserout", "browser-out cleanup", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	rootDir := t.TempDir()
	browserOut := filepath.Join(rootDir, "tasks", strconv.FormatInt(task.ID, 10), "browser-out")
	if err := os.MkdirAll(browserOut, 0o755); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(browserOut, "storage-state-1.json")
	if err := os.WriteFile(stateFile, []byte(`{"cookies":[{"name":"sid","value":"secret"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{dir: rootDir}
	m.teardownTaskTrafficSuite(task.ID)
	if _, err := os.Stat(browserOut); !os.IsNotExist(err) {
		t.Fatalf("expected teardownTaskTrafficSuite to remove %s", browserOut)
	}

	if err := os.MkdirAll(browserOut, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stateFile, []byte(`{"cookies":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stage, err := stageTaskArchiveFiles(rootDir, 9991, strconv.FormatInt(task.ID, 10), task.ExplorationID)
	if err != nil {
		t.Fatalf("stageTaskArchiveFiles: %v", err)
	}
	t.Cleanup(func() { stage.rollback() })
	if _, err := os.Stat(filepath.Join(stage.payload, "files", "tasks", strconv.FormatInt(task.ID, 10), "browser-out")); !os.IsNotExist(err) {
		t.Fatalf("staged task archive must exclude browser-out")
	}
}

func TestB3A36QuotaReopenUsesActiveGlobalProfileAndGoallessRetires(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("b3-a36-quota", "global profile quota reopen", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	ic := intercept.New(pg)
	reg := llmpool.NewRegistry(nil, nil)
	const activeGlobalID int64 = 9001
	const unrelatedHealthyID int64 = 9002
	reg.Restore(activeGlobalID, llmpool.State{Trips: 1, OpenUntil: time.Now().Add(5 * time.Minute), LastError: "rate limit"})
	reg.Pass(unrelatedHealthyID)

	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{}}
	e := NewEngine(m)
	e.SetLLMHealth(reg)
	var currentGlobal int64 = activeGlobalID
	e.SetGlobalProfileIDResolver(func() int64 { return currentGlobal })

	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
	iid, err := th.Store.AddIntent(map[string]any{"summary": "quota test"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := th.Store.SetIntentBlockedReason(iid, db.IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}

	if got := e.reopenQuotaBlockedIntentsNow(th); got != 0 {
		t.Fatalf("expected 0 reopened while active global profile is open, got %d", got)
	}

	reg.Pass(activeGlobalID)
	m.tasks[th.ID] = th
	s := &Server{m: m, engine: e, ctx: context.Background()}
	s.onLLMProviderRecovered()
	node, err := th.Store.GetNode(iid)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("expected onLLMProviderRecovered to reopen quota-blocked intent, got node=%+v err=%v", node, err)
	}

	taskG, err := pg.CreateTask("b3-a36-goalless", "goalless retire", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskG.ID) })
	thG := taskFromPG(taskG, pg.Exploration(taskG.ExplorationID), ic)
	m.tasks[thG.ID] = thG
	rtCtx, rtCancel := context.WithCancelCause(context.Background())
	defer rtCancel(nil)
	rt := &taskRuntime{ctx: rtCtx, retired: make(chan struct{}), cancel: rtCancel}
	e.runtimes[thG.ID] = rt
	e.started.Store(thG.ID, true)
	e.SetAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return &agent.Planner{}, &agent.Worker{}
	})
	thG.Notify()
	e.plannerLoop(rtCtx, thG)
	select {
	case <-rt.retired:
	case <-time.After(3 * time.Second):
		t.Fatal("expected goalless completion to close rt.retired via retireTaskLoops")
	}
	if e.Started(thG.ID) {
		t.Fatal("expected goalless completion to clear started flag")
	}
}

func TestB3A38RSILessonsShadowDefaultAndCueFilter(t *testing.T) {
	t.Setenv("ARTEX_RSI_LESSONS", "")
	if got := rsiLessonsMode(); got != "shadow" {
		t.Fatalf("rsiLessonsMode() when unset = %q, want %q", got, "shadow")
	}

	pg := openTestPGForAutonomous(t)
	ctx := context.Background()
	task, err := pg.CreateTask("b3-a38-cue", "cue and tech tag lesson selection", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	if _, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:          "https://cue.example/api",
		Technologies: []string{"django/5.0"},
		TaskID:       task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	fID, _ := pg.AddFinding(task.ID, 0, "ssti", "Django template injection", db.SeverityHigh, "sum", "ev", "work#1", nil)
	_, _ = pg.Exec(`UPDATE findings SET verification_status='verified', poe_level=3 WHERE id=$1`, fID)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, fID)
	})
	if _, err := pg.ExtractLessonsForTask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg}}
	matched, err := s.TaskLessonsForCue(ctx, task.ID, []string{"ssti"}, []string{"django/5.0"}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(matched) == 0 {
		t.Fatal("expected TaskLessonsForCue to match ssti/django lesson")
	}
	unmatched, err := s.TaskLessonsForCue(ctx, task.ID, []string{"unrelated-cue-xyz"}, []string{"rust/1.0"}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(unmatched) != 0 {
		t.Fatalf("expected 0 matches for unrelated cue/stack, got %+v", unmatched)
	}
}

func TestB3A39TaskEgressTelemetryFiltersTaskHosts(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("b3-a39-egress", "task-scoped egress telemetry", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	taskHost := fmt.Sprintf("taskhost-b3-%d.example", task.ID)
	otherHost := fmt.Sprintf("otherhost-b3-%d.example", task.ID)
	if _, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://" + taskHost + ":8443/health",
		TaskID: task.ID,
	}); err != nil {
		t.Fatal(err)
	}

	prevProfile := egress.Current().Profile()
	egress.SetProfile(egress.Profiles["balanced"])
	t.Cleanup(func() { egress.SetProfile(prevProfile) })

	g := egress.Current()
	_ = g.Wait(context.Background(), taskHost+":8443")
	_ = g.Wait(context.Background(), otherHost)

	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{}}
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
	m.tasks[th.ID] = th
	s := &Server{m: m}

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+th.ID+"/egress", nil)
	req.SetPathValue("id", th.ID)
	rec := httptest.NewRecorder()
	s.taskEgressTelemetry(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("taskEgressTelemetry status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		TaskID string             `json:"task_id"`
		Hosts  []egress.HostNoise `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Hosts) != 1 || !strings.HasPrefix(payload.Hosts[0].Host, taskHost) {
		t.Fatalf("expected strictly task host %q, got %+v", taskHost, payload.Hosts)
	}
}

func TestB3A43HealthHeaderAndSideQuestionTracking(t *testing.T) {
	s := &Server{
		side: &sideQuestionState{runs: map[string]sideRun{}},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	s.health(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Artex-Service") != "artex" {
		t.Fatalf("expected X-Artex-Service=artex, got status=%d header=%q", rec.Code, rec.Header().Get("X-Artex-Service"))
	}
	if strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
		t.Fatalf("unauthenticated /api/health body contract changed: %q", rec.Body.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("b3-a43-side", "anti-stagnation shutdown", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), intercept.New(pg))
	parent := sidequestion.Parent{TaskID: task.ID, ExplorationID: th.ExpID, IntentID: 1}
	snap := sidequestion.Snapshot{
		Parent:     parent,
		CapturedAt: time.Now(),
		Model:      sidequestion.Model{Name: "test", Format: "openai", Model: "gpt-4o-mini"},
	}
	sSide := &Server{
		ctx:           ctx,
		m:             &Manager{pg: pg},
		side:          &sideQuestionState{latest: map[string]sidequestion.Snapshot{parent.Key(): snap}, runs: map[string]sideRun{}},
		provByProfile: map[int64]*provEntry{1: {prov: nil}},
	}
	if _, err := sSide.askAntiStagnationSideQuestion(context.Background(), th, 1); err == nil {
		t.Log("askAntiStagnationSideQuestion returned early before sideProvider/shutdown cleanly")
	}

	// A43: askAntiStagnationSideQuestion respects the 4-run concurrency cap.
	sCap := &Server{
		ctx:           context.Background(),
		m:             &Manager{pg: pg},
		side:          &sideQuestionState{latest: map[string]sidequestion.Snapshot{parent.Key(): snap}, runs: map[string]sideRun{"r1": {}, "r2": {}, "r3": {}, "r4": {}}},
		provByProfile: map[int64]*provEntry{1: {prov: nil}},
	}
	txt, capErr := sCap.askAntiStagnationSideQuestion(context.Background(), th, 1)
	if capErr != nil || txt != "" {
		t.Fatalf("expected (\"\", nil) when at 4-run cap, got (%q, %v)", txt, capErr)
	}
	if len(sCap.side.runs) != 4 {
		t.Fatalf("expected runs len to remain 4, got %d", len(sCap.side.runs))
	}
	_ = actool.Text
}

func TestB3A39FindingTrafficHTTPIncludesReproducersAndA15JSONCSVRedaction(t *testing.T) {
	s, _, req := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, "a39-proof", []byte(`{"ok":true}`))

	secretTok := "Bearer super-secret-jwt-token-xyz123"
	task, err := s.m.CreateTask("a15-export-task "+secretTok, "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = s.m.pg.DeleteFindingsByTask(taskID)
		_ = s.m.pg.DeleteTask(taskID)
	})

	recF, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID:              taskID,
		ExplorationID:       task.ExpID,
		VulnClass:           "auth_bypass",
		Name:                "Token Leak " + secretTok,
		Severity:            db.SeverityHigh,
		Summary:             "Leaked " + secretTok + " in response",
		Evidence:            "Authorization: " + secretTok,
		Worker:              "w1",
		Counterevidence:     "counter " + secretTok,
		ConfidenceRationale: "rationale " + secretTok,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.ExecContext(context.Background(), `UPDATE findings SET verification_note=$2, report=$3 WHERE id=$1`,
		recF.FindingID, "note "+secretTok, "Detailed report with "+secretTok); err != nil {
		t.Fatal(err)
	}

	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", recF.FindingID)
	bindRec := req(http.MethodPost, base, `{"traffic_refs":[{"traffic_id":"a39-proof","role":"proof"}]}`)
	if bindRec.Code != http.StatusOK {
		t.Fatalf("POST finding traffic status=%d body=%s", bindRec.Code, bindRec.Body.String())
	}
	var bindResp struct {
		FindingID   string                    `json:"finding_id"`
		Reproducers []DeterministicReproducer `json:"reproducers"`
	}
	if err := json.Unmarshal(bindRec.Body.Bytes(), &bindResp); err != nil {
		t.Fatal(err)
	}
	if len(bindResp.Reproducers) != 1 || !strings.Contains(bindResp.Reproducers[0].Curl, "curl ") {
		t.Fatalf("unexpected reproducers from POST finding traffic: %+v", bindResp.Reproducers)
	}

	getRec := req(http.MethodGet, base, "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET finding traffic status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var getResp struct {
		FindingID   string                    `json:"finding_id"`
		Reproducers []DeterministicReproducer `json:"reproducers"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getResp); err != nil {
		t.Fatal(err)
	}
	if len(getResp.Reproducers) != 1 || !strings.Contains(getResp.Reproducers[0].Curl, "curl ") {
		t.Fatalf("unexpected reproducers from GET finding traffic: %+v", getResp.Reproducers)
	}

	// A15: JSON and CSV exports redact Name, TaskDescription, VerificationNote, ConfidenceRationale, Counterevidence.
	for _, format := range []string{"json", "csv"} {
		recExp := req(http.MethodGet, fmt.Sprintf("/api/exploration/findings/export?task_id=%d&format=%s", taskID, format), "")
		if recExp.Code != http.StatusOK {
			t.Fatalf("export %s status=%d body=%s", format, recExp.Code, recExp.Body.String())
		}
		if strings.Contains(recExp.Body.String(), "super-secret-jwt-token-xyz123") {
			t.Fatalf("export format=%s leaked unredacted token:\n%s", format, recExp.Body.String())
		}
	}
}

type cueLessonCaptureProvider struct {
	system string
}

func (p *cueLessonCaptureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.system = strings.Join(req.System, "\n")
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}
func (p *cueLessonCaptureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

func TestB3A38WireTaskLessonsInstallsCueResolver(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	if _, err := m.pg.Exec(`DELETE FROM rsi_lessons`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM rsi_lessons`) }()

	task, err := m.CreateTask("a38-wire-cue", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() {
		_, _ = m.pg.DeleteFindingsByTask(taskID)
		_ = m.pg.DeleteTask(taskID)
	}()

	aid, err := m.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:          "https://a38-cue.example/render",
		Technologies: []string{"django"},
		TaskID:       taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	es := task.Store
	intentID, err := es.AddIntent(map[string]any{
		"summary":   "Check ssti template injection in render",
		"asset_ids": []int64{aid},
	}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := es.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	th := task

	// 1. Wire lessons before any lesson exists, then extract a cue-specific lesson (simulating mid-task extraction).
	t.Setenv("ARTEX_RSI_LESSONS", "shadow")
	shadowProv := &cueLessonCaptureProvider{}
	wkShadow := agent.NewWorker(shadowProv, "m", t.TempDir(), nil, 100_000, 2)
	plShadow := agent.NewPlanner(shadowProv, "m", t.TempDir(), nil, 100_000, 2)
	s.wireTaskLessons(th, wkShadow, plShadow)

	fID, err := m.pg.AddFinding(taskID, 0, "ssti", "Django template injection", db.SeverityHigh, "ssti template injection", "check jinja2/django template context", "w0", []int64{aid})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE findings SET verification_status='verified', poe_level=3 WHERE id=$1`, fID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.ExtractLessonsForTask(context.Background(), taskID); err != nil {
		t.Fatal(err)
	}

	if _, _, err := wkShadow.Execute(context.Background(), "w-shadow", taskID, m.pg.Assets(), es, intent, nil, nil, nil, nil); err != nil {
		t.Fatalf("wkShadow.Execute: %v", err)
	}
	var shadowUsage int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM rsi_lesson_usage WHERE task_id=$1 AND mode='shadow'`, taskID).Scan(&shadowUsage); err != nil || shadowUsage == 0 {
		t.Fatalf("expected shadow cue lesson usage logged, err=%v count=%d", err, shadowUsage)
	}
	if strings.Contains(shadowProv.system, "Django template injection") {
		t.Fatalf("shadow mode must not inject cue lesson into worker system prompt")
	}

	// 2. In inject mode, cue resolver injects the matched lesson into worker prompt and logs inject usage.
	t.Setenv("ARTEX_RSI_LESSONS", "inject")
	injectProv := &cueLessonCaptureProvider{}
	wkInject := agent.NewWorker(injectProv, "m", t.TempDir(), nil, 100_000, 2)
	plInject := agent.NewPlanner(injectProv, "m", t.TempDir(), nil, 100_000, 2)
	s.wireTaskLessons(th, wkInject, plInject)

	if _, _, err := wkInject.Execute(context.Background(), "w-inject", taskID, m.pg.Assets(), es, intent, nil, nil, nil, nil); err != nil {
		t.Fatalf("wkInject.Execute: %v", err)
	}
	var injectUsage int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM rsi_lesson_usage WHERE task_id=$1 AND mode='inject'`, taskID).Scan(&injectUsage); err != nil || injectUsage == 0 {
		t.Fatalf("expected inject cue lesson usage logged, err=%v count=%d", err, injectUsage)
	}
	if !strings.Contains(injectProv.system, "## Prior evidence from earlier tasks") {
		t.Fatalf("inject mode must inject cue lesson into worker system prompt")
	}
}
