package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/analyzer"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

// A02: Auto-skill injection records skill_usage rows via meterSkillTool.
func TestAutoSkillRecordsSkillUsageLedger(t *testing.T) {
	reg, err := skill.LoadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatalf("skill.LoadDir: %v", err)
	}
	writer := &stubSkillUsageWriter{}
	metered := meterSkillTool(reg.Tool(), writer, reg, reg, "worker", agent.RunInfo{
		TaskID: 77, ExplorationID: 88, IntentID: 99, IntentMode: agent.IntentModeStaticAnalysis,
	})
	ms, ok := metered.(*meteredSkill)
	if !ok {
		t.Fatalf("expected *meteredSkill, got %T", metered)
	}
	picks := resolveAutoSkills(agent.IntentModeStaticAnalysis, "Audit /api/v1/users REST API")
	if len(picks) == 0 {
		t.Fatal("expected auto skill picks")
	}
	msgs := buildAutoSkillMessagesWithMeter(reg, picks, func(skillName string) {
		raw, _ := json.Marshal(struct {
			Name string `json:"name"`
		}{Name: skillName})
		ms.record(raw)
	})
	if len(msgs) != len(picks) || len(writer.rows) != len(picks) {
		t.Fatalf("msgs=%d rows=%d, want %d", len(msgs), len(writer.rows), len(picks))
	}
	for _, r := range writer.rows {
		if !r.Found || r.MissReason != "" || r.AgentKey != "worker" || r.TaskID != 77 || r.IntentID != 99 {
			t.Fatalf("unexpected skill_usage row: %+v", r)
		}
	}
}

// A03 + A14 + A20: browser temp files stay inside task's browser-out (passing Patchright root validation),
// local_storage/session_storage are harvested and saved in RefreshRecipe, and browser_cookie_set
// errors propagate or fall back to browser_set_storage_state.
func TestBrowserStoragePatchrightRootHarvestAndCookieFallback(t *testing.T) {
	pg := openScratchPGForServerTest(t, "browser_b1")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("a03-a14-a20", "browser auth test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	dataDir := t.TempDir()
	allowedRoot := browserOutDirForTask(dataDir, task.ID)
	if err := os.MkdirAll(allowedRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	realAllowedRoot, err := filepath.EvalSymlinks(allowedRoot)
	if err != nil {
		realAllowedRoot = allowedRoot
	}
	validatePatchrightRoot := func(filename string) error {
		abs, err := filepath.Abs(filename)
		if err != nil {
			return err
		}
		dirReal, err := filepath.EvalSymlinks(filepath.Dir(abs))
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(realAllowedRoot, dirReal)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("File access denied: %s is outside allowed root %s", filename, realAllowedRoot)
		}
		return nil
	}

	var harvestedPath, appliedPath string
	storageTool := actool.Build(actool.Spec{
		Name: "mcp__browser__browser_storage_state",
		Run: func(_ context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Filename string `json:"filename"`
			}
			_ = json.Unmarshal(raw, &in)
			if err := validatePatchrightRoot(in.Filename); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			harvestedPath = in.Filename
			payload := `{"cookies":[{"name":"sid","value":"cookie-v1","domain":".app.example.test"}],"origins":[{"origin":"https://app.example.test","localStorage":[{"name":"access_token","value":"eyJhbGciOiJIUzI1NiJ9.payload.sig"},{"name":"theme","value":"dark"}]}]}`
			if err := os.WriteFile(in.Filename, []byte(payload), 0o600); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("ok"), nil
		},
	})
	lsTool := actool.Build(actool.Spec{
		Name: "mcp__browser__browser_localstorage_list",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text(`{"extra_ls":"ls-val"}`), nil
		},
	})
	ssTool := actool.Build(actool.Spec{
		Name: "mcp__browser__browser_sessionstorage_list",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text(`{"session_nonce":"ss-val"}`), nil
		},
	})

	// Seed RefreshRecipe and run executeBrowserRefresh via Manager-backed context.
	if _, err := pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
		TaskID: task.ID, Name: "user_a", Role: "user", Domain: "app.example.test",
		RefreshRecipe: json.RawMessage(`{"browser_refresh_url":"https://app.example.test/login"}`),
		Status:        "stale",
	}); err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{dir: dataDir, pg: pg, tasks: map[string]*Task{}}
	managersByPG.Store(pg, mgr)
	t.Cleanup(func() { managersByPG.Delete(pg) })

	sm := newSessionManager(pg, nil, nil)
	sm.setBrowserRefreshFn(func(ctx context.Context, _ int64, recipe RefreshRecipe) (map[string]string, map[string]string, error) {
		c, h := harvestBrowserAuthState(ctx, []actool.CoreTool{storageTool, lsTool, ssTool}, recipe.BrowserRefreshURL, recipe)
		return c, h, nil
	})
	ok, err := sm.RefreshProfile(context.Background(), task.ID, "user_a")
	if err != nil || !ok {
		t.Fatalf("RefreshProfile = (%v, %v), want (true, nil)", ok, err)
	}
	if harvestedPath == "" {
		t.Fatal("harvestBrowserAuthState did not pass a filename inside browser-out")
	}
	if _, statErr := os.Stat(harvestedPath); !os.IsNotExist(statErr) {
		t.Fatalf("harvest temp file %q was not cleaned up", harvestedPath)
	}
	updated, err := pg.GetTaskAuthProfile(task.ID, "user_a")
	if err != nil {
		t.Fatal(err)
	}
	var rec RefreshRecipe
	if err := json.Unmarshal(updated.RefreshRecipe, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.LocalStorage["access_token"] == "" || rec.LocalStorage["extra_ls"] != "ls-val" || rec.SessionStorage["session_nonce"] != "ss-val" {
		t.Fatalf("expected local_storage and session_storage persisted in RefreshRecipe, got %+v", rec)
	}

	// A20: browser_cookie_set failure without fallback must return an error.
	failingCookieTool := actool.Build(actool.Spec{
		Name: "mcp__browser__browser_cookie_set",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Errorf("cookie_set unsupported"), nil
		},
	})
	browserCtx := withBrowserOutDir(context.Background(), allowedRoot)
	if n, err := applyProfileToBrowserTools(browserCtx, updated, []actool.CoreTool{failingCookieTool}); err == nil || n != 0 {
		t.Fatalf("expected error from failing browser_cookie_set without fallback, got n=%d err=%v", n, err)
	}

	// With browser_set_storage_state available, failing browser_cookie_set falls back to
	// browser_set_storage_state using an ephemeral file inside browser-out (and removes it).
	setStorageTool := actool.Build(actool.Spec{
		Name: "mcp__browser__browser_set_storage_state",
		Run: func(_ context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Filename string `json:"filename"`
			}
			_ = json.Unmarshal(raw, &in)
			if err := validatePatchrightRoot(in.Filename); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			appliedPath = in.Filename
			b, err := os.ReadFile(in.Filename)
			if err != nil || !strings.Contains(string(b), "cookie-v1") {
				return actool.Errorf("missing cookie in storage state"), nil
			}
			return actool.Text("ok"), nil
		},
	})
	n, err := applyProfileToBrowserTools(browserCtx, updated, []actool.CoreTool{failingCookieTool, setStorageTool})
	if err != nil || n != 1 || appliedPath == "" {
		t.Fatalf("fallback applyProfileToBrowserTools = (%d, %v), appliedPath=%q", n, err, appliedPath)
	}
	if _, statErr := os.Stat(appliedPath); !os.IsNotExist(statErr) {
		t.Fatalf("apply temp file %q was not cleaned up", appliedPath)
	}

	// A14 + A26: traffic_session schema & description expose all new actions and RefreshRecipe fields.
	s := &Server{}
	tsTool := s.toolTrafficSession()
	desc := tsTool.Description()
	for _, want := range []string{"apply_to_browser", "export_cli_env", "browser_refresh_url", "browser_refresh_steps", "local_storage", "session_storage"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("traffic_session description missing %q: %s", want, desc)
		}
	}
	schemaBytes, _ := json.Marshal(tsTool.InputSchema())
	for _, want := range []string{"local_storage", "session_storage", "browser_refresh_url", "browser_refresh_steps"} {
		if !strings.Contains(string(schemaBytes), want) {
			t.Fatalf("traffic_session schema missing %q", want)
		}
	}
}

// A17: Versioned safe refresh updates stale PG tool defaults while preserving custom edits,
// and pgResetTool supports traffic.SeedToolMetas().
func TestVersionedToolRefreshAndResetTrafficSeedMetas(t *testing.T) {
	pg := openScratchPGForServerTest(t, "tool_refresh_b1")
	s := &Server{m: &Manager{pg: pg, tasks: map[string]*Task{}}}
	wireTools(pg, nil, nil)
	s.seedOrchestrationTools()

	// Simulate an older DB where traffic_session, ingest_scan_output had legacy defaults,
	// and traffic_fuzz had a customized description that must be preserved.
	_ = pg.SetSetting("traffic_suite_tools_v2", "false")
	_ = pg.SetSetting("builtin_tools_defaults_v2", "false")
	legacySession := "Manage task-scoped authentication/session profiles ('unauth', 'user_a', 'user_b', 'admin') stored encrypted at rest. Supports action='list' (secret-free summaries), 'upsert', 'capture_from_traffic' (extracts Cookie/Authorization/CSRF headers from a captured from_id), 'verify' (runs validity_oracle), 'refresh' (runs refresh_recipe with singleflight anti-loop protection), and 'delete'. Raw tokens/cookies are never printed back in tool output."
	if err := pg.RefreshToolDefaults("traffic_session", legacySession, json.RawMessage(`{"type":"object","properties":{"action":{"enum":["list","upsert"]}}}`)); err != nil {
		t.Fatal(err)
	}
	if err := pg.RefreshToolDefaults("ingest_scan_output", legacyIngestScanOutputDesc4Formats, json.RawMessage(`{"type":"object","properties":{"format":{"enum":["nmap-xml"]}}}`)); err != nil {
		t.Fatal(err)
	}
	if err := pg.RefreshToolDefaults("traffic_fuzz", "OPERATOR CUSTOM FUZZ DESC", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}

	refreshBuiltinToolDefaultsV2(pg)
	s.upgradeTrafficSuiteToolsV2()

	sessRow, _ := pg.GetTool("traffic_session")
	if sessRow == nil || !strings.Contains(sessRow.Description, "apply_to_browser") || !strings.Contains(string(sessRow.Schema), "local_storage") {
		t.Fatalf("traffic_session was not safely refreshed: %+v", sessRow)
	}
	ingestRow, _ := pg.GetTool("ingest_scan_output")
	if ingestRow == nil || !strings.Contains(ingestRow.Description, "katana-jsonl") || !strings.Contains(string(ingestRow.Schema), "gau-lines") {
		t.Fatalf("ingest_scan_output was not safely refreshed: %+v", ingestRow)
	}
	fuzzRow, _ := pg.GetTool("traffic_fuzz")
	if fuzzRow == nil || fuzzRow.Description != "OPERATOR CUSTOM FUZZ DESC" {
		t.Fatalf("operator-customized traffic_fuzz was overwritten: %+v", fuzzRow)
	}

	// pgResetTool must reset traffic.SeedToolMetas() tools (e.g., traffic_search) instead of 404.
	if err := pg.RefreshToolDefaults("traffic_search", "STALE SEARCH DESC", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/tools/traffic_search/reset", nil)
	req.SetPathValue("key", "traffic_search")
	rec := httptest.NewRecorder()
	s.pgResetTool(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pgResetTool(traffic_search) status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	searchRow, _ := pg.GetTool("traffic_search")
	if searchRow == nil || searchRow.Description != traffic.TrafficSearchDescription {
		t.Fatalf("traffic_search not reset to default: %+v", searchRow)
	}
}

// A18 + A30: egress_health matches custom :port hosts against portless taskHosts,
// and trafficOverviewForTask surfaces AnalyzerStats + GuardAttributions.
func TestTrafficOverviewPortMatchingAnalyzerStatsAndGuardAttributions(t *testing.T) {
	t.Setenv("ARTEX_EGRESS_ADAPTIVE", "1")
	prev := egress.Current().Profile()
	egress.SetProfile(egress.Profile{Name: "test", RPS: 100, Burst: 100, MaxPerHost: 4, MaxGlobal: 10})
	t.Cleanup(func() { egress.SetProfile(prev) })

	hostOnly := "customport-b1.example.test"
	hostWithPort := hostOnly + ":8443"
	g := egress.Current()
	g.PreArm(hostWithPort, "cloudflare")
	g.QuarantineHost(hostWithPort, 2*time.Minute)
	t.Cleanup(func() { g.QuarantineHost(hostWithPort, 0) })

	pg := openScratchPGForServerTest(t, "overview_b1")
	task, err := pg.CreateTask("a18-a30", "check", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	as := pg.Assets()
	assetID, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: hostOnly, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{assetID}) })

	eng := analyzer.New(analyzer.Config{}, nil)
	eng.Stats().Enqueued.Add(4)
	eng.Stats().Analyzed.Add(3)
	eng.Stats().SignalsEmitted.Add(2)

	tg := guard.New()
	tg.Hooks().PostToolUse(context.Background(), "Bash", nil, []byte("HTTP/1.1 403 Forbidden blocked by waf"), false)

	taskIDStr := fmt.Sprintf("%d", task.ID)
	mgr := &Manager{
		pg: pg, assets: as,
		passiveIntel: &passiveIntelBridge{engine: eng},
		tasks:        map[string]*Task{taskIDStr: {ID: taskIDStr, Guard: tg}},
	}
	s := &Server{m: mgr}
	ov := s.trafficOverviewForTask(context.Background(), task.ID)

	foundPortHost := false
	for _, eh := range ov.EgressHealth {
		if eh.Host == hostWithPort && eh.Status == "quarantined" {
			foundPortHost = true
			break
		}
	}
	if !foundPortHost {
		t.Fatalf("expected custom port host %q matched against portless taskHost %q, got %+v", hostWithPort, hostOnly, ov.EgressHealth)
	}
	if ov.AnalyzerStats == nil || ov.AnalyzerStats.Enqueued != 4 || ov.AnalyzerStats.Analyzed != 3 || ov.AnalyzerStats.SignalsEmitted != 2 {
		t.Fatalf("unexpected AnalyzerStats: %+v", ov.AnalyzerStats)
	}
	if ov.GuardAttributions["blocked"] != 1 || ov.GuardAttributions["blocked:Bash"] != 1 {
		t.Fatalf("unexpected GuardAttributions: %+v", ov.GuardAttributions)
	}
}

// A37: taskLLMRuntime.CompactionWindowFor honors withLLMProfilePin.
func TestTaskLLMRuntimeCompactionWindowHonorsPin(t *testing.T) {
	pg := openScratchPGForServerTest(t, "pin_win_b1")

	var createdIDs []int64
	t.Cleanup(func() {
		for _, id := range createdIDs {
			_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
		}
	})
	mkProf := func(suffix, model string, winK int) int64 {
		var id int64
		name := fmt.Sprintf("pin-win-%s-%d", suffix, time.Now().UnixNano())
		if err := pg.QueryRow(`INSERT INTO llm_profiles(name, format, model, api_key, context_window_k) VALUES ($1, 'openai', $2, 'sk-test', $3) RETURNING id`, name, model, winK).Scan(&id); err != nil {
			t.Fatalf("seed profile %s: %v", suffix, err)
		}
		createdIDs = append(createdIDs, id)
		return id
	}

	p1 := mkProf("p1", "gpt-4o", 128)
	p2 := mkProf("p2", "small-local", 16)

	task, err := pg.CreateTask("a37-pin-window", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	m := &Manager{pg: pg, tasks: map[string]*Task{}}
	if _, err := m.ReplaceTaskLLMProfiles(fmt.Sprintf("%d", task.ID), []int64{p1, p2}, 0); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	rt := &taskLLMRuntime{s: s, taskID: fmt.Sprintf("%d", task.ID), agentKey: "worker"}

	if got := rt.CompactionWindowFor(context.Background()); got != 128000 {
		t.Fatalf("unpinned CompactionWindowFor = %d, want 128000", got)
	}
	pinnedCtx := withLLMProfilePin(context.Background(), p2)
	if got := rt.CompactionWindowFor(pinnedCtx); got != 16000 {
		t.Fatalf("pinned CompactionWindowFor = %d, want 16000 (model <32K floor removed + pin honored)", got)
	}
}
