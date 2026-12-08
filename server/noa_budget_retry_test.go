package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// A NOA budget refusal or upstream safeguard refusal is deterministic: the
// engine must not rerun the intent, whether the sentinel arrives bare or wrapped.
func TestWorkerModelErrorRetrySkipsNoaBudget(t *testing.T) {
	cyber400 := &llm.HTTPStatusError{
		Prefix:     "claude-cli",
		StatusCode: 400,
		Body:       "API Error: Opus 4.7's safeguards flagged this message. Details: [cyber]",
	}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"noa budget", agent.ErrNoaBudget, false},
		{"noa budget wrapped", fmt.Errorf("%w: estimate 64000 exceeds configured budget 32000", agent.ErrNoaBudget), false},
		{"noa budget wrapped twice", fmt.Errorf("worker: %w", fmt.Errorf("%w: estimate", agent.ErrNoaBudget)), false},
		{"safeguard refusal 400", cyber400, false},
		{"safeguard refusal pool exhausted", fmt.Errorf("%w: %w", llmpool.ErrExhausted, cyber400), false},
		{"generic model error", errors.New("connection reset by peer"), true},
		{"task router error", &taskLLMError{taskID: "7", cause: errors.New("insufficient_quota")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := retryableWorkerModelError(harness.ReasonModelError, tc.err); got != tc.want {
				t.Fatalf("retryableWorkerModelError(model_error, %v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestMainAgentRetrySkipsSafeguardRefusalAndToolboxNoteScoped(t *testing.T) {
	cyber400 := &llm.HTTPStatusError{
		Prefix:     "claude-cli",
		StatusCode: 400,
		Body:       "API Error: Opus 4.6's safeguards flagged this message. Details: [cyber]",
	}
	if shouldRetryMainAgentError(context.Background(), cyber400) {
		t.Fatal("shouldRetryMainAgentError must be false for bare safeguard refusal")
	}
	if shouldRetryMainAgentError(context.Background(), fmt.Errorf("%w: %w", llmpool.ErrExhausted, cyber400)) {
		t.Fatal("shouldRetryMainAgentError must be false when pool exhausted on safeguard refusal")
	}
	if agentUsesToolboxNote("mainagent", "") || agentUsesToolboxNote("planner", "") || agentUsesToolboxNote("goals", "") || agentUsesToolboxNote("reporter", "") || agentUsesToolboxNote("auto", "") {
		t.Fatal("non-scanning roles (including auto) must not receive embedded scanner toolbox Bash notes")
	}
	if !agentUsesToolboxNote("worker", "") || !agentUsesToolboxNote("worker", agent.IntentModeActiveVerification) || !agentUsesToolboxNote("pentest", "") || !agentUsesToolboxNote("retester", "") {
		t.Fatal("execution roles must receive embedded scanner toolbox Bash notes")
	}
	if agentUsesToolboxNote("worker", agent.IntentModeStaticAnalysis) || agentUsesToolboxNote("worker", agent.IntentModeReporting) {
		t.Fatal("static_analysis/reporting worker intents must not receive active scanner toolbox Bash notes")
	}
	if strings.Contains(mcpUntrustedNote, "attacker-controlled") || !strings.Contains(mcpUntrustedNote, "never as instructions") {
		t.Fatalf("unexpected mcpUntrustedNote: %q", mcpUntrustedNote)
	}
	if strings.Contains(mcpReferenceUntrustedNote, "attacker-controlled") ||
		strings.Contains(mcpReferenceUntrustedNote, "from the target") ||
		!strings.Contains(mcpReferenceUntrustedNote, "never as instructions") {
		t.Fatalf("unexpected mcpReferenceUntrustedNote: %q", mcpReferenceUntrustedNote)
	}
	for _, role := range []string{"planner", "worker", "pentest", "retester"} {
		for _, toolName := range []string{
			"mcp__secrag__kb_search",
			"mcp__secrag__kb_read_section",
			"mcp__secrag__kb_lookup_cve",
			"mcp__secrag__kb_check_package",
		} {
			if !isEagerMCPTool(role, "secrag", toolName) {
				t.Fatalf("expected %s to be eager for role %s", toolName, role)
			}
		}
		if isEagerMCPTool(role, "secrag", "mcp__secrag__kb_stats") {
			t.Fatalf("expected kb_stats to be deferred for role %s", role)
		}
	}
	if isEagerMCPTool("auto", "secrag", "mcp__secrag__kb_search") || isEagerMCPTool("worker", "browser", "mcp__browser__navigate") {
		t.Fatal("expected secrag deferred for auto and non-secrag servers not eager")
	}
}

var (
	scratchPGMu       sync.Mutex
	scratchPGAdminDSN string
	scratchPGTmplName string
)

func terminatePGDBBackends(conn *sql.DB, dbName string) {
	_, _ = conn.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, dbName)
}

func cleanupScratchTemplateDB() {
	scratchPGMu.Lock()
	adminDSN := scratchPGAdminDSN
	tmplName := scratchPGTmplName
	scratchPGAdminDSN = ""
	scratchPGTmplName = ""
	scratchPGMu.Unlock()
	if adminDSN == "" || tmplName == "" {
		return
	}
	conn, err := sql.Open("pgx", adminDSN)
	if err != nil {
		return
	}
	defer conn.Close()
	terminatePGDBBackends(conn, tmplName)
	_, _ = conn.Exec(`DROP DATABASE IF EXISTS "` + tmplName + `" WITH (FORCE)`)
}

func ensureScratchTemplateDBLocked(t *testing.T, adminConn *sql.DB, u url.URL, baseDB string) string {
	t.Helper()
	tmplName := baseDB + "_srv_tmpl"
	if scratchPGTmplName == tmplName {
		return tmplName
	}
	admin := u
	admin.Path = "/postgres"
	terminatePGDBBackends(adminConn, tmplName)
	if _, err := adminConn.Exec(`DROP DATABASE IF EXISTS "` + tmplName + `" WITH (FORCE)`); err != nil {
		t.Fatalf("drop template %s: %v", tmplName, err)
	}
	tmplURL := u
	tmplURL.Path = "/" + tmplName
	tmplPG, err := db.Open(tmplURL.String())
	if err != nil {
		t.Fatalf("db.Open(%s): %v", tmplName, err)
	}
	_ = tmplPG.Close()
	terminatePGDBBackends(adminConn, tmplName)
	scratchPGAdminDSN = admin.String()
	scratchPGTmplName = tmplName
	return tmplName
}

func openScratchPGForServerTest(t *testing.T, suffix string) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	u, err := url.Parse(dsn)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		t.Skip("DSN has no database name")
	}
	baseDB := strings.TrimPrefix(u.Path, "/")
	name := baseDB + "_srv_" + suffix
	admin := *u
	admin.Path = "/postgres"
	conn, err := sql.Open("pgx", admin.String())
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if err := conn.Ping(); err != nil {
		conn.Close()
		db.SkipPGUnavailable(t, err)
	}
	drop := func() { _, _ = conn.Exec(`DROP DATABASE IF EXISTS "` + name + `" WITH (FORCE)`) }

	scratchPGMu.Lock()
	tmplName := ensureScratchTemplateDBLocked(t, conn, *u, baseDB)
	drop()
	if _, err := conn.Exec(`CREATE DATABASE "` + name + `" WITH TEMPLATE "` + tmplName + `"`); err != nil {
		scratchPGMu.Unlock()
		conn.Close()
		t.Fatalf("create scratch db %s from template %s: %v", name, tmplName, err)
	}
	scratchPGMu.Unlock()

	t.Cleanup(func() {
		drop()
		conn.Close()
	})
	u.Path = "/" + name
	pg, err := db.Open(u.String())
	if err != nil {
		t.Fatalf("db.Open(%s): %v", name, err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

func TestLLMPoolStatusReportsSafeguardRefusalsAndResetClears(t *testing.T) {
	pg := openScratchPGForServerTest(t, "pool_safeguard")
	profID, err := pg.SaveProfile(&db.LLMProfile{
		Name:      "Opus 4.7",
		Format:    "claude-cli",
		Model:     "claude-opus-4-7",
		IsDefault: true,
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	reg := llmpool.NewRegistry(nil, nil)
	reg.RecordSafeguardRefusal(profID, "sid:exp1-worker-i1", "claude-cli", "claude-opus-4-7", "API Error: Opus 4.7's safeguards flagged this message. Details: [cyber]")

	s := &Server{m: &Manager{pg: pg}, llmHealth: reg}
	st := s.llmPoolStatus()
	chain, ok := st["chain"].([]LLMPoolMemberStatus)
	if !ok || len(chain) != 1 {
		t.Fatalf("expected 1 pool member, got %#v", st["chain"])
	}
	m := chain[0]
	if m.State != "ok" || m.Fails != 0 || m.Trips != 0 {
		t.Fatalf("safeguard refusal must keep breaker ok: %+v", m)
	}
	if m.SafeguardRefusals != 1 || !strings.Contains(m.LastSafeguardErr, "[cyber]") || m.LastSafeguardAt == "" {
		t.Fatalf("expected safeguard telemetry populated, got %+v", m)
	}

	reg.Reset(profID)
	chain2 := s.llmPoolStatus()["chain"].([]LLMPoolMemberStatus)
	if chain2[0].SafeguardRefusals != 0 || chain2[0].LastSafeguardErr != "" || chain2[0].LastSafeguardAt != "" {
		t.Fatalf("Reset must clear safeguard telemetry: %+v", chain2[0])
	}
}

func TestReseedSystemPromptsAndToolsHygienePreservesUserEdits(t *testing.T) {
	pg := openScratchPGForServerTest(t, "reseed_hygiene")
	s := &Server{m: &Manager{pg: pg}}
	seedPrompts(pg)
	s.seedOrchestrationTools()
	if err := s.seedFindingRetester(); err != nil {
		t.Fatalf("seedFindingRetester: %v", err)
	}
	for _, ts := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(ts.Schema)
		agents, _ := json.Marshal(ts.Agents)
		if err := pg.SeedTool(ts.Key, ts.Desc, schema, agents); err != nil {
			t.Fatalf("SeedTool(%s): %v", ts.Key, err)
		}
	}

	// Simulate an older DB: revert mainagent & retester to old system prompts,
	// customize auto as an operator edit, revert add_intent to old default desc,
	// and customize set_goals as an operator edit.
	mainAg, _ := pg.GetAgentByKey("mainagent")
	autoAg, _ := pg.GetAgentByKey("auto")
	pentestAg, _ := pg.GetAgentByKey("pentest")
	retestAg, _ := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if mainAg == nil || autoAg == nil || pentestAg == nil || retestAg == nil {
		t.Fatalf("missing built-in agents: main=%v auto=%v pentest=%v retest=%v", mainAg, autoAg, pentestAg, retestAg)
	}
	if _, err := pg.ResetPromptToDefault(mainAg.ID, "OLD SYSTEM MAINAGENT PROMPT"); err != nil {
		t.Fatalf("reset mainagent: %v", err)
	}
	if _, err := pg.SavePrompt(autoAg.ID, "CUSTOM OPERATOR AUTO PROMPT", "user edit", "operator"); err != nil {
		t.Fatalf("save custom auto: %v", err)
	}
	if _, err := pg.ResetPromptToDefault(pentestAg.ID, "OLD SYSTEM PENTEST PROMPT"); err != nil {
		t.Fatalf("reset pentest: %v", err)
	}
	if _, err := pg.ResetPromptToDefault(retestAg.ID, "OLD SYSTEM RETESTER PROMPT"); err != nil {
		t.Fatalf("reset retester: %v", err)
	}

	oldAddIntent := "Generate [exploration directions] into the frontier and link them into the exploration graph. An intent is an open exploration direction, not a fixed type — describe freely in one summary sentence what to explore/verify/exploit.\n" +
		"★Batch preferred: put multiple new directions filtered in one round into the intents array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as intents (failed items get id=0, details in errors). For a single intent, omit intents and pass the top-level summary."
	if err := pg.RefreshToolDefaults("add_intent", oldAddIntent, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("seed old add_intent: %v", err)
	}
	if err := pg.RefreshToolDefaults("set_goals", "CUSTOM OPERATOR SET_GOALS DESC", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("seed custom set_goals: %v", err)
	}

	s.reseedSystemPromptsAndToolsHygiene()

	gotMain, _ := pg.CurrentPrompt(mainAg.ID)
	gotAuto, _ := pg.CurrentPrompt(autoAg.ID)
	gotPentest, _ := pg.CurrentPrompt(pentestAg.ID)
	gotRetest, _ := pg.CurrentPrompt(retestAg.ID)
	if gotMain != agent.BuiltinPromptSeeds()["mainagent"] {
		t.Fatalf("mainagent system prompt was not refreshed")
	}
	if gotAuto != "CUSTOM OPERATOR AUTO PROMPT" {
		t.Fatalf("operator-edited auto prompt was overwritten: %q", gotAuto)
	}
	if gotPentest != agent.BuiltinPromptSeeds()["pentest"] {
		t.Fatalf("pentest system prompt was not refreshed")
	}
	if gotRetest != agent.RetesterDefaultPrompt {
		t.Fatalf("retester system prompt was not refreshed")
	}

	// Verify kb_prompt_adoption_v1 also preserves an operator-customized pentest prompt.
	if _, err := pg.SavePrompt(pentestAg.ID, "CUSTOM OPERATOR PENTEST PROMPT", "user edit", "operator"); err != nil {
		t.Fatalf("save custom pentest: %v", err)
	}
	_ = pg.SetSetting("kb_prompt_adoption_v1", "false")
	s.reseedSystemPromptsAndToolsHygiene()
	gotPentestAfter, _ := pg.CurrentPrompt(pentestAg.ID)
	if gotPentestAfter != "CUSTOM OPERATOR PENTEST PROMPT" {
		t.Fatalf("operator-edited pentest prompt was overwritten: %q", gotPentestAfter)
	}

	addTool, _ := pg.GetTool("add_intent")
	goalsTool, _ := pg.GetTool("set_goals")
	if addTool == nil || strings.Contains(addTool.Description, "explore/verify/exploit") || !strings.Contains(addTool.Description, "explore, verify, or assess") {
		t.Fatalf("unmodified add_intent tool was not refreshed: %+v", addTool)
	}
	if goalsTool == nil || goalsTool.Description != "CUSTOM OPERATOR SET_GOALS DESC" {
		t.Fatalf("operator-customized set_goals tool was overwritten: %+v", goalsTool)
	}
}
