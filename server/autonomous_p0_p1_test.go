package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/skill"
)

func openTestPGForAutonomous(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("ARTEX_PG_DSN not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

func TestCompileCharterPoliciesPopulatesConstraintsRulesAndAuthCap(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("charter compile test", "Password guessing capped at 3 attempts per 15 minutes", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{}}
	s := &Server{m: m}
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)

	charter := db.EngagementCharter{
		Program:               "Mizan Test",
		InScope:               []string{"portal.example.com"},
		OutOfScope:            []string{"waf.example.com", "10.99.0.5"},
		TestingBounds:         []string{"No denial of service", "Allow read-only AD enumeration"},
		DeniedIdentities:      []string{"breakglass.admin@mizan.local"},
		AllowInternalPivoting: true,
		CleanupOnFinish:       true,
	}
	t.Cleanup(func() { egress.Current().SetTaskAuthMaxAttempts(task.ID, 0) })

	// Run twice to verify idempotency.
	s.CompileCharterPolicies(task.ID, th, charter)
	s.CompileCharterPolicies(task.ID, th, charter)

	constraints, err := th.Store.ListConstraints()
	if err != nil {
		t.Fatal(err)
	}
	if len(constraints) != 5 {
		t.Fatalf("constraints count = %d, want 5 (idempotent): %+v", len(constraints), constraints)
	}

	blocks, _, err := pg.Assets().TaskInterceptRulesSplit(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 2 {
		t.Fatalf("task block rules = %d, want 2 (waf.example.com + 10.99.0.5): %+v", len(blocks), blocks)
	}

	// Auth cap extracted from description ("3 attempts") must enforce on egress governor.
	gov := egress.Current()
	for i := range 3 {
		rel, err := gov.Admit(context.Background(), egress.AdmitReq{
			Host: "charter-auth.example", TaskID: task.ID, Lane: egress.LaneSession, AuthKey: "post:/login", IsAuthAttempt: true,
		})
		if err != nil {
			t.Fatalf("auth attempt %d failed: %v", i+1, err)
		}
		rel()
	}
	if _, err := gov.Admit(context.Background(), egress.AdmitReq{
		Host: "charter-auth.example", TaskID: task.ID, Lane: egress.LaneSession, AuthKey: "post:/login", IsAuthAttempt: true,
	}); !errors.Is(err, egress.ErrAuthAttemptBudgetExceeded) {
		t.Fatalf("4th auth attempt err = %v, want ErrAuthAttemptBudgetExceeded", err)
	}

	// Reconcile on charter update: removing an OutOfScope target and TestingBound removes stale charter entries.
	updatedCharter := db.EngagementCharter{
		Program:          "Mizan Test",
		InScope:          []string{"portal.example.com"},
		OutOfScope:       []string{"10.99.0.5"},
		TestingBounds:    []string{"Allow read-only AD enumeration"},
		DeniedIdentities: []string{"breakglass.admin@mizan.local"},
	}
	s.CompileCharterPolicies(task.ID, th, updatedCharter)
	constraints, err = th.Store.ListConstraints()
	if err != nil {
		t.Fatal(err)
	}
	if len(constraints) != 3 {
		t.Fatalf("constraints after charter update = %d, want 3: %+v", len(constraints), constraints)
	}
	blocks, _, err = pg.Assets().TaskInterceptRulesSplit(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].Pattern != "10.99.0.5" {
		t.Fatalf("task block rules after charter update = %+v, want only 10.99.0.5", blocks)
	}
}

func TestCharterStopConditionBlocksDeniedIdentity(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("stop-condition test", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	ic := intercept.New(pg)
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
	th.SetEngagementCharter(db.EngagementCharter{
		DeniedIdentities: []string{"breakglass.admin@mizan.local", "sec-sub-001"},
	})

	g := guard.NewWithInterceptor(ic)
	ctx := intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), th.ID, "worker", nil), th.targetScope(0))

	blocked, reason, _ := g.Hooks().PreToolUse(ctx, "Bash", []byte(`{"command":"az login -u breakglass.admin@mizan.local -p secret"}`))
	if !blocked || !strings.Contains(reason, "CHARTER STOP-CONDITION") {
		t.Fatalf("expected charter stop-condition block, got blocked=%v reason=%q", blocked, reason)
	}

	blocked2, reason2, _ := g.Hooks().PreToolUse(ctx, "Bash", []byte(`{"command":"whoami"}`))
	if blocked2 {
		t.Fatalf("benign command unexpectedly blocked: %q", reason2)
	}

	// URL-encoded and JSON-escaped denied identities, plus user@denied-host, must still be caught.
	blockedEnc, _, _ := g.Hooks().PreToolUse(ctx, "Bash", []byte(`{"command":"curl https://api.example/u/breakglass.admin%40mizan.local"}`))
	if !blockedEnc {
		t.Fatal("expected URL-encoded denied identity to be blocked")
	}
	blockedJSON, _, _ := g.Hooks().PreToolUse(ctx, "Bash", []byte(`{"command":"az login -u breakglass.admin\u0040mizan.local"}`))
	if !blockedJSON {
		t.Fatal("expected JSON-escaped denied identity to be blocked")
	}
	blockedMixed, _, _ := g.Hooks().PreToolUse(ctx, "Bash", []byte(`{"command":"date +%Y && curl https://api.example/u/breakglass\u002eadmin%40mizan.local"}`))
	if !blockedMixed {
		t.Fatal("expected mixed invalid-% + JSON-escaped + URL-encoded denied identity to be blocked")
	}
	blockedAt, _, _ := g.Hooks().PreToolUse(ctx, "Bash", []byte(`{"command":"ssh root@sec-sub-001"}`))
	if !blockedAt {
		t.Fatal("expected user@denied-host to be blocked")
	}

	// Token boundary must respect UTF-8 multibyte letters and hostname/flag delimiters (-, ., @).
	if containsTokenBoundary("caféprod", "prod") {
		t.Fatal("UTF-8 multibyte letter before token must not match boundary")
	}
	if containsTokenBoundary("non-prod.example.com", "prod") {
		t.Fatal("hyphen/dot-delimited hostname must not falsely match token 'prod'")
	}
	if containsTokenBoundary("--no-admin", "admin") {
		t.Fatal("hyphen-delimited CLI flag must not falsely match token 'admin'")
	}
	if containsHostBoundary("scan 10.0.0.100", "10.0.0.1") {
		t.Fatal("host boundary must not match 10.0.0.1 inside 10.0.0.100")
	}
	if containsHostBoundary("https://notexample.com/login", "example.com") {
		t.Fatal("host boundary must not match example.com inside notexample.com")
	}
	if !containsHostBoundary("https://example.com:8443/login", "example.com") {
		t.Fatal("host boundary should match example.com in URL")
	}
}

func TestWorkerStallHookZeroGainTriggersNudgeAndWrapup(t *testing.T) {
	t.Setenv("ARTEX_STALL_ZERO_GAIN_TURNS", "4")
	h := newWorkerStallHook(nil)
	ctx := context.Background()

	// 4 distinct non-writing Bash commands without error -> triggers zero-gain nudge on 5th.
	for i := range 4 {
		in := []byte(`{"command":"curl https://example.com/p` + strconv.Itoa(i) + `"}`)
		if block, msg, _ := h.PreToolUse(ctx, "Bash", in); block {
			t.Fatalf("call %d unexpectedly blocked: %q", i+1, msg)
		}
		h.PostToolUse(ctx, "Bash", in, []byte("200 ok"), false)
	}
	block, msg, _ := h.PreToolUse(ctx, "Bash", []byte(`{"command":"curl https://example.com/p4"}`))
	if !block || msg != stallZeroGainNudge {
		t.Fatalf("5th call: block=%v msg=%q, want stallZeroGainNudge", block, msg)
	}

	// Recording a planted artifact or fact resets the counter cleanly.
	h.PostToolUse(ctx, "record_planted_artifact", []byte(`{}`), []byte(`{"id":1}`), false)
	if block, msg, _ := h.PreToolUse(ctx, "Bash", []byte(`{"command":"curl https://example.com/p5"}`)); block {
		t.Fatalf("call after productive write unexpectedly blocked: %q", msg)
	}

	// Exceeding nudge + stallTurnsAfterNudgeWrap forces wrap-up.
	for i := range 4 {
		in := []byte(`{"command":"probe ` + strconv.Itoa(i) + `"}`)
		h.PostToolUse(ctx, "Bash", in, []byte("ok"), false)
	}
	if block, _, _ := h.PreToolUse(ctx, "Bash", []byte(`{"command":"probe-nudge"}`)); !block {
		t.Fatal("expected nudge block")
	}
	for i := range stallTurnsAfterNudgeWrap {
		h.PostToolUse(ctx, "Bash", []byte(`{"command":"after`+strconv.Itoa(i)+`"}`), []byte("ok"), false)
	}
	if block, msg, _ := h.PreToolUse(ctx, "Bash", []byte(`{"command":"final-probe"}`)); !block || msg != stallWrapupMessage {
		t.Fatalf("expected stallWrapupMessage, got block=%v msg=%q", block, msg)
	}
}

func TestFireToolCallsBatchesMultipleVerifiedFindingsPerTask(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("batch reporter test", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteFindingsByTask(task.ID)
		_ = pg.DeleteTask(task.ID)
	})

	es := pg.Exploration(task.ExplorationID)
	var prevMax int64
	_ = pg.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM activity`).Scan(&prevMax)
	oldState, _ := pg.GetSchedState(schedKeyLastToolCall)
	t.Cleanup(func() { _ = pg.SetSchedState(schedKeyLastToolCall, oldState) })
	_ = pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(prevMax, 10))

	// Create 2 verified findings and 2 corresponding report_finding tool_result activities.
	for i := 1; i <= 2; i++ {
		rec, err := es.RecordFinding(context.Background(), db.RecordFindingInput{
			TaskID:                    task.ID,
			VulnClass:                 "XSS",
			Name:                      "Finding " + strconv.Itoa(i),
			Severity:                  db.SeverityHigh,
			Summary:                   "verified summary " + strconv.Itoa(i),
			Evidence:                  "GET /p" + strconv.Itoa(i),
			InitialVerificationStatus: db.VerificationVerified,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := es.AppendActivity(db.Activity{
			Kind:      "tool_result",
			Tool:      "report_finding",
			ToolUseID: "batch-f-" + strconv.Itoa(i),
			Detail:    "finding recorded: " + strconv.FormatInt(rec.NodeID, 10),
		}); err != nil {
			t.Fatal(err)
		}
	}

	type runCall struct {
		agentKey, title, message string
		taskID                   int64
	}
	var calls []runCall
	sc := &Scheduler{
		pg: pg,
		startRun: func(agentKey, title, message string, taskID int64, _ bool, _, _ string) {
			calls = append(calls, runCall{agentKey: agentKey, title: title, message: message, taskID: taskID})
		},
	}

	sc.fireToolCalls([]*db.AgentTrigger{{
		ID:              9999,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		AgentKey:        "reporter",
		ToolCallMessage: "Write concise report.",
	}})

	if len(calls) != 1 {
		t.Fatalf("expected 1 batched reporter run for 2 verified findings, got %d (%+v)", len(calls), calls)
	}
	if !strings.Contains(calls[0].title, "(2 findings)") || !strings.Contains(calls[0].message, "Finding 1/2") || !strings.Contains(calls[0].message, "Finding 2/2") {
		t.Fatalf("unexpected batched reporter call: title=%q message=%q", calls[0].title, calls[0].message)
	}
}

func TestAutonomousWatchdogAndCleanupOnce(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("watchdog and cleanup test", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	prevUnattended, hadUnattended, _ := pg.GetSetting(settingUnattendedMode)
	t.Cleanup(func() {
		if hadUnattended {
			_ = pg.SetSetting(settingUnattendedMode, prevUnattended)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingUnattendedMode)
		}
	})
	_ = pg.SetBool(settingUnattendedMode, true)

	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{}}
	e := NewEngine(m)
	e.watchdogCheckOverride = 20 * time.Millisecond
	e.watchdogStallOverride = 30 * time.Millisecond

	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
	th.SetEngagementCharter(db.EngagementCharter{CleanupOnFinish: true})

	// Seed an open goal and a blocked transient intent.
	if _, err := th.Store.AddNode(db.KindGoal, map[string]any{"text": "verify target"}, 10, "open", "system", nil); err != nil {
		t.Fatal(err)
	}
	intentID, err := th.Store.AddNode(db.KindIntent, map[string]any{"text": "probe"}, 5, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE exploration_nodes SET state='blocked', blocked_reason=$1 WHERE id=$2`, db.IntentBlockedLLMTransient, intentID); err != nil {
		t.Fatal(err)
	}

	// Simulate stale activity timestamp and run watchdog loop through 2 consecutive
	// stall windows to confirm escalation to chain recovery on the 2nd attempt.
	chainRecovered := 0
	e.SetTaskChainRecovery(func(_ *Task) bool {
		chainRecovered++
		return true
	})
	e.lastAct.Store(th.ID, time.Now().Add(-time.Minute).Unix())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.autonomousWatchdogLoop(ctx, th)
	}()
	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done

	node, err := th.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("watchdog failed to reopen transient blocked intent: node=%+v err=%v", node, err)
	}
	if chainRecovered == 0 {
		t.Fatal("watchdog failed to escalate to recoverTaskChain on consecutive stall")
	}

	// Seed an active planted artifact -> maybeScheduleAutonomousCleanup triggers exactly once.
	if _, err := th.Store.AddNode(db.KindFact, map[string]any{
		"summary":       "Planted webshell",
		"artifact_kind": "webshell",
		"host":          "web01",
		"location":      "/y.ashx",
		"cleanup_cmd":   "rm /y.ashx",
		"status":        "active",
	}, 8, "confirmed", "planted_artifact", nil); err != nil {
		t.Fatal(err)
	}
	if !e.maybeScheduleAutonomousCleanup(th) {
		t.Fatal("expected first maybeScheduleAutonomousCleanup to schedule cleanup intent")
	}
	// While cleanup intent is still open/claimed, keep task open without premature warning.
	if !e.maybeScheduleAutonomousCleanup(th) {
		t.Fatal("maybeScheduleAutonomousCleanup must return true while cleanup intent is still open")
	}
	if warnNode, _ := th.Store.FindLatestNodeByOrigin(db.KindFact, "autonomous_cleanup_warning"); warnNode != nil {
		t.Fatalf("premature autonomous_cleanup_warning while cleanup intent is still open: %+v", warnNode)
	}
	// Once cleanup intent reaches a terminal state with active artifacts remaining, emit warning and allow close.
	cleanupIntent, err := th.Store.FindLatestNodeByOrigin(db.KindIntent, "autonomous_cleanup")
	if err != nil || cleanupIntent == nil {
		t.Fatalf("missing autonomous_cleanup intent: %v", err)
	}
	if _, err := pg.Exec(`UPDATE exploration_nodes SET state='exhausted' WHERE id=$1`, cleanupIntent.ID); err != nil {
		t.Fatal(err)
	}
	if e.maybeScheduleAutonomousCleanup(th) {
		t.Fatal("maybeScheduleAutonomousCleanup must not loop after cleanup intent finishes")
	}
	warnNode, err := th.Store.FindLatestNodeByOrigin(db.KindFact, "autonomous_cleanup_warning")
	if err != nil || warnNode == nil {
		t.Fatalf("expected autonomous_cleanup_warning fact when active artifacts remain after cleanup, got node=%+v err=%v", warnNode, err)
	}
}

func TestPreflightDoctorReportsSecragStatusAndHealsRoles(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("preflight secrag test", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	// Snapshot current secrag state & planner visibility so test restores cleanly.
	var mcpID int64
	var origEnabled bool
	if err := pg.QueryRow(`SELECT id, enabled FROM mcp_servers WHERE name='secrag'`).Scan(&mcpID, &origEnabled); err != nil {
		t.Skipf("secrag mcp row not seeded in test db: %v", err)
	}
	var plannerID int64
	if err := pg.QueryRow(`SELECT id FROM agents WHERE key='planner'`).Scan(&plannerID); err != nil {
		t.Skipf("planner agent missing: %v", err)
	}
	var hadVis bool
	var origVisEnabled bool
	if err := pg.QueryRow(`SELECT enabled FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp' AND resource_id=$2 AND mcp_tool_name=''`, plannerID, mcpID).Scan(&origVisEnabled); err == nil {
		hadVis = true
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`UPDATE mcp_servers SET enabled=$1 WHERE id=$2`, origEnabled, mcpID)
		if hadVis {
			_, _ = pg.Exec(`INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled) VALUES ($1,'mcp',$2,'',$3) ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO UPDATE SET enabled=$3`, plannerID, mcpID, origVisEnabled)
		} else {
			_, _ = pg.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp' AND resource_id=$2 AND mcp_tool_name=''`, plannerID, mcpID)
		}
		pg.InvalidateMCPCache()
	})

	// Enable secrag and delete planner visibility row -> unattended preflight must auto-heal it.
	_, _ = pg.Exec(`UPDATE mcp_servers SET enabled=true WHERE id=$1`, mcpID)
	_, _ = pg.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp' AND resource_id=$2 AND mcp_tool_name=''`, plannerID, mcpID)
	pg.InvalidateMCPCache()
	t.Setenv("ARTEX_SECRAG_AUTOHEAL", "1")

	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, oob: newOOBManager(pg), tasks: map[string]*Task{}}
	defer m.oob.Close()
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)

	RunTaskPreflightDoctor(context.Background(), m, th)

	node, err := th.Store.FindLatestNodeByOrigin(db.KindFact, "preflight")
	if err != nil || node == nil {
		t.Fatalf("missing preflight fact: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if en, _ := payload["secrag_enabled"].(bool); !en {
		t.Fatalf("expected secrag_enabled=true, got %+v", payload)
	}
	healedRaw, _ := json.Marshal(payload["secrag_healed_roles"])
	if !strings.Contains(string(healedRaw), "planner") {
		t.Fatalf("expected planner in secrag_healed_roles, got %s", string(healedRaw))
	}
}

func TestNewEnterpriseSkillsLoadCleanly(t *testing.T) {
	skillsDir := filepath.Join("..", "skills")
	if _, err := os.Stat(skillsDir); err != nil {
		t.Fatalf("skills directory missing: %v", err)
	}
	reg, err := skill.LoadDir(skillsDir)
	if err != nil {
		t.Fatalf("skill.LoadDir(%s): %v", skillsDir, err)
	}
	for _, want := range []string{"ad-adcs-pentest", "cloud-iam-azure-aws", "k8s-cluster-audit", "internal-network-pivoting"} {
		if _, ok := reg.Get(want); !ok {
			t.Fatalf("new skill %q not discovered by skill.LoadDir", want)
		}
	}
}
