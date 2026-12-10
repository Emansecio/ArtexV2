package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestBootstrapAutoCapabilitiesRespectsOptOut(t *testing.T) {
	pg := openTestPGForAutonomous(t)

	// Snapshot original MCP enabled states and bootstrap settings.
	var origSecrag, origBrowser bool
	hasSecragRow := pg.QueryRow(`SELECT enabled FROM mcp_servers WHERE name='secrag'`).Scan(&origSecrag) == nil
	hasBrowserRow := pg.QueryRow(`SELECT enabled FROM mcp_servers WHERE name='browser'`).Scan(&origBrowser) == nil
	if !hasSecragRow || !hasBrowserRow {
		t.Skip("secrag/browser MCP rows not seeded in test db")
	}
	prevSecragSet, hadSecragSet, _ := pg.GetSetting(settingAutoCapSecrag)
	prevBrowserSet, hadBrowserSet, _ := pg.GetSetting(settingAutoCapBrowser)
	t.Cleanup(func() {
		_, _ = pg.Exec(`UPDATE mcp_servers SET enabled=$1 WHERE name='secrag'`, origSecrag)
		_, _ = pg.Exec(`UPDATE mcp_servers SET enabled=$1 WHERE name='browser'`, origBrowser)
		if hadSecragSet {
			_ = pg.SetSetting(settingAutoCapSecrag, prevSecragSet)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingAutoCapSecrag)
		}
		if hadBrowserSet {
			_ = pg.SetSetting(settingAutoCapBrowser, prevBrowserSet)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingAutoCapBrowser)
		}
		pg.InvalidateMCPCache()
	})

	_, _ = pg.Exec(`UPDATE mcp_servers SET enabled=false WHERE name IN ('secrag','browser')`)
	_, _ = pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingAutoCapSecrag, settingAutoCapBrowser)

	m := &Manager{pg: pg}
	// First boot with capabilities present -> both auto-enabled.
	m.bootstrapAutoCapabilitiesWith(true, true)

	var secragOn, browserOn bool
	_ = pg.QueryRow(`SELECT enabled FROM mcp_servers WHERE name='secrag'`).Scan(&secragOn)
	_ = pg.QueryRow(`SELECT enabled FROM mcp_servers WHERE name='browser'`).Scan(&browserOn)
	if !secragOn || !browserOn {
		t.Fatalf("expected both secrag and browser auto-enabled, got secrag=%v browser=%v", secragOn, browserOn)
	}

	// Operator explicitly disables both -> second boot must NOT re-enable them.
	_, _ = pg.Exec(`UPDATE mcp_servers SET enabled=false WHERE name IN ('secrag','browser')`)
	m.bootstrapAutoCapabilitiesWith(true, true)

	_ = pg.QueryRow(`SELECT enabled FROM mcp_servers WHERE name='secrag'`).Scan(&secragOn)
	_ = pg.QueryRow(`SELECT enabled FROM mcp_servers WHERE name='browser'`).Scan(&browserOn)
	if secragOn || browserOn {
		t.Fatalf("bootstrap overwrote operator opt-out: secrag=%v browser=%v", secragOn, browserOn)
	}
}

func TestLLMPoolAutoEnablesWithTwoProfilesAndRespectsOptOut(t *testing.T) {
	pg := openTestPGForAutonomous(t)

	prevVal, hadVal, _ := pg.GetSetting(settingLLMPoolOn)
	t.Cleanup(func() {
		if hadVal {
			_ = pg.SetSetting(settingLLMPoolOn, prevVal)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingLLMPoolOn)
		}
	})
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingLLMPoolOn)

	// Ensure at least 2 LLM profiles exist for the test.
	var createdIDs []int64
	t.Cleanup(func() {
		for _, id := range createdIDs {
			_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
		}
	})
	var existingCount int
	_ = pg.QueryRow(`SELECT COUNT(*) FROM llm_profiles`).Scan(&existingCount)
	for i := existingCount; i < 2; i++ {
		var id int64
		name := fmt.Sprintf("pilar1-pool-test-%d-%d", time.Now().UnixNano(), i)
		if err := pg.QueryRow(`INSERT INTO llm_profiles(name, format, model) VALUES ($1, 'openai', 'gpt-4o-mini') RETURNING id`, name).Scan(&id); err != nil {
			t.Fatalf("seed llm_profile: %v", err)
		}
		createdIDs = append(createdIDs, id)
	}

	m := &Manager{pg: pg}
	if !m.LLMPoolEnabled() {
		t.Fatal("expected LLMPoolEnabled()=true when >=2 profiles exist and setting is unset")
	}
	if err := m.SetLLMPoolEnabled(false); err != nil {
		t.Fatal(err)
	}
	if m.LLMPoolEnabled() {
		t.Fatal("expected LLMPoolEnabled()=false after explicit operator opt-out")
	}
}

func TestNotifyTaskFindingVerifiedWakesActiveTask(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("notify verified test", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	ic := intercept.New(pg)
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{th.ID: th}}
	e := NewEngine(m)
	s := &Server{m: m, engine: e}

	tid := task.ID
	nodeID := int64(777)
	f := &db.DBFinding{
		ID:        99,
		TaskID:    &tid,
		NodeID:    &nodeID,
		Severity:  db.SeverityHigh,
		Name:      "IDOR in /api/orders",
		VulnClass: "idor",
	}

	// Active task receives urgent finding_verified trigger.
	s.notifyTaskFindingVerified(f)
	if !th.hasUrgentTrigger() {
		t.Fatal("expected finding_verified to be an urgent trigger")
	}
	evs := th.drainTriggers()
	if len(evs) != 1 || evs[0].Kind != "finding_verified" || evs[0].IntentID != 99 || !strings.Contains(evs[0].Detail, "IDOR in /api/orders") {
		t.Fatalf("unexpected triggers: %+v", evs)
	}

	// Paused task must NOT be woken.
	e.paused.Store(th.ID, true)
	s.notifyTaskFindingVerified(f)
	if evs := th.drainTriggers(); len(evs) != 0 {
		t.Fatalf("paused task should not receive finding_verified trigger, got %+v", evs)
	}
}

func TestStopLossWaitsForInflightCandidateVerificationAndRescues(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("stoploss verify drain test", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteFindingsByTask(task.ID)
		_ = pg.DeleteTask(task.ID)
	})
	if _, err := pg.Exec(`
UPDATE tasks
   SET status='running',
       stop_loss_seconds=60,
       stop_loss_min_findings=1,
       stop_loss_min_severity='medium',
       stop_loss_require_verified=true,
       stop_loss_action='stop'
 WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}

	es := pg.Exploration(task.ExplorationID)
	rec, err := es.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID:                    task.ID,
		VulnClass:                 "ssrf",
		Name:                      "Blind SSRF",
		Severity:                  db.SeverityHigh,
		Summary:                   "candidate finding awaiting verification",
		Evidence:                  "GET /fetch",
		InitialVerificationStatus: db.VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}

	hasInflight, err := pg.HasInflightCandidateVerification(context.Background(), task.ID)
	if err != nil || !hasInflight {
		t.Fatalf("HasInflightCandidateVerification = (%v, %v), want (true, nil)", hasInflight, err)
	}

	ic := intercept.New(pg)
	th := taskFromPG(task, es, ic)
	th.updateLifecycle(func(st *taskLifecycleState) {
		st.Status = "running"
		st.StopLoss = db.StopLossConfig{
			Seconds:         60,
			MinFindings:     1,
			MinSeverity:     db.SeverityMedium,
			RequireVerified: true,
			Action:          db.StopLossActionStop,
		}
	})
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, tasks: map[string]*Task{strconv.FormatInt(task.ID, 10): th}}
	e := NewEngine(m)
	e.stopLossDrainGraceOverride = 30 * time.Millisecond
	e.stopLossVerifyDrainCapOverride = 2 * time.Second

	// Promote the candidate finding to verified 120ms later (simulating async oracle/auto_verify).
	go func() {
		time.Sleep(120 * time.Millisecond)
		_, _ = pg.ApplyFindingVerificationDecisionForce(context.Background(), rec.FindingID, db.VerificationVerified, 3, "proven by test", nil, "")
	}()

	stopped := e.evaluateAndEnforceStopLoss(context.Background(), th, "time")
	if stopped {
		t.Fatal("stop-loss stopped task instead of waiting for candidate verification to rescue it")
	}
	if lc := th.lifecycleSnapshot(); lc.StopLossCheckedAt == 0 {
		t.Fatal("expected StopLossCheckedAt stamped after rescue")
	}
}
