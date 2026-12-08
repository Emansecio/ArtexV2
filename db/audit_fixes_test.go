package db

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
)

func TestCacheGraphWriteTableIncludesTaskRelations(t *testing.T) {
	if !graphWriteTable.MatchString(`INSERT INTO task_relations(task_id, source_task_id) VALUES (1, 2)`) {
		t.Fatal("graphWriteTable must match task_relations writes")
	}
	if graphWriteTable.MatchString(`INSERT INTO exploration_sources(task_id) VALUES (1)`) {
		t.Fatal("graphWriteTable must not reference non-existent exploration_sources")
	}
	d := &DB{}
	v0 := d.GraphVersion()
	d.invalidateConfigFor(`DELETE FROM task_relations WHERE task_id = 1`)
	if v1 := d.GraphVersion(); v1 <= v0 {
		t.Fatalf("expected graph version bump on task_relations DML: before=%d after=%d", v0, v1)
	}
}

func TestBuiltinsDigestReflectsSkillVisibility(t *testing.T) {
	before := builtinsDigest()
	orig := append([]string(nil), builtinSkillVisibility["api-recon"]...)
	t.Cleanup(func() {
		builtinSkillVisibility["api-recon"] = orig
	})
	builtinSkillVisibility["api-recon"] = append(append([]string(nil), orig...), "planner")
	after := builtinsDigest()
	if before == after {
		t.Fatal("builtinsDigest did not change when builtinSkillVisibility changed")
	}
}

func TestTaskOutcomeCompanyScopeAndAllRetestVerdicts(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	var scopeCompanyID, legacyCompanyID int64
	uniq := time.Now().UnixNano()
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ($1, $2) RETURNING id`,
		fmt.Sprintf("outcome-scope-%d", uniq), fmt.Sprintf("outcome-scope-%d", uniq)).Scan(&scopeCompanyID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ($1, $2) RETURNING id`,
		fmt.Sprintf("outcome-legacy-%d", uniq), fmt.Sprintf("outcome-legacy-%d", uniq)).Scan(&legacyCompanyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM companies WHERE id IN ($1, $2)`, scopeCompanyID, legacyCompanyID)
	})

	taskScoped, err := d.CreateTaskWithOptions("outcome scope", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskLegacy, err := d.CreateTaskWithOptions("outcome legacy", "goal", TaskCreateOptions{})
	if err != nil {
		_ = d.DeleteTask(taskScoped.ID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(taskScoped.ID)
		_, _ = d.DeleteFindingsByTask(taskLegacy.ID)
		_ = d.DeleteTask(taskScoped.ID)
		_ = d.DeleteTask(taskLegacy.ID)
	})

	// Real tasks store company association in task_scope(kind='company') while tasks.company_id is NULL.
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, company_id, source) VALUES ($1, 'company', $2, 'manual')`,
		taskScoped.ID, scopeCompanyID); err != nil {
		t.Fatal(err)
	}
	// Legacy fallback uses tasks.company_id when no task_scope company exists.
	if _, err := d.Exec(`UPDATE tasks SET company_id=$2 WHERE id=$1`, taskLegacy.ID, legacyCompanyID); err != nil {
		t.Fatal(err)
	}

	verdicts := []string{"reproduced", "fixed", "inconclusive", "false_positive", "duplicate", "needs_review"}
	for i, v := range verdicts {
		fid, err := d.AddFinding(taskScoped.ID, 0, "sqli", fmt.Sprintf("f-%d", i), SeverityHigh, "s", "e", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO finding_retests(finding_id, status, verdict, snapshot) VALUES ($1, 'completed', $2, '{}'::jsonb)`, fid, v); err != nil {
			t.Fatal(err)
		}
	}

	got, err := d.TaskOutcome(context.Background(), taskScoped.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CompanyID != scopeCompanyID {
		t.Fatalf("scoped task company_id=%d, want %d", got.CompanyID, scopeCompanyID)
	}
	wantRetests := TaskOutcomeRetests{
		Reproduced: 1, Fixed: 1, Inconclusive: 1,
		FalsePositive: 1, Duplicate: 1, NeedsReview: 1,
	}
	if got.Retests != wantRetests {
		t.Fatalf("retests=%+v, want %+v", got.Retests, wantRetests)
	}

	gotLegacy, err := d.TaskOutcome(context.Background(), taskLegacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotLegacy.CompanyID != legacyCompanyID {
		t.Fatalf("legacy task company_id=%d, want %d", gotLegacy.CompanyID, legacyCompanyID)
	}
}

func TestDeleteTaskCascadeCleansAssetsTaskIDsOutboxAndLLMContext(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTaskWithOptions("delete leak check", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("del-leak-%d.example", task.ID),
		TaskID: task.ID,
	})
	if err != nil {
		_ = d.DeleteTask(task.ID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
		_, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM llm_context WHERE task_id=$1`, fmt.Sprint(task.ID))
	})

	if _, err := d.Exec(`INSERT INTO activity_outbox(exploration_id, payload) VALUES ($1, '{}'::jsonb)`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMContext(&LLMContext{TaskID: fmt.Sprint(task.ID), Worker: "worker", Model: "m", Status: "ok"}); err != nil {
		t.Fatal(err)
	}

	res, err := d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.AssetsDeleted != 0 || res.AssetsDetached < 1 {
		t.Fatalf("deleteAssets=false result = %+v, want AssetsDeleted=0 AssetsDetached>=1", res)
	}

	var hasTaskID bool
	if err := d.QueryRow(`SELECT $2 = ANY(task_ids) FROM assets WHERE id=$1`, assetID, task.ID).Scan(&hasTaskID); err != nil {
		t.Fatal(err)
	}
	if hasTaskID {
		t.Fatalf("assets.task_ids still contains deleted task %d when deleteAssets=false", task.ID)
	}
	var outboxCount, ctxCount int
	if err := d.QueryRow(`SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, task.ExplorationID).Scan(&outboxCount); err != nil || outboxCount != 0 {
		t.Fatalf("activity_outbox count=%d err=%v, want 0", outboxCount, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_context WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&ctxCount); err != nil || ctxCount != 0 {
		t.Fatalf("llm_context count=%d err=%v, want 0", ctxCount, err)
	}
}

func TestTaskArchiveRoundTripAllTaskScopedTablesAndVerificationStats(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTaskWithOptions("archive full tables", "goal", TaskCreateOptions{Name: "p0-18-full"})
	if err != nil {
		t.Fatal(err)
	}
	uniq := time.Now().UnixNano()
	var keptLessonID, deletedLessonID int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key, kind, cue, action) VALUES ($1, 'positive', 'cue1', 'act1') RETURNING id`,
		fmt.Sprintf("p0-18-keep-%d", uniq)).Scan(&keptLessonID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key, kind, cue, action) VALUES ($1, 'caution', 'cue2', 'act2') RETURNING id`,
		fmt.Sprintf("p0-18-del-%d", uniq)).Scan(&deletedLessonID); err != nil {
		t.Fatal(err)
	}
	globalRule, err := d.CreateTrafficRewriteRule(TrafficRewriteRule{
		Name: fmt.Sprintf("global-rule-%d", uniq), Phase: "request",
		Matchers: json.RawMessage(`{"host":"global.example"}`),
		Actions:  json.RawMessage(`[{"type":"set_header","name":"X-G","value":"1"}]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	globalHook, err := d.CreateTrafficTamperHook(TrafficTamperHook{
		Name: fmt.Sprintf("global-hook-%d", uniq), Phase: "request",
		Matchers: json.RawMessage(`{"host":"global.example"}`),
		Source:   "package hook\nfunc Mutate() {}\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN ($1, $2)`, keptLessonID, deletedLessonID)
		_ = d.DeleteTrafficRewriteRule(globalRule.ID)
		_ = d.DeleteTrafficTamperHook(globalHook.ID)
		_, _ = d.Exec(`DELETE FROM target_pins WHERE task_id=$1`, task.ID)
	})

	// 1. task_auth_profiles (encrypted cookies/headers/refresh_recipe)
	if _, err := d.UpsertTaskAuthProfile(TaskAuthProfile{
		TaskID: task.ID, Name: "admin-sess", Role: "admin", Domain: "app.example",
		Cookies:        map[string]string{"sid": "secret-cookie-val"},
		Headers:        map[string]string{"Authorization": "Bearer secret-tok"},
		ValidityOracle: json.RawMessage(`{"status":200}`),
		RefreshRecipe:  json.RawMessage(`{"url":"https://app.example/refresh","secret":"top"}`),
		Status:         "valid",
	}); err != nil {
		t.Fatal(err)
	}
	// 2. oob_correlations & oob_interactions (encrypted raw_request_enc)
	if _, err := d.CreateOOBCorrelation(OOBCorrelation{
		TaskID: task.ID, CorrID: "corr-1", FQDN: "corr-1.oast.example", Param: "cb", VulnClass: "ssrf",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordOOBInteraction(OOBInteraction{
		TaskID: task.ID, CorrID: "corr-1", Protocol: "http", RemoteAddr: "198.51.100.1",
		RawRequest: "GET /secret-callback HTTP/1.1\r\nAuthorization: Basic c2VjcmV0\r\n\r\n",
		Summary:    "http callback",
	}); err != nil {
		t.Fatal(err)
	}
	// 3. task-scoped traffic_rewrite_rules
	taskRule, err := d.CreateTaskRewriteRule(task.ID, TrafficRewriteRule{
		Name: "task-rule", Phase: "request", Enabled: true,
		Matchers: json.RawMessage(`{"host":"target.example"}`),
		Actions:  json.RawMessage(`[{"type":"set_header","name":"X-Task","value":"secret-hdr"}]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	// 4. task-scoped traffic_tamper_hooks + traffic_tamper_hook_versions
	taskHook, err := d.CreateTaskTamperHook(task.ID, TrafficTamperHook{
		Name: "task-hook", Phase: "response", Enabled: true,
		Matchers: json.RawMessage(`{"host":"target.example"}`),
		Source:   "package hook\nconst key = \"secret-hmac-key\"\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 5. task_credentials (encrypted password)
	if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "app.example", Username: "alice", Password: "super-secret-password", Source: "user", Note: "test",
	}); err != nil {
		t.Fatal(err)
	}
	// 6. task_intercept_rules
	if _, err := d.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1, true, 'allow', 'exact_domain', 'app.example', 'allowed')`, task.ID); err != nil {
		t.Fatal(err)
	}
	// 7. coverage_ledger & coverage_ledger_history
	if _, err := d.Exec(`INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome, evidence, worker) VALUES ($1, '/api/login', 'sqli', 'no_issue_found', 'tested', 'worker')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO coverage_ledger_history(task_id, surface, risk_area, outcome, evidence, worker) VALUES ($1, '/api/login', 'sqli', 'no_issue_found', 'tested', 'worker')`, task.ID); err != nil {
		t.Fatal(err)
	}
	// 8. main_sessions
	if _, err := d.Exec(`INSERT INTO main_sessions(exploration_id, seq) VALUES ($1, 1)`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	// 9. rsi_lesson_usage
	if _, err := d.Exec(`INSERT INTO rsi_lesson_usage(lesson_id, task_id, mode) VALUES ($1, $3, 'inject'), ($2, $3, 'shadow')`, keptLessonID, deletedLessonID, task.ID); err != nil {
		t.Fatal(err)
	}
	// 10. activity_outbox & 11. llm_context
	if _, err := d.Exec(`INSERT INTO activity_outbox(exploration_id, payload) VALUES ($1, '{"kind":"note"}'::jsonb)`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMContext(&LLMContext{TaskID: fmt.Sprint(task.ID), Worker: "planner", Model: "m", InputTokens: 42, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	// 12. active target_pins row
	if _, err := d.Exec(`INSERT INTO target_pins(task_id, host, port, pinned_ips, status) VALUES ($1, 'app.example', 443, ARRAY['93.184.216.34'], 'active')`, task.ID); err != nil {
		t.Fatal(err)
	}
	// Findings with distinct verification_status values to verify archived FindingStats (P1-35b)
	for _, st := range []struct{ verif, status string }{
		{"verified", FindingConfirmed},
		{"candidate", FindingPending},
		{"needs_review", FindingPending},
		{"unverified", FindingPending},
		{"false_positive", FindingFalsePositive},
	} {
		fid, err := d.AddFinding(task.ID, 0, fmt.Sprintf("p1-35b-%d", uniq), "f-"+st.verif, SeverityHigh, "s", "e", "w", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET verification_status=$2, status=$3 WHERE id=$1`, fid, st.verif, st.status); err != nil {
			t.Fatal(err)
		}
	}

	beforeStats, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}

	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/p0-18-full.tar.zst", "sha", 10, 5); err != nil {
		t.Fatal(err)
	}

	// Verify compaction cleared all task-scoped rows and revoked active pins while preserving global rules/hooks.
	for _, chk := range []struct {
		name string
		sql  string
		arg  any
	}{
		{"task_auth_profiles", `SELECT count(*) FROM task_auth_profiles WHERE task_id=$1`, task.ID},
		{"oob_correlations", `SELECT count(*) FROM oob_correlations WHERE task_id=$1`, task.ID},
		{"oob_interactions", `SELECT count(*) FROM oob_interactions WHERE task_id=$1`, task.ID},
		{"traffic_rewrite_rules", `SELECT count(*) FROM traffic_rewrite_rules WHERE task_id=$1`, task.ID},
		{"traffic_tamper_hooks", `SELECT count(*) FROM traffic_tamper_hooks WHERE task_id=$1`, task.ID},
		{"traffic_tamper_hook_versions", `SELECT count(*) FROM traffic_tamper_hook_versions WHERE hook_id=$1`, taskHook.ID},
		{"task_credentials", `SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID},
		{"task_intercept_rules", `SELECT count(*) FROM task_intercept_rules WHERE task_id=$1`, task.ID},
		{"coverage_ledger", `SELECT count(*) FROM coverage_ledger WHERE task_id=$1`, task.ID},
		{"coverage_ledger_history", `SELECT count(*) FROM coverage_ledger_history WHERE task_id=$1`, task.ID},
		{"main_sessions", `SELECT count(*) FROM main_sessions WHERE exploration_id=$1`, task.ExplorationID},
		{"rsi_lesson_usage", `SELECT count(*) FROM rsi_lesson_usage WHERE task_id=$1`, task.ID},
		{"activity_outbox", `SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, task.ExplorationID},
		{"llm_context", `SELECT count(*) FROM llm_context WHERE task_id=$1`, fmt.Sprint(task.ID)},
	} {
		var n int
		if err := d.QueryRow(chk.sql, chk.arg).Scan(&n); err != nil || n != 0 {
			t.Fatalf("after compaction %s=%d err=%v, want 0", chk.name, n, err)
		}
	}
	// Active target pins stay on the archived stub (revoked on hard delete / stub delete).
	var activePins int
	if err := d.QueryRow(`SELECT count(*) FROM target_pins WHERE task_id=$1 AND status='active'`, task.ID).Scan(&activePins); err != nil || activePins != 1 {
		t.Fatalf("active target_pins while archived=%d err=%v, want 1", activePins, err)
	}
	if _, err := d.GetTrafficRewriteRule(globalRule.ID); err != nil {
		t.Fatalf("global rewrite rule was affected by task archive compaction: %v", err)
	}
	if _, err := d.GetTrafficTamperHook(globalHook.ID); err != nil {
		t.Fatalf("global tamper hook was affected by task archive compaction: %v", err)
	}

	// Verify FindingStats preserves all 5 verification_status counts while archived.
	archivedStats, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	if archivedStats.Verified != beforeStats.Verified ||
		archivedStats.Candidate != beforeStats.Candidate ||
		archivedStats.NeedsReview != beforeStats.NeedsReview ||
		archivedStats.Unverified != beforeStats.Unverified ||
		archivedStats.FalsePositive != beforeStats.FalsePositive {
		t.Fatalf("FindingStats drifted while archived: before=%+v archived=%+v", beforeStats, archivedStats)
	}

	// Delete one RSI lesson while archived to verify graceful warning + skip on restore.
	if _, err := d.Exec(`DELETE FROM rsi_lessons WHERE id=$1`, deletedLessonID); err != nil {
		t.Fatal(err)
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	warnings, err := d.RestoreTaskArchive(archive.ID, snapshot, 0)
	if err != nil {
		t.Fatalf("RestoreTaskArchive: %v", err)
	}
	foundLessonWarn := false
	for _, w := range warnings {
		if strings.Contains(w, fmt.Sprintf("RSI lesson %d has been deleted", deletedLessonID)) {
			foundLessonWarn = true
		}
	}
	if !foundLessonWarn {
		t.Fatalf("expected deleted RSI lesson warning, got %v", warnings)
	}

	// Verify restored secrets decrypt properly through typed getters.
	prof, err := d.GetTaskAuthProfile(task.ID, "admin-sess")
	if err != nil || prof.Cookies["sid"] != "secret-cookie-val" || prof.Headers["Authorization"] != "Bearer secret-tok" || !strings.Contains(string(prof.RefreshRecipe), "top") {
		t.Fatalf("restored task_auth_profiles mismatch: %+v err=%v", prof, err)
	}
	corrs, err := d.ListOOBCorrelations(task.ID, 10)
	if err != nil || len(corrs) != 1 || corrs[0].CorrID != "corr-1" {
		t.Fatalf("restored oob_correlations mismatch: %+v err=%v", corrs, err)
	}
	interacts, err := d.ListOOBInteractions(task.ID, "", false, 10)
	if err != nil || len(interacts) != 1 || !strings.Contains(interacts[0].RawRequest, "Basic c2VjcmV0") {
		t.Fatalf("restored oob_interactions mismatch: %+v err=%v", interacts, err)
	}
	rules, err := d.ListTaskRewriteRules(task.ID)
	if err != nil || len(rules) != 1 || rules[0].ID != taskRule.ID || !strings.Contains(string(rules[0].Actions), "secret-hdr") {
		t.Fatalf("restored traffic_rewrite_rules mismatch: %+v err=%v", rules, err)
	}
	hooks, err := d.ListTaskTamperHooks(task.ID)
	if err != nil || len(hooks) != 1 || hooks[0].ID != taskHook.ID || !strings.Contains(hooks[0].Source, "secret-hmac-key") {
		t.Fatalf("restored traffic_tamper_hooks mismatch: %+v err=%v", hooks, err)
	}
	vers, err := d.ListTrafficTamperHookVersions(taskHook.ID)
	if err != nil || len(vers) != 1 || !strings.Contains(vers[0].Source, "secret-hmac-key") {
		t.Fatalf("restored traffic_tamper_hook_versions mismatch: %+v err=%v", vers, err)
	}
	creds, err := d.TaskCredentials(task.ID)
	if err != nil || len(creds) != 1 || creds[0].Password != "super-secret-password" {
		t.Fatalf("restored task_credentials mismatch: %+v err=%v", creds, err)
	}
	for _, chk := range []struct {
		name string
		sql  string
		arg  any
	}{
		{"task_intercept_rules", `SELECT count(*) FROM task_intercept_rules WHERE task_id=$1`, task.ID},
		{"coverage_ledger", `SELECT count(*) FROM coverage_ledger WHERE task_id=$1`, task.ID},
		{"coverage_ledger_history", `SELECT count(*) FROM coverage_ledger_history WHERE task_id=$1`, task.ID},
		{"main_sessions", `SELECT count(*) FROM main_sessions WHERE exploration_id=$1`, task.ExplorationID},
		{"rsi_lesson_usage", `SELECT count(*) FROM rsi_lesson_usage WHERE task_id=$1 AND lesson_id=$2`, keptLessonID},
		{"activity_outbox", `SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, task.ExplorationID},
		{"llm_context", `SELECT count(*) FROM llm_context WHERE task_id=$1`, fmt.Sprint(task.ID)},
	} {
		var n int
		var qerr error
		if chk.name == "rsi_lesson_usage" {
			qerr = d.QueryRow(chk.sql, task.ID, chk.arg).Scan(&n)
		} else {
			qerr = d.QueryRow(chk.sql, chk.arg).Scan(&n)
		}
		if qerr != nil || n != 1 {
			t.Fatalf("after restore %s=%d err=%v, want 1", chk.name, n, qerr)
		}
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatalf("CompleteTaskArchiveRestore: %v", err)
	}
}

func TestDeleteTaskArchiveStubCleansOutboxAndLLMContext(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTaskWithOptions("delete stub outbox", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM llm_context WHERE task_id=$1`, fmt.Sprint(task.ID))
		_, _ = d.Exec(`DELETE FROM target_pins WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	if _, err := d.Exec(`INSERT INTO target_pins(task_id, host, port, pinned_ips, status) VALUES ($1, 'stub-del.example', 443, ARRAY['93.184.216.34'], 'active')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snap, "/tmp/del-stub.tar.zst", "sha", 1, 1); err != nil {
		t.Fatal(err)
	}
	// Seed late outbox & llm_context rows while archived, then delete the stub.
	if _, err := d.Exec(`INSERT INTO activity_outbox(exploration_id, payload) VALUES ($1, '{}'::jsonb)`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMContext(&LLMContext{TaskID: fmt.Sprint(task.ID), Worker: "w", Model: "m", Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveDelete(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTaskArchiveStub(archive.ID); err != nil {
		t.Fatal(err)
	}
	var outboxCount, ctxCount, activePins int
	if err := d.QueryRow(`SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, task.ExplorationID).Scan(&outboxCount); err != nil || outboxCount != 0 {
		t.Fatalf("activity_outbox after DeleteTaskArchiveStub = %d err=%v, want 0", outboxCount, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_context WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&ctxCount); err != nil || ctxCount != 0 {
		t.Fatalf("llm_context after DeleteTaskArchiveStub = %d err=%v, want 0", ctxCount, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM target_pins WHERE task_id=$1 AND status='active'`, task.ID).Scan(&activePins); err != nil || activePins != 0 {
		t.Fatalf("active target_pins after DeleteTaskArchiveStub = %d err=%v, want 0", activePins, err)
	}
}

func TestEnsureLLMUsageTableIncludesTTFT(t *testing.T) {
	dsn := scratchDSN(t, "usage_ttft")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	if _, err := d.Exec(`DROP TABLE llm_usage`); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("EnsureLLMUsageTable: %v", err)
	}
	ttft := 123
	if err := d.InsertLLMUsage(&LLMUsage{
		TaskID: "ttft-check", Worker: "worker", Model: "m", ProfileName: "p",
		LatencyMs: 500, TTFTMs: &ttft, InputTokens: 10, OutputTokens: 5, Status: "ok",
	}); err != nil {
		t.Fatalf("InsertLLMUsage after EnsureLLMUsageTable: %v", err)
	}
	var gotTTFT int
	if err := d.QueryRow(`SELECT ttft_ms FROM llm_usage WHERE task_id='ttft-check'`).Scan(&gotTTFT); err != nil || gotTTFT != ttft {
		t.Fatalf("ttft_ms=%d err=%v, want %d", gotTTFT, err, ttft)
	}
}

func TestSaveProfileNotFoundAndAtomicPrices(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	if _, err := d.SaveProfile(&LLMProfile{
		ID: 999999999, Name: "nonexistent-profile", Format: "openai", Model: "m",
	}); !errors.Is(err, ErrLLMProfileNotFound) {
		t.Fatalf("updating missing profile returned %v, want ErrLLMProfileNotFound", err)
	}

	name := fmt.Sprintf("atomic-price-%d", time.Now().UnixNano())
	id, err := d.SaveProfile(&LLMProfile{
		Name: name, Format: "openai", Model: "m", APIKey: "k",
		PriceInputPerM: 1.5, PriceOutputPerM: 3.0, PriceCacheReadPerM: 0.2, PriceCacheWritePerM: 0.4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	got, err := d.ProfileByID(id)
	if err != nil || got == nil {
		t.Fatalf("ProfileByID: %+v err=%v", got, err)
	}
	if got.PriceInputPerM != 1.5 || got.PriceOutputPerM != 3.0 || got.PriceCacheReadPerM != 0.2 || got.PriceCacheWritePerM != 0.4 {
		t.Fatalf("saved prices mismatch: %+v", got)
	}
}

func TestDeleteConversationsCleansPendingChatTurns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	c1, err := d.CreateConversation("auto", "pending-del-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := d.CreateConversation("auto", "pending-del-2", nil)
	if err != nil {
		_ = d.DeleteConversation(c1.ID)
		t.Fatal(err)
	}
	k1 := fmt.Sprintf("conv-del-1-%d", c1.ID)
	k2 := fmt.Sprintf("conv-del-2-%d", c2.ID)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM pending_chat_turns WHERE scope_key IN ($1, $2)`, k1, k2)
		_ = d.DeleteConversation(c1.ID)
		_ = d.DeleteConversation(c2.ID)
	})
	if _, err := d.Exec(`INSERT INTO pending_chat_turns(scope_key, conv_id, agent_msg) VALUES ($1, $2, 'm1'), ($3, $4, 'm2')`, k1, c1.ID, k2, c2.ID); err != nil {
		t.Fatal(err)
	}

	if err := d.DeleteConversation(c1.ID); err != nil {
		t.Fatal(err)
	}
	var cnt int
	if err := d.QueryRow(`SELECT count(*) FROM pending_chat_turns WHERE conv_id=$1`, c1.ID).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("pending_chat_turns after DeleteConversation = %d err=%v, want 0", cnt, err)
	}
	if _, err := d.DeleteConversations([]int64{c2.ID}); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM pending_chat_turns WHERE conv_id=$1`, c2.ID).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("pending_chat_turns after DeleteConversations = %d err=%v, want 0", cnt, err)
	}
}

func TestDigestBatchModeAndNextAttemptFilter(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	rtCh := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	dgCh := newTestChannel(t, d, notify.KindDingTalk, NotifyModeDigest, `{}`)
	addTestEvent(t, d, notify.EventFindingCreated, 99001, notify.Snapshot{Severity: "high"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE notification_deliveries SET created_at = now() - interval '2 hours' WHERE channel_id IN ($1, $2)`, rtCh.ID, dgCh.ID); err != nil {
		t.Fatal(err)
	}

	// Realtime channel must never be treated as a digest batch.
	due, err := d.DigestBatchDue(ctx, rtCh.ID, 30*time.Minute)
	if err != nil || due {
		t.Fatalf("realtime channel DigestBatchDue = %v err=%v, want false", due, err)
	}
	if claimed, err := d.ClaimDigestBatch(ctx, rtCh.ID, 10, time.Minute); err != nil || len(claimed) != 0 {
		t.Fatalf("realtime channel ClaimDigestBatch = %d err=%v, want 0", len(claimed), err)
	}

	// Digest channel in backoff (next_attempt_at in future) must not be reported due.
	if _, err := d.Exec(`UPDATE notification_deliveries SET next_attempt_at = now() + interval '10 minutes' WHERE channel_id=$1`, dgCh.ID); err != nil {
		t.Fatal(err)
	}
	due, err = d.DigestBatchDue(ctx, dgCh.ID, 30*time.Minute)
	if err != nil || due {
		t.Fatalf("backed-off digest channel DigestBatchDue = %v err=%v, want false", due, err)
	}
}

func TestSchemaSyncFreshConstraintsAndIdempotentSeeders(t *testing.T) {
	dsn := scratchDSN(t, "schema_sync")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Verify no redundant NOT VALID check constraints exist on fresh installs.
	var notValid int
	if err := d.QueryRow(`SELECT count(*) FROM pg_constraint
		WHERE conrelid IN ('agents'::regclass, 'task_intercept_rules'::regclass)
		  AND contype = 'c' AND NOT convalidated`).Scan(&notValid); err != nil || notValid != 0 {
		t.Fatalf("fresh install has %d NOT VALID check constraints (err=%v), want 0", notValid, err)
	}

	// Re-running the 3 intercept seeders after clearing their setting flags must not create duplicates.
	var beforeRules, beforeAssetRules int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules`).Scan(&beforeRules); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM asset_intercept_rules`).Scan(&beforeAssetRules); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key IN ('intercept_default_rules_v1','intercept_default_rules_v2','asset_intercept_default_rules_v1')`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV2(); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		t.Fatal(err)
	}
	var afterRules, afterAssetRules int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules`).Scan(&afterRules); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM asset_intercept_rules`).Scan(&afterAssetRules); err != nil {
		t.Fatal(err)
	}
	if afterRules != beforeRules || afterAssetRules != beforeAssetRules {
		t.Fatalf("re-seeding duplicated rules: intercept %d->%d, asset %d->%d", beforeRules, afterRules, beforeAssetRules, afterAssetRules)
	}
}

func TestInitSecretsChecksRetestSnapshotBeforeBackfill(t *testing.T) {
	dsn := scratchDSN(t, "secret_retest_chk")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Seed a plaintext secret setting and a wrong-key sealed retest snapshot.
	if _, err := d.Exec(`INSERT INTO settings(key, value) VALUES ('global_proxy', 'http://u:plainpass@proxy.example:8080')
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("secret check", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "sqli", "f", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	wrongBox, _ := newSecretBox([]byte("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"))
	badAuth, err := wrongBox.seal(colAssetAuth, `{"type":"basic","password":"p"}`)
	if err != nil {
		t.Fatal(err)
	}
	badSnap := fmt.Sprintf(`{"finding":{"id":%d},"assets":[{"id":1,"auth":[%s]}]}`, fid, badAuth)
	if _, err := d.Exec(`INSERT INTO finding_retests(finding_id, status, snapshot) VALUES ($1, 'completed', $2::jsonb)`, fid, badSnap); err != nil {
		t.Fatal(err)
	}

	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	err = d.InitSecrets(t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "secret key check") {
		t.Fatalf("expected InitSecrets key check failure on finding_retests.snapshot, got %v", err)
	}
	// Plaintext setting must remain untouched (backfill must NOT have run before the key check failed).
	var rawProxy string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key='global_proxy'`).Scan(&rawProxy); err != nil {
		t.Fatal(err)
	}
	if rawProxy != "http://u:plainpass@proxy.example:8080" {
		t.Fatalf("InitSecrets mutated plaintext settings before failing key check: got %q", rawProxy)
	}
}
