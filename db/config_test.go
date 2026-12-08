package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestPoolProfilesOrder pins the failover chain query: keyless profiles can't
// serve a request and excluded ones aren't fallback targets, so neither belongs
// in the chain; the rest come back by priority, highest first.
// Deliberately does NOT touch is_default — flipping the active profile would be a
// side effect on the shared dev database.
func TestPoolProfilesOrder(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Close via Cleanup, registered FIRST so it runs LAST: a plain defer would
	// close the pool before the row-deleting cleanups below run.
	t.Cleanup(func() { d.Close() })

	// llm_profiles.name is unique, so a fixed name collides with a row left on
	// the same database by an earlier run.
	sfx := fmt.Sprintf("-%d", time.Now().UnixNano())
	mk := func(name string, priority int, exclude bool, key string) int64 {
		id, err := d.SaveProfile(&LLMProfile{
			Name: name + sfx, Format: "openai", Model: "m", APIKey: key,
			Priority: priority, PoolExclude: exclude,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { deleteTestProfile(t, d, id) })
		return id
	}
	lo := mk("t-pool-lo", 1, false, "k1")
	hi := mk("t-pool-hi", 9, false, "k2")
	mk("t-pool-excluded", 99, true, "k3") // excluded despite the top priority
	mk("t-pool-nokey", 50, false, "")     // no key → cannot serve anything

	chain, err := d.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, p := range chain {
		switch p.Name {
		case "t-pool-lo" + sfx, "t-pool-hi" + sfx:
			got = append(got, p.ID)
		case "t-pool-excluded" + sfx:
			t.Fatal("pool_exclude profile entered the failover chain")
		case "t-pool-nokey" + sfx:
			t.Fatal("keyless profile entered the failover chain")
		}
	}
	if len(got) != 2 || got[0] != hi || got[1] != lo {
		t.Fatalf("chain order = %v, want [hi=%d lo=%d]", got, hi, lo)
	}
}

// deleteTestProfile removes a profile a test created and reports a failed delete
// instead of silently leaving the row for the next run.
func deleteTestProfile(t *testing.T, d *DB, id int64) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id); err != nil {
		t.Errorf("cleanup profile %d: %v", id, err)
	}
}

func TestDeleteProfileContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var d DB
	if err := d.DeleteProfileContext(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeleteProfileContext error=%v, want context cancellation", err)
	}
}

func TestSaveProfileClearAPIKey(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	name := fmt.Sprintf("t-clear-key-%d", time.Now().UnixNano())
	pid, err := d.SaveProfile(&LLMProfile{
		Name: name, Format: "anthropic", Model: "claude-x", APIKey: "sk-original-1234",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteTestProfile(t, d, pid) })

	// Default blank update keeps existing key and hint.
	if _, err := d.SaveProfile(&LLMProfile{
		ID: pid, Name: name, Format: "anthropic", Model: "claude-y",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := d.ProfileByID(pid)
	if err != nil || got == nil || got.APIKey != "sk-original-1234" {
		t.Fatalf("blank update without ClearAPIKey: got=%+v err=%v", got, err)
	}

	// Update with ClearAPIKey=true and blank APIKey clears both api_key and api_key_hint to NULL.
	if _, err := d.SaveProfile(&LLMProfile{
		ID: pid, Name: name, Format: "chatgpt", Model: "gpt-5.4", ClearAPIKey: true,
	}); err != nil {
		t.Fatal(err)
	}
	got, err = d.ProfileByID(pid)
	if err != nil || got == nil || got.APIKey != "" {
		t.Fatalf("ClearAPIKey update kept api_key: got=%+v err=%v", got, err)
	}
	var keyNull, hintNull bool
	if err := d.QueryRow(`SELECT api_key IS NULL, api_key_hint IS NULL FROM llm_profiles WHERE id=$1`, pid).Scan(&keyNull, &hintNull); err != nil {
		t.Fatal(err)
	}
	if !keyNull || !hintNull {
		t.Fatalf("expected api_key and api_key_hint to be NULL, got keyNull=%v hintNull=%v", keyNull, hintNull)
	}
}

func TestConfigStores(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	// LLM profile: save, active, key never serialized
	pid, err := d.SaveProfile(&LLMProfile{Name: "t-default", Format: "openai", Model: "gpt-x", APIKey: "secret123"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid)
	if err := d.SetActiveProfile(pid); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteProfile(pid); !errors.Is(err, ErrActiveLLMProfileDelete) {
		t.Fatalf("deleting active profile error=%v, want %v", err, ErrActiveLLMProfileDelete)
	}
	act, err := d.ActiveProfile()
	if err != nil || act == nil || act.APIKey != "secret123" {
		t.Fatalf("active profile/key: %+v err=%v", act, err)
	}
	// list must hide the key, expose hint
	list, _ := d.ListProfiles()
	for _, p := range list {
		if p.ID == pid {
			b, _ := json.Marshal(p)
			if string(b) == "" || contains(string(b), "secret123") {
				t.Fatalf("api key leaked in list json: %s", b)
			}
			if p.APIKeyHint != "…t123" {
				t.Fatalf("hint want …t123, got %q", p.APIKeyHint)
			}
		}
	}

	// agents seeded; prompt versioning
	ag, err := d.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent: %v", err)
	}
	v1, err := d.SavePrompt(ag.ID, "You are the planner {{.Goal}}", "init", "test")
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := d.SavePrompt(ag.ID, "You are the planner v2 {{.Goal}} {{.Scope}}", "edit", "test")
	if v2 != v1+1 {
		t.Fatalf("version should increment: %d -> %d", v1, v2)
	}
	cur, _ := d.CurrentPrompt(ag.ID)
	if cur != "You are the planner v2 {{.Goal}} {{.Scope}}" {
		t.Fatalf("current prompt wrong: %q", cur)
	}
	vers, _ := d.ListPromptVersions(ag.ID)
	if len(vers) < 2 {
		t.Fatalf("want >=2 versions, got %d", len(vers))
	}
	pv, _ := d.PromptVars(ag.ID)
	// planner must have at least the seeded catalog vars (Goal, AssetSummary)
	if len(pv) < 2 {
		t.Fatalf("planner catalog want >=2 vars, got %d", len(pv))
	}
	d.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
	d.Exec(`UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)

	// mcp + skill + visibility (bidirectional via one join)
	// Clean up any leftover MCP from prior runs to keep this test idempotent.
	d.Exec(`DELETE FROM mcp_servers WHERE name = 't-gh'`)
	mid, err := d.SaveMCP(&MCPServer{Name: "t-gh", Transport: "stdio", Command: "npx", Args: json.RawMessage(`["server-github"]`), Env: json.RawMessage(`{"GITHUB_TOKEN":"x"}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// agent-side write. MCP is id-keyed (generic visibility join); skills are now
	// filesystem-based, so their visibility is keyed by skill (directory) name in a
	// dedicated table. Clear any pre-existing MCP visibility rows so the assertions
	// below isolate on exactly what this test sets.
	d.Exec(`DELETE FROM agent_visibility WHERE agent_id = $1 AND resource_kind = 'mcp'`, ag.ID)
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleSkillVisibility(ag.ID, "t-skill", true); err != nil {
		t.Fatal(err)
	}
	// agent-side read
	vm, _ := d.AgentVisible(ag.ID, "mcp")
	if len(vm) != 1 || vm[0] != mid {
		t.Fatalf("agent visible mcp: %+v", vm)
	}
	// resource-side read (same join row) → bidirectional
	ra, _ := d.ResourceAgents("mcp", mid)
	if len(ra) != 1 || ra[0] != ag.ID {
		t.Fatalf("resource agents: %+v", ra)
	}
	// toggle off
	d.ToggleVisibility(ag.ID, "mcp", mid, false)
	vm2, _ := d.AgentVisible(ag.ID, "mcp")
	if len(vm2) != 0 {
		t.Fatalf("after toggle off: %+v", vm2)
	}
	// skill visibility is name-keyed: verify the read, then deleting the skill's
	// visibility rows (called when a skill is removed) clears it.
	names, _ := d.AgentSkillNames(ag.ID)
	if len(names) != 1 || names[0] != "t-skill" {
		t.Fatalf("agent visible skills: %+v", names)
	}
	if err := d.DeleteSkillVisibility("t-skill"); err != nil {
		t.Fatal(err)
	}
	names2, _ := d.AgentSkillNames(ag.ID)
	if len(names2) != 0 {
		t.Fatalf("skill visibility should be cleared on delete: %+v", names2)
	}
	d.DeleteMCP(mid)
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestRollbackPromptVersionMovesPointerAndInvalidatesCache(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	ag, err := d.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)
		_, _ = d.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
		d.cfgRef().drop("prompt:" + fmt.Sprintf("%d", ag.ID))
	})

	v1, err := d.SavePrompt(ag.ID, "prompt version one {{.Goal}}", "v1", "test")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := d.SavePrompt(ag.ID, "prompt version two {{.Goal}}", "v2", "test")
	if err != nil {
		t.Fatal(err)
	}
	// Populate cache with v2.
	cur, err := d.CurrentPrompt(ag.ID)
	if err != nil || cur != "prompt version two {{.Goal}}" {
		t.Fatalf("cached prompt before rollback=%q err=%v", cur, err)
	}

	gotVer, err := d.RollbackPromptVersion(ag.ID, v1)
	if err != nil {
		t.Fatalf("RollbackPromptVersion(%d): %v", v1, err)
	}
	if gotVer != v1 {
		t.Fatalf("rolled back version=%d, want %d", gotVer, v1)
	}
	after, err := d.CurrentPrompt(ag.ID)
	if err != nil || after != "prompt version one {{.Goal}}" {
		t.Fatalf("CurrentPrompt after rollback=%q err=%v", after, err)
	}
	vers, err := d.ListPromptVersions(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(vers) != 2 || vers[0].Version != v2 || vers[1].Version != v1 {
		t.Fatalf("rollback should not append a new version: got %+v", vers)
	}
	if _, err := d.RollbackPromptVersion(ag.ID, 999999); err == nil {
		t.Fatal("expected error when rolling back missing version")
	}
	if _, err := d.RollbackPromptVersion(0, v1); err == nil {
		t.Fatal("expected error for invalid agentID")
	}
	if _, err := d.RollbackPromptVersion(ag.ID, 0); err == nil {
		t.Fatal("expected error for non-positive version")
	}
}

func TestListTaskFindingsWithTrafficFiltersAndDecryptsHeads(t *testing.T) {
	d := openTestPG(t)
	t.Cleanup(func() { d.Close() })
	ctx := t.Context()

	task, err := d.CreateTaskWithOptions("findings-with-traffic", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var cleanupSnapID string
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, task.ID)
		if cleanupSnapID != "" {
			_, _ = d.Exec(`DELETE FROM traffic_evidence_snapshots WHERE id=$1`, cleanupSnapID)
		}
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		cleanupErr(t, "task", d.DeleteTask(task.ID))
	})

	as := d.Assets()
	a1, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://app.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://app.example/profile", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{a1, a2}) })

	es := d.Exploration(task.ExplorationID)
	recVer, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Name: "Verified XSS", Severity: SeverityMedium,
		Summary: "s1", Evidence: "e1", Worker: "w1", AssetIDs: []int64{a1, a2},
		InitialVerificationStatus: VerificationVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	recNR, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "idor", Name: "Needs review IDOR", Severity: SeverityLow,
		Summary: "s2", Evidence: "e2", Worker: "w1", AssetIDs: []int64{a2},
		InitialVerificationStatus: VerificationNeedsReview,
	})
	if err != nil {
		t.Fatal(err)
	}
	recCand, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "sqli", Name: "Candidate SQLi", Severity: SeverityHigh,
		Summary: "s3", Evidence: "e3", Worker: "w1",
		InitialVerificationStatus: VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = recCand
	recFP, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Name: "FP XSS", Severity: SeverityLow,
		Summary: "s4", Evidence: "e4", Worker: "w1",
		InitialVerificationStatus: VerificationVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(recFP.FindingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	recDup, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Name: "Dup XSS", Severity: SeverityLow,
		Summary: "s5", Evidence: "e5", Worker: "w1",
		InitialVerificationStatus: VerificationVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(recDup.FindingID, FindingDuplicate); err != nil {
		t.Fatal(err)
	}

	snap := TrafficEvidenceSnapshot{
		SourceTrafficID: "tr-chain-1",
		CapturedAt:      1700000010,
		URL:             "https://app.example/profile",
		Method:          "GET",
		Status:          200,
		ContentType:     "application/json",
		ReqHead:         "GET /profile HTTP/1.1\nCookie: sid=secretval\n",
		RespHead:        "HTTP/1.1 200 OK\nSet-Cookie: csrftoken=abc123\n",
		ReqHash:         strings.Repeat("a", 64),
		RespHash:        strings.Repeat("b", 64),
		ReqLen:          12,
		RespLen:         34,
	}
	snap.ID = TrafficSnapshotID(snap)
	cleanupSnapID = snap.ID
	if err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		return AddFindingTrafficTx(tx, recVer.FindingID, []PreparedTrafficEvidence{
			{Ref: TrafficRef{TrafficID: snap.SourceTrafficID, Role: "proof"}, Snapshot: snap},
		})
	}); err != nil {
		t.Fatal(err)
	}

	items, err := d.ListTaskFindingsWithTraffic(ctx, task.ID)
	if err != nil {
		t.Fatalf("ListTaskFindingsWithTraffic: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("got %d findings, want 2 (verified + needs_review, excluding candidate/fp/dup): %+v", len(items), items)
	}
	if items[0].ID != recVer.FindingID || items[1].ID != recNR.FindingID {
		t.Fatalf("unexpected finding IDs: %+v", items)
	}
	if len(items[0].AssetIDs) != 2 || items[0].AssetIDs[0] != a1 || items[0].AssetIDs[1] != a2 {
		t.Fatalf("unexpected asset IDs: %+v", items[0].AssetIDs)
	}
	if len(items[0].Bindings) != 1 || items[0].Bindings[0].Snapshot.ReqHead != snap.ReqHead || items[0].Bindings[0].Snapshot.RespHead != snap.RespHead {
		t.Fatalf("traffic snapshot heads not decrypted properly: %+v", items[0].Bindings)
	}
	if len(items[1].Bindings) != 0 {
		t.Fatalf("expected 0 bindings for second finding, got %d", len(items[1].Bindings))
	}
}

func TestRetestAutoVerifyConversationLLMProfile(t *testing.T) {
	d := openTestPG(t)
	t.Cleanup(func() { d.Close() })
	ctx := t.Context()

	sfx := fmt.Sprintf("-%d", time.Now().UnixNano())
	p1, err := d.SaveProfile(&LLMProfile{Name: "t-av-p1" + sfx, Format: "openai", Model: "gpt-a", APIKey: "k1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteTestProfile(t, d, p1) })
	p2, err := d.SaveProfile(&LLMProfile{Name: "t-av-p2" + sfx, Format: "anthropic", Model: "claude-sonnet-4-6", APIKey: "k2"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteTestProfile(t, d, p2) })

	fid, err := d.AddFinding(0, 0, "xss", "profile pin test", SeverityMedium, "sum", "ev", "w1", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
		_, _ = d.DeleteFinding(fid)
	})

	_, conv, created, err := d.CreateAutoVerificationRunWithProfile(ctx, fid, json.RawMessage(`{}`), "round 1", &p1)
	if err != nil || !created || conv == nil {
		t.Fatalf("CreateAutoVerificationRunWithProfile: created=%v conv=%+v err=%v", created, conv, err)
	}
	if conv.LLMProfileID == nil || *conv.LLMProfileID != p1 {
		t.Fatalf("conv.LLMProfileID=%v, want %d", conv.LLMProfileID, p1)
	}
	if err := d.SetConversationLLMProfile(ctx, conv.ID, p2); err != nil {
		t.Fatalf("SetConversationLLMProfile: %v", err)
	}
	gotConv, err := d.GetConversation(conv.ID)
	if err != nil || gotConv == nil || gotConv.LLMProfileID == nil || *gotConv.LLMProfileID != p2 {
		t.Fatalf("GetConversation after SetConversationLLMProfile: %+v err=%v", gotConv, err)
	}
	if err := d.SetConversationLLMProfile(ctx, conv.ID, 0); err != nil {
		t.Fatalf("clear SetConversationLLMProfile: %v", err)
	}
	gotConv2, err := d.GetConversation(conv.ID)
	if err != nil || gotConv2 == nil || gotConv2.LLMProfileID != nil {
		t.Fatalf("expected nil LLMProfileID after clear, got %+v err=%v", gotConv2, err)
	}
}
