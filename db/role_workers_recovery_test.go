package db

import (
	"fmt"
	"testing"
	"time"
)

func openTestPG(t *testing.T) *DB {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("PG DSN unavailable: %v", err)
	}
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	return d
}

func TestTaskMaxWorkersAndRoleLLMProfilesPersistence(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()

	stamp := time.Now().UnixNano()
	p1, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("role-p1-%d", stamp), Format: "openai", Model: "model-1", APIKey: "sk-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("role-p2-%d", stamp), Format: "openai", Model: "model-2", APIKey: "sk-2",
	})
	if err != nil {
		_ = d.DeleteProfile(p1)
		t.Fatal(err)
	}
	defer func() {
		_ = d.DeleteProfile(p1)
		_ = d.DeleteProfile(p2)
	}()

	created, err := d.CreateTaskWithOptions("role persistence", "verify role llm and workers", TaskCreateOptions{
		MaxWorkers:      12,
		RoleLLMProfiles: map[string]int64{"planner": p1, "worker": p2},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteTaskCascadePrepared(created.ID, false, false, false, nil)
	}()

	if created.MaxWorkers != 12 {
		t.Fatalf("created.MaxWorkers = %d, want 12", created.MaxWorkers)
	}
	if created.RoleLLMProfiles["planner"] != p1 || created.RoleLLMProfiles["worker"] != p2 {
		t.Fatalf("created.RoleLLMProfiles = %v, want planner=%d worker=%d", created.RoleLLMProfiles, p1, p2)
	}

	got, err := d.GetTask(created.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask: %v, %v", got, err)
	}
	if got.MaxWorkers != 12 || got.RoleLLMProfiles["planner"] != p1 || got.RoleLLMProfiles["worker"] != p2 {
		t.Fatalf("reloaded task mismatch: max_workers=%d roles=%v", got.MaxWorkers, got.RoleLLMProfiles)
	}
	revBeforeRoleUpdate := got.LLMChainRevision

	if err := d.UpdateTaskMaxWorkers(created.ID, 0); err != nil {
		t.Fatalf("UpdateTaskMaxWorkers(0): %v", err)
	}
	if err := d.UpdateTaskMaxWorkers(created.ID, -1); err == nil {
		t.Fatal("UpdateTaskMaxWorkers(-1) unexpectedly succeeded")
	}
	if _, err := d.UpdateTaskRoleLLMProfiles(created.ID, map[string]int64{"planner": p1, "mainagent": p2}); err != nil {
		t.Fatalf("UpdateTaskRoleLLMProfiles: %v", err)
	}

	got, err = d.GetTask(created.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask after update: %v, %v", got, err)
	}
	if got.MaxWorkers != 0 {
		t.Fatalf("MaxWorkers after reset = %d, want 0", got.MaxWorkers)
	}
	if got.RoleLLMProfiles["planner"] != p1 || got.RoleLLMProfiles["mainagent"] != p2 || got.RoleLLMProfiles["worker"] != 0 {
		t.Fatalf("RoleLLMProfiles after update = %v", got.RoleLLMProfiles)
	}
	if got.LLMChainRevision <= revBeforeRoleUpdate {
		t.Fatalf("UpdateTaskRoleLLMProfiles did not advance LLMChainRevision: before=%d after=%d", revBeforeRoleUpdate, got.LLMChainRevision)
	}
	revBeforeDelete := got.LLMChainRevision

	// Deleting p2 must strip p2 from tasks.role_llm_profiles while preserving p1 and advance LLMChainRevision.
	if err := d.DeleteProfile(p2); err != nil {
		t.Fatalf("DeleteProfile(p2): %v", err)
	}
	got, err = d.GetTask(created.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask after DeleteProfile: %v, %v", got, err)
	}
	if got.RoleLLMProfiles["planner"] != p1 {
		t.Fatalf("planner role lost after deleting p2: %v", got.RoleLLMProfiles)
	}
	if _, exists := got.RoleLLMProfiles["mainagent"]; exists {
		t.Fatalf("deleted profile p2 still present in role_llm_profiles: %v", got.RoleLLMProfiles)
	}
	if got.LLMChainRevision <= revBeforeDelete {
		t.Fatalf("role-only DeleteProfile did not advance LLMChainRevision: before=%d after=%d", revBeforeDelete, got.LLMChainRevision)
	}
}

func TestResetAllRunningIntentsAndHasAnyGoal(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("reset running intents", "verify immediate startup reset", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil)
	}()

	store := d.Exploration(task.ExplorationID)
	hasGoal, err := store.HasAnyGoal()
	if err != nil {
		t.Fatal(err)
	}
	if hasGoal {
		t.Fatal("HasAnyGoal() = true before adding any goal")
	}

	if _, err := store.AddNode(KindGoal, map[string]any{"text": "verify goal"}, 0, "open", "planner", nil); err != nil {
		t.Fatal(err)
	}
	hasGoal, err = store.HasAnyGoal()
	if err != nil {
		t.Fatal(err)
	}
	if !hasGoal {
		t.Fatal("HasAnyGoal() = false after adding goal")
	}

	intentID, err := store.AddIntent(map[string]any{"summary": "active work"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	claimed, token, err := store.ClaimNextIntentToken("work#1")
	if err != nil || claimed == nil || claimed.ID != intentID || token == "" {
		t.Fatalf("ClaimNextIntentToken: node=%v token=%q err=%v", claimed, token, err)
	}

	// TTL-respecting reset must NOT reset a freshly-heartbeated running intent.
	if n, err := store.ResetRunningIntents(); err != nil || n != 0 {
		t.Fatalf("ResetRunningIntents() = %d, %v; want 0 for fresh claim", n, err)
	}

	// Unconditional startup reset MUST immediately return it to open.
	if n, err := store.ResetAllRunningIntents(); err != nil || n != 1 {
		t.Fatalf("ResetAllRunningIntents() = %d, %v; want 1", n, err)
	}
	node, err := store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("GetNode: %v, %v", node, err)
	}
	if node.State != "open" {
		t.Fatalf("intent after ResetAllRunningIntents: state=%q, want open", node.State)
	}
	reclaimed, newToken, err := store.ClaimNextIntentToken("work#2")
	if err != nil || reclaimed == nil || reclaimed.ID != intentID || newToken == "" || newToken == token {
		t.Fatalf("re-claim after ResetAllRunningIntents failed: node=%v token=%q err=%v", reclaimed, newToken, err)
	}
}

func TestPendingChatTurnsCRUDAndTaskDeleteCascade(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("pending turn task", "verify pending turns", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	scopeKey := fmt.Sprintf("task:%d", task.ID)
	defer func() {
		_ = d.DeletePendingChatTurn(scopeKey)
		_, _ = d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil)
	}()

	if err := d.UpsertPendingChatTurn(PendingChatTurn{
		ScopeKey: scopeKey, TaskID: task.ID, MainSeg: 2, AgentMsg: "first message",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertPendingChatTurn(PendingChatTurn{
		ScopeKey: scopeKey, TaskID: task.ID, MainSeg: 3, AgentMsg: "updated message",
	}); err != nil {
		t.Fatal(err)
	}

	turns, err := d.ListPendingChatTurns()
	if err != nil {
		t.Fatal(err)
	}
	var found *PendingChatTurn
	for i := range turns {
		if turns[i].ScopeKey == scopeKey {
			found = &turns[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("pending turn %q not found in ListPendingChatTurns", scopeKey)
	}
	if found.TaskID != task.ID || found.MainSeg != 3 || found.AgentMsg != "updated message" {
		t.Fatalf("pending turn mismatch: %+v", *found)
	}

	// Deleting the task must also delete its pending_chat_turns row.
	if _, err := d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil); err != nil {
		t.Fatal(err)
	}
	turns, err = d.ListPendingChatTurns()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range turns {
		if item.ScopeKey == scopeKey {
			t.Fatalf("pending turn %q survived task cascade delete", scopeKey)
		}
	}
}

func TestPendingChatTurnsSanitizesNULAndInvalidUTF8(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("pending turn nul", "verify utf8Clean on pending turns", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	scopeKey := fmt.Sprintf("task:%d", task.ID)
	defer func() {
		_ = d.DeletePendingChatTurn(scopeKey)
		_, _ = d.DeleteTaskCascadePrepared(task.ID, false, false, false, nil)
	}()

	rawMsg := "GET /test\x00payload \xff\xfe end"
	wantMsg := utf8Clean(rawMsg)
	if err := d.UpsertPendingChatTurn(PendingChatTurn{
		ScopeKey: scopeKey, TaskID: task.ID, MainSeg: 1, AgentMsg: rawMsg,
	}); err != nil {
		t.Fatalf("UpsertPendingChatTurn with NUL/invalid UTF-8 failed: %v", err)
	}

	turns, err := d.ListPendingChatTurns()
	if err != nil {
		t.Fatal(err)
	}
	var found *PendingChatTurn
	for i := range turns {
		if turns[i].ScopeKey == scopeKey {
			found = &turns[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("pending turn %q not found after NUL-sanitized upsert", scopeKey)
	}
	if found.AgentMsg != wantMsg {
		t.Fatalf("sanitized AgentMsg = %q, want %q", found.AgentMsg, wantMsg)
	}
}
