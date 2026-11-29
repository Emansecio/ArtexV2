package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestTaskLLMProfileMutationsLockTaskBeforeProfile(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	first, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("lock-order-first-%d", suffix), Format: "openai", Model: "first", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("lock-order-second-%d", suffix), Format: "openai", Model: "second", APIKey: "test-key",
	})
	if err != nil {
		_ = d.DeleteProfile(first)
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("LLM lock order", "verify concurrent mutation locks", TaskCreateOptions{
		LLMProfileIDs: []int64{first, second},
	})
	if err != nil {
		_ = d.DeleteProfile(first)
		_ = d.DeleteProfile(second)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "task", d.DeleteTask(task.ID))
		cleanupProfile(t, d, first)
		cleanupProfile(t, d, second)
	})

	replaceDB, replacePID := openSingleConnectionTestDB(t, dsn)
	replaceBlocker, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer replaceBlocker.Rollback()
	if _, err := replaceBlocker.Exec(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID); err != nil {
		replaceBlocker.Rollback()
		t.Fatal(err)
	}
	replaceDone := make(chan error, 1)
	go func() {
		replaceDone <- replaceDB.ReplaceTaskLLMProfiles(task.ID, []int64{second, first}, second)
	}()
	if err := waitForBackendBlock(d, replacePID, replaceDone); err != nil {
		replaceBlocker.Rollback()
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, first, second)
	if err := replaceBlocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := waitForMutationResult(replaceDone); err != nil {
		t.Fatalf("replace chain: %v", err)
	}

	deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
	deleteBlocker, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer deleteBlocker.Rollback()
	if _, err := deleteBlocker.Exec(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID); err != nil {
		deleteBlocker.Rollback()
		t.Fatal(err)
	}
	deleteDone := make(chan error, 1)
	go func() {
		deleteDone <- deleteDB.DeleteProfile(second)
	}()
	if err := waitForBackendBlock(d, deletePID, deleteDone); err != nil {
		deleteBlocker.Rollback()
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, second)
	if err := deleteBlocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := waitForMutationResult(deleteDone); err != nil {
		t.Fatalf("delete profile: %v", err)
	}

	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != first {
		t.Fatalf("deleting the active profile did not select its successor: %+v", got)
	}
}

func TestDeleteProfileLocksNonTaskReferencesBeforeProfile(t *testing.T) {
	dsn := testDSN(t)

	t.Run("agent", func(t *testing.T) {
		d, err := Open(dsn)
		if err != nil {
			SkipPGUnavailable(t, err)
		}
		// Registered FIRST so it runs LAST, after the row cleanup below.
		t.Cleanup(func() { d.Close() })

		suffix := time.Now().UnixNano()
		profileID, err := d.SaveProfile(&LLMProfile{
			Name: fmt.Sprintf("agent-lock-profile-%d", suffix), Format: "openai", Model: "agent-lock", APIKey: "test-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		agent, err := d.CreateAgent(fmt.Sprintf("lock_agent_%d", suffix), "lock agent", "")
		if err != nil {
			_ = d.DeleteProfile(profileID)
			t.Fatal(err)
		}
		if err := d.SetAgentLLMProfile(agent.Key, &profileID); err != nil {
			_ = d.DeleteAgent(agent.Key)
			_ = d.DeleteProfile(profileID)
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupErr(t, "agent", d.DeleteAgent(agent.Key))
			cleanupProfile(t, d, profileID)
		})

		blocker, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Rollback()
		if _, err := blocker.Exec(`SELECT id FROM agents WHERE id=$1 FOR UPDATE`, agent.ID); err != nil {
			t.Fatal(err)
		}
		deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
		deleteDone := make(chan error, 1)
		go func() { deleteDone <- deleteDB.DeleteProfile(profileID) }()
		if err := waitForBackendBlock(d, deletePID, deleteDone); err != nil {
			blocker.Rollback()
			t.Fatal(err)
		}
		assertProfilesUnlocked(t, d, profileID)
		if err := blocker.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := waitForMutationResult(deleteDone); err != nil {
			t.Fatalf("delete agent profile: %v", err)
		}
		got, err := d.GetAgentByKey(agent.Key)
		if err != nil || got == nil || got.LLMProfileID != nil {
			t.Fatalf("agent binding was not cleared: agent=%+v err=%v", got, err)
		}
	})

	t.Run("conversation", func(t *testing.T) {
		d, err := Open(dsn)
		if err != nil {
			SkipPGUnavailable(t, err)
		}
		// Registered FIRST so it runs LAST, after the row cleanup below.
		t.Cleanup(func() { d.Close() })

		suffix := time.Now().UnixNano()
		profileID, err := d.SaveProfile(&LLMProfile{
			Name: fmt.Sprintf("conversation-lock-profile-%d", suffix), Format: "openai", Model: "conversation-lock", APIKey: "test-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		conversation, err := d.CreateConversation("planner", "lock conversation", &profileID)
		if err != nil {
			_ = d.DeleteProfile(profileID)
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupErr(t, "conversation", d.DeleteConversation(conversation.ID))
			cleanupProfile(t, d, profileID)
		})

		blocker, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Rollback()
		if _, err := blocker.Exec(`SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, conversation.ID); err != nil {
			t.Fatal(err)
		}
		deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
		deleteDone := make(chan error, 1)
		go func() { deleteDone <- deleteDB.DeleteProfile(profileID) }()
		if err := waitForBackendBlock(d, deletePID, deleteDone); err != nil {
			blocker.Rollback()
			t.Fatal(err)
		}
		assertProfilesUnlocked(t, d, profileID)
		if err := blocker.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := waitForMutationResult(deleteDone); err != nil {
			t.Fatalf("delete conversation profile: %v", err)
		}
		got, err := d.GetConversation(conversation.ID)
		if err != nil || got == nil || got.LLMProfileID != nil {
			t.Fatalf("conversation binding was not cleared: conversation=%+v err=%v", got, err)
		}
	})
}

func TestNonTaskProfileMutationsLockReferenceBeforeProfile(t *testing.T) {
	dsn := testDSN(t)

	t.Run("agent", func(t *testing.T) {
		d, err := Open(dsn)
		if err != nil {
			SkipPGUnavailable(t, err)
		}
		// Registered FIRST so it runs LAST, after the row cleanup below.
		t.Cleanup(func() { d.Close() })

		suffix := time.Now().UnixNano()
		profileID, err := d.SaveProfile(&LLMProfile{
			Name: fmt.Sprintf("agent-write-lock-profile-%d", suffix), Format: "openai", Model: "agent-write-lock", APIKey: "test-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		agent, err := d.CreateAgent(fmt.Sprintf("write_lock_agent_%d", suffix), "write lock agent", "")
		if err != nil {
			_ = d.DeleteProfile(profileID)
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupErr(t, "agent", d.DeleteAgent(agent.Key))
			cleanupProfile(t, d, profileID)
		})

		blocker, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Rollback()
		if _, err := blocker.Exec(`SELECT id FROM agents WHERE id=$1 FOR UPDATE`, agent.ID); err != nil {
			t.Fatal(err)
		}
		mutationDB, mutationPID := openSingleConnectionTestDB(t, dsn)
		mutationDone := make(chan error, 1)
		go func() { mutationDone <- mutationDB.SetAgentLLMProfile(agent.Key, &profileID) }()
		if err := waitForBackendBlock(d, mutationPID, mutationDone); err != nil {
			blocker.Rollback()
			t.Fatal(err)
		}
		assertProfilesUnlocked(t, d, profileID)
		if err := blocker.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := waitForMutationResult(mutationDone); err != nil {
			t.Fatalf("bind agent profile: %v", err)
		}
	})

	t.Run("conversation", func(t *testing.T) {
		d, err := Open(dsn)
		if err != nil {
			SkipPGUnavailable(t, err)
		}
		// Registered FIRST so it runs LAST, after the row cleanup below.
		t.Cleanup(func() { d.Close() })

		suffix := time.Now().UnixNano()
		profileID, err := d.SaveProfile(&LLMProfile{
			Name: fmt.Sprintf("conversation-write-lock-profile-%d", suffix), Format: "openai", Model: "conversation-write-lock", APIKey: "test-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		conversation, err := d.CreateConversation("planner", "write lock conversation", nil)
		if err != nil {
			_ = d.DeleteProfile(profileID)
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupErr(t, "conversation", d.DeleteConversation(conversation.ID))
			cleanupProfile(t, d, profileID)
		})

		blocker, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Rollback()
		if _, err := blocker.Exec(`SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, conversation.ID); err != nil {
			t.Fatal(err)
		}
		mutationDB, mutationPID := openSingleConnectionTestDB(t, dsn)
		mutationDone := make(chan error, 1)
		go func() { mutationDone <- mutationDB.UpdateConversationProfile(conversation.ID, &profileID) }()
		if err := waitForBackendBlock(d, mutationPID, mutationDone); err != nil {
			blocker.Rollback()
			t.Fatal(err)
		}
		assertProfilesUnlocked(t, d, profileID)
		if err := blocker.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := waitForMutationResult(mutationDone); err != nil {
			t.Fatalf("bind conversation profile: %v", err)
		}
	})
}

func TestCreateConversationAndDeleteProfileDoNotDeadlock(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("conversation-create-race-profile-%d", suffix), Format: "openai", Model: "conversation-create-race", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	title := fmt.Sprintf("conversation create race %d", suffix)
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM conversations WHERE title=$1`, title)
		cleanupProfile(t, d, profileID)
	})

	profileBlocker, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer profileBlocker.Rollback()
	if _, err := profileBlocker.Exec(`SELECT id FROM llm_profiles WHERE id=$1 FOR UPDATE`, profileID); err != nil {
		t.Fatal(err)
	}

	createDB, createPID := openSingleConnectionTestDB(t, dsn)
	type createResult struct {
		conversation *Conversation
		err          error
	}
	createDone := make(chan createResult, 1)
	createStatus := make(chan error, 1)
	go func() {
		conversation, err := createDB.CreateConversation("planner", title, &profileID)
		createDone <- createResult{conversation: conversation, err: err}
		createStatus <- err
	}()
	if err := waitForBackendBlock(d, createPID, createStatus); err != nil {
		profileBlocker.Rollback()
		t.Fatal(err)
	}

	deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- deleteDB.DeleteProfile(profileID) }()
	if err := waitForBackendBlock(d, deletePID, deleteDone); err != nil {
		profileBlocker.Rollback()
		t.Fatal(err)
	}
	if err := profileBlocker.Rollback(); err != nil {
		t.Fatal(err)
	}

	var created createResult
	select {
	case created = <-createDone:
	case <-time.After(12 * time.Second):
		t.Fatal("timed out waiting for conversation creation")
	}
	if err := waitForMutationResult(deleteDone); err != nil {
		t.Fatalf("delete profile during conversation creation: %v", err)
	}
	var persisted int
	if err := d.QueryRow(`SELECT count(*) FROM conversations WHERE title=$1`, title).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if created.err == nil {
		if created.conversation == nil || persisted != 1 {
			t.Fatalf("successful creation was not committed atomically: conversation=%+v count=%d", created.conversation, persisted)
		}
	} else if persisted != 0 {
		t.Fatalf("failed creation left a partial conversation row: err=%v count=%d", created.err, persisted)
	}
}

func TestDeleteProfileRetriesReferenceCommittedAfterInitialScan(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("late-reference-profile-%d", suffix), Format: "openai", Model: "late-reference", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("late profile reference", "exercise delete retry", nil, 0, 0)
	if err != nil {
		_ = d.DeleteProfile(profileID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "task", d.DeleteTask(task.ID))
		cleanupProfile(t, d, profileID)
	})

	// Keep the new reference uncommitted while deletion takes its initial
	// READ COMMITTED snapshot. The task is therefore absent from the first lock
	// set, while its FK KEY SHARE lock makes deletion wait at the profile row.
	referenceTx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer referenceTx.Rollback()
	if _, err := referenceTx.Exec(`UPDATE tasks
SET llm_profile_id=$2, active_llm_profile_id=$2
WHERE id=$1`, task.ID, profileID); err != nil {
		t.Fatal(err)
	}
	if _, err := referenceTx.Exec(`INSERT INTO task_llm_profiles(task_id, profile_id, position)
VALUES ($1,$2,0)`, task.ID, profileID); err != nil {
		t.Fatal(err)
	}

	deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- deleteDB.DeleteProfile(profileID) }()
	if err := waitForBackendBlock(d, deletePID, deleteDone); err != nil {
		referenceTx.Rollback()
		t.Fatal(err)
	}
	if err := referenceTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := waitForMutationResult(deleteDone); err != nil {
		t.Fatalf("delete profile after late reference: %v", err)
	}

	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID != nil || len(got.LLMProfileIDs) != 0 || got.LLMChainRevision != 1 {
		t.Fatalf("late task reference was not handled by a locked retry: %+v", got)
	}
}

func TestDeleteProfileLocksRoleLLMReferencesBeforeProfileAndRoleUpdatesVerifyExistence(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("role-lock-profile-%d", suffix), Format: "openai", Model: "role-lock", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Task references profileID ONLY in role_llm_profiles (not in task_llm_profiles or llm_profile_id).
	task, err := d.CreateTaskWithOptions("role lock order", "verify role_llm_profiles lock order", TaskCreateOptions{
		RoleLLMProfiles: map[string]int64{"planner": profileID},
	})
	if err != nil {
		_ = d.DeleteProfile(profileID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "task", d.DeleteTask(task.ID))
		cleanupProfile(t, d, profileID)
	})

	// 1. UpdateTaskRoleLLMProfiles must lock the task row before acquiring FOR KEY SHARE on llm_profiles.
	updateBlocker, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer updateBlocker.Rollback()
	if _, err := updateBlocker.Exec(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID); err != nil {
		t.Fatal(err)
	}
	updateDB, updatePID := openSingleConnectionTestDB(t, dsn)
	updateDone := make(chan error, 1)
	go func() {
		_, err := updateDB.UpdateTaskRoleLLMProfiles(task.ID, map[string]int64{"worker": profileID})
		updateDone <- err
	}()
	if err := waitForBackendBlock(d, updatePID, updateDone); err != nil {
		updateBlocker.Rollback()
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, profileID)
	if err := updateBlocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := waitForMutationResult(updateDone); err != nil {
		t.Fatalf("UpdateTaskRoleLLMProfiles: %v", err)
	}

	// 2. DeleteProfile must lock tasks referencing profileID only in role_llm_profiles BEFORE locking llm_profiles.
	deleteBlocker, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer deleteBlocker.Rollback()
	if _, err := deleteBlocker.Exec(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID); err != nil {
		t.Fatal(err)
	}
	deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- deleteDB.DeleteProfile(profileID) }()
	if err := waitForBackendBlock(d, deletePID, deleteDone); err != nil {
		deleteBlocker.Rollback()
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, profileID)
	if err := deleteBlocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := waitForMutationResult(deleteDone); err != nil {
		t.Fatalf("DeleteProfile with role_llm_profiles reference: %v", err)
	}

	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.RoleLLMProfiles) != 0 {
		t.Fatalf("role_llm_profiles not stripped after DeleteProfile: %v", got.RoleLLMProfiles)
	}

	// 3. Writing deleted/non-existent profileID into role_llm_profiles must fail with ErrLLMProfileNotFound.
	if _, err := d.UpdateTaskRoleLLMProfiles(task.ID, map[string]int64{"planner": profileID}); err != ErrLLMProfileNotFound {
		t.Fatalf("UpdateTaskRoleLLMProfiles with deleted profile = %v, want ErrLLMProfileNotFound", err)
	}
	if _, err := d.CreateTaskWithOptions("dangling role", "should fail", TaskCreateOptions{
		RoleLLMProfiles: map[string]int64{"planner": profileID},
	}); err != ErrLLMProfileNotFound {
		t.Fatalf("CreateTaskWithOptions with deleted profile = %v, want ErrLLMProfileNotFound", err)
	}
}

func openSingleConnectionTestDB(t *testing.T, dsn string) (*DB, int) {
	t.Helper()
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	if _, err := sqlDB.Exec(`SET statement_timeout='10s'`); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := sqlDB.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return &DB{DB: sqlDB}, pid
}

func waitForBackendBlock(observer *DB, pid int, done <-chan error) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			return fmt.Errorf("mutation returned before reaching the expected reference-row lock: %v", err)
		default:
		}
		var blockers int
		if err := observer.QueryRow(`SELECT cardinality(pg_blocking_pids($1))`, pid).Scan(&blockers); err != nil {
			return err
		}
		if blockers > 0 {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("backend %d did not block within 5s", pid)
}

func assertProfilesUnlocked(t *testing.T, d *DB, profileIDs ...int64) {
	t.Helper()
	probe, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Rollback()
	for _, profileID := range profileIDs {
		var lockedID int64
		if err := probe.QueryRow(`SELECT id FROM llm_profiles WHERE id=$1 FOR UPDATE NOWAIT`, profileID).Scan(&lockedID); err != nil {
			t.Fatalf("profile %d was locked before the task row: %v", profileID, err)
		}
	}
}

func assertTasksUnlocked(t *testing.T, d *DB, taskIDs ...int64) {
	t.Helper()
	probe, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Rollback()
	for _, taskID := range taskIDs {
		var lockedID int64
		if err := probe.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE NOWAIT`, taskID).Scan(&lockedID); err != nil {
			t.Fatalf("task %d was locked out of ascending id order: %v", taskID, err)
		}
	}
}

func waitForMutationResult(done <-chan error) error {
	select {
	case err := <-done:
		return err
	case <-time.After(12 * time.Second):
		return fmt.Errorf("timed out waiting for task LLM mutation")
	}
}

func TestCreateTaskWithOptionsLocksSourceTasksInOrderBeforeProfiles(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("db3-01-profile-%d", suffix), Format: "openai", Model: "m", APIKey: "k",
	})
	if err != nil {
		t.Fatal(err)
	}
	roleProfileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("db3-01-role-%d", suffix), Format: "openai", Model: "m", APIKey: "k",
	})
	if err != nil {
		cleanupProfile(t, d, profileID)
		t.Fatal(err)
	}
	source1, err := d.CreateTaskWithOptions("db3-01 source 1", "goal", TaskCreateOptions{LLMProfileIDs: []int64{profileID}})
	if err != nil {
		cleanupProfile(t, d, profileID)
		cleanupProfile(t, d, roleProfileID)
		t.Fatal(err)
	}
	source2, err := d.CreateTaskWithOptions("db3-01 source 2", "goal", TaskCreateOptions{LLMProfileIDs: []int64{profileID}})
	if err != nil {
		_ = d.DeleteTask(source1.ID)
		cleanupProfile(t, d, profileID)
		cleanupProfile(t, d, roleProfileID)
		t.Fatal(err)
	}
	if source1.ID >= source2.ID {
		t.Fatalf("expected source1.ID < source2.ID, got %d >= %d", source1.ID, source2.ID)
	}
	t.Cleanup(func() {
		cleanupErr(t, "source2", d.DeleteTask(source2.ID))
		cleanupErr(t, "source1", d.DeleteTask(source1.ID))
		cleanupProfile(t, d, profileID)
		cleanupProfile(t, d, roleProfileID)
	})

	// Pass unsorted SourceTaskIDs=[source2, source1] alongside LLMProfileIDs and
	// RoleLLMProfiles. Blocking on source1 must happen before locking either
	// source2 (ascending id order) or any llm_profiles row (tasks -> llm_profiles).
	blocker, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err := blocker.Exec(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, source1.ID); err != nil {
		t.Fatal(err)
	}
	createDB, createPID := openSingleConnectionTestDB(t, dsn)
	var created *Task
	createDone := make(chan error, 1)
	go func() {
		var createErr error
		created, createErr = createDB.CreateTaskWithOptions("db3-01 child", "goal", TaskCreateOptions{
			SourceTaskIDs:   []int64{source2.ID, source1.ID},
			LLMProfileIDs:   []int64{profileID},
			RoleLLMProfiles: map[string]int64{"planner": roleProfileID},
		})
		createDone <- createErr
	}()
	if err := waitForBackendBlock(d, createPID, createDone); err != nil {
		blocker.Rollback()
		t.Fatal(err)
	}
	assertTasksUnlocked(t, d, source2.ID)
	assertProfilesUnlocked(t, d, profileID, roleProfileID)
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := waitForMutationResult(createDone); err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { cleanupErr(t, "child", d.DeleteTask(created.ID)) })

	got, err := d.GetTask(created.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask: got=%+v err=%v", got, err)
	}
	if got.LLMProfileID == nil || *got.LLMProfileID != profileID || got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileID {
		t.Fatalf("unexpected task profile binding: llm=%v active=%v", got.LLMProfileID, got.ActiveLLMProfileID)
	}
	if got.RoleLLMProfiles["planner"] != roleProfileID {
		t.Fatalf("role_llm_profiles=%v, want planner=%d", got.RoleLLMProfiles, roleProfileID)
	}
	sortedSources := append([]int64(nil), got.SourceTaskIDs...)
	slices.Sort(sortedSources)
	if !slices.Equal(sortedSources, []int64{source1.ID, source2.ID}) {
		t.Fatalf("source_task_ids=%v, want [%d %d]", got.SourceTaskIDs, source1.ID, source2.ID)
	}
}

func TestRestoreTaskArchiveLocksSourceTasksInOrderBeforeProfiles(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("db3-02-profile-%d", suffix), Format: "openai", Model: "m", APIKey: "k",
	})
	if err != nil {
		t.Fatal(err)
	}
	roleProfileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("db3-02-role-%d", suffix), Format: "openai", Model: "m", APIKey: "k",
	})
	if err != nil {
		cleanupProfile(t, d, profileID)
		t.Fatal(err)
	}
	source1, err := d.CreateTaskWithOptions("db3-02 source 1", "goal", TaskCreateOptions{LLMProfileIDs: []int64{profileID}})
	if err != nil {
		cleanupProfile(t, d, profileID)
		cleanupProfile(t, d, roleProfileID)
		t.Fatal(err)
	}
	source2, err := d.CreateTaskWithOptions("db3-02 source 2", "goal", TaskCreateOptions{LLMProfileIDs: []int64{profileID}})
	if err != nil {
		_ = d.DeleteTask(source1.ID)
		cleanupProfile(t, d, profileID)
		cleanupProfile(t, d, roleProfileID)
		t.Fatal(err)
	}
	child, err := d.CreateTaskWithOptions("db3-02 child", "goal", TaskCreateOptions{
		SourceTaskIDs:   []int64{source2.ID, source1.ID},
		LLMProfileIDs:   []int64{profileID},
		RoleLLMProfiles: map[string]int64{"planner": roleProfileID},
	})
	if err != nil {
		_ = d.DeleteTask(source2.ID)
		_ = d.DeleteTask(source1.ID)
		cleanupProfile(t, d, profileID)
		cleanupProfile(t, d, roleProfileID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, child.ID)
		cleanupErr(t, "child", d.DeleteTask(child.ID))
		cleanupErr(t, "source2", d.DeleteTask(source2.ID))
		cleanupErr(t, "source1", d.DeleteTask(source1.ID))
		cleanupProfile(t, d, profileID)
		cleanupProfile(t, d, roleProfileID)
	})

	if err := d.SetPaused(child.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/db3-02.tar.zst", "sha", 1, 1); err != nil {
		t.Fatal(err)
	}
	// Ensure task_relations in snapshot lists source2 BEFORE source1 (descending id).
	relRows, err := decodeArchiveRows(snapshot.Tables["task_relations"])
	if err != nil || len(relRows) != 2 {
		t.Fatalf("unexpected task_relations: len=%d err=%v", len(relRows), err)
	}
	if id0, _ := jsonInt64(relRows[0]["source_task_id"]); id0 != source2.ID {
		relRows[0], relRows[1] = relRows[1], relRows[0]
		snapshot.Tables["task_relations"], _ = json.Marshal(relRows)
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}

	blocker, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err := blocker.Exec(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, source1.ID); err != nil {
		t.Fatal(err)
	}
	restoreDB, restorePID := openSingleConnectionTestDB(t, dsn)
	restoreDone := make(chan error, 1)
	go func() {
		_, restoreErr := restoreDB.RestoreTaskArchive(archive.ID, snapshot, 0)
		restoreDone <- restoreErr
	}()
	if err := waitForBackendBlock(d, restorePID, restoreDone); err != nil {
		blocker.Rollback()
		t.Fatal(err)
	}
	assertTasksUnlocked(t, d, source2.ID)
	assertProfilesUnlocked(t, d, profileID, roleProfileID)
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := waitForMutationResult(restoreDone); err != nil {
		t.Fatalf("RestoreTaskArchive: %v", err)
	}

	got, err := d.GetTask(child.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask after restore: got=%+v err=%v", got, err)
	}
	if got.LLMProfileID == nil || *got.LLMProfileID != profileID || got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileID {
		t.Fatalf("unexpected restored profile binding: llm=%v active=%v", got.LLMProfileID, got.ActiveLLMProfileID)
	}
	if got.RoleLLMProfiles["planner"] != roleProfileID {
		t.Fatalf("restored role_llm_profiles=%v, want planner=%d", got.RoleLLMProfiles, roleProfileID)
	}
	sortedSources := append([]int64(nil), got.SourceTaskIDs...)
	slices.Sort(sortedSources)
	if !slices.Equal(sortedSources, []int64{source1.ID, source2.ID}) {
		t.Fatalf("restored source_task_ids=%v, want [%d %d]", got.SourceTaskIDs, source1.ID, source2.ID)
	}
}
