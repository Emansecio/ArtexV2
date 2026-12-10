package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
)

func selectionPrimaryProfileID(sel taskLLMSelection) int64 {
	if pool, ok := sel.provider.(*llmpool.Pool); ok && len(pool.Members()) > 0 {
		return pool.Members()[0].ID
	}
	return sel.healthProfileID
}

func TestTaskRoleLLMPrecedenceAndGoalsInheritance(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	stamp := time.Now().UnixNano()
	saveProf := func(tag, model string, ctxWinK int) int64 {
		t.Helper()
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name: fmt.Sprintf("prec-%s-%d", tag, stamp), Format: "openai",
			Model: model, APIKey: "test-key", ContextWindowK: ctxWinK,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
		return id
	}

	rolePlannerID := saveProf("role-planner", "model-role-planner", 300)
	chainID := saveProf("chain", "model-chain", 200)
	globalBindID := saveProf("global-bind", "model-global-bind", 150)

	var prevGoals, prevPlanner, prevWorker *int64
	if a, err := m.pg.GetAgentByKey("goals"); err == nil && a != nil {
		prevGoals = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("planner"); err == nil && a != nil {
		prevPlanner = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("worker"); err == nil && a != nil {
		prevWorker = a.LLMProfileID
	}
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("goals", prevGoals)
		_ = m.pg.SetAgentLLMProfile("planner", prevPlanner)
		_ = m.pg.SetAgentLLMProfile("worker", prevWorker)
	})
	if err := m.pg.SetAgentLLMProfile("goals", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetAgentLLMProfile("planner", &globalBindID); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetAgentLLMProfile("worker", &globalBindID); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTaskWithOptions("precedence matrix", "verify 4-level precedence", db.TaskCreateOptions{
		LLMProfileIDs:   []int64{chainID},
		RoleLLMProfiles: map[string]int64{"planner": rolePlannerID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	s := &Server{m: m, provByProfile: map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{}}

	// 1. Planner uses task_role override (beats task_chain & agent_binding).
	res, err := s.resolveTaskRoleLLM(task, "planner")
	if err != nil || !res.Available || res.Source != "task_role" || res.Model != "model-role-planner" {
		t.Fatalf("planner resolution = %+v, err=%v; want task_role/model-role-planner", res, err)
	}
	// 2. Goals inherits planner task_role override.
	res, err = s.resolveTaskRoleLLM(task, "goals")
	if err != nil || !res.Available || res.Source != "task_role" || res.Model != "model-role-planner" {
		t.Fatalf("goals resolution = %+v, err=%v; want task_role/model-role-planner", res, err)
	}
	// 3. Worker has no task_role override -> uses task_chain (beats global agent_binding).
	res, err = s.resolveTaskRoleLLM(task, "worker")
	if err != nil || !res.Available || res.Source != "task_chain" || res.Model != "model-chain" {
		t.Fatalf("worker resolution = %+v, err=%v; want task_chain/model-chain", res, err)
	}

	// Check runtime currentFor + CompactionWindow mirror the exact same precedence.
	plannerRT := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "planner"}
	goalsRT := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "goals"}
	workerRT := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "worker"}

	if sel, err := plannerRT.currentFor(context.Background()); err != nil || sel.profileID != 0 || selectionPrimaryProfileID(sel) != rolePlannerID {
		t.Fatalf("planner currentFor = %+v, err=%v; want role override primary=%d", sel, err, rolePlannerID)
	}
	if sel, err := goalsRT.currentFor(context.Background()); err != nil || sel.profileID != 0 || selectionPrimaryProfileID(sel) != rolePlannerID {
		t.Fatalf("goals currentFor = %+v, err=%v; want inherited planner override primary=%d", sel, err, rolePlannerID)
	}
	if sel, err := workerRT.currentFor(context.Background()); err != nil || sel.profileID != chainID {
		t.Fatalf("worker currentFor = %+v, err=%v; want task chain=%d", sel, err, chainID)
	}
	if got := plannerRT.CompactionWindow(); got != 300000 {
		t.Fatalf("planner CompactionWindow = %d, want 300000", got)
	}
	if got := goalsRT.CompactionWindow(); got != 300000 {
		t.Fatalf("goals CompactionWindow = %d, want 300000", got)
	}
	if got := workerRT.CompactionWindow(); got != 200000 {
		t.Fatalf("worker CompactionWindow = %d, want 200000", got)
	}

	// Clear task chain AND task_role overrides -> falls through to global agent_binding (and goals inherits planner binding).
	if _, err := m.ReplaceTaskLLMProfiles(task.ID, nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpdateTaskRoleLLMProfiles(task.ID, nil); err != nil {
		t.Fatal(err)
	}
	plannerRT.invalidateCache()
	goalsRT.invalidateCache()
	workerRT.invalidateCache()

	for _, role := range []string{"planner", "goals", "worker"} {
		res, err := s.resolveTaskRoleLLM(task, role)
		if err != nil || !res.Available || res.Source != "agent_binding" || res.Model != "model-global-bind" {
			t.Fatalf("%s fallback resolution = %+v, err=%v; want agent_binding/model-global-bind", role, res, err)
		}
	}
	if sel, err := goalsRT.currentFor(context.Background()); err != nil || selectionPrimaryProfileID(sel) != globalBindID {
		t.Fatalf("goals global fallback currentFor = %+v, err=%v; want primary=%d", sel, err, globalBindID)
	}
	if !s.taskRuntimeAvailable(task, "planner", "goals", "worker") {
		t.Fatal("taskRuntimeAvailable = false when global bindings cover all roles")
	}
}

func TestUpdateTaskRoleLLMAndWorkersEndpoints(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	stamp := time.Now().UnixNano()
	p1, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("http-p1-%d", stamp), Format: "openai", Model: "m1", APIKey: "sk-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("http-p2-%d", stamp), Format: "openai", Model: "m2", APIKey: "sk-2",
	})
	if err != nil {
		_ = m.pg.DeleteProfile(p1)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.DeleteProfile(p1)
		_ = m.pg.DeleteProfile(p2)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		m: m, engine: NewEngine(m), ctx: ctx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		provByProfile: map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
	}

	task, err := m.CreateTaskWithOptions("http endpoints", "verify role llm and workers endpoints", db.TaskCreateOptions{
		MaxWorkers: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// 1. PUT /api/tasks/{id}/llm sets role overrides.
	body, _ := json.Marshal(map[string]any{
		"llm_profile_ids":   []int64{p1},
		"role_llm_profiles": map[string]int64{"planner": p2, "mainagent": p2},
	})
	req := httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/llm", bytes.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.updateTaskLLMProfiles(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /llm status=%d body=%s", rec.Code, rec.Body.String())
	}
	if snap := task.llmStateSnapshot(); snap.RoleProfiles["planner"] != p2 || snap.RoleProfiles["mainagent"] != p2 {
		t.Fatalf("in-memory RoleProfiles = %v, want planner=%d mainagent=%d", snap.RoleProfiles, p2, p2)
	}

	// 2. PUT /api/tasks/{id}/llm omitting role_llm_profiles preserves existing role overrides.
	body, _ = json.Marshal(map[string]any{"llm_profile_ids": []int64{p1}})
	req = httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/llm", bytes.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec = httptest.NewRecorder()
	s.updateTaskLLMProfiles(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /llm omit roles status=%d body=%s", rec.Code, rec.Body.String())
	}
	if snap := task.llmStateSnapshot(); snap.RoleProfiles["planner"] != p2 {
		t.Fatalf("omitting role_llm_profiles wiped overrides: %v", snap.RoleProfiles)
	}

	// 3. PUT /api/tasks/{id}/llm with empty {} clears all role overrides.
	body, _ = json.Marshal(map[string]any{"llm_profile_ids": []int64{p1}, "role_llm_profiles": map[string]int64{}})
	req = httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/llm", bytes.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec = httptest.NewRecorder()
	s.updateTaskLLMProfiles(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /llm clear roles status=%d body=%s", rec.Code, rec.Body.String())
	}
	if snap := task.llmStateSnapshot(); len(snap.RoleProfiles) != 0 {
		t.Fatalf("clearing role_llm_profiles left %v", snap.RoleProfiles)
	}

	// 3b. PUT /api/tasks/{id}/llm and POST /api/tasks reject duplicate case/whitespace-folded role keys.
	for _, dupRoles := range []map[string]int64{
		{"planner": p1, "Planner": p2},
		{"planner": p1, " planner ": 0},
	} {
		body, _ = json.Marshal(map[string]any{"llm_profile_ids": []int64{p1}, "role_llm_profiles": dupRoles})
		req = httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/llm", bytes.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec = httptest.NewRecorder()
		s.updateTaskLLMProfiles(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT /llm duplicate roles %v status=%d body=%s, want 400", dupRoles, rec.Code, rec.Body.String())
		}

		createBody, _ := json.Marshal(map[string]any{
			"description":       "dup role test",
			"goal":              "verify duplicate role rejection",
			"role_llm_profiles": dupRoles,
		})
		req = httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewReader(createBody))
		rec = httptest.NewRecorder()
		s.createTask(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/tasks duplicate roles %v status=%d body=%s, want 400", dupRoles, rec.Code, rec.Body.String())
		}
	}

	// 4. PUT /api/tasks/{id}/workers rejects negative values and values > math.MaxInt32.
	req = httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/workers", bytes.NewReader([]byte(`{"max_workers":-2}`)))
	req.SetPathValue("id", task.ID)
	rec = httptest.NewRecorder()
	s.updateTaskWorkers(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("negative max_workers status=%d, want 400", rec.Code)
	}
	overInt32 := fmt.Sprintf(`{"max_workers":%d}`, int64(math.MaxInt32)+1)
	req = httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/workers", bytes.NewReader([]byte(overInt32)))
	req.SetPathValue("id", task.ID)
	rec = httptest.NewRecorder()
	s.updateTaskWorkers(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT /workers max_workers > MaxInt32 status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewReader([]byte(fmt.Sprintf(`{"description":"overflow","goal":"check 32-bit cap","max_workers":%d}`, int64(math.MaxInt32)+1))))
	rec = httptest.NewRecorder()
	s.createTask(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/tasks max_workers > MaxInt32 status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if overVal := int64(math.MaxInt32) + 1; int64(int(overVal)) == overVal {
		if err := m.UpdateTaskMaxWorkers(task.ID, int(overVal)); err == nil {
			t.Fatalf("Manager.UpdateTaskMaxWorkers(%d) = nil, want range error", overVal)
		}
	}

	// 5. PUT /api/tasks/{id}/workers accepts unrestricted high count (25).
	req = httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/workers", bytes.NewReader([]byte(`{"max_workers":25}`)))
	req.SetPathValue("id", task.ID)
	rec = httptest.NewRecorder()
	s.updateTaskWorkers(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("max_workers=25 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var wResp struct {
		MaxWorkers       int `json:"max_workers"`
		EffectiveWorkers int `json:"effective_workers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &wResp); err != nil {
		t.Fatal(err)
	}
	if wResp.MaxWorkers != 25 || wResp.EffectiveWorkers != 25 {
		t.Fatalf("workers resp = %+v, want 25/25", wResp)
	}

	// 6. PUT /api/tasks/{id}/workers with 0 resets to global default.
	req = httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/workers", bytes.NewReader([]byte(`{"max_workers":0}`)))
	req.SetPathValue("id", task.ID)
	rec = httptest.NewRecorder()
	s.updateTaskWorkers(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("max_workers=0 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &wResp); err != nil {
		t.Fatal(err)
	}
	if wResp.MaxWorkers != 0 || wResp.EffectiveWorkers != m.Workers() {
		t.Fatalf("workers reset resp = %+v, want max=0 effective=%d", wResp, m.Workers())
	}
}

func TestEngineReconcileTaskWorkersLiveScaling(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	task, err := m.CreateTaskWithOptions("live worker scaling", "scale workers cleanly", db.TaskCreateOptions{
		MaxWorkers: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	e := NewEngine(m)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer waitCancel()
		if err := e.Wait(waitCtx); err != nil {
			t.Errorf("Engine.Wait: %v", err)
		}
	}()

	waitForSlots := func(want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if e.activeWorkerSlots(task.ID) == want {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("activeWorkerSlots(%s) = %d, want %d", task.ID, e.activeWorkerSlots(task.ID), want)
	}

	e.Run(ctx, task)
	waitForSlots(2)

	// Scale up: 2 -> 6
	task.SetMaxWorkers(6)
	e.ReconcileTaskWorkers(task)
	waitForSlots(6)

	// Scale down: 6 -> 2 (idle slots > 2 wake and exit cleanly)
	task.SetMaxWorkers(2)
	e.ReconcileTaskWorkers(task)
	waitForSlots(2)

	// Rapid oscillation: 2 -> 8 -> 1 -> 4
	for _, n := range []int{8, 1, 4} {
		task.SetMaxWorkers(n)
		e.ReconcileTaskWorkers(task)
	}
	waitForSlots(4)
}

func TestStartupRecoveryImmediateResetAndPendingTurnRetention(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	activeTask, err := m.CreateTaskWithOptions("active recovery", "resume running intent immediately", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pausedTask, err := m.CreateTaskWithOptions("paused recovery", "stay paused on reload", db.TaskCreateOptions{})
	if err != nil {
		_, _ = m.DeleteTask(activeTask.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(activeTask.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(pausedTask.ID, DeleteTaskOptions{})
	})

	// Add goal + freshly claimed running intent (< 1s old heartbeat) on activeTask.
	if _, err := activeTask.Store.AddNode(db.KindGoal, map[string]any{"text": "g1"}, 0, "open", "planner", nil); err != nil {
		t.Fatal(err)
	}
	intentID, err := activeTask.Store.AddIntent(map[string]any{"summary": "in-flight intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := activeTask.Store.ClaimNextIntentToken("work#1"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskPaused(pausedTask.ID, true); err != nil {
		t.Fatal(err)
	}

	// Simulate fresh boot into a new Manager + Server against the same DB.
	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	bootCtx, bootCancel := context.WithCancel(context.Background())
	s2 := &Server{
		m: m2, engine: NewEngine(m2), ctx: bootCtx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
	}
	defer func() {
		bootCancel()
		wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wcancel()
		_ = s2.engine.Wait(wctx)
	}()

	s2.restoreTaskRuntimes()

	// Freshly-claimed running intent must be reset to open immediately on boot.
	reloadedActive, ok := m2.Task(activeTask.ID)
	if !ok {
		t.Fatalf("activeTask %s missing after restoreTaskRuntimes", activeTask.ID)
	}
	node, err := reloadedActive.Store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d): %v, %v", intentID, node, err)
	}
	if node.State != "open" {
		t.Fatalf("intent state after restart = %q, want open", node.State)
	}

	// Explicitly paused task must remain paused.
	if !s2.engine.IsPaused(pausedTask.ID) {
		t.Fatal("paused task did not remain paused after restoreTaskRuntimes")
	}

	// Verify pending-turn retention predicate across all lifecycle outcomes.
	srvCtx, srvCancel := context.WithCancel(context.Background())
	normalCtx, normalCancel := context.WithCancelCause(srvCtx)
	if shouldKeepPendingTurn(normalCtx, srvCtx) {
		t.Fatal("normal active turn should not keep pending")
	}
	normalCancel(agent.AbortChatStoppedByUser)
	if shouldKeepPendingTurn(normalCtx, srvCtx) {
		t.Fatal("manual Stop must clear pending turn")
	}
	pauseCtx, pauseCancel := context.WithCancelCause(srvCtx)
	pauseCancel(agent.AbortChatPausedWithTask)
	if shouldKeepPendingTurn(pauseCtx, srvCtx) {
		t.Fatal("task pause must clear pending turn")
	}
	delCtx, delCancel := context.WithCancelCause(srvCtx)
	delCancel(agent.AbortTaskDeleted)
	if shouldKeepPendingTurn(delCtx, srvCtx) {
		t.Fatal("task delete must clear pending turn")
	}
	shutdownCtx, shutdownCancel := context.WithCancelCause(srvCtx)
	shutdownCancel(agent.AbortShutdown)
	if !shouldKeepPendingTurn(shutdownCtx, srvCtx) {
		t.Fatal("AbortShutdown must preserve pending turn for auto-resume")
	}
	parentCtx, parentCancel := context.WithCancelCause(srvCtx)
	defer parentCancel(nil)
	srvCancel()
	if !shouldKeepPendingTurn(parentCtx, srvCtx) {
		t.Fatal("cancelled server context must preserve pending turn for auto-resume")
	}

	// Idempotent restart resume prefix.
	once := formatRestartResumeMsg("check auth bypass")
	twice := formatRestartResumeMsg(once)
	if once != twice {
		t.Fatalf("formatRestartResumeMsg not idempotent:\nonce=%q\ntwice=%q", once, twice)
	}
}

func TestEngineReconcileWorkerSlotGenerationPreventsABAWipe(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	task, err := m.CreateTaskWithOptions("aba slot race", "verify slot generation ownership", db.TaskCreateOptions{
		MaxWorkers: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	e := NewEngine(m)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	rt := &taskRuntime{
		ctx:         ctx,
		cancel:      cancel,
		nextSlotGen: 1,
		activeSlots: map[int]uint64{1: 1, 2: 2},
	}

	// Simulate G1 (slot 2, gen 2) deciding to exit after scale-down to 1.
	task.SetMaxWorkers(1)
	if !e.shouldExitWorkerSlot(rt, task, 2, 2) {
		t.Fatal("expected slot 2 gen 2 to exit when desired=1")
	}
	// Before G1 runs its defer, scale back up and spawn G2 on slot 2 with gen 3.
	rt.workersMu.Lock()
	rt.nextSlotGen = 3
	rt.activeSlots[2] = 3
	rt.workersMu.Unlock()

	// G1's defer runs generation-guarded delete: must NOT wipe G2's gen 3 entry.
	rt.workersMu.Lock()
	if rt.activeSlots[2] == 2 {
		delete(rt.activeSlots, 2)
	}
	gotGen := rt.activeSlots[2]
	rt.workersMu.Unlock()
	if gotGen != 3 {
		t.Fatalf("slot 2 active generation = %d, want 3 (stale worker wiped replacement slot)", gotGen)
	}
	// Stale generation checking shouldExitWorkerSlot must also not delete gen 3.
	task.SetMaxWorkers(1)
	if !e.shouldExitWorkerSlot(rt, task, 2, 2) {
		t.Fatal("expected stale gen check to return true")
	}
	rt.workersMu.Lock()
	gotGen = rt.activeSlots[2]
	rt.workersMu.Unlock()
	if gotGen != 3 {
		t.Fatalf("slot 2 generation after stale shouldExitWorkerSlot = %d, want 3", gotGen)
	}
}

func TestProfileDeleteInvalidatesEvictedTaskRuntimeCaches(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	stamp := time.Now().UnixNano()
	saveProf := func(tag, model string) int64 {
		t.Helper()
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name: fmt.Sprintf("evict-%s-%d", tag, stamp), Format: "openai", Model: model, APIKey: "sk-test",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
		return id
	}
	roleID := saveProf("role", "model-role")
	chainID := saveProf("chain", "model-chain")

	task, err := m.CreateTaskWithOptions("evict cache", "verify stale runtime invalidation", db.TaskCreateOptions{
		LLMProfileIDs:   []int64{chainID},
		RoleLLMProfiles: map[string]int64{"planner": roleID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		m: m, engine: NewEngine(m), ctx: ctx,
		provByProfile: map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
	}
	// Hold a direct reference to the bundle's plannerRuntime (as an in-flight session does)
	// and populate its cachedPT with the pre-delete role override.
	evictedRT := s.agentsForTask(task).plannerRuntime
	if sel, err := evictedRT.currentFor(ctx); err != nil || selectionPrimaryProfileID(sel) != roleID {
		t.Fatalf("initial currentFor = %+v, err=%v; want roleID=%d", sel, err, roleID)
	}

	// Delete roleID, invalidate task agents (replacing s.taskAgents), and restore tasks.
	if err := m.pg.DeleteProfile(roleID); err != nil {
		t.Fatal(err)
	}
	s.invalidateProfileAgents()
	s.restoreTasksAfterProfileDelete(m.pg)

	// The evicted runtime must have had its cachedPT invalidated and immediately
	// resolve cleanly to chainID without failing on deleted roleID.
	sel, err := evictedRT.currentFor(ctx)
	if err != nil {
		t.Fatalf("evicted runtime failed with stale deleted profile cache: %v", err)
	}
	if sel.profileID != chainID {
		t.Fatalf("evicted runtime profileID = %d, want fallback chainID=%d", sel.profileID, chainID)
	}
}

func TestTaskRoleCreateGoalsTaskChainBeatsSummaryEnv(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	var summaryHits atomic.Int32
	summarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		summaryHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer summarySrv.Close()

	var chainHits atomic.Int32
	chainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chainHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`))
	}))
	defer chainSrv.Close()

	t.Setenv("ARTEX_GOALS_USE_SUMMARY_LLM", "1")
	t.Setenv("ARTEX_SUMMARY_LLM_MODEL", "summary-model")
	t.Setenv("ARTEX_SUMMARY_LLM_PROVIDER", "openai")
	t.Setenv("ARTEX_SUMMARY_LLM_BASE_URL", summarySrv.URL)
	t.Setenv("ARTEX_SUMMARY_LLM_API_KEY", "sk-summary")

	// Preserve and temporarily clear global planner/goals bindings so the env override path is exposed.
	var prevGoals, prevPlanner *int64
	if a, err := m.pg.GetAgentByKey("goals"); err == nil && a != nil {
		prevGoals = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("planner"); err == nil && a != nil {
		prevPlanner = a.LLMProfileID
	}
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("goals", prevGoals)
		_ = m.pg.SetAgentLLMProfile("planner", prevPlanner)
	})
	_ = m.pg.SetAgentLLMProfile("goals", nil)
	_ = m.pg.SetAgentLLMProfile("planner", nil)

	stamp := time.Now().UnixNano()
	chainID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("goals-chain-%d", stamp), Format: "openai",
		BaseURL: chainSrv.URL, Model: "chain-model", APIKey: "sk-chain", Streaming: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(chainID) })

	task, err := m.CreateTaskWithOptions("goals chain precedence", "test https://example.test", db.TaskCreateOptions{
		LLMProfileIDs: []int64{chainID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s := &Server{
		m: m, engine: NewEngine(m), ctx: ctx,
		provByProfile: map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
	}
	_ = s.createGoals(ctx, task, nil)

	if summaryHits.Load() != 0 {
		t.Fatalf("summary env provider was hit %d times, want 0 (explicit task_chain must take precedence)", summaryHits.Load())
	}
	if chainHits.Load() == 0 {
		t.Fatal("task_chain provider was not called for goal decomposition")
	}
}

func TestEngineReconcileManagerWorkersColdCacheCAS(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	prev := m.Workers()
	t.Cleanup(func() { _ = m.SetWorkers(prev) })

	if err := m.SetWorkers(5); err != nil {
		t.Fatal(err)
	}
	// Reset cold cache and verify DB value loads cleanly.
	m.workers.Store(0)
	if got := m.Workers(); got != 5 {
		t.Fatalf("cold Workers() = %d, want 5", got)
	}
	// If cache was populated concurrently via SetWorkers before CAS, Workers() must observe the newer value.
	if err := m.SetWorkers(9); err != nil {
		t.Fatal(err)
	}
	if got := m.Workers(); got != 9 {
		t.Fatalf("Workers() after SetWorkers(9) = %d, want 9", got)
	}
}

func TestEngineReconcileUpdateTaskMaxWorkersSerialization(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	task, err := m.CreateTaskWithOptions("max-workers serialization", "keep PG and memory aligned", db.TaskCreateOptions{
		MaxWorkers: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	taskNum, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	// Deterministic check: UpdateTaskMaxWorkers must serialize on taskStateMu.
	m.taskStateMu.Lock()
	done := make(chan error, 1)
	go func() {
		done <- m.UpdateTaskMaxWorkers(task.ID, 7)
	}()
	select {
	case err := <-done:
		m.taskStateMu.Unlock()
		t.Fatalf("UpdateTaskMaxWorkers completed while taskStateMu was held (err=%v)", err)
	case <-time.After(30 * time.Millisecond):
	}
	if got := task.MaxWorkers(); got != 2 {
		m.taskStateMu.Unlock()
		t.Fatalf("task.MaxWorkers() changed to %d while taskStateMu was held, want 2", got)
	}
	m.taskStateMu.Unlock()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("UpdateTaskMaxWorkers(7): %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for UpdateTaskMaxWorkers after unlocking taskStateMu")
	}
	pt, err := m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		t.Fatalf("GetTask(%d): %v", taskNum, err)
	}
	if task.MaxWorkers() != 7 || pt.MaxWorkers != 7 {
		t.Fatalf("post-update mem=%d pg=%d, want 7/7", task.MaxWorkers(), pt.MaxWorkers)
	}

	// Concurrent stress: PG committed value and in-memory task.MaxWorkers() must never diverge.
	for round := 0; round < 5; round++ {
		var wg sync.WaitGroup
		errCh := make(chan error, 12)
		for i := 0; i < 12; i++ {
			val := (round*12 + i) % 10
			wg.Add(1)
			go func(v int) {
				defer wg.Done()
				if err := m.UpdateTaskMaxWorkers(task.ID, v); err != nil {
					errCh <- err
				}
			}(val)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent UpdateTaskMaxWorkers error: %v", err)
		}
		pt, err := m.pg.GetTask(taskNum)
		if err != nil || pt == nil {
			t.Fatalf("GetTask(%d): %v", taskNum, err)
		}
		if got := task.MaxWorkers(); got != pt.MaxWorkers {
			t.Fatalf("round %d desync: in-memory maxWorkers=%d, PG max_workers=%d", round, got, pt.MaxWorkers)
		}
	}
}

func TestEngineReconcileSetWorkersSerialization(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	prev := m.Workers()
	t.Cleanup(func() { _ = m.SetWorkers(prev) })

	if err := m.SetWorkers(3); err != nil {
		t.Fatal(err)
	}

	// Deterministic check: SetWorkers must serialize on workersMu while warm Workers() stays lock-free.
	m.workersMu.Lock()
	if got := m.Workers(); got != 3 {
		m.workersMu.Unlock()
		t.Fatalf("warm Workers() while workersMu held = %d, want 3", got)
	}
	done := make(chan error, 1)
	go func() {
		done <- m.SetWorkers(8)
	}()
	select {
	case err := <-done:
		m.workersMu.Unlock()
		t.Fatalf("SetWorkers completed while workersMu was held (err=%v)", err)
	case <-time.After(30 * time.Millisecond):
	}
	if got := m.Workers(); got != 3 {
		m.workersMu.Unlock()
		t.Fatalf("Workers() changed to %d while workersMu was held, want 3", got)
	}
	m.workersMu.Unlock()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SetWorkers(8): %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SetWorkers after unlocking workersMu")
	}
	raw, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		t.Fatalf("GetSetting(workers): raw=%q ok=%v err=%v", raw, ok, err)
	}
	if m.Workers() != 8 || raw != "8" {
		t.Fatalf("post-update cache=%d pg=%q, want 8/\"8\"", m.Workers(), raw)
	}

	// Concurrent stress: writers + readers (including cold cache reset) must leave cache and PG identical.
	for round := 0; round < 5; round++ {
		if round%2 == 1 {
			m.workers.Store(0)
		}
		var wg sync.WaitGroup
		errCh := make(chan error, 12)
		for i := 1; i <= 12; i++ {
			val := ((round*7 + i) % 11) + 1
			wg.Add(2)
			go func(v int) {
				defer wg.Done()
				if err := m.SetWorkers(v); err != nil {
					errCh <- err
				}
			}(val)
			go func() {
				defer wg.Done()
				if got := m.Workers(); got <= 0 {
					errCh <- fmt.Errorf("Workers() returned non-positive %d", got)
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent SetWorkers/Workers error: %v", err)
		}
		raw, ok, err := m.pg.GetSetting(settingWorkers)
		if err != nil || !ok {
			t.Fatalf("round %d GetSetting(workers): raw=%q ok=%v err=%v", round, raw, ok, err)
		}
		if got := m.Workers(); strconv.Itoa(got) != raw {
			t.Fatalf("round %d desync: cached Workers()=%d, PG setting=%q", round, got, raw)
		}
	}
}

func TestTaskRoleAgentBindingGoalsFallbackMatchesResolution(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	var prevGoals, prevPlanner *int64
	if a, err := m.pg.GetAgentByKey("goals"); err == nil && a != nil {
		prevGoals = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("planner"); err == nil && a != nil {
		prevPlanner = a.LLMProfileID
	}

	stamp := time.Now().UnixNano()
	brokenGoalsID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("broken-goals-%d", stamp), Format: "openai", BaseURL: fmt.Sprintf("https://broken-goals-%d.invalid/v1", stamp), Model: "broken-model", APIKey: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	validPlannerID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("valid-planner-%d", stamp), Format: "openai", Model: "valid-planner", APIKey: "sk-planner",
	})
	if err != nil {
		_ = m.pg.DeleteProfile(brokenGoalsID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("goals", prevGoals)
		_ = m.pg.SetAgentLLMProfile("planner", prevPlanner)
		_ = m.pg.DeleteProfile(brokenGoalsID)
		_ = m.pg.DeleteProfile(validPlannerID)
	})

	if err := m.pg.SetAgentLLMProfile("goals", &brokenGoalsID); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetAgentLLMProfile("planner", &validPlannerID); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTaskWithOptions("goals fallback", "verify goals->planner binding fallback", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	s := &Server{m: m, provByProfile: map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{}}

	res, err := s.resolveTaskRoleLLM(task, "goals")
	if err != nil || !res.Available || res.ProfileID == nil || *res.ProfileID != validPlannerID {
		t.Fatalf("resolveTaskRoleLLM(goals) = %+v, err=%v; want planner profile %d", res, err, validPlannerID)
	}
	_, _, boundID, ok := s.agentBindingProvider("goals")
	if !ok || boundID != validPlannerID {
		t.Fatalf("agentBindingProvider(goals) = ok:%v id:%d, want ok:true id:%d", ok, boundID, validPlannerID)
	}
	if !s.taskRuntimeAvailable(task, "goals") {
		t.Fatal("taskRuntimeAvailable(goals) = false, want true via planner fallback")
	}
}

func TestStartupRecoveryPendingTurnSyncPersistAndDeleteBeforeBusyClear(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	conv, err := m.pg.CreateConversation("nonexistent-agent-no-binding", "sync persist test", nil)
	if err != nil {
		t.Fatal(err)
	}
	scopeKey := fmt.Sprintf("conv:%d", conv.ID)
	t.Cleanup(func() {
		_ = m.pg.DeletePendingChatTurn(scopeKey)
		_ = m.pg.DeleteConversation(conv.ID)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		m: m, engine: NewEngine(m), ctx: ctx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
	}

	// 1. Cancelled context must NOT insert a transient pending_chat_turns row.
	canceledCtx, cancelTurn := context.WithCancelCause(ctx)
	cancelTurn(agent.AbortChatStoppedByUser)
	s.persistPendingConversationTurn(canceledCtx, conv, "should not persist")
	turns, err := m.pg.ListPendingChatTurns()
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range turns {
		if pt.ScopeKey == scopeKey {
			t.Fatalf("cancelled turn persisted pending_chat_turns row: %+v", pt)
		}
	}

	// 2. Active context persists synchronously, and runConversationTurnWithPersist
	// deletes pending_chat_turns BEFORE clearing chatBusy.
	busyKey := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	runCtx, runCancel := s.conversationRunContext(conv.ID, busyKey)
	s.persistPendingConversationTurn(runCtx, conv, "hello sync")

	turns, err = m.pg.ListPendingChatTurns()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, pt := range turns {
		if pt.ScopeKey == scopeKey && pt.AgentMsg == "hello sync" {
			found = true
		}
	}
	if !found {
		t.Fatal("persistPendingConversationTurn did not synchronously persist pending turn")
	}

	// Complete the turn (no LLM configured on Server -> exits cleanly via defer).
	s.runConversationTurnWithPersist(runCtx, runCancel, conv, "hello sync", "hello sync", busyKey, true)

	// Immediately upon return (chatBusy cleared), pending_chat_turns must already be deleted.
	s.chatMu.Lock()
	stillBusy := s.chatBusy[busyKey]
	s.chatMu.Unlock()
	if stillBusy {
		t.Fatal("chatBusy still set after runConversationTurnWithPersist returned")
	}
	turns, err = m.pg.ListPendingChatTurns()
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range turns {
		if pt.ScopeKey == scopeKey {
			t.Fatalf("pending_chat_turns row still present after chatBusy cleared: %+v", pt)
		}
	}
}

func TestTaskLLMSyncRejectsStaleRoleOverrideAndPreventsTornSnapshot(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	stamp := time.Now().UnixNano()
	saveProf := func(tag, model string) int64 {
		t.Helper()
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name: fmt.Sprintf("stale-sync-%s-%d", tag, stamp), Format: "openai", Model: model, APIKey: "sk-test",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
		return id
	}
	p1 := saveProf("p1", "model-1")
	p2 := saveProf("p2", "model-2")

	task, err := m.CreateTaskWithOptions("stale sync guard", "verify atomic chain+role sync", db.TaskCreateOptions{
		LLMProfileIDs:   []int64{p1},
		RoleLLMProfiles: map[string]int64{"worker": p1},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	taskNum, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	staleBeforeDelete, err := m.pg.GetTask(taskNum)
	if err != nil || staleBeforeDelete == nil {
		t.Fatalf("GetTask: %v, %v", staleBeforeDelete, err)
	}

	s := &Server{m: m, provByProfile: map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{}}

	// 1. Delete p1 (referenced in both chain and role_llm_profiles) and sync post-delete state.
	if err := m.pg.DeleteProfile(p1); err != nil {
		t.Fatal(err)
	}
	s.restoreTasksAfterProfileDelete(m.pg)

	// Replaying the pre-delete *db.Task via syncTaskLLMState must be rejected completely
	// and must NOT restore {"worker": p1} onto the live Task.
	s.syncTaskLLMState(staleBeforeDelete)
	snap := task.llmStateSnapshot()
	if len(snap.RoleProfiles) != 0 || len(snap.ProfileIDs) != 0 {
		t.Fatalf("stale syncTaskLLMState clobbered post-delete state: %+v", snap)
	}
	if snap.ChainRevision <= staleBeforeDelete.LLMChainRevision {
		t.Fatalf("ChainRevision did not advance after profile delete: before=%d after=%d", staleBeforeDelete.LLMChainRevision, snap.ChainRevision)
	}

	// 2. Role-only update advances ChainRevision and mirrors atomically; role-only delete also advances ChainRevision.
	if _, err := m.UpdateTaskRoleLLMProfiles(task.ID, map[string]int64{"planner": p2}); err != nil {
		t.Fatal(err)
	}
	snapAfterRoleSet := task.llmStateSnapshot()
	if snapAfterRoleSet.RoleProfiles["planner"] != p2 || snapAfterRoleSet.ChainRevision <= snap.ChainRevision {
		t.Fatalf("UpdateTaskRoleLLMProfiles state = %+v, want planner=%d and rev > %d", snapAfterRoleSet, p2, snap.ChainRevision)
	}
	staleRoleOnly, err := m.pg.GetTask(taskNum)
	if err != nil || staleRoleOnly == nil {
		t.Fatalf("GetTask role-only: %v, %v", staleRoleOnly, err)
	}
	if err := m.pg.DeleteProfile(p2); err != nil {
		t.Fatal(err)
	}
	s.restoreTasksAfterProfileDelete(m.pg)
	s.syncTaskLLMState(staleRoleOnly)
	snapAfterRoleDelete := task.llmStateSnapshot()
	if len(snapAfterRoleDelete.RoleProfiles) != 0 || snapAfterRoleDelete.ChainRevision <= staleRoleOnly.LLMChainRevision {
		t.Fatalf("stale role-only syncTaskLLMState clobbered post-delete state: %+v", snapAfterRoleDelete)
	}

	// 3. Concurrent setLLMStateFromDB and llmStateSnapshot must never expose a torn chain+role pair.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := int64(1); i <= 400; i++ {
			rev := snapAfterRoleDelete.ChainRevision + i
			id := i
			task.setLLMStateFromDB(&db.Task{
				LLMProfileID:       &id,
				ActiveLLMProfileID: &id,
				LLMProfileIDs:      []int64{id},
				LLMChainRevision:   rev,
				LLMFailoverState:   "ready",
				RoleLLMProfiles:    map[string]int64{"worker": id},
			})
		}
		close(stop)
	}()
	for r := 0; r < 2; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					st := task.llmStateSnapshot()
					if st.ActiveID != nil && st.RoleProfiles["worker"] != *st.ActiveID {
						t.Errorf("torn chain/role snapshot: active=%d workerRole=%d", *st.ActiveID, st.RoleProfiles["worker"])
						return
					}
				}
			}
		}()
	}
	wg.Wait()
}

func TestTaskLLMUpdateInvalidatesCacheWhenRoleUpdateFails(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	stamp := time.Now().UnixNano()
	saveProf := func(tag, model string) int64 {
		t.Helper()
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name: fmt.Sprintf("partial-fail-%s-%d", tag, stamp), Format: "openai", Model: model, APIKey: "sk-test",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
		return id
	}
	pOld := saveProf("old", "model-old")
	pNew := saveProf("new", "model-new")
	pDoomed := saveProf("doomed", "model-doomed")

	task, err := m.CreateTaskWithOptions("partial update cache", "invalidate cache on role failure", db.TaskCreateOptions{
		LLMProfileIDs: []int64{pOld},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		m: m, engine: NewEngine(m), ctx: ctx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		provByProfile: map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
	}

	// Prime workerRuntime cache with pOld.
	workerRT := s.agentsForTask(task).workerRuntime
	if sel, err := workerRT.currentFor(ctx); err != nil || sel.profileID != pOld {
		t.Fatalf("initial currentFor = %+v, err=%v; want pOld=%d", sel, err, pOld)
	}

	// Lock the task row so ReplaceTaskLLMProfiles blocks AFTER validateTaskRoleProfiles succeeds.
	taskNum, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	lockTx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback()
	var lockPID int
	if err := lockTx.QueryRow(`SELECT pg_backend_pid()`).Scan(&lockPID); err != nil {
		t.Fatal(err)
	}
	var lockedID int64
	if err := lockTx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, taskNum).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}

	woke := task.wakeSignal()
	body, _ := json.Marshal(map[string]any{
		"llm_profile_ids":   []int64{pNew},
		"role_llm_profiles": map[string]int64{"planner": pDoomed},
	})
	req := httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/llm", bytes.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.updateTaskLLMProfiles(rec, req)
	}()

	// Wait until the handler has passed validateTaskRoleProfiles and blocked on ReplaceTaskLLMProfiles's FOR UPDATE.
	deadline := time.Now().Add(5 * time.Second)
	blocked := false
	for time.Now().Before(deadline) {
		var isBlocked bool
		if err := m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, lockPID).Scan(&isBlocked); err == nil && isBlocked {
			blocked = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !blocked {
		_ = lockTx.Rollback()
		<-done
		t.Fatal("timed out waiting for ReplaceTaskLLMProfiles to block on task row lock")
	}

	// Delete pDoomed now so ReplaceTaskLLMProfiles commits [pNew] and UpdateTaskRoleLLMProfiles fails with ErrLLMProfileNotFound.
	if err := m.pg.DeleteProfile(pDoomed); err != nil {
		_ = lockTx.Rollback()
		<-done
		t.Fatalf("DeleteProfile(pDoomed): %v", err)
	}
	if err := lockTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	<-done

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT /llm status=%d body=%s, want 400 when role profile was concurrently deleted", rec.Code, rec.Body.String())
	}
	// Task.Notify() must have fired despite the role update error.
	select {
	case <-woke:
	default:
		t.Fatal("task.Notify() did not fire after ReplaceTaskLLMProfiles committed")
	}
	// workerRuntime cache must have been invalidated and immediately resolve to committed pNew (not stale pOld).
	sel, err := workerRT.currentFor(ctx)
	if err != nil {
		t.Fatalf("workerRuntime.currentFor after partial failure: %v", err)
	}
	if sel.profileID != pNew {
		t.Fatalf("workerRuntime resolved stale profileID=%d, want committed pNew=%d", sel.profileID, pNew)
	}
}

func TestStartupRecoveryDeferredRound0WaitsForLLMInsteadOfSettlingDone(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	// Temporarily clear global goals/planner/worker bindings and disable summary LLM
	// so the restored Round-0 task genuinely has no goals provider at boot.
	t.Setenv("ARTEX_GOALS_USE_SUMMARY_LLM", "0")
	var prevGoals, prevPlanner, prevWorker *int64
	if a, err := m.pg.GetAgentByKey("goals"); err == nil && a != nil {
		prevGoals = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("planner"); err == nil && a != nil {
		prevPlanner = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("worker"); err == nil && a != nil {
		prevWorker = a.LLMProfileID
	}
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("goals", prevGoals)
		_ = m.pg.SetAgentLLMProfile("planner", prevPlanner)
		_ = m.pg.SetAgentLLMProfile("worker", prevWorker)
	})
	_ = m.pg.SetAgentLLMProfile("goals", nil)
	_ = m.pg.SetAgentLLMProfile("planner", nil)
	_ = m.pg.SetAgentLLMProfile("worker", nil)

	deferredTask, err := m.CreateTaskWithOptions("deferred round 0", "verify https://example.test auth flow", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	otherActive, err := m.CreateTaskWithOptions("other active task", "keep deferred task non-active", db.TaskCreateOptions{})
	if err != nil {
		_, _ = m.DeleteTask(deferredTask.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(deferredTask.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(otherActive.ID, DeleteTaskOptions{})
	})
	if err := m.SetTaskPaused(otherActive.ID, true); err != nil {
		t.Fatal(err)
	}

	var llmHits atomic.Int32
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-r0","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`))
	}))
	defer mockSrv.Close()

	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	bootCtx, bootCancel := context.WithCancel(context.Background())
	s2 := &Server{
		m: m2, engine: NewEngine(m2), ctx: bootCtx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
		agentCache: map[string]cachedAgentEntry{},
	}
	s2.engine.SetAuthoritativeAgentResolver(func(task *Task) (*agent.Planner, *agent.Worker) {
		if task.ID != deferredTask.ID {
			return nil, nil
		}
		if !s2.taskRuntimeAvailable(task, "planner", "worker") {
			return nil, nil
		}
		b := s2.agentsForTask(task)
		return b.pl, b.wk
	})
	defer func() {
		bootCancel()
		wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wcancel()
		if err := s2.engine.Wait(wctx); err != nil {
			t.Errorf("Engine.Wait: %v", err)
		}
		s2.closeTranscriptStore()
	}()

	s2.restoreTaskRuntimes()

	// Pause any unrelated pre-existing DB tasks in memory so configuring global LLM
	// below cannot touch them, and make otherActive the UI ActiveTask so deferredTask
	// proves wakeRunnableTasks wakes non-active tasks too.
	for _, task := range m2.List() {
		if task.ID != deferredTask.ID {
			s2.engine.Pause(task.ID, agent.AbortPausedOnReload)
		}
	}
	m2.SetActive(otherActive.ID)

	reloaded, ok := m2.Task(deferredTask.ID)
	if !ok {
		t.Fatalf("deferredTask %s missing after restoreTaskRuntimes", deferredTask.ID)
	}
	if s2.engine.Started(deferredTask.ID) {
		t.Fatal("deferred Round-0 task prematurely entered Engine.Run with no goals provider")
	}
	if got := s2.engine.inflightCount(deferredTask.ID); got != 0 {
		t.Fatalf("deferred Round-0 waiter held inflight=%d while idle, want 0", got)
	}
	// ReconcileTaskWorkers must not spawn workers before Engine.Run starts.
	s2.engine.ReconcileTaskWorkers(reloaded)
	if slots := s2.engine.activeWorkerSlots(deferredTask.ID); slots != 0 {
		t.Fatalf("activeWorkerSlots before Engine.Run = %d, want 0", slots)
	}

	// Now configure a global LLM (non-streaming mock) via applyLLM; deferredTask is
	// NOT ActiveTask, so wakeRunnableTasks must wake it immediately and run Round-0
	// goal decomposition instead of prematurely settling the task as "done".
	cfg := agent.ConfigFrom("openai", "round0-model", mockSrv.URL, "sk-round0", "")
	cfg.Stream = false
	if err := s2.applyLLM(cfg); err != nil {
		t.Fatalf("applyLLM: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		hasGoal, gerr := reloaded.Store.HasAnyGoal()
		if gerr == nil && hasGoal && s2.engine.Started(deferredTask.ID) && llmHits.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	hasGoal, err := reloaded.Store.HasAnyGoal()
	if err != nil {
		t.Fatal(err)
	}
	if !hasGoal {
		t.Fatal("deferred Round-0 task did not persist any goal after LLM became ready")
	}
	if !s2.engine.Started(deferredTask.ID) {
		t.Fatal("deferred Round-0 task did not start Engine.Run after goal decomposition")
	}
	if llmHits.Load() == 0 {
		t.Fatal("deferred Round-0 task never invoked the configured goals LLM")
	}
	if status := reloaded.lifecycleSnapshot().Status; status == "done" {
		t.Fatalf("deferred Round-0 task prematurely settled to status=%q", status)
	}
}

func TestStartupRecoveryDeferredRound0ExitsCleanlyOnDeleteAndPause(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	var prevGoals, prevPlanner *int64
	if a, err := m.pg.GetAgentByKey("goals"); err == nil && a != nil {
		prevGoals = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("planner"); err == nil && a != nil {
		prevPlanner = a.LLMProfileID
	}
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("goals", prevGoals)
		_ = m.pg.SetAgentLLMProfile("planner", prevPlanner)
	})
	_ = m.pg.SetAgentLLMProfile("goals", nil)
	_ = m.pg.SetAgentLLMProfile("planner", nil)

	delTask, err := m.CreateTaskWithOptions("deferred delete", "delete while waiting", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pauseTask, err := m.CreateTaskWithOptions("deferred pause", "pause while waiting", db.TaskCreateOptions{})
	if err != nil {
		_, _ = m.DeleteTask(delTask.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(delTask.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(pauseTask.ID, DeleteTaskOptions{})
	})

	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	bootCtx, bootCancel := context.WithCancel(context.Background())
	s2 := &Server{
		m: m2, engine: NewEngine(m2), ctx: bootCtx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
		agentCache: map[string]cachedAgentEntry{},
	}

	s2.restoreTaskRuntimes()

	// 1. BeginDelete + StopTask on a deferred Round-0 task must not stall on inflight or wg.
	if !s2.engine.BeginDelete(delTask.ID) {
		t.Fatal("BeginDelete returned false")
	}
	if got := s2.engine.inflightCount(delTask.ID); got != 0 {
		t.Fatalf("inflightCount(delTask) = %d, want 0", got)
	}
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		s2.engine.StopTask(delTask.ID)
	}()
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("StopTask stalled waiting on deferred Round-0 goroutine")
	}

	// 2. Pausing a deferred Round-0 task lets its waiter exit cleanly, and Engine.Wait finishes promptly.
	reloadedPause, ok := m2.Task(pauseTask.ID)
	if !ok {
		t.Fatalf("pauseTask %s missing", pauseTask.ID)
	}
	if err := m2.SetTaskPaused(pauseTask.ID, true); err != nil {
		t.Fatal(err)
	}
	s2.engine.Pause(pauseTask.ID, agent.AbortPausedByUser)
	reloadedPause.Notify()

	bootCancel()
	wctx, wcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer wcancel()
	if err := s2.engine.Wait(wctx); err != nil {
		t.Fatalf("Engine.Wait stalled on deferred Round-0 task: %v", err)
	}
}

func TestTaskRoleRuntimeAvailableLazyChainAndGlobalResolution(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	var prevPlanner, prevWorker *int64
	if a, err := m.pg.GetAgentByKey("planner"); err == nil && a != nil {
		prevPlanner = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("worker"); err == nil && a != nil {
		prevWorker = a.LLMProfileID
	}
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("planner", prevPlanner)
		_ = m.pg.SetAgentLLMProfile("worker", prevWorker)
	})

	stamp := time.Now().UnixNano()
	saveProf := func(tag, model, key string) int64 {
		t.Helper()
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name: fmt.Sprintf("lazy-%s-%d", tag, stamp), Format: "openai", Model: model, APIKey: key,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
		return id
	}
	rolePlannerID := saveProf("role-planner", "m-planner", "sk-planner")
	roleWorkerID := saveProf("role-worker", "m-worker", "sk-worker")
	validChainID := saveProf("valid-chain", "m-chain", "sk-chain")
	brokenChainID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("lazy-broken-chain-%d", stamp), Format: "openai", BaseURL: fmt.Sprintf("https://broken-chain-%d.invalid/v1", stamp), Model: "m-broken", APIKey: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(brokenChainID) })

	taskAllOverridden, err := m.CreateTaskWithOptions("lazy overrides", "all checked roles overridden", db.TaskCreateOptions{
		LLMProfileIDs:   []int64{validChainID},
		RoleLLMProfiles: map[string]int64{"planner": rolePlannerID, "worker": roleWorkerID},
	})
	if err != nil {
		t.Fatal(err)
	}
	taskBrokenChain, err := m.CreateTaskWithOptions("lazy broken chain", "unused broken chain head", db.TaskCreateOptions{
		LLMProfileIDs:   []int64{brokenChainID},
		RoleLLMProfiles: map[string]int64{"planner": rolePlannerID, "worker": roleWorkerID},
	})
	if err != nil {
		_, _ = m.DeleteTask(taskAllOverridden.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	taskChainOnly, err := m.CreateTaskWithOptions("lazy chain only", "explicit chain without role overrides", db.TaskCreateOptions{
		LLMProfileIDs: []int64{validChainID},
	})
	if err != nil {
		_, _ = m.DeleteTask(taskAllOverridden.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskBrokenChain.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	taskGlobalOrBind, err := m.CreateTaskWithOptions("lazy bind/global", "no task chain or overrides", db.TaskCreateOptions{})
	if err != nil {
		_, _ = m.DeleteTask(taskAllOverridden.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskBrokenChain.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskChainOnly.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(taskAllOverridden.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskBrokenChain.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskChainOnly.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskGlobalOrBind.ID, DeleteTaskOptions{})
	})

	s := &Server{
		m: m, provByProfile: map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
		agentCache: map[string]cachedAgentEntry{},
	}

	// Helper verifying taskRuntimeAvailable does NOT touch s.cfgMu (globalProvider).
	assertWithoutCfgMu := func(label string, want bool, task *Task, keys ...string) {
		t.Helper()
		s.cfgMu.Lock()
		done := make(chan bool, 1)
		go func() {
			done <- s.taskRuntimeAvailable(task, keys...)
		}()
		select {
		case got := <-done:
			s.cfgMu.Unlock()
			if got != want {
				t.Fatalf("%s: taskRuntimeAvailable(%v) = %v, want %v", label, keys, got, want)
			}
		case <-time.After(500 * time.Millisecond):
			s.cfgMu.Unlock()
			<-done
			t.Fatalf("%s: taskRuntimeAvailable(%v) blocked on cfgMu (eagerly called globalProvider)", label, keys)
		}
	}

	// 1. All checked roles overridden: must NOT probe/cache unused validChainID and must NOT acquire cfgMu.
	assertWithoutCfgMu("all-overridden", true, taskAllOverridden, "planner", "worker")
	s.provCacheMu.Lock()
	_, chainCached := s.provByProfile[validChainID]
	_, plannerCached := s.provByProfile[rolePlannerID]
	_, workerCached := s.provByProfile[roleWorkerID]
	s.provCacheMu.Unlock()
	if chainCached {
		t.Fatalf("unused task chain profile %d was eagerly built/cached when all roles had task_role overrides", validChainID)
	}
	if !plannerCached || !workerCached {
		t.Fatalf("expected overridden role profiles to be cached (planner=%v worker=%v)", plannerCached, workerCached)
	}

	// 2. Unused broken chain head does not break overridden roles; non-overridden role lazily checks chain (still no cfgMu).
	assertWithoutCfgMu("broken-chain-overridden", true, taskBrokenChain, "planner", "worker")
	assertWithoutCfgMu("broken-chain-non-overridden", false, taskBrokenChain, "mainagent")

	// 3. Explicit chain without overrides lazily builds validChainID once and never touches cfgMu.
	assertWithoutCfgMu("chain-only", true, taskChainOnly, "planner", "worker")
	s.provCacheMu.Lock()
	_, chainCached = s.provByProfile[validChainID]
	s.provCacheMu.Unlock()
	if !chainCached {
		t.Fatalf("expected validChainID %d to be built when roles fall through to task_chain", validChainID)
	}

	// 4. Global agent binding satisfies role without touching cfgMu.
	if err := m.pg.SetAgentLLMProfile("planner", &rolePlannerID); err != nil {
		t.Fatal(err)
	}
	s.invalidateAgentCache("planner")
	assertWithoutCfgMu("agent-binding", true, taskGlobalOrBind, "planner")

	// 5. Fallback to globalProvider when no role override, chain, or agent binding exists.
	if err := m.pg.SetAgentLLMProfile("worker", nil); err != nil {
		t.Fatal(err)
	}
	s.invalidateAgentCache("worker")
	if s.taskRuntimeAvailable(taskGlobalOrBind, "worker") {
		t.Fatal("taskRuntimeAvailable(worker) = true with no override, chain, binding, or global provider")
	}
	prov, cfg, ok := s.providerForProfile(roleWorkerID)
	if !ok {
		t.Fatal("providerForProfile(roleWorkerID) unexpectedly failed")
	}
	s.cfgMu.Lock()
	s.llmProv = prov
	s.llmCfg = cfg
	s.llmOn = true
	s.cfgMu.Unlock()
	if !s.taskRuntimeAvailable(taskGlobalOrBind, "worker") {
		t.Fatal("taskRuntimeAvailable(worker) = false after global provider became ready")
	}
}

func TestStartupRecoverySetActiveDoesNotBypassDeferredRound0(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	t.Setenv("ARTEX_GOALS_USE_SUMMARY_LLM", "0")
	var prevGoals, prevPlanner, prevWorker *int64
	if a, err := m.pg.GetAgentByKey("goals"); err == nil && a != nil {
		prevGoals = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("planner"); err == nil && a != nil {
		prevPlanner = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("worker"); err == nil && a != nil {
		prevWorker = a.LLMProfileID
	}
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("goals", prevGoals)
		_ = m.pg.SetAgentLLMProfile("planner", prevPlanner)
		_ = m.pg.SetAgentLLMProfile("worker", prevWorker)
	})
	_ = m.pg.SetAgentLLMProfile("goals", nil)
	_ = m.pg.SetAgentLLMProfile("planner", nil)
	_ = m.pg.SetAgentLLMProfile("worker", nil)

	deferredTask, err := m.CreateTaskWithOptions("active deferred round 0", "verify https://example.test login", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	doneTask, err := m.CreateTaskWithOptions("active done task", "finished task", db.TaskCreateOptions{})
	if err != nil {
		_, _ = m.DeleteTask(deferredTask.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(deferredTask.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(doneTask.ID, DeleteTaskOptions{})
	})
	if err := m.SetTaskStatus(doneTask.ID, "done"); err != nil {
		t.Fatal(err)
	}

	var llmHits atomic.Int32
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-active-r0","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`))
	}))
	defer mockSrv.Close()

	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	bootCtx, bootCancel := context.WithCancel(context.Background())
	s2 := &Server{
		m: m2, engine: NewEngine(m2), ctx: bootCtx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
		agentCache: map[string]cachedAgentEntry{},
	}
	s2.engine.SetAuthoritativeAgentResolver(func(task *Task) (*agent.Planner, *agent.Worker) {
		if task.ID != deferredTask.ID {
			return nil, nil
		}
		if !s2.taskRuntimeAvailable(task, "planner", "worker") {
			return nil, nil
		}
		b := s2.agentsForTask(task)
		return b.pl, b.wk
	})
	defer func() {
		bootCancel()
		wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wcancel()
		if err := s2.engine.Wait(wctx); err != nil {
			t.Errorf("Engine.Wait: %v", err)
		}
		s2.closeTranscriptStore()
	}()

	s2.restoreTaskRuntimes()
	for _, task := range m2.List() {
		if task.ID != deferredTask.ID && task.ID != doneTask.ID {
			s2.engine.Pause(task.ID, agent.AbortPausedOnReload)
		}
	}

	// POST /api/active on the deferred Round-0 task must NOT call Engine.Run before goals exist.
	body, _ := json.Marshal(map[string]string{"id": deferredTask.ID})
	req := httptest.NewRequest(http.MethodPost, "/api/active", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s2.setActive(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/active(deferred) status=%d body=%s", rec.Code, rec.Body.String())
	}
	if s2.engine.Started(deferredTask.ID) {
		t.Fatal("POST /api/active prematurely started Engine.Run on deferred Round-0 task with no goals")
	}

	// POST /api/active on a terminal task must also NOT start Engine.Run.
	doneBody, _ := json.Marshal(map[string]string{"id": doneTask.ID})
	doneReq := httptest.NewRequest(http.MethodPost, "/api/active", bytes.NewReader(doneBody))
	doneRec := httptest.NewRecorder()
	s2.setActive(doneRec, doneReq)
	if doneRec.Code != http.StatusOK {
		t.Fatalf("POST /api/active(done) status=%d body=%s", doneRec.Code, doneRec.Body.String())
	}
	if s2.engine.Started(doneTask.ID) {
		t.Fatal("POST /api/active prematurely started Engine.Run on terminal done task")
	}

	// Once an LLM becomes ready, deferTaskBootstrap must still run Round-0 goal decomposition
	// rather than settling the task to "done" with zero goals.
	cfg := agent.ConfigFrom("openai", "active-r0-model", mockSrv.URL, "sk-active-r0", "")
	cfg.Stream = false
	if err := s2.applyLLM(cfg); err != nil {
		t.Fatalf("applyLLM: %v", err)
	}

	reloaded, ok := m2.Task(deferredTask.ID)
	if !ok {
		t.Fatalf("deferredTask %s missing", deferredTask.ID)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		hasGoal, gerr := reloaded.Store.HasAnyGoal()
		if gerr == nil && hasGoal && s2.engine.Started(deferredTask.ID) && llmHits.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	hasGoal, err := reloaded.Store.HasAnyGoal()
	if err != nil {
		t.Fatal(err)
	}
	if !hasGoal {
		t.Fatal("deferred Round-0 task failed to persist goals after POST /api/active + applyLLM")
	}
	if status := reloaded.lifecycleSnapshot().Status; status == "done" {
		t.Fatalf("deferred Round-0 task settled prematurely to %q", status)
	}
}

func TestStartupRecoveryResumesTerminalTaskMainAgentTurn(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	var prevMain *int64
	if a, err := m.pg.GetAgentByKey("mainagent"); err == nil && a != nil {
		prevMain = a.LLMProfileID
	}
	t.Cleanup(func() { _ = m.pg.SetAgentLLMProfile("mainagent", prevMain) })
	_ = m.pg.SetAgentLLMProfile("mainagent", nil)

	var seenMu sync.Mutex
	var seenBodies []string
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seenMu.Lock()
		seenBodies = append(seenBodies, string(raw))
		seenMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-term","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Summary complete."},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}`))
	}))
	defer mockSrv.Close()

	stamp := time.Now().UnixNano()
	profID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("term-main-%d", stamp), Format: "openai",
		BaseURL: mockSrv.URL, Model: "term-model", APIKey: "sk-term", Streaming: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(profID) })

	doneTask, err := m.CreateTaskWithOptions("done mainagent resume", "already finished", db.TaskCreateOptions{
		LLMProfileIDs: []int64{profID},
	})
	if err != nil {
		t.Fatal(err)
	}
	pausedTask, err := m.CreateTaskWithOptions("paused mainagent discard", "paused task", db.TaskCreateOptions{
		LLMProfileIDs: []int64{profID},
	})
	if err != nil {
		_, _ = m.DeleteTask(doneTask.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	doneScope := "task:" + doneTask.ID
	pausedScope := "task:" + pausedTask.ID
	t.Cleanup(func() {
		_ = m.pg.DeletePendingChatTurn(doneScope)
		_ = m.pg.DeletePendingChatTurn(pausedScope)
		_, _ = m.DeleteTask(doneTask.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(pausedTask.ID, DeleteTaskOptions{})
	})

	if err := m.SetTaskStatus(doneTask.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskPaused(pausedTask.ID, true); err != nil {
		t.Fatal(err)
	}
	doneNum, _ := strconv.ParseInt(doneTask.ID, 10, 64)
	pausedNum, _ := strconv.ParseInt(pausedTask.ID, 10, 64)
	if err := m.pg.UpsertPendingChatTurn(db.PendingChatTurn{
		ScopeKey: doneScope, TaskID: doneNum, MainSeg: 0, AgentMsg: "summarize terminal findings",
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.UpsertPendingChatTurn(db.PendingChatTurn{
		ScopeKey: pausedScope, TaskID: pausedNum, MainSeg: 0, AgentMsg: "should be discarded while paused",
	}); err != nil {
		t.Fatal(err)
	}

	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	bootCtx, bootCancel := context.WithCancel(context.Background())
	s2 := &Server{
		m: m2, engine: NewEngine(m2), ctx: bootCtx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
		agentCache: map[string]cachedAgentEntry{},
	}
	defer func() {
		bootCancel()
		wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wcancel()
		_ = s2.engine.Wait(wctx)
		s2.closeTranscriptStore()
	}()

	s2.restoreTaskRuntimes()

	// Wait for the resumed terminal-task MainAgent turn to finish and clear its pending row.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s2.chatMu.Lock()
		busy := s2.chatBusy[doneTask.ID]
		s2.chatMu.Unlock()
		seenMu.Lock()
		hits := len(seenBodies)
		seenMu.Unlock()
		if !busy && hits > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	seenMu.Lock()
	bodies := append([]string(nil), seenBodies...)
	seenMu.Unlock()
	if len(bodies) == 0 {
		t.Fatal("interrupted MainAgent turn on terminal done task was not resumed on restart")
	}
	foundDonePrompt := false
	for _, b := range bodies {
		if strings.Contains(b, "summarize terminal findings") {
			foundDonePrompt = true
		}
		if strings.Contains(b, "should be discarded while paused") {
			t.Fatal("paused task pending turn was unexpectedly resumed")
		}
	}
	if !foundDonePrompt {
		t.Fatalf("mock LLM did not receive terminal task prompt; bodies=%v", bodies)
	}

	reloadedDone, ok := m2.Task(doneTask.ID)
	if !ok {
		t.Fatalf("doneTask %s missing", doneTask.ID)
	}
	if status := reloadedDone.lifecycleSnapshot().Status; status != "done" {
		t.Fatalf("terminal task status changed to %q after MainAgent resume, want done", status)
	}
	if s2.engine.Started(doneTask.ID) {
		t.Fatal("resuming MainAgent chat on terminal task unexpectedly started Engine.Run loops")
	}
	turns, err := m.pg.ListPendingChatTurns()
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range turns {
		if pt.ScopeKey == doneScope || pt.ScopeKey == pausedScope {
			t.Fatalf("unexpected leftover pending_chat_turns row: %+v", pt)
		}
	}
}

func TestStartupRecoveryDeferredPendingChatResumesOnLLMRecoveryAndClearsOnStop(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	var prevMain *int64
	if a, err := m.pg.GetAgentByKey("mainagent"); err == nil && a != nil {
		prevMain = a.LLMProfileID
	}
	t.Cleanup(func() { _ = m.pg.SetAgentLLMProfile("mainagent", prevMain) })
	_ = m.pg.SetAgentLLMProfile("mainagent", nil)

	var seenMu sync.Mutex
	var seenBodies []string
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seenMu.Lock()
		seenBodies = append(seenBodies, string(raw))
		seenMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-rec","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Resumed ok."},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":3,"total_tokens":13}}`))
	}))
	defer mockSrv.Close()

	stamp := time.Now().UnixNano()
	validProfID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("rec-valid-%d", stamp), Format: "openai",
		BaseURL: mockSrv.URL, Model: "rec-model", APIKey: "sk-rec", Streaming: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(validProfID) })

	// Tasks marked terminal ("done") so global applyLLM cannot run their planner/worker loops.
	taskResume, err := m.CreateTaskWithOptions("deferred chat resume", "resume via task llm update", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskStop, err := m.CreateTaskWithOptions("deferred chat stop", "clear via stopChat", db.TaskCreateOptions{})
	if err != nil {
		_, _ = m.DeleteTask(taskResume.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	convResume, err := m.pg.CreateConversation("nonexistent-agent-no-binding", "deferred conv resume", nil)
	if err != nil {
		_, _ = m.DeleteTask(taskResume.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskStop.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	convStop, err := m.pg.CreateConversation("nonexistent-agent-no-binding", "deferred conv stop", nil)
	if err != nil {
		_, _ = m.DeleteTask(taskResume.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskStop.ID, DeleteTaskOptions{})
		_ = m.pg.DeleteConversation(convResume.ID)
		t.Fatal(err)
	}
	taskResumeScope := "task:" + taskResume.ID
	taskStopScope := "task:" + taskStop.ID
	convResumeScope := fmt.Sprintf("conv:%d", convResume.ID)
	convStopScope := fmt.Sprintf("conv:%d", convStop.ID)
	t.Cleanup(func() {
		_ = m.pg.DeletePendingChatTurn(taskResumeScope)
		_ = m.pg.DeletePendingChatTurn(taskStopScope)
		_ = m.pg.DeletePendingChatTurn(convResumeScope)
		_ = m.pg.DeletePendingChatTurn(convStopScope)
		_, _ = m.DeleteTask(taskResume.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskStop.ID, DeleteTaskOptions{})
		_ = m.pg.DeleteConversation(convResume.ID)
		_ = m.pg.DeleteConversation(convStop.ID)
	})
	if err := m.SetTaskStatus(taskResume.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(taskStop.ID, "done"); err != nil {
		t.Fatal(err)
	}

	taskResumeNum, _ := strconv.ParseInt(taskResume.ID, 10, 64)
	taskStopNum, _ := strconv.ParseInt(taskStop.ID, 10, 64)
	for _, pt := range []db.PendingChatTurn{
		{ScopeKey: taskResumeScope, TaskID: taskResumeNum, MainSeg: 0, AgentMsg: "TASK_RESUME_PROMPT"},
		{ScopeKey: taskStopScope, TaskID: taskStopNum, MainSeg: 0, AgentMsg: "TASK_STOP_PROMPT"},
		{ScopeKey: convResumeScope, ConvID: convResume.ID, AgentMsg: "CONV_RESUME_PROMPT"},
		{ScopeKey: convStopScope, ConvID: convStop.ID, AgentMsg: "CONV_STOP_PROMPT"},
	} {
		if err := m.pg.UpsertPendingChatTurn(pt); err != nil {
			t.Fatal(err)
		}
	}

	// Pre-load applyLLM (before restoreTaskRuntimes loads tasks) must NOT delete unloaded task pending turns.
	mPre, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer mPre.Close()
	preCtx, preCancel := context.WithCancel(context.Background())
	sPre := &Server{
		m: mPre, engine: NewEngine(mPre), ctx: preCtx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
		agentCache: map[string]cachedAgentEntry{},
	}
	preCfg := agent.ConfigFrom("openai", "pre-model", mockSrv.URL, "sk-pre", "")
	preCfg.Stream = false
	if err := sPre.applyLLM(preCfg); err != nil {
		t.Fatalf("pre-load applyLLM: %v", err)
	}
	preCancel()
	sPre.closeTranscriptStore()

	hasPending := func(scopeKey string) bool {
		turns, err := m.pg.ListPendingChatTurns()
		if err != nil {
			t.Fatal(err)
		}
		for _, pt := range turns {
			if pt.ScopeKey == scopeKey {
				return true
			}
		}
		return false
	}
	if !hasPending(taskResumeScope) {
		t.Fatal("pre-load applyLLM before restoreTaskRuntimes deleted unloaded task pending turn")
	}

	// Boot s2 with no global LLM: all 4 turns must defer cleanly (no hits yet).
	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	bootCtx, bootCancel := context.WithCancel(context.Background())
	s2 := &Server{
		m: m2, engine: NewEngine(m2), ctx: bootCtx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
		agentCache: map[string]cachedAgentEntry{},
	}
	defer func() {
		bootCancel()
		wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wcancel()
		_ = s2.engine.Wait(wctx)
		s2.closeTranscriptStore()
	}()
	s2.restoreTaskRuntimes()
	for _, task := range m2.List() {
		s2.engine.Pause(task.ID, agent.AbortPausedOnReload)
	}

	seenMu.Lock()
	initialHits := len(seenBodies)
	seenMu.Unlock()
	if initialHits != 0 {
		t.Fatalf("expected 0 LLM hits with no provider configured, got %d", initialHits)
	}

	// Manual Stop while idle must clear both deferred in-memory state and DB rows.
	stopTaskReq := httptest.NewRequest(http.MethodPost, "/api/tasks/"+taskStop.ID+"/chat/stop", nil)
	stopTaskReq.SetPathValue("id", taskStop.ID)
	stopTaskRec := httptest.NewRecorder()
	s2.stopChat(stopTaskRec, stopTaskReq)
	if stopTaskRec.Code != http.StatusOK {
		t.Fatalf("stopChat status=%d body=%s", stopTaskRec.Code, stopTaskRec.Body.String())
	}
	if hasPending(taskStopScope) {
		t.Fatal("stopChat while idle left pending_chat_turns row in DB")
	}

	stopConvReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/conversations/%d/stop", convStop.ID), nil)
	stopConvReq.SetPathValue("id", strconv.FormatInt(convStop.ID, 10))
	stopConvRec := httptest.NewRecorder()
	s2.pgStopConversation(stopConvRec, stopConvReq)
	if stopConvRec.Code != http.StatusOK {
		t.Fatalf("pgStopConversation status=%d body=%s", stopConvRec.Code, stopConvRec.Body.String())
	}
	if hasPending(convStopScope) {
		t.Fatal("pgStopConversation while idle left pending_chat_turns row in DB")
	}

	// 1. Recover taskResume via PUT /api/tasks/{id}/llm (role override for mainagent).
	updBody, _ := json.Marshal(map[string]any{
		"role_llm_profiles": map[string]int64{"mainagent": validProfID},
	})
	updReq := httptest.NewRequest(http.MethodPut, "/api/tasks/"+taskResume.ID+"/llm", bytes.NewReader(updBody))
	updReq.SetPathValue("id", taskResume.ID)
	updRec := httptest.NewRecorder()
	s2.updateTaskLLMProfiles(updRec, updReq)
	if updRec.Code != http.StatusOK {
		t.Fatalf("PUT /llm status=%d body=%s", updRec.Code, updRec.Body.String())
	}

	// 2. Recover convResume via applyLLM (wakeRunnableTasks).
	globalCfg := agent.ConfigFrom("openai", "global-rec-model", mockSrv.URL, "sk-global-rec", "")
	globalCfg.Stream = false
	if err := s2.applyLLM(globalCfg); err != nil {
		t.Fatalf("applyLLM: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s2.chatMu.Lock()
		busyTask := s2.chatBusy[taskResume.ID]
		busyConv := s2.chatBusy[s2.convBusyKey(convResume.ID)]
		s2.chatMu.Unlock()
		if !busyTask && !busyConv && !hasPending(taskResumeScope) && !hasPending(convResumeScope) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if hasPending(taskResumeScope) || hasPending(convResumeScope) {
		t.Fatalf("deferred pending turns did not complete and clear: task=%v conv=%v",
			hasPending(taskResumeScope), hasPending(convResumeScope))
	}

	seenMu.Lock()
	bodies := append([]string(nil), seenBodies...)
	seenMu.Unlock()
	var sawTaskResume, sawConvResume bool
	for _, b := range bodies {
		if strings.Contains(b, "TASK_RESUME_PROMPT") {
			sawTaskResume = true
		}
		if strings.Contains(b, "CONV_RESUME_PROMPT") {
			sawConvResume = true
		}
		if strings.Contains(b, "TASK_STOP_PROMPT") || strings.Contains(b, "CONV_STOP_PROMPT") {
			t.Fatalf("stopped pending turn unexpectedly resumed: %s", b)
		}
	}
	if !sawTaskResume {
		t.Fatalf("deferred task pending turn did not resume after updateTaskLLMProfiles; bodies=%v", bodies)
	}
	if !sawConvResume {
		t.Fatalf("deferred conversation pending turn did not resume after applyLLM; bodies=%v", bodies)
	}
}

func TestStartupRecoveryDeferredRound0SurvivesAbortDeleteRace(t *testing.T) {
	// 1. Atomic check: IsPausedOutsideDelete must never report true for a non-paused task
	// across concurrent BeginDelete / AbortDelete(id, false) cycles.
	e := NewEngine(nil)
	const taskID = "race-round0-task"
	var sawFalsePause atomic.Bool
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 5000; i++ {
			if e.BeginDelete(taskID) {
				e.AbortDelete(taskID, false)
			}
		}
		close(stop)
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if e.IsPausedOutsideDelete(taskID) {
					sawFalsePause.Store(true)
					return
				}
			}
		}
	}()
	wg.Wait()
	if sawFalsePause.Load() {
		t.Fatal("IsPausedOutsideDelete observed torn paused=true && deleting=false during BeginDelete/AbortDelete")
	}

	// Verify keepPaused=true and explicit Pause still report true.
	if !e.BeginDelete(taskID) {
		t.Fatal("BeginDelete returned false")
	}
	if e.IsPausedOutsideDelete(taskID) {
		t.Fatal("IsPausedOutsideDelete returned true during active BeginDelete")
	}
	e.AbortDelete(taskID, true)
	if !e.IsPausedOutsideDelete(taskID) {
		t.Fatal("IsPausedOutsideDelete returned false after AbortDelete(keepPaused=true)")
	}

	// 2. End-to-end: a deferred Round-0 task whose delete aborts must remain monitored
	// and complete Round-0 goal decomposition once an LLM becomes ready.
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	t.Setenv("ARTEX_GOALS_USE_SUMMARY_LLM", "0")
	var prevGoals, prevPlanner, prevWorker *int64
	if a, err := m.pg.GetAgentByKey("goals"); err == nil && a != nil {
		prevGoals = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("planner"); err == nil && a != nil {
		prevPlanner = a.LLMProfileID
	}
	if a, err := m.pg.GetAgentByKey("worker"); err == nil && a != nil {
		prevWorker = a.LLMProfileID
	}
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("goals", prevGoals)
		_ = m.pg.SetAgentLLMProfile("planner", prevPlanner)
		_ = m.pg.SetAgentLLMProfile("worker", prevWorker)
	})
	_ = m.pg.SetAgentLLMProfile("goals", nil)
	_ = m.pg.SetAgentLLMProfile("planner", nil)
	_ = m.pg.SetAgentLLMProfile("worker", nil)

	task, err := m.CreateTaskWithOptions("abort delete round0", "verify https://example.test abort delete", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	var llmHits atomic.Int32
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-abort","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`))
	}))
	defer mockSrv.Close()

	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	bootCtx, bootCancel := context.WithCancel(context.Background())
	s2 := &Server{
		m: m2, engine: NewEngine(m2), ctx: bootCtx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
		agentCache: map[string]cachedAgentEntry{},
	}
	s2.engine.SetAuthoritativeAgentResolver(func(tk *Task) (*agent.Planner, *agent.Worker) {
		if tk.ID != task.ID {
			return nil, nil
		}
		if !s2.taskRuntimeAvailable(tk, "planner", "worker") {
			return nil, nil
		}
		b := s2.agentsForTask(tk)
		return b.pl, b.wk
	})
	defer func() {
		bootCancel()
		wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wcancel()
		if err := s2.engine.Wait(wctx); err != nil {
			t.Errorf("Engine.Wait: %v", err)
		}
		s2.closeTranscriptStore()
	}()

	s2.restoreTaskRuntimes()
	for _, tk := range m2.List() {
		if tk.ID != task.ID {
			s2.engine.Pause(tk.ID, agent.AbortPausedOnReload)
		}
	}
	reloaded, ok := m2.Task(task.ID)
	if !ok {
		t.Fatalf("task %s missing", task.ID)
	}

	// Repeatedly trigger BeginDelete + Notify + AbortDelete(false) while deferTaskBootstrap is running.
	for i := 0; i < 50; i++ {
		if !s2.engine.BeginDelete(task.ID) {
			t.Fatal("BeginDelete returned false")
		}
		reloaded.Notify()
		s2.engine.AbortDelete(task.ID, false)
	}

	cfg := agent.ConfigFrom("openai", "abort-model", mockSrv.URL, "sk-abort", "")
	cfg.Stream = false
	if err := s2.applyLLM(cfg); err != nil {
		t.Fatalf("applyLLM: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		hasGoal, gerr := reloaded.Store.HasAnyGoal()
		if gerr == nil && hasGoal && s2.engine.Started(task.ID) && llmHits.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	hasGoal, err := reloaded.Store.HasAnyGoal()
	if err != nil {
		t.Fatal(err)
	}
	if !hasGoal {
		t.Fatal("deferred Round-0 task was stranded after BeginDelete/AbortDelete")
	}
}

func TestStartupRecoveryDeferredTaskChatSurvivesConcurrencyAutoEnqueue(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	t.Cleanup(restoreConcurrencySetting(t, m))

	// Clear role agent bindings during the test so boot sees no runnable LLM.
	for _, key := range []string{"mainagent", "planner", "worker", "goals"} {
		k := key
		var prev *int64
		if a, err := m.pg.GetAgentByKey(k); err == nil && a != nil {
			prev = a.LLMProfileID
		}
		t.Cleanup(func() { _ = m.pg.SetAgentLLMProfile(k, prev) })
		_ = m.pg.SetAgentLLMProfile(k, nil)
	}
	if err := m.SetConcurrency(true, 2); err != nil {
		t.Fatal(err)
	}

	var seenMu sync.Mutex
	var seenBodies []string
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seenMu.Lock()
		seenBodies = append(seenBodies, string(raw))
		seenMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-conc","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Recovered after dequeue."},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14}}`))
	}))
	defer mockSrv.Close()

	stamp := time.Now().UnixNano()
	validProfID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("conc-rec-%d", stamp), Format: "openai",
		BaseURL: mockSrv.URL, Model: "conc-model", APIKey: "sk-conc", Streaming: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(validProfID) })

	taskPutLLM, err := m.CreateTaskWithOptions("conc put llm", "recover via PUT /llm", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskGlobalLLM, err := m.CreateTaskWithOptions("conc global llm", "recover via applyLLM", db.TaskCreateOptions{})
	if err != nil {
		_, _ = m.DeleteTask(taskPutLLM.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	taskAlreadyQueued, err := m.CreateTaskWithOptions("conc already queued", "must discard on boot", db.TaskCreateOptions{})
	if err != nil {
		_, _ = m.DeleteTask(taskPutLLM.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskGlobalLLM.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	putScope := "task:" + taskPutLLM.ID
	globalScope := "task:" + taskGlobalLLM.ID
	alreadyQueuedScope := "task:" + taskAlreadyQueued.ID
	t.Cleanup(func() {
		_ = m.pg.DeletePendingChatTurn(putScope)
		_ = m.pg.DeletePendingChatTurn(globalScope)
		_ = m.pg.DeletePendingChatTurn(alreadyQueuedScope)
		_, _ = m.DeleteTask(taskPutLLM.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskGlobalLLM.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(taskAlreadyQueued.ID, DeleteTaskOptions{})
	})

	// Seed a met goal on both running tasks so promotion enters resume mode cleanly.
	for _, tk := range []*Task{taskPutLLM, taskGlobalLLM} {
		if _, err := tk.Store.AddGoal(map[string]any{"text": "seeded goal", "status": "met"}, "seed"); err != nil {
			t.Fatal(err)
		}
	}
	// Mark taskAlreadyQueued as queued BEFORE restart to verify boot-time guard stays intact.
	if err := m.EnqueueTask(taskAlreadyQueued.ID, "resume"); err != nil {
		t.Fatal(err)
	}

	putNum, _ := strconv.ParseInt(taskPutLLM.ID, 10, 64)
	globalNum, _ := strconv.ParseInt(taskGlobalLLM.ID, 10, 64)
	queuedNum, _ := strconv.ParseInt(taskAlreadyQueued.ID, 10, 64)
	for _, pt := range []db.PendingChatTurn{
		{ScopeKey: putScope, TaskID: putNum, MainSeg: 0, AgentMsg: "CONC_PUT_LLM_PROMPT"},
		{ScopeKey: globalScope, TaskID: globalNum, MainSeg: 0, AgentMsg: "CONC_GLOBAL_LLM_PROMPT"},
		{ScopeKey: alreadyQueuedScope, TaskID: queuedNum, MainSeg: 0, AgentMsg: "CONC_ALREADY_QUEUED_PROMPT"},
	} {
		if err := m.pg.UpsertPendingChatTurn(pt); err != nil {
			t.Fatal(err)
		}
	}

	hasPending := func(scopeKey string) bool {
		turns, err := m.pg.ListPendingChatTurns()
		if err != nil {
			t.Fatal(err)
		}
		for _, pt := range turns {
			if pt.ScopeKey == scopeKey {
				return true
			}
		}
		return false
	}

	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	bootCtx, bootCancel := context.WithCancel(context.Background())
	s2 := &Server{
		m: m2, engine: NewEngine(m2), ctx: bootCtx,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		deferredPendingTurns: map[string]db.PendingChatTurn{},
		profChatAgents:       map[int64]*agent.ChatAgent{},
		provByProfile:        map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
		agentCache: map[string]cachedAgentEntry{},
	}
	s2.engine.SetAuthoritativeAgentResolver(func(tk *Task) (*agent.Planner, *agent.Worker) {
		if tk.ID != taskPutLLM.ID && tk.ID != taskGlobalLLM.ID {
			return nil, nil
		}
		if !s2.taskRuntimeAvailable(tk, "planner", "worker") {
			return nil, nil
		}
		b := s2.agentsForTask(tk)
		return b.pl, b.wk
	})
	defer func() {
		bootCancel()
		wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wcancel()
		_ = s2.engine.Wait(wctx)
		s2.closeTranscriptStore()
	}()

	s2.restoreTaskRuntimes()
	for _, tk := range m2.List() {
		if tk.ID != taskPutLLM.ID && tk.ID != taskGlobalLLM.ID && tk.ID != taskAlreadyQueued.ID {
			s2.engine.Pause(tk.ID, agent.AbortPausedOnReload)
		}
	}

	// Boot-time guard: already-queued task's pending turn must be discarded immediately.
	if hasPending(alreadyQueuedScope) {
		t.Fatal("already-queued task pending_chat_turns row was not discarded at boot")
	}
	// Running tasks without LLM must be deferred (kept in DB + deferredPendingTurns).
	if !hasPending(putScope) || !hasPending(globalScope) {
		t.Fatalf("running tasks without LLM should stay pending at boot: put=%v global=%v",
			hasPending(putScope), hasPending(globalScope))
	}

	// Startup concurrency reconciliation auto-enqueues both unready tasks.
	s2.reconcileConcurrency()
	reloadedPut, _ := m2.Task(taskPutLLM.ID)
	reloadedGlobal, _ := m2.Task(taskGlobalLLM.ID)
	if !reloadedPut.lifecycleSnapshot().Queued || !reloadedGlobal.lifecycleSnapshot().Queued {
		t.Fatalf("expected unready running tasks to be auto-enqueued: put=%+v global=%+v",
			reloadedPut.lifecycleSnapshot(), reloadedGlobal.lifecycleSnapshot())
	}

	// 1. Recover taskPutLLM via PUT /api/tasks/{id}/llm (calls resumeDeferredPendingChatTurns BEFORE go reconcileConcurrency).
	updBody, _ := json.Marshal(map[string]any{
		"llm_profile_ids": []int64{validProfID},
	})
	updReq := httptest.NewRequest(http.MethodPut, "/api/tasks/"+taskPutLLM.ID+"/llm", bytes.NewReader(updBody))
	updReq.SetPathValue("id", taskPutLLM.ID)
	updRec := httptest.NewRecorder()
	s2.updateTaskLLMProfiles(updRec, updReq)
	if updRec.Code != http.StatusOK {
		t.Fatalf("PUT /llm status=%d body=%s", updRec.Code, updRec.Body.String())
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s2.chatMu.Lock()
		busyPut := s2.chatBusy[taskPutLLM.ID]
		s2.chatMu.Unlock()
		if !reloadedPut.lifecycleSnapshot().Queued && !busyPut && !hasPending(putScope) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if reloadedPut.lifecycleSnapshot().Queued {
		t.Fatal("taskPutLLM was not promoted after PUT /llm")
	}
	if hasPending(putScope) {
		t.Fatal("taskPutLLM deferred pending turn did not complete and clear after promotion")
	}
	// taskGlobalLLM is still queued and unready, so its deferred turn must still be preserved.
	if !hasPending(globalScope) {
		t.Fatal("taskGlobalLLM deferred pending turn was deleted while still waiting for LLM recovery")
	}

	// 2. Recover taskGlobalLLM via global applyLLM (wakeRunnableTasks -> reconcileConcurrency -> resumeDeferredPendingChatTurns).
	globalCfg := agent.ConfigFrom("openai", "conc-global-model", mockSrv.URL, "sk-conc-global", "")
	globalCfg.Stream = false
	if err := s2.applyLLM(globalCfg); err != nil {
		t.Fatalf("applyLLM: %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s2.chatMu.Lock()
		busyGlobal := s2.chatBusy[taskGlobalLLM.ID]
		s2.chatMu.Unlock()
		if !reloadedGlobal.lifecycleSnapshot().Queued && !busyGlobal && !hasPending(globalScope) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if reloadedGlobal.lifecycleSnapshot().Queued {
		t.Fatal("taskGlobalLLM was not promoted after global applyLLM")
	}
	if hasPending(globalScope) {
		t.Fatal("taskGlobalLLM deferred pending turn did not complete and clear after global applyLLM promotion")
	}

	seenMu.Lock()
	bodies := append([]string(nil), seenBodies...)
	seenMu.Unlock()
	var sawPut, sawGlobal bool
	for _, b := range bodies {
		if strings.Contains(b, "CONC_PUT_LLM_PROMPT") {
			sawPut = true
		}
		if strings.Contains(b, "CONC_GLOBAL_LLM_PROMPT") {
			sawGlobal = true
		}
		if strings.Contains(b, "CONC_ALREADY_QUEUED_PROMPT") {
			t.Fatalf("already-queued task prompt unexpectedly resumed: %s", b)
		}
	}
	if !sawPut {
		t.Fatalf("deferred MainAgent turn for taskPutLLM did not resume after PUT /llm promotion; bodies=%v", bodies)
	}
	if !sawGlobal {
		t.Fatalf("deferred MainAgent turn for taskGlobalLLM did not resume after applyLLM promotion; bodies=%v", bodies)
	}
}

func TestStartupRecoveryIdleStopAndStaleDeferredDiscardPreserveLivePendingTurn(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	task, err := m.CreateTaskWithOptions("r2-srw-2 task", "pending turn race", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := m.pg.CreateConversation("nonexistent-agent-no-binding", "r2-srw-2 conv", nil)
	if err != nil {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		t.Fatal(err)
	}
	taskScope := "task:" + task.ID
	convScope := fmt.Sprintf("conv:%d", conv.ID)
	t.Cleanup(func() {
		_ = m.pg.DeletePendingChatTurn(taskScope)
		_ = m.pg.DeletePendingChatTurn(convScope)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = m.pg.DeleteConversation(conv.ID)
	})

	if err := m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)

	hasPending := func(scopeKey string) (db.PendingChatTurn, bool) {
		turns, err := m.pg.ListPendingChatTurns()
		if err != nil {
			t.Fatal(err)
		}
		for _, pt := range turns {
			if pt.ScopeKey == scopeKey {
				return pt, true
			}
		}
		return db.PendingChatTurn{}, false
	}

	s := &Server{
		m: m, engine: NewEngine(m), ctx: context.Background(),
		chatBusy:             map[string]bool{},
		chatCancel:           map[string]context.CancelCauseFunc{},
		deferredPendingTurns: map[string]db.PendingChatTurn{},
	}

	// 1. Stale tryResumePendingTurn(pt, true) on a paused task where deferredPendingTurns
	// was already cleared and a new live turn persisted its pending row must NOT delete the live row.
	liveTaskTurn := db.PendingChatTurn{ScopeKey: taskScope, TaskID: taskNum, MainSeg: 0, AgentMsg: "LIVE_PAUSED_TASK_TURN"}
	if err := m.pg.UpsertPendingChatTurn(liveTaskTurn); err != nil {
		t.Fatal(err)
	}
	staleTurn := db.PendingChatTurn{ScopeKey: taskScope, TaskID: taskNum, MainSeg: 0, AgentMsg: "STALE_DEFERRED_TURN"}
	if keep := s.tryResumePendingTurn(staleTurn, true); keep {
		t.Fatal("stale paused deferred turn should return false")
	}
	if got, ok := hasPending(taskScope); !ok || got.AgentMsg != "LIVE_PAUSED_TASK_TURN" {
		t.Fatalf("stale tryResumePendingTurn wiped live pending_chat_turns row: ok=%v got=%+v", ok, got)
	}

	// Also when chatBusy is true even if deferredPendingTurns somehow still had the entry.
	s.chatMu.Lock()
	s.deferredPendingTurns[taskScope] = staleTurn
	s.chatBusy[task.ID] = true
	s.chatMu.Unlock()
	if keep := s.tryResumePendingTurn(staleTurn, true); keep {
		t.Fatal("paused deferred turn with busy task should return false")
	}
	if got, ok := hasPending(taskScope); !ok || got.AgentMsg != "LIVE_PAUSED_TASK_TURN" {
		t.Fatalf("tryResumePendingTurn deleted live row while chatBusy=true: ok=%v got=%+v", ok, got)
	}
	s.chatMu.Lock()
	delete(s.chatBusy, task.ID)
	delete(s.deferredPendingTurns, taskScope)
	s.chatMu.Unlock()

	// 2. Idle cancelTaskChat when no deferred entry exists must NOT delete a DB row
	// (prevents an idle stop/pause from racing with a concurrent chat start and avoids unnecessary DB writes).
	if cancelled := s.cancelTaskChat(task.ID, agent.AbortChatStoppedByUser); cancelled {
		t.Fatal("idle cancelTaskChat reported cancelled=true")
	}
	if got, ok := hasPending(taskScope); !ok || got.AgentMsg != "LIVE_PAUSED_TASK_TURN" {
		t.Fatalf("idle cancelTaskChat without deferred entry deleted DB row: ok=%v got=%+v", ok, got)
	}
	// When a deferred entry IS owned by deferredPendingTurns, cancelTaskChat clears both map and DB and releases chatBusy.
	s.chatMu.Lock()
	s.deferredPendingTurns[taskScope] = staleTurn
	s.chatMu.Unlock()
	if cancelled := s.cancelTaskChat(task.ID, agent.AbortChatStoppedByUser); cancelled {
		t.Fatal("deferred idle cancelTaskChat reported cancelled=true")
	}
	if _, ok := hasPending(taskScope); ok {
		t.Fatal("cancelTaskChat failed to delete owned deferred pending_chat_turns row")
	}
	s.chatMu.Lock()
	if s.chatBusy[task.ID] {
		s.chatMu.Unlock()
		t.Fatal("cancelTaskChat leaked chatBusy reservation")
	}
	s.chatMu.Unlock()

	// 3. Idle pgStopConversation when no deferred entry exists must NOT delete a DB row.
	liveConvTurn := db.PendingChatTurn{ScopeKey: convScope, ConvID: conv.ID, AgentMsg: "LIVE_CONV_TURN"}
	if err := m.pg.UpsertPendingChatTurn(liveConvTurn); err != nil {
		t.Fatal(err)
	}
	stopReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/conversations/%d/stop", conv.ID), nil)
	stopReq.SetPathValue("id", strconv.FormatInt(conv.ID, 10))
	stopRec := httptest.NewRecorder()
	s.pgStopConversation(stopRec, stopReq)
	if stopRec.Code != http.StatusOK {
		t.Fatalf("pgStopConversation status=%d body=%s", stopRec.Code, stopRec.Body.String())
	}
	if got, ok := hasPending(convScope); !ok || got.AgentMsg != "LIVE_CONV_TURN" {
		t.Fatalf("idle pgStopConversation without deferred entry deleted DB row: ok=%v got=%+v", ok, got)
	}
	// When a deferred entry IS owned by deferredPendingTurns, pgStopConversation clears both map and DB and releases chatBusy.
	s.chatMu.Lock()
	s.deferredPendingTurns[convScope] = liveConvTurn
	s.chatMu.Unlock()
	stopReq2 := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/conversations/%d/stop", conv.ID), nil)
	stopReq2.SetPathValue("id", strconv.FormatInt(conv.ID, 10))
	stopRec2 := httptest.NewRecorder()
	s.pgStopConversation(stopRec2, stopReq2)
	if stopRec2.Code != http.StatusOK {
		t.Fatalf("pgStopConversation(deferred) status=%d body=%s", stopRec2.Code, stopRec2.Body.String())
	}
	if _, ok := hasPending(convScope); ok {
		t.Fatal("pgStopConversation failed to delete owned deferred pending_chat_turns row")
	}
	s.chatMu.Lock()
	if s.chatBusy[s.convBusyKey(conv.ID)] {
		s.chatMu.Unlock()
		t.Fatal("pgStopConversation leaked chatBusy reservation")
	}
	s.chatMu.Unlock()
}

func TestStartupRecoveryConversationResumeAtomicCancel(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	var llmHits atomic.Int32
	releaseLLM := make(chan struct{})
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		select {
		case <-r.Context().Done():
			return
		case <-releaseLLM:
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-atomic","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`))
	}))
	t.Cleanup(func() {
		close(releaseLLM)
		mockSrv.Close()
	})

	hasPending := func(scopeKey string) bool {
		turns, err := m.pg.ListPendingChatTurns()
		if err != nil {
			t.Fatal(err)
		}
		for _, pt := range turns {
			if pt.ScopeKey == scopeKey {
				return true
			}
		}
		return false
	}

	waitIdle := func(s *Server, busyKey string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			s.chatMu.Lock()
			busy := s.chatBusy[busyKey]
			cancel := s.chatCancel[busyKey]
			s.chatMu.Unlock()
			if !busy && cancel == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("conversation %s stayed busy or retained cancel handle", busyKey)
	}

	newServer := func(ctx context.Context) *Server {
		s := &Server{
			m: m, engine: NewEngine(m), ctx: ctx,
			// Intentionally leave chatBusy and chatCancel nil to verify nil-map guards.
			deferredPendingTurns: map[string]db.PendingChatTurn{},
			profChatAgents:       map[int64]*agent.ChatAgent{},
			provByProfile:        map[int64]*provEntry{},
			taskAgents:           map[string]*taskAgentBundle{},
			agentCache:           map[string]cachedAgentEntry{},
		}
		cfg := agent.ConfigFrom("openai", "atomic-resume-model", mockSrv.URL, "sk-atomic-resume", "")
		cfg.Stream = false
		if err := s.applyLLM(cfg); err != nil {
			t.Fatalf("applyLLM: %v", err)
		}
		t.Cleanup(func() { s.closeTranscriptStore() })
		return s
	}

	// 1. conversationRunContext must nil-guard s.chatCancel.
	{
		s := &Server{ctx: context.Background()}
		runCtx, runCancel := s.conversationRunContext(42, "conv-42")
		if runCtx == nil || runCancel == nil {
			t.Fatal("conversationRunContext returned nil ctx/cancel")
		}
		s.chatMu.Lock()
		got := s.chatCancel["conv-42"]
		s.chatMu.Unlock()
		if got == nil {
			t.Fatal("conversationRunContext did not register chatCancel")
		}
		runCancel(agent.AbortChatTurnFinished)
	}

	// 2. Stop arriving right after atomic chatBusy/chatCancel registration (before runConversationResume)
	// must cancel the turn, return "stopping", skip LLM execution, and clear pending_chat_turns.
	{
		conv, err := m.pg.CreateConversation("auto", "r3-srw-1 stop-window", nil)
		if err != nil {
			t.Fatal(err)
		}
		scopeKey := fmt.Sprintf("conv:%d", conv.ID)
		t.Cleanup(func() {
			_ = m.pg.DeletePendingChatTurn(scopeKey)
			_ = m.pg.DeleteConversation(conv.ID)
		})
		if err := m.pg.UpsertPendingChatTurn(db.PendingChatTurn{
			ScopeKey: scopeKey, ConvID: conv.ID, AgentMsg: "STOP_WINDOW_PROMPT",
		}); err != nil {
			t.Fatal(err)
		}

		srvCtx, srvCancel := context.WithCancel(context.Background())
		t.Cleanup(srvCancel)
		s := newServer(srvCtx)
		busyKey := s.convBusyKey(conv.ID)

		s.chatMu.Lock()
		turnCtx, turnCancel := s.registerConversationCancelLocked(conv.ID, busyKey)
		s.chatMu.Unlock()

		stopReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/conversations/%d/stop", conv.ID), nil)
		stopReq.SetPathValue("id", strconv.FormatInt(conv.ID, 10))
		stopRec := httptest.NewRecorder()
		s.pgStopConversation(stopRec, stopReq)
		if stopRec.Code != http.StatusOK {
			t.Fatalf("pgStopConversation status=%d body=%s", stopRec.Code, stopRec.Body.String())
		}
		var stopBody map[string]string
		if err := json.Unmarshal(stopRec.Body.Bytes(), &stopBody); err != nil {
			t.Fatalf("decode stop response: %v", err)
		}
		if stopBody["status"] != "stopping" {
			t.Fatalf("stop status = %q, want %q", stopBody["status"], "stopping")
		}
		if !errors.Is(context.Cause(turnCtx), agent.AbortChatStoppedByUser) {
			t.Fatalf("turnCtx cause = %v, want AbortChatStoppedByUser", context.Cause(turnCtx))
		}

		hitsBefore := llmHits.Load()
		s.runConversationResume(turnCtx, turnCancel, conv, "STOP_WINDOW_PROMPT", formatRestartResumeMsg("STOP_WINDOW_PROMPT"), busyKey)
		waitIdle(s, busyKey)

		if llmHits.Load() != hitsBefore {
			t.Fatalf("stopped conversation resume invoked LLM (%d -> %d)", hitsBefore, llmHits.Load())
		}
		if hasPending(scopeKey) {
			t.Fatal("stopped conversation resume left pending_chat_turns row behind")
		}
	}

	// 3. Delete arriving right after atomic registration (before runConversationResume)
	// must cancel the turn, prevent re-inserting an orphaned pending_chat_turns row, and skip LLM execution.
	{
		conv, err := m.pg.CreateConversation("auto", "r3-srw-1 delete-window", nil)
		if err != nil {
			t.Fatal(err)
		}
		scopeKey := fmt.Sprintf("conv:%d", conv.ID)
		t.Cleanup(func() {
			_ = m.pg.DeletePendingChatTurn(scopeKey)
			_ = m.pg.DeleteConversation(conv.ID)
		})
		if err := m.pg.UpsertPendingChatTurn(db.PendingChatTurn{
			ScopeKey: scopeKey, ConvID: conv.ID, AgentMsg: "DELETE_WINDOW_PROMPT",
		}); err != nil {
			t.Fatal(err)
		}

		srvCtx, srvCancel := context.WithCancel(context.Background())
		t.Cleanup(srvCancel)
		s := newServer(srvCtx)
		busyKey := s.convBusyKey(conv.ID)

		s.chatMu.Lock()
		turnCtx, turnCancel := s.registerConversationCancelLocked(conv.ID, busyKey)
		s.chatMu.Unlock()

		delReq := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/conversations/%d", conv.ID), nil)
		delReq.SetPathValue("id", strconv.FormatInt(conv.ID, 10))
		delRec := httptest.NewRecorder()
		s.pgDeleteConversation(delRec, delReq)
		if delRec.Code != http.StatusOK {
			t.Fatalf("pgDeleteConversation status=%d body=%s", delRec.Code, delRec.Body.String())
		}
		if !errors.Is(context.Cause(turnCtx), agent.AbortChatStoppedByUser) {
			t.Fatalf("turnCtx cause after delete = %v, want AbortChatStoppedByUser", context.Cause(turnCtx))
		}

		hitsBefore := llmHits.Load()
		s.runConversationResume(turnCtx, turnCancel, conv, "DELETE_WINDOW_PROMPT", formatRestartResumeMsg("DELETE_WINDOW_PROMPT"), busyKey)
		waitIdle(s, busyKey)

		if llmHits.Load() != hitsBefore {
			t.Fatalf("deleted conversation resume invoked LLM (%d -> %d)", hitsBefore, llmHits.Load())
		}
		if hasPending(scopeKey) {
			t.Fatal("deleted conversation resume re-inserted orphaned pending_chat_turns row")
		}
	}

	// 4. End-to-end tryResumePendingTurn(pt, true) with nil chatBusy/chatCancel maps
	// must register chatCancel atomically without panicking and honor pgStopConversation.
	{
		conv, err := m.pg.CreateConversation("auto", "r3-srw-1 nil-maps-resume", nil)
		if err != nil {
			t.Fatal(err)
		}
		scopeKey := fmt.Sprintf("conv:%d", conv.ID)
		t.Cleanup(func() {
			_ = m.pg.DeletePendingChatTurn(scopeKey)
			_ = m.pg.DeleteConversation(conv.ID)
		})
		pt := db.PendingChatTurn{ScopeKey: scopeKey, ConvID: conv.ID, AgentMsg: "E2E_RESUME_PROMPT"}
		if err := m.pg.UpsertPendingChatTurn(pt); err != nil {
			t.Fatal(err)
		}

		srvCtx, srvCancel := context.WithCancel(context.Background())
		t.Cleanup(srvCancel)
		s := newServer(srvCtx)
		s.deferredPendingTurns[scopeKey] = pt
		busyKey := s.convBusyKey(conv.ID)

		if keep := s.tryResumePendingTurn(pt, true); keep {
			t.Fatal("tryResumePendingTurn returned keep=true when LLM is available")
		}

		// Immediately after tryResumePendingTurn returns, Stop must see the cancel handle.
		stopReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/conversations/%d/stop", conv.ID), nil)
		stopReq.SetPathValue("id", strconv.FormatInt(conv.ID, 10))
		stopRec := httptest.NewRecorder()
		s.pgStopConversation(stopRec, stopReq)
		if stopRec.Code != http.StatusOK {
			t.Fatalf("pgStopConversation status=%d body=%s", stopRec.Code, stopRec.Body.String())
		}
		var stopBody map[string]string
		if err := json.Unmarshal(stopRec.Body.Bytes(), &stopBody); err != nil {
			t.Fatalf("decode stop response: %v", err)
		}
		if stopBody["status"] != "stopping" {
			t.Fatalf("e2e stop status = %q, want %q", stopBody["status"], "stopping")
		}

		waitIdle(s, busyKey)
		if hasPending(scopeKey) {
			t.Fatal("e2e stopped resumed conversation left pending_chat_turns row behind")
		}
	}
}

func TestStartupRecoveryTaskMainChatPreLaunchCancel(t *testing.T) {
	var llmHits atomic.Int32
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-prelaunch","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"should not run"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`))
	}))
	t.Cleanup(mockSrv.Close)

	newFixture := func(t *testing.T, label string) (*Manager, *Server, *Task, string, string, context.CancelFunc) {
		t.Helper()
		workDir := t.TempDir()
		m, err := NewManager(workDir, "")
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		t.Cleanup(func() { m.Close() })

		task, err := m.CreateTaskWithOptions("r4-srw-1 "+label, "pre-launch cancel guard", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		scopeKey := "task:" + task.ID
		t.Cleanup(func() {
			_ = m.pg.DeletePendingChatTurn(scopeKey)
			_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		})
		taskNum, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.pg.UpsertPendingChatTurn(db.PendingChatTurn{
			ScopeKey: scopeKey, TaskID: taskNum, MainSeg: 0, AgentMsg: "PRELAUNCH_" + label,
		}); err != nil {
			t.Fatal(err)
		}

		srvCtx, srvCancel := context.WithCancel(context.Background())
		t.Cleanup(srvCancel)
		s := &Server{
			m: m, engine: NewEngine(m), ctx: srvCtx,
			chatBusy:             map[string]bool{},
			chatCancel:           map[string]context.CancelCauseFunc{},
			deferredPendingTurns: map[string]db.PendingChatTurn{},
			profChatAgents:       map[int64]*agent.ChatAgent{},
			provByProfile:        map[int64]*provEntry{},
			taskAgents:           map[string]*taskAgentBundle{},
			agentCache:           map[string]cachedAgentEntry{},
		}
		cfg := agent.ConfigFrom("openai", "prelaunch-model", mockSrv.URL, "sk-prelaunch", "")
		cfg.Stream = false
		if err := s.applyLLM(cfg); err != nil {
			t.Fatalf("applyLLM: %v", err)
		}
		t.Cleanup(func() { s.closeTranscriptStore() })
		return m, s, task, workDir, scopeKey, srvCancel
	}

	hasPending := func(t *testing.T, m *Manager, scopeKey string) bool {
		t.Helper()
		turns, err := m.pg.ListPendingChatTurns()
		if err != nil {
			t.Fatal(err)
		}
		for _, pt := range turns {
			if pt.ScopeKey == scopeKey {
				return true
			}
		}
		return false
	}

	waitTaskChatIdle := func(t *testing.T, s *Server, taskID string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			s.chatMu.Lock()
			busy := s.chatBusy[taskID]
			cancel := s.chatCancel[taskID]
			s.chatMu.Unlock()
			if !busy && cancel == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("task %s stayed busy or retained cancel handle", taskID)
	}

	registerPreLaunch := func(s *Server, taskID string) (context.Context, context.CancelCauseFunc) {
		s.chatMu.Lock()
		turnCtx, turnCancel := context.WithCancelCause(s.ctx)
		s.chatBusy[taskID] = true
		s.chatCancel[taskID] = turnCancel
		s.chatMu.Unlock()
		return turnCtx, turnCancel
	}

	assertNoSideEffects := func(t *testing.T, s *Server, task *Task, workDir string, hitsBefore int32, checkStore bool) {
		t.Helper()
		if llmHits.Load() != hitsBefore {
			t.Fatalf("pre-cancelled task turn invoked LLM (%d -> %d)", hitsBefore, llmHits.Load())
		}
		s.taskAgentMu.Lock()
		bundle := s.taskAgents[task.ID]
		s.taskAgentMu.Unlock()
		if bundle != nil {
			t.Fatalf("pre-cancelled task turn constructed taskAgents[%s]", task.ID)
		}
		mainDir := filepath.Join(workDir, "tasks", task.ID, "main")
		if _, err := os.Stat(mainDir); !os.IsNotExist(err) {
			t.Fatalf("pre-cancelled task turn created run dir %s (stat err=%v)", mainDir, err)
		}
		txMatches, err := filepath.Glob(filepath.Join(workDir, "transcripts", fmt.Sprintf("exp%d-main*", task.Store.ID())))
		if err != nil {
			t.Fatal(err)
		}
		if len(txMatches) > 0 {
			t.Fatalf("pre-cancelled task turn wrote transcript files: %v", txMatches)
		}
		if checkStore {
			acts, _, err := task.Store.ActivityList(nil, 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			if len(acts) != 0 {
				t.Fatalf("pre-cancelled task turn emitted %d spurious activities: %+v", len(acts), acts)
			}
		}
	}

	t.Run("stop", func(t *testing.T) {
		m, s, task, workDir, scopeKey, _ := newFixture(t, "stop")
		turnCtx, turnCancel := registerPreLaunch(s, task.ID)

		stopReq := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/chat/stop", nil)
		stopReq.SetPathValue("id", task.ID)
		stopRec := httptest.NewRecorder()
		s.stopChat(stopRec, stopReq)
		if stopRec.Code != http.StatusOK {
			t.Fatalf("stopChat status=%d body=%s", stopRec.Code, stopRec.Body.String())
		}
		var stopBody map[string]string
		if err := json.Unmarshal(stopRec.Body.Bytes(), &stopBody); err != nil {
			t.Fatal(err)
		}
		if stopBody["status"] != "stopping" {
			t.Fatalf("stopChat status=%q, want stopping", stopBody["status"])
		}
		if !errors.Is(context.Cause(turnCtx), agent.AbortChatStoppedByUser) {
			t.Fatalf("turnCtx cause=%v, want AbortChatStoppedByUser", context.Cause(turnCtx))
		}

		hitsBefore := llmHits.Load()
		s.launchTaskMainChat(task, turnCtx, turnCancel, 0, "PRELAUNCH_stop", formatRestartResumeMsg("PRELAUNCH_stop"))
		waitTaskChatIdle(t, s, task.ID)

		assertNoSideEffects(t, s, task, workDir, hitsBefore, true)
		if hasPending(t, m, scopeKey) {
			t.Fatal("stopped pre-launch task resume left pending_chat_turns row behind")
		}
	})

	t.Run("pause", func(t *testing.T) {
		m, s, task, workDir, scopeKey, _ := newFixture(t, "pause")
		turnCtx, turnCancel := registerPreLaunch(s, task.ID)

		res, err := s.applyTaskControl(task, "pause")
		if err != nil || !res.Paused {
			t.Fatalf("applyTaskControl(pause) = %+v, err=%v", res, err)
		}
		if !errors.Is(context.Cause(turnCtx), agent.AbortChatPausedWithTask) {
			t.Fatalf("turnCtx cause=%v, want AbortChatPausedWithTask", context.Cause(turnCtx))
		}

		hitsBefore := llmHits.Load()
		s.launchTaskMainChat(task, turnCtx, turnCancel, 0, "PRELAUNCH_pause", formatRestartResumeMsg("PRELAUNCH_pause"))
		waitTaskChatIdle(t, s, task.ID)

		assertNoSideEffects(t, s, task, workDir, hitsBefore, true)
		if hasPending(t, m, scopeKey) {
			t.Fatal("paused pre-launch task resume left pending_chat_turns row behind")
		}
	})

	t.Run("delete_quiescent_and_http", func(t *testing.T) {
		// 1. Cancel via delete barrier and verify zero Store activities / run dir / transcript while waitTaskQuiescent drains.
		m, s, task, workDir, scopeKey, _ := newFixture(t, "delete-drain")
		turnCtx, turnCancel := registerPreLaunch(s, task.ID)
		if !s.beginTaskDelete(task.ID) {
			t.Fatal("beginTaskDelete returned false")
		}
		t.Cleanup(func() { s.abortTaskDelete(task.ID) })
		if !s.cancelTaskChat(task.ID, agent.AbortTaskDeleted) {
			t.Fatal("cancelTaskChat returned false")
		}
		if !errors.Is(context.Cause(turnCtx), agent.AbortTaskDeleted) {
			t.Fatalf("turnCtx cause=%v, want AbortTaskDeleted", context.Cause(turnCtx))
		}

		drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer drainCancel()
		waitDone := make(chan error, 1)
		go func() { waitDone <- s.waitTaskQuiescent(drainCtx, task.ID) }()

		hitsBefore := llmHits.Load()
		s.launchTaskMainChat(task, turnCtx, turnCancel, 0, "PRELAUNCH_delete-drain", formatRestartResumeMsg("PRELAUNCH_delete-drain"))
		if err := <-waitDone; err != nil {
			t.Fatalf("waitTaskQuiescent: %v", err)
		}

		assertNoSideEffects(t, s, task, workDir, hitsBefore, true)
		if hasPending(t, m, scopeKey) {
			t.Fatal("deleted pre-launch task resume left pending_chat_turns row behind")
		}

		// 2. Full pgDeleteTask HTTP flow racing with pre-launch launchTaskMainChat.
		m2, s2, task2, workDir2, scopeKey2, _ := newFixture(t, "delete-http")
		turnCtx2, turnCancel2 := registerPreLaunch(s2, task2.ID)
		delReq := httptest.NewRequest(http.MethodDelete, "/api/tasks/"+task2.ID, bytes.NewReader([]byte(`{}`)))
		delReq.SetPathValue("id", task2.ID)
		delRec := httptest.NewRecorder()
		delDone := make(chan struct{})
		go func() {
			defer close(delDone)
			s2.pgDeleteTask(delRec, delReq)
		}()

		select {
		case <-turnCtx2.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for pgDeleteTask to cancel pre-launch task chat")
		}
		hitsBefore2 := llmHits.Load()
		s2.launchTaskMainChat(task2, turnCtx2, turnCancel2, 0, "PRELAUNCH_delete-http", formatRestartResumeMsg("PRELAUNCH_delete-http"))

		select {
		case <-delDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for pgDeleteTask to finish")
		}
		if delRec.Code != http.StatusOK {
			t.Fatalf("pgDeleteTask status=%d body=%s", delRec.Code, delRec.Body.String())
		}
		waitTaskChatIdle(t, s2, task2.ID)
		assertNoSideEffects(t, s2, task2, workDir2, hitsBefore2, false)
		if hasPending(t, m2, scopeKey2) {
			t.Fatal("pgDeleteTask pre-launch task resume left orphaned pending_chat_turns row")
		}
	})

	t.Run("shutdown_preserves_pending", func(t *testing.T) {
		m, s, task, workDir, scopeKey, srvCancel := newFixture(t, "shutdown")
		turnCtx, turnCancel := registerPreLaunch(s, task.ID)

		srvCancel()
		hitsBefore := llmHits.Load()
		s.launchTaskMainChat(task, turnCtx, turnCancel, 0, "PRELAUNCH_shutdown", formatRestartResumeMsg("PRELAUNCH_shutdown"))
		waitTaskChatIdle(t, s, task.ID)

		assertNoSideEffects(t, s, task, workDir, hitsBefore, true)
		if !hasPending(t, m, scopeKey) {
			t.Fatal("shutdown pre-launch task resume deleted pending_chat_turns row instead of preserving it for next boot")
		}
	})
}

func TestStartupRecoveryDeferredBootstrapSingleFlightWithAdmission(t *testing.T) {
	// Unit check: StopTask clears an active bootstrap marker cleanly.
	{
		e := NewEngine(nil)
		if _, ok := e.tryBeginBootstrap("stop-bs"); !ok {
			t.Fatal("tryBeginBootstrap should succeed when idle")
		}
		if _, ok := e.tryBeginBootstrap("stop-bs"); ok {
			t.Fatal("second tryBeginBootstrap should fail while bootstrap is active")
		}
		if !e.isBootstrapping("stop-bs") {
			t.Fatal("isBootstrapping should report true while claimed")
		}
		e.StopTask("stop-bs")
		if e.isBootstrapping("stop-bs") {
			t.Fatal("StopTask did not clear bootstrapping state")
		}
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	t.Cleanup(restoreConcurrencySetting(t, m))

	t.Setenv("ARTEX_GOALS_USE_SUMMARY_LLM", "0")
	for _, key := range []string{"goals", "planner", "worker", "mainagent"} {
		k := key
		var prev *int64
		if a, err := m.pg.GetAgentByKey(k); err == nil && a != nil {
			prev = a.LLMProfileID
		}
		t.Cleanup(func() { _ = m.pg.SetAgentLLMProfile(k, prev) })
		_ = m.pg.SetAgentLLMProfile(k, nil)
	}

	countRound0Activities := func(t *testing.T, tk *Task) int {
		t.Helper()
		acts, _, err := tk.Store.ActivityList(nil, 0, 200)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range acts {
			if a.Worker == "planner" && a.Kind == "round" && a.Summary == "round 0 goal decomposition" {
				n++
			}
		}
		return n
	}

	// 1. Concurrency-limit promotion path: restoreTaskRuntimes starts deferTaskBootstrap,
	// reconcileConcurrency parks the task (without WakeWorkers), then applyLLM promotes it
	// via startAdmittedTask("bootstrap") -> Resume(t) -> WakeWorkers() within 2s.
	t.Run("concurrency_limit_promotion", func(t *testing.T) {
		if err := m.SetConcurrency(true, 1); err != nil {
			t.Fatal(err)
		}
		task, err := m.CreateTaskWithOptions("srwr03 conc promo", "single-flight round0 on promotion", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

		var inFlight, maxConcurrent, totalCalls atomic.Int32
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cur := inFlight.Add(1)
			defer inFlight.Add(-1)
			totalCalls.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-srwr03-conc","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`))
		}))
		defer mockSrv.Close()

		m2, err := NewManager(t.TempDir(), "")
		if err != nil {
			t.Fatal(err)
		}
		defer m2.Close()

		bootCtx, bootCancel := context.WithCancel(context.Background())
		s2 := &Server{
			m: m2, engine: NewEngine(m2), ctx: bootCtx,
			chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
			profChatAgents: map[int64]*agent.ChatAgent{},
			provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
			agentCache: map[string]cachedAgentEntry{},
		}
		s2.engine.SetAuthoritativeAgentResolver(func(tk *Task) (*agent.Planner, *agent.Worker) {
			if tk.ID != task.ID {
				return nil, nil
			}
			if !s2.taskRuntimeAvailable(tk, "planner", "worker") {
				return nil, nil
			}
			b := s2.agentsForTask(tk)
			return b.pl, b.wk
		})
		defer func() {
			bootCancel()
			wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer wcancel()
			_ = s2.engine.Wait(wctx)
			s2.closeTranscriptStore()
		}()

		s2.restoreTaskRuntimes()
		for _, tk := range m2.List() {
			if tk.ID != task.ID {
				s2.engine.Pause(tk.ID, agent.AbortPausedOnReload)
			}
		}
		reloaded, ok := m2.Task(task.ID)
		if !ok {
			t.Fatalf("task %s missing after restoreTaskRuntimes", task.ID)
		}

		// Park the task via startup concurrency reconciliation while deferTaskBootstrap sleeps.
		s2.reconcileConcurrency()
		if !reloaded.lifecycleSnapshot().Queued {
			t.Fatal("expected unready restored task to be auto-enqueued")
		}

		cfg := agent.ConfigFrom("openai", "srwr03-conc-model", mockSrv.URL, "sk-srwr03", "")
		cfg.Stream = false
		if err := s2.applyLLM(cfg); err != nil {
			t.Fatalf("applyLLM: %v", err)
		}

		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for Round-0 goal decomposition LLM call")
		}
		// Give any woken deferTaskBootstrap goroutine time to race if unguarded.
		time.Sleep(150 * time.Millisecond)
		close(release)

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			hasGoal, gerr := reloaded.Store.HasAnyGoal()
			if gerr == nil && hasGoal && s2.engine.Started(task.ID) && !s2.engine.isBootstrapping(task.ID) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if hasGoal, err := reloaded.Store.HasAnyGoal(); err != nil || !hasGoal {
			t.Fatalf("expected goals to be persisted after promotion: hasGoal=%v err=%v", hasGoal, err)
		}
		if got := maxConcurrent.Load(); got != 1 {
			t.Fatalf("max concurrent Round-0 LLM calls = %d, want 1", got)
		}
		if got := countRound0Activities(t, reloaded); got != 1 {
			t.Fatalf("round 0 goal decomposition activity count = %d, want 1", got)
		}
	})

	// 2. Pause+resume without concurrency limits while deferTaskBootstrap sleeps on a seeded-intent task.
	t.Run("pause_resume_seeded_intent", func(t *testing.T) {
		if err := m.SetConcurrency(false, 1); err != nil {
			t.Fatal(err)
		}
		task, err := m.CreateTaskWithOptions("srwr03 pause resume", "single-flight round0 on resume", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		// Seed an active intent so startTaskEngine takes the seeded-intent goalsGate path.
		if _, err := task.Store.AddIntent(map[string]any{"summary": "seed probe"}, 5, nil, "seed"); err != nil {
			t.Fatal(err)
		}

		var inFlight, maxConcurrent atomic.Int32
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			isGoalCall := strings.Contains(string(raw), "set_goals") && strings.Contains(string(raw), "single-flight round0 on resume")
			if isGoalCall {
				cur := inFlight.Add(1)
				defer inFlight.Add(-1)
				for {
					prev := maxConcurrent.Load()
					if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
						break
					}
				}
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-srwr03-res","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`))
		}))
		defer mockSrv.Close()

		m2, err := NewManager(t.TempDir(), "")
		if err != nil {
			t.Fatal(err)
		}
		defer m2.Close()

		bootCtx, bootCancel := context.WithCancel(context.Background())
		s2 := &Server{
			m: m2, engine: NewEngine(m2), ctx: bootCtx,
			chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
			profChatAgents: map[int64]*agent.ChatAgent{},
			provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
			agentCache: map[string]cachedAgentEntry{},
		}
		s2.engine.SetAuthoritativeAgentResolver(func(tk *Task) (*agent.Planner, *agent.Worker) {
			if tk.ID != task.ID {
				return nil, nil
			}
			if !s2.taskRuntimeAvailable(tk, "planner", "worker") {
				return nil, nil
			}
			b := s2.agentsForTask(tk)
			return b.pl, b.wk
		})
		defer func() {
			bootCancel()
			wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer wcancel()
			_ = s2.engine.Wait(wctx)
			s2.closeTranscriptStore()
		}()

		s2.restoreTaskRuntimes()
		for _, tk := range m2.List() {
			if tk.ID != task.ID {
				s2.engine.Pause(tk.ID, agent.AbortPausedOnReload)
			}
		}
		reloaded, ok := m2.Task(task.ID)
		if !ok {
			t.Fatalf("task %s missing", task.ID)
		}

		// Pause while deferTaskBootstrap sleeps, configure LLM, then resume within 2s.
		if _, err := s2.applyTaskControl(reloaded, "pause"); err != nil {
			t.Fatalf("pause: %v", err)
		}
		cfg := agent.ConfigFrom("openai", "srwr03-res-model", mockSrv.URL, "sk-srwr03", "")
		cfg.Stream = false
		if err := s2.applyLLM(cfg); err != nil {
			t.Fatalf("applyLLM: %v", err)
		}
		if _, err := s2.applyTaskControl(reloaded, "resume"); err != nil {
			t.Fatalf("resume: %v", err)
		}

		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for resumed Round-0 LLM call")
		}
		time.Sleep(150 * time.Millisecond)
		close(release)

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			hasGoal, gerr := reloaded.Store.HasAnyGoal()
			if gerr == nil && hasGoal && s2.engine.Started(task.ID) && !s2.engine.isBootstrapping(task.ID) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if hasGoal, err := reloaded.Store.HasAnyGoal(); err != nil || !hasGoal {
			t.Fatalf("expected goals after resume: hasGoal=%v err=%v", hasGoal, err)
		}
		if got := maxConcurrent.Load(); got != 1 {
			t.Fatalf("max concurrent Round-0 LLM calls = %d, want 1", got)
		}
		if got := countRound0Activities(t, reloaded); got != 1 {
			t.Fatalf("round 0 goal decomposition activity count = %d, want 1", got)
		}
	})

	// 3. Rapid pause + immediate resume while an earlier bootstrap is still unwinding
	// must serialize cleanly (never run concurrently, never strand the resumed task).
	t.Run("pause_and_immediate_resume_serializes_bootstrap", func(t *testing.T) {
		if err := m.SetConcurrency(false, 1); err != nil {
			t.Fatal(err)
		}
		task, err := m.CreateTaskWithOptions("srwr03 rapid resume", "serialize rapid pause resume", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

		var llmCalls atomic.Int32
		mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			llmCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-srwr03-seq2","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`))
		}))
		defer mockSrv.Close()

		bootCtx, bootCancel := context.WithCancel(context.Background())
		s := &Server{
			m: m, engine: NewEngine(m), ctx: bootCtx,
			chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
			profChatAgents: map[int64]*agent.ChatAgent{},
			provByProfile:  map[int64]*provEntry{}, taskAgents: map[string]*taskAgentBundle{},
			agentCache: map[string]cachedAgentEntry{},
		}
		s.engine.SetAuthoritativeAgentResolver(func(tk *Task) (*agent.Planner, *agent.Worker) {
			return nil, nil
		})
		defer func() {
			bootCancel()
			wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer wcancel()
			_ = s.engine.Wait(wctx)
			s.closeTranscriptStore()
		}()

		cfg := agent.ConfigFrom("openai", "srwr03-rapid-model", mockSrv.URL, "sk-srwr03", "")
		cfg.Stream = false
		if err := s.applyLLM(cfg); err != nil {
			t.Fatalf("applyLLM: %v", err)
		}

		// Simulate an in-flight bootstrap that has been cancelled by Pause and is still
		// unwinding before releasing its slot via endBootstrap.
		prevDone, ok := s.engine.tryBeginBootstrap(task.ID)
		if !ok {
			t.Fatal("initial tryBeginBootstrap returned false")
		}
		if _, err := s.applyTaskControl(task, "pause"); err != nil {
			t.Fatalf("pause: %v", err)
		}
		if _, err := s.applyTaskControl(task, "resume"); err != nil {
			t.Fatalf("resume: %v", err)
		}
		if !s.engine.isBootstrapping(task.ID) {
			t.Fatal("expected bootstrapping marker to remain active across rapid pause/resume")
		}

		// While prevDone is still open, the resumed bootstrap must wait rather than
		// running concurrently with the unwinding bootstrap.
		time.Sleep(120 * time.Millisecond)
		if got := llmCalls.Load(); got != 0 {
			t.Fatalf("resumed bootstrap invoked LLM (%d calls) while previous bootstrap was still unwinding", got)
		}

		// Once the unwinding bootstrap releases its slot, the resumed bootstrap must
		// proceed immediately and complete Round-0 without stranding the task.
		s.engine.endBootstrap(task.ID, prevDone)

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			hasGoal, gerr := task.Store.HasAnyGoal()
			if gerr == nil && hasGoal && s.engine.Started(task.ID) && !s.engine.isBootstrapping(task.ID) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if hasGoal, err := task.Store.HasAnyGoal(); err != nil || !hasGoal {
			t.Fatalf("resumed task was stranded after rapid pause/resume: hasGoal=%v err=%v", hasGoal, err)
		}
		if !s.engine.Started(task.ID) {
			t.Fatal("resumed task engine was not started")
		}
		if got := llmCalls.Load(); got != 1 {
			t.Fatalf("Round-0 LLM calls after serialized pause/resume = %d, want 1", got)
		}
		if got := countRound0Activities(t, task); got != 1 {
			t.Fatalf("round 0 goal decomposition activity count = %d, want 1", got)
		}
	})
}

func TestEngineReconcileAbortDeletePreservesAndRestoresWorkerSlots(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	task, err := m.CreateTaskWithOptions("srwr04 abort delete workers", "preserve worker slots across aborted delete", db.TaskCreateOptions{
		MaxWorkers: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	e := NewEngine(m)
	// Install a non-nil worker so workerLoop passes the worker==nil gate and actively
	// traverses IsPaused / IsDeleting / beginTaskOperation on every wake.
	stubWorker := &agent.Worker{}
	e.SetAuthoritativeAgentResolver(func(tk *Task) (*agent.Planner, *agent.Worker) {
		if tk.ID == task.ID {
			return nil, stubWorker
		}
		return nil, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wcancel()
		if err := e.Wait(wctx); err != nil {
			t.Errorf("Engine.Wait: %v", err)
		}
	}()

	waitForSlots := func(want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if e.activeWorkerSlots(task.ID) == want {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("activeWorkerSlots(%s) = %d, want %d", task.ID, e.activeWorkerSlots(task.ID), want)
	}

	e.Run(ctx, task)
	waitForSlots(3)

	// 1. Hammer BeginDelete + WakeWorkers + AbortDelete(false) while workers are awake
	// and check IsPausedOutsideDelete concurrently: no worker slots may be lost and no
	// torn pause state may be observed.
	var sawTornPause atomic.Bool
	stopCheck := make(chan struct{})
	var checkWG sync.WaitGroup
	checkWG.Add(1)
	go func() {
		defer checkWG.Done()
		for {
			select {
			case <-stopCheck:
				return
			default:
				if e.IsPausedOutsideDelete(task.ID) {
					sawTornPause.Store(true)
					return
				}
			}
		}
	}()
	for i := 0; i < 40; i++ {
		if !e.BeginDelete(task.ID) {
			t.Fatalf("iteration %d: BeginDelete returned false", i)
		}
		task.WakeWorkers()
		time.Sleep(2 * time.Millisecond)
		e.AbortDelete(task.ID, false)
	}
	close(stopCheck)
	checkWG.Wait()
	if sawTornPause.Load() {
		t.Fatal("IsPausedOutsideDelete observed torn state during BeginDelete/AbortDelete")
	}
	// Let workers cycle several times after AbortDelete to verify none exited.
	task.WakeWorkers()
	time.Sleep(50 * time.Millisecond)
	waitForSlots(3)

	// 2. If desired workers increased (or a slot exited) while BeginDelete was active,
	// AbortDelete(false) must reconcile and bring live slots up to effectiveTaskWorkers.
	if !e.BeginDelete(task.ID) {
		t.Fatal("second BeginDelete returned false")
	}
	task.SetMaxWorkers(5)
	e.ReconcileTaskWorkers(task) // blocked while IsDeleting==true
	waitForSlots(3)
	e.AbortDelete(task.ID, false)
	waitForSlots(5)

	// 3. AbortDelete(true) preserves pause and does not clear it.
	if !e.BeginDelete(task.ID) {
		t.Fatal("third BeginDelete returned false")
	}
	e.AbortDelete(task.ID, true)
	if !e.IsPaused(task.ID) || e.IsDeleting(task.ID) {
		t.Fatalf("after AbortDelete(true): paused=%v deleting=%v, want true/false",
			e.IsPaused(task.ID), e.IsDeleting(task.ID))
	}
	e.Resume(task)

	// 4. StopTask during active BeginDelete still terminates all worker loops promptly.
	if !e.BeginDelete(task.ID) {
		t.Fatal("fourth BeginDelete returned false")
	}
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		e.StopTask(task.ID)
	}()
	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("StopTask hung waiting for worker loops during BeginDelete")
	}
	if got := e.activeWorkerSlots(task.ID); got != 0 {
		t.Fatalf("activeWorkerSlots after StopTask = %d, want 0", got)
	}
}
