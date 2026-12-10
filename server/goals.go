package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type goalSpec struct{ Text, VulnClass string }

// launchTask runs post-creation seeding and task admission (shared by HTTP and spawn_task).
func (s *Server) launchTask(t *Task, seedText string, seedFirstIntent bool) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.seed(t, seedText)
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s failed to start: %v", t.ID, err)
	}
}

func (s *Server) startTaskEngine(t *Task) {
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	// Seeded-intent fast path: start workers now while holding only the planner on goalsGate.
	seeded := false
	if active, err := t.Store.HasActiveIntent(); err == nil && active {
		seeded = true
		gate := make(chan struct{})
		t.setGoalsGate(gate)
		s.engine.Run(s.ctx, t)
		defer func() { close(gate); t.clearGoalsGate(gate) }()
	}
	ae := s.engine.newTaskEmitter(t)
	defer ae.flush()
	ae.emit(db.Activity{Worker: "planner", Kind: "round", Summary: "round 0 goal decomposition"})
	if s.deltaHub != nil {
		ctx = agent.WithDeltaSink(ctx, func(ev agent.DeltaEvent) {
			s.deltaHub.Publish("task:"+t.ID, DeltaMsg{Event: "delta", Data: DeltaFrame{Worker: "planner", Kind: ev.Kind, Text: ev.Text}})
		})
	}
	preReconDone := make(chan struct{})
	if s.engine != nil {
		go func() {
			defer close(preReconDone)
			s.engine.runInitialPreRecon(ctx, t)
		}()
	} else {
		close(preReconDone)
	}
	preflightDone := make(chan struct{})
	go func() {
		defer close(preflightDone)
		RunTaskPreflightDoctor(ctx, s.m, t)
	}()
	goals := s.createGoals(ctx, t, ae.emit)
	select {
	case <-preReconDone:
	case <-ctx.Done():
	}
	select {
	case <-preflightDone:
	case <-ctx.Done():
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	for _, g := range goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		ae.emit(db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	ae.flush()
	if seeded {
		t.Notify()
		return
	}
	s.engine.Run(s.ctx, t)
}

func (s *Server) markAdmittingLocked(taskID string) {
	if s.admitting == nil {
		s.admitting = make(map[string]int)
	}
	s.admitting[taskID]++
}
func (s *Server) unmarkAdmitting(taskID string) {
	s.concMu.Lock()
	if n := s.admitting[taskID]; n <= 1 {
		delete(s.admitting, taskID)
	} else {
		s.admitting[taskID] = n - 1
	}
	s.concMu.Unlock()
}
func (s *Server) isAdmittingLocked(taskID string) bool { return s.admitting[taskID] > 0 }

func (s *Server) shouldResumeAdmittedLocked(t *Task) bool {
	if t == nil || s.engine.IsDeleting(t.ID) {
		return false
	}
	if s.m != nil {
		if cur, ok := s.m.Task(t.ID); !ok || cur != t {
			return false
		}
	}
	lc := t.lifecycleSnapshot()
	return !lc.Paused && !lc.Queued && !isTerminalStatus(lc.Status)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	lc := t.lifecycleSnapshot()
	if lc.Queued || lc.Paused || isTerminalStatus(lc.Status) {
		return false
	}
	// Preserve slot while deleting (before PG commit) or admitting outside concMu.
	if s.engine.IsDeleting(t.ID) || s.isAdmittingLocked(t.ID) {
		return true
	}
	return !s.engine.IsPaused(t.ID) && (s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0)
}

func (s *Server) runningTaskCount(excludeID string) int {
	count := 0
	for _, task := range s.m.List() {
		if task.ID != excludeID && s.occupiesConcurrencySlot(task) {
			count++
		}
	}
	return count
}

func (s *Server) admitTask(t *Task, mode string) (bool, error) {
	return s.admitTaskWhen(t, mode, false)
}
func (s *Server) admitPausedTask(t *Task) (bool, error) { return s.admitTaskWhen(t, "resume", true) }

func (s *Server) admitTaskWhen(t *Task, mode string, requirePaused bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	if mode != "bootstrap" {
		mode = "resume"
	}
	promoted := false
	defer func() {
		if promoted {
			s.resumeDeferredPendingChatTurns()
		}
	}()
	s.concMu.Lock()
	if cur, ok := s.m.Task(t.ID); !ok || cur != t || s.engine.IsDeleting(t.ID) || !s.engine.beginTaskOperation(t.ID) {
		s.concMu.Unlock()
		return false, fmt.Errorf("task is being deleted")
	}
	abortLocked := func(e error) (bool, error) {
		s.engine.decInflight(t.ID)
		s.concMu.Unlock()
		return false, e
	}
	lc := t.lifecycleSnapshot()
	if requirePaused {
		if isTerminalStatus(lc.Status) {
			return abortLocked(fmt.Errorf("a terminal task cannot be resumed"))
		}
		if !lc.Paused {
			return abortLocked(fmt.Errorf("only a paused task can be resumed"))
		}
		mode = s.resumeAdmissionMode(t)
	}
	wasTerminal, engineWasPaused := isTerminalStatus(lc.Status), s.engine.IsPaused(t.ID)
	wasPaused, wasQueued := lc.Paused || engineWasPaused, lc.Queued
	enabled, limit := s.m.ConcurrencyLimit()
	ready := s.engine.ReadyFor(t)

	if !wasTerminal && !wasPaused && !wasQueued && s.engine.Started(t.ID) && (!enabled || ready) {
		if err := s.m.ApplyTaskAdmission(t.ID, lc.Status, lc.Status, false, "resume", false); err != nil {
			return abortLocked(err)
		}
		s.markAdmittingLocked(t.ID)
		s.concMu.Unlock()
		defer func() { s.unmarkAdmitting(t.ID); s.engine.decInflight(t.ID) }()
		s.startAdmittedTask(t, "resume")
		return false, nil
	}
	if wasQueued {
		if lc.QueueMode == "bootstrap" {
			mode = "bootstrap"
		} else if lc.QueueMode == "" {
			mode = s.resumeAdmissionMode(t)
		}
	}
	readyBacklog := enabled && s.hasReadyQueuedTask(t.ID)
	shouldQueue := enabled && (!ready || readyBacklog || s.runningTaskCount(t.ID) >= limit)
	// Pause barrier BEFORE DB commit so workers cannot claim intents between status=running and queued=true.
	if shouldQueue || wasTerminal || wasPaused || wasQueued {
		s.engine.Pause(t.ID, agent.Causef("queued_for_admission", "task waiting for admission to run",
			"the task is waiting on the concurrency queue or for its admission status to commit; this execution has stopped, and intents are claimed again only once it holds a run slot"))
	}
	status := lc.Status
	if wasTerminal {
		status = "running"
	}
	if err := s.m.ApplyTaskAdmission(t.ID, lc.Status, status, shouldQueue, mode, wasQueued); err != nil {
		if !engineWasPaused && !wasPaused && !wasQueued {
			s.engine.Resume(t)
		}
		return abortLocked(err)
	}
	if lc.Status == "timeout" && status == "running" {
		s.engine.resetTimeoutRevival(t.ID)
		if s.scheduler != nil {
			if n, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
				s.scheduler.ClearFiredTimeout(n)
			}
		}
	}
	if wasTerminal && status == "running" {
		s.engine.resetSettledRun(t.ID)
		s.engine.retireTaskLoops(t.ID)
	}
	if shouldQueue {
		if !wasQueued {
			summary := fmt.Sprintf("Queued: concurrency limit %d reached; starts automatically once a slot frees up", limit)
			if !ready {
				summary = "Queued: no runnable LLM configuration right now; starts automatically once one is available"
			} else if readyBacklog {
				summary = "Queued: earlier tasks are already waiting; starts automatically in FIFO order"
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		s.engine.decInflight(t.ID)
		s.concMu.Unlock()
		return true, nil
	}
	promoted = wasQueued
	s.markAdmittingLocked(t.ID)
	s.concMu.Unlock()
	defer func() { s.unmarkAdmitting(t.ID); s.engine.decInflight(t.ID) }()
	// Start loops outside concMu to avoid AB-BA deadlock with retiring goroutines.
	s.startAdmittedTask(t, mode)
	return false, nil
}

func (s *Server) hasReadyQueuedTask(excludeID string) bool {
	for _, task := range s.m.List() {
		if lc := task.lifecycleSnapshot(); task.ID != excludeID && lc.Queued && !lc.Paused && !isTerminalStatus(lc.Status) && s.engine.ReadyFor(task) {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(t *Task, mode string) {
	if mode == "bootstrap" {
		s.concMu.Lock()
		if !s.shouldResumeAdmittedLocked(t) || !s.engine.beginTaskOperation(t.ID) {
			s.concMu.Unlock()
			return
		}
		// Claim bootstrap slot BEFORE Resume so waking deferTaskBootstrap observes isBootstrapping.
		prevDone, done := s.engine.claimBootstrap(t.ID)
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		s.concMu.Unlock()
		go func() {
			defer s.engine.decInflight(t.ID)
			defer s.engine.endBootstrap(t.ID, done)
			if prevDone != nil {
				if s.ctx != nil {
					select {
					case <-prevDone:
					case <-s.ctx.Done():
						return
					}
				} else {
					<-prevDone
				}
				if !s.engine.isCurrentBootstrap(t.ID, done) || s.engine.IsDeleting(t.ID) || s.engine.IsPaused(t.ID) {
					return
				}
				if t.Store != nil {
					if hasGoal, err := t.Store.HasAnyGoal(); err == nil && hasGoal {
						s.engine.Run(s.ctx, t)
						return
					}
				}
			}
			s.startTaskEngine(t)
		}()
		return
	}
	s.concMu.Lock()
	ok := s.shouldResumeAdmittedLocked(t)
	s.concMu.Unlock()
	if !ok {
		return
	}
	s.engine.Run(s.ctx, t)
	s.concMu.Lock()
	shouldResume := s.shouldResumeAdmittedLocked(t)
	if shouldResume {
		s.engine.Resume(t)
	}
	s.concMu.Unlock()
	if shouldResume {
		s.engine.startDeadlineCoordinator(s.ctx, t)
	}
}

func (s *Server) reconcileConcurrency() {
	if s.reconcileConcurrencyLocked() {
		s.resumeDeferredPendingChatTurns()
	}
}

func (s *Server) reconcileConcurrencyLocked() bool {
	type admittedStart struct {
		task *Task
		mode string
	}
	type queuedTask struct {
		task      *Task
		lifecycle taskLifecycleState
	}
	var toStart []admittedStart
	var queued []queuedTask

	s.concMu.Lock()
	enabled, limit := s.m.ConcurrencyLimit()
	for _, task := range s.m.List() {
		lc := task.lifecycleSnapshot()
		if isTerminalStatus(lc.Status) {
			continue
		}
		if lc.Queued {
			queued = append(queued, queuedTask{task: task, lifecycle: lc})
			continue
		}
		if !enabled || lc.Paused || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
			s.isAdmittingLocked(task.ID) || s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
			continue
		}
		mode := s.resumeAdmissionMode(task)
		s.engine.Pause(task.ID, agent.Causef("llm_unavailable_queued", "LLM unavailable, task moved to the wait queue",
			"the task currently cannot resolve a runnable Planner/Worker LLM and has released its concurrency slot; it continues in queue order once the configuration recovers"))
		if err := s.m.EnqueueTask(task.ID, mode); err != nil {
			s.engine.Resume(task)
			log.Printf("[concurrency] task %s failed to enqueue due to LLM unavailability: %v", task.ID, err)
			continue
		}
		s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
			Summary: "Queued: no runnable LLM configuration right now; starts automatically once one is available"})
		queued = append(queued, queuedTask{task: task, lifecycle: task.lifecycleSnapshot()})
	}
	queueKey := func(q queuedTask) int64 {
		if q.lifecycle.QueuedAt != 0 {
			return q.lifecycle.QueuedAt
		}
		return q.task.CreatedAt * int64(1e9)
	}
	sort.SliceStable(queued, func(i, j int) bool {
		if l, r := queueKey(queued[i]), queueKey(queued[j]); l != r {
			return l < r
		}
		lid, le := strconv.ParseInt(queued[i].task.ID, 10, 64)
		rid, re := strconv.ParseInt(queued[j].task.ID, 10, 64)
		if le == nil && re == nil {
			return lid < rid
		}
		return queued[i].task.ID < queued[j].task.ID
	})
	slots, promoted := len(queued), false
	if enabled {
		slots = limit - s.runningTaskCount("")
	}
	for _, entry := range queued {
		if slots <= 0 {
			break
		}
		task, lc := entry.task, entry.task.lifecycleSnapshot()
		if lc.Paused || (enabled && !s.engine.ReadyFor(task)) {
			continue
		}
		mode := lc.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		if err := s.m.ApplyTaskAdmission(task.ID, lc.Status, lc.Status, false, mode, false); err != nil {
			s.engine.decInflight(task.ID)
			continue
		}
		s.markAdmittingLocked(task.ID)
		toStart, slots, promoted = append(toStart, admittedStart{task: task, mode: mode}), slots-1, true
	}
	s.concMu.Unlock()

	for _, item := range toStart {
		s.startAdmittedTask(item.task, item.mode)
		s.unmarkAdmitting(item.task.ID)
		s.engine.decInflight(item.task.ID)
	}
	return promoted
}

func (s *Server) reviveTask(t *Task) {
	if t == nil || t.lifecycleSnapshot().EndReason == db.EndReasonNoResult {
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[revive] task %s failed to revive: %v", t.ID, err)
	}
}

func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) []goalSpec {
	if t == nil {
		return nil
	}
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	s.engine.BeginLLMCall(t.ID)
	rt := s.agentsForTask(t).runtime
	var goalProv llm.Provider = rt
	goalNonStream, goalMaxTok := rt.nonStreaming(), rt.maxTokens()
	state := t.llmStateSnapshot()
	_, hasTaskRole := taskRoleOverrideProfileID(state.RoleProfiles, "goals")
	if strings.TrimSpace(os.Getenv("ARTEX_GOALS_USE_SUMMARY_LLM")) != "0" && !hasTaskRole && len(state.ProfileIDs) == 0 {
		if _, _, _, bound := s.agentBindingProvider("goals"); !bound {
			if sp, _, ok := agent.SummaryProviderFromEnvWithOAuth(s.ensureOAuth()); ok && sp != nil {
				goalProv, goalNonStream, goalMaxTok = sp, true, 0
			}
		}
	}
	midAttempts, midInterval := rt.midStreamRetry()
	goalCtx := agent.WithReferenceMounts(ctx, agent.ToReferenceMounts(t.ReferenceDirsCopy()), sensitiveArtexSecretFiles(s.keyDir, config.Path()))
	decomposed, charter := agent.DecomposeGoalsAndCharterWithRetry(goalCtx, goalProv, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, goalNonStream, goalMaxTok, midAttempts, midInterval, emit)
	s.engine.EndLLMCall(t.ID)
	if ctx.Err() != nil || (s.engine != nil && s.engine.IsDeleting(t.ID)) {
		return nil
	}
	charter = s.hydrateCharterFromBountyScope(taskID, t, charter)
	if !charter.IsEmpty() {
		if err := s.m.SetTaskEngagementCharter(t.ID, charter); err != nil {
			log.Printf("[goals] task %s: persist engagement charter failed: %v", t.ID, err)
			t.SetEngagementCharter(charter.Normalize())
			s.CompileCharterPolicies(taskID, t, charter)
		} else if _, ok := s.m.Task(t.ID); !ok {
			t.SetEngagementCharter(charter.Normalize())
			s.CompileCharterPolicies(taskID, t, charter)
		}
	} else {
		s.CompileCharterPolicies(taskID, t, charter)
	}
	var specs []goalSpec
	for _, g := range decomposed {
		if strings.TrimSpace(g.Text) != "" {
			specs = append(specs, goalSpec{Text: g.Text, VulnClass: g.VulnClass})
		}
	}
	if len(specs) == 0 {
		if g := strings.TrimSpace(t.Goal); g != "" {
			log.Printf("[goals] task %s: LLM goal decomposition produced nothing, falling back to the raw goal as a single goal", t.ID)
			origin, _ := t.Store.OriginFactID()
			id, _ := t.Store.AddNode(db.KindGoal, map[string]any{"text": g}, 0, "open", "system", nil)
			if origin > 0 && id > 0 {
				_ = t.Store.Link(origin, db.RelSpawns, id)
			}
			specs = []goalSpec{{Text: g}}
		}
	}
	return specs
}
