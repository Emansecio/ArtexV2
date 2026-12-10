package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Task-level timeout coordinator: settling -> drain workers -> final planner round -> guarded terminal status.
const (
	settleDrainGrace       = 90 * time.Second
	settlePlannerWaitGrace = 10 * time.Second
	deadlinePollInterval   = 2 * time.Second
	deadlineMaxSleep       = 30 * time.Second
)

func (e *Engine) isSettling(taskID string) bool {
	v, _ := e.settling.Load(taskID)
	b, _ := v.(bool)
	return b
}
func (e *Engine) markSettling(taskID string) bool {
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}
func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers task work under deleteMu.RLock -> runtimeMu.Lock unless deleting/draining.
func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	if e.draining {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}
func (e *Engine) inflightTotal() int64 {
	var n int64
	e.inflight.Range(func(_, v any) bool { n += atomic.LoadInt64(v.(*int64)); return true })
	return n
}
func (e *Engine) taskDeadline(t *Task) int64 {
	if t != nil {
		if dl := t.lifecycleSnapshot().DeadlineAt; dl > 0 {
			return dl
		}
	}
	return 0
}
func (e *Engine) deadlinePoll() time.Duration {
	if e != nil && e.deadlinePollOverride > 0 {
		return e.deadlinePollOverride
	}
	return deadlinePollInterval
}
func (e *Engine) settlePlannerWait() time.Duration {
	if e != nil && e.settlePlannerWaitOverride > 0 {
		return e.settlePlannerWaitOverride
	}
	return settlePlannerWaitGrace
}
func (e *Engine) resetTimeoutRevival(taskID string) {
	e.resetSettledRun(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
}
func (e *Engine) resetSettledRun(taskID string) {
	e.settling.Delete(taskID)
	e.budgets.Delete(taskID)
	e.stopLossTokens.Delete(taskID)
	if e.m != nil && e.m.pg != nil {
		if n, err := strconv.ParseInt(taskID, 10, 64); err == nil {
			if err := e.m.pg.ClearRunEndReason(n); err != nil {
				log.Printf("[budget] task %s failed to clear end_reason: %v", taskID, err)
			}
		}
	}
}
func (e *Engine) needsCoordinator(t *Task) bool {
	if t == nil {
		return false
	}
	if t.TimeoutSeconds > 0 {
		return true
	}
	lc := t.lifecycleSnapshot()
	return lc.StopLoss.Enabled() && lc.StopLossCheckedAt == 0
}
func (e *Engine) stampFirstRun(t *Task) {
	if t == nil || (t.TimeoutSeconds <= 0 && !t.lifecycleSnapshot().StopLoss.Enabled()) {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s failed to stamp first_run: %v", t.ID, err)
		e.stamped.Delete(t.ID)
	} else if dl > 0 {
		log.Printf("[deadline] task %s first run, deadline at %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}
func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final})
}

func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if !e.needsCoordinator(t) || e.waitRetiringTask(ctx, t.ID) != nil {
		return
	}
	tok := new(byte)
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, tok); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	if rt == nil {
		e.coordStarted.CompareAndDelete(t.ID, tok)
		return
	}
	runTaskRoutine(rt, func(loopCtx context.Context) {
		defer e.coordStarted.CompareAndDelete(t.ID, tok)
		e.deadlineCoordinator(loopCtx, t)
	})
}

func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for ctx.Err() == nil {
		lc := t.lifecycleSnapshot()
		if isTerminalStatus(lc.Status) || (e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID))) {
			return
		}
		if lc.Paused || lc.Queued || e.IsPaused(t.ID) {
			if waitCtxOrWake(ctx, e.deadlinePoll(), t.stopLossWakeChan()) {
				return
			}
			continue
		}
		wait := deadlineMaxSleep
		if t.TimeoutSeconds > 0 {
			if dl := e.taskDeadline(t); dl <= 0 {
				wait = min(wait, e.deadlinePoll())
			} else if rem := time.Until(time.Unix(dl, 0)); rem <= 0 {
				if e.settleTask(ctx, t, false) || waitCtxOrWake(ctx, e.deadlinePoll(), t.stopLossWakeChan()) {
					return
				}
				continue
			} else {
				wait = min(wait, rem)
			}
		}
		if lc.StopLoss.Enabled() && lc.StopLossCheckedAt == 0 {
			if lc.StopLoss.Tokens > 0 && e.stopLossTokenSpend(t.ID)-lc.StopLossBaseTokens >= lc.StopLoss.Tokens {
				if e.evaluateAndEnforceStopLoss(ctx, t, "tokens") {
					e.runTerminalAutonomousCleanup(ctx, t, "stop_loss")
					return
				}
				continue
			}
			if lc.StopLoss.Seconds > 0 {
				if lc.RunSegmentStartedAt == 0 && lc.ActiveRunSeconds <= lc.StopLossBaseSeconds {
					wait = min(wait, e.deadlinePoll())
				} else if elapsed := lc.activeRunSecondsAt(time.Now().Unix()) - lc.StopLossBaseSeconds; elapsed >= int64(lc.StopLoss.Seconds) {
					if e.evaluateAndEnforceStopLoss(ctx, t, "time") {
						e.runTerminalAutonomousCleanup(ctx, t, "stop_loss")
						return
					}
					continue
				} else {
					wait = min(wait, time.Duration(int64(lc.StopLoss.Seconds)-elapsed)*time.Second)
				}
			}
		}
		if !e.needsCoordinator(t) || waitCtxOrWake(ctx, wait, t.stopLossWakeChan()) {
			return
		}
	}
}

func (e *Engine) settleTask(ctx context.Context, t *Task, budget bool) (committed bool) {
	if !e.markSettling(t.ID) {
		return false
	}
	defer func() {
		if !committed {
			e.settling.Delete(t.ID)
		}
	}()
	if budget {
		log.Printf("[budget] task %s run budget exhausted, entering the settle sequence", t.ID)
	} else {
		log.Printf("[deadline] task %s reached the timeout limit, entering the settle sequence", t.ID)
	}
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain timed out (%s), hard-cancelling running runs", t.ID, settleDrainGrace)
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			_ = sleepCtx(ctx, 3*time.Second)
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return false
		}
	}
	exitKind := "timeout"
	if budget {
		exitKind = "budget"
	}
	e.runTerminalAutonomousCleanup(ctx, t, exitKind)
	met := e.runFinalPlannerRound(ctx, t, budget)
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	status, endReason := "timeout", ""
	if met {
		status = "done"
	}
	if budget {
		endReason = db.EndReasonBudget
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "Task run budget exhausted: forced wrap-up done, task stopped (final state " + status + ")"})
	}
	won, err := e.m.SetTaskStatusGuarded(t.ID, status, endReason)
	switch {
	case err != nil:
		log.Printf("[deadline] task %s failed to settle the terminal state: %v", t.ID, err)
		return false
	case won:
		log.Printf("[deadline] task %s settle complete, terminal state=%s", t.ID, status)
	default:
		log.Printf("[deadline] task %s was already terminal when settling, keeping the original state", t.ID)
	}
	committed = true
	e.retireTaskLoops(t.ID)
	return true
}

func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task, budget bool) bool {
	if e.IsDeleting(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
	if planner == nil {
		if t.llmStateSnapshot().FailoverState == "chain_exhausted" {
			log.Printf("[deadline] task %s LLM chain exhausted, skipping final planner round", t.ID)
			return false
		}
		for waitLimit := time.Now().Add(e.settlePlannerWait()); planner == nil; {
			if !time.Now().Before(waitLimit) {
				log.Printf("[deadline] task %s planner unavailable after %s, skipping final planner round", t.ID, e.settlePlannerWait())
				return false
			}
			if nap := min(e.deadlinePoll(), time.Until(waitLimit)); nap > 0 && sleepCtx(ctx, nap) {
				return false
			}
			if (e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID))) || e.IsDeleting(t.ID) || t.llmStateSnapshot().FailoverState == "chain_exhausted" {
				return false
			}
			planner, _ = e.snapshotFor(t)
		}
	}
	// Independent ctx (not execCancel) so pause/hard-cancel cannot interrupt final judgment.
	fctx, label := e.clockCtx(ctx, t, !budget), "task timeout settle"
	if budget {
		fctx, label = e.budgetRoundCtx(fctx, t, true), "task budget settle"
	}
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	ae := e.newTaskEmitter(t)
	defer ae.flush()
	ae.emit(db.Activity{Worker: "planner", Kind: "round", Summary: fmt.Sprintf("%s · final judgment (round %d)", label, e.nextPlannerRound(t.ID))})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	met, reason, err := planner.Plan(e.plannerGateContext(fctx, t, 0), tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), t.TargetGuard.Hooks(), ae.emit)
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s final planning error: %v", t.ID, err)
	} else if met {
		log.Printf("[deadline] task %s final judgment: goal met: %s", t.ID, reason)
	}
	return met
}
