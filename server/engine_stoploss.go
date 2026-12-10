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
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

const (
	stopLossDrainGrace     = 30 * time.Second
	stopLossVerifyDrainCap = 120 * time.Second
)

func (e *Engine) stopLossTokenCounter(taskID string) *atomic.Int64 {
	if v, ok := e.stopLossTokens.Load(taskID); ok {
		return v.(*atomic.Int64)
	}
	var initial int64
	if e.m != nil && e.m.pg != nil {
		n, _, err := e.m.pg.TaskLLMSpend(taskID)
		if err != nil {
			// Do not poison the cached counter with 0 on a transient DB error.
			return &atomic.Int64{}
		}
		initial = n
	}
	c := &atomic.Int64{}
	c.Store(initial)
	v, _ := e.stopLossTokens.LoadOrStore(taskID, c)
	return v.(*atomic.Int64)
}

func (e *Engine) stopLossTokenSpend(taskID string) int64 {
	if e == nil {
		return 0
	}
	return e.stopLossTokenCounter(taskID).Load()
}

// recordStopLossTokens tracks live task token spend via atomics (zero SQL in
// the usage hot path) and wakes the coordinator immediately if the token
// threshold is crossed.
func (e *Engine) recordStopLossTokens(t *Task, u llm.Usage) {
	if e == nil || t == nil {
		return
	}
	delta := int64(u.InputTokens + u.OutputTokens)
	if delta <= 0 {
		return
	}
	total := e.stopLossTokenCounter(t.ID).Add(delta)
	lc := t.lifecycleSnapshot()
	if lc.StopLoss.Tokens > 0 && lc.StopLossCheckedAt == 0 && total-lc.StopLossBaseTokens >= lc.StopLoss.Tokens {
		t.WakeStopLoss()
	}
}

func (e *Engine) attachUsageSink(ctx context.Context, t *Task, extra func(llm.Usage)) context.Context {
	if e == nil || t == nil || (extra == nil && t.lifecycleSnapshot().StopLoss.Tokens <= 0) {
		if extra == nil {
			return ctx
		}
		return llmrec.WithUsageSink(ctx, extra)
	}
	if extra == nil {
		return llmrec.WithUsageSink(ctx, func(u llm.Usage) {
			e.recordStopLossTokens(t, u)
		})
	}
	return llmrec.WithUsageSink(ctx, func(u llm.Usage) {
		extra(u)
		e.recordStopLossTokens(t, u)
	})
}

func waitCtxOrWake(ctx context.Context, d time.Duration, wake <-chan struct{}) bool {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return true
		default:
			return false
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-timer.C:
		return false
	case <-wake:
		return false
	}
}

// evaluateAndEnforceStopLoss evaluates qualifying findings under FOR UPDATE,
// performs a short grace drain when below threshold, re-evaluates post-drain so
// late findings rescue the task, and stops (without running runFinalPlannerRound)
// or pauses when the threshold remains unmet.
func (e *Engine) evaluateAndEnforceStopLoss(ctx context.Context, t *Task, metric string) (stopped bool) {
	if e == nil || t == nil || e.m == nil || e.m.pg == nil {
		return false
	}
	taskIDNum, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return false
	}
	lc := t.lifecycleSnapshot()
	if !lc.StopLoss.Enabled() || lc.StopLossCheckedAt > 0 {
		return false
	}
	if !e.beginTaskOperation(t.ID) {
		return false
	}

	res, err := e.m.pg.EvaluateTaskStopLossTx(ctx, taskIDNum, lc.StopLoss, true)
	if err != nil {
		e.decInflight(t.ID)
		log.Printf("[stop-loss] task %s checkpoint check failed: %v", t.ID, err)
		_ = sleepCtx(ctx, e.deadlinePoll())
		return false
	}
	if res.AlreadyTerminal {
		e.decInflight(t.ID)
		return false
	}
	if res.AlreadyChecked {
		if res.CheckedAt != nil {
			t.updateLifecycle(func(state *taskLifecycleState) {
				state.StopLossCheckedAt = res.CheckedAt.Unix()
			})
		}
		e.decInflight(t.ID)
		return false
	}
	if res.Passed {
		if res.CheckedAt != nil {
			t.updateLifecycle(func(state *taskLifecycleState) {
				state.StopLossCheckedAt = res.CheckedAt.Unix()
				state.StopLossTriggerMetric = ""
			})
		}
		e.emitActivity(t, db.Activity{
			Worker: "system",
			Kind:   "text",
			Summary: fmt.Sprintf("Stop-loss checkpoint passed (%d qualifying findings >= %d); task remains active",
				res.QualifyingCount, lc.StopLoss.MinFindings),
		})
		e.decInflight(t.ID)
		return false
	}

	if !e.markSettling(t.ID) {
		e.decInflight(t.ID)
		return false
	}
	// Release this coordinator operation before waiting on inflightCount==0 so
	// drain never deadlocks on itself.
	e.decInflight(t.ID)

	grace := stopLossDrainGrace
	if e.stopLossDrainGraceOverride > 0 {
		grace = e.stopLossDrainGraceOverride
	}
	cancelWait := 3 * time.Second
	if grace < cancelWait {
		cancelWait = grace
	}
	hardStop := time.Now().Add(grace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[stop-loss] task %s drain timed out (%s), cancelling running workers", t.ID, grace)
			e.cancelExec(t.ID, agent.AbortStopLoss)
			_ = sleepCtx(ctx, cancelWait)
			break
		}
		if sleepCtx(ctx, 200*time.Millisecond) {
			e.settling.Delete(t.ID)
			return false
		}
	}

	// If candidate findings or blind auto_verify runs are still in flight, extend
	// the drain up to stopLossVerifyDrainCap so slow verifications can rescue the task
	// before CommitStopLossTerminal closes it with end_reason='no_result'.
	verifyCap := stopLossVerifyDrainCap
	verifyPoll := 500 * time.Millisecond
	if e.stopLossVerifyDrainCapOverride > 0 {
		verifyCap = e.stopLossVerifyDrainCapOverride
		if verifyPoll > verifyCap/4 {
			verifyPoll = max(20*time.Millisecond, verifyCap/4)
		}
	}
	verifyDeadline := time.Now().Add(verifyCap)
	for {
		inflightVerify, verr := e.m.pg.HasInflightCandidateVerification(ctx, taskIDNum)
		if verr != nil || !inflightVerify {
			break
		}
		if time.Now().After(verifyDeadline) {
			log.Printf("[stop-loss] task %s candidate verification drain cap reached (%s); proceeding to final evaluation", t.ID, verifyCap)
			break
		}
		if sleepCtx(ctx, verifyPoll) {
			e.settling.Delete(t.ID)
			return false
		}
	}

	if lc.StopLoss.Action != db.StopLossActionPause {
		e.runTerminalAutonomousCleanup(ctx, t, "stop_loss")
	}

	if !e.beginTaskOperation(t.ID) {
		e.settling.Delete(t.ID)
		return false
	}
	defer e.decInflight(t.ID)

	won, rescued, count, checkedAt, err := e.m.pg.CommitStopLossTerminal(ctx, taskIDNum, lc.StopLoss, metric)
	if err != nil {
		e.settling.Delete(t.ID)
		log.Printf("[stop-loss] task %s final commit failed: %v", t.ID, err)
		_ = sleepCtx(ctx, e.deadlinePoll())
		return false
	}
	if rescued {
		e.settling.Delete(t.ID)
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.StopLossCheckedAt = checkedAt.Unix()
			state.StopLossTriggerMetric = ""
		})
		e.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: fmt.Sprintf("Stop-loss rescued: %d qualifying finding(s) persisted during wrap-up; continuing task", count),
		})
		t.Notify()
		return false
	}
	if !won {
		e.settling.Delete(t.ID)
		return false
	}

	metricLabel := "active time limit"
	if metric == "tokens" {
		metricLabel = "token limit"
	}

	nowUnix := time.Now().Unix()
	var persistedActive int64
	committedAction := lc.StopLoss.Action
	committedMinFindings := lc.StopLoss.MinFindings
	if row, gErr := e.m.pg.GetTask(taskIDNum); gErr == nil && row != nil {
		persistedActive = row.ActiveRunSeconds
		if row.StopLoss.Action != "" {
			committedAction = row.StopLoss.Action
		}
		if row.StopLoss.MinFindings > 0 {
			committedMinFindings = row.StopLoss.MinFindings
		}
	}

	if committedAction == db.StopLossActionPause {
		e.Pause(t.ID, agent.AbortStopLoss)
		e.settling.Delete(t.ID)
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.Queued = false
			state.QueuedAt = 0
			state.EndReason = db.EndReasonNoResultPaused
			if persistedActive > 0 {
				state.ActiveRunSeconds = persistedActive
			} else if state.RunSegmentStartedAt > 0 && nowUnix > state.RunSegmentStartedAt {
				state.ActiveRunSeconds += nowUnix - state.RunSegmentStartedAt
			}
			state.RunSegmentStartedAt = 0
			state.StopLossCheckedAt = checkedAt.Unix()
			state.StopLossTriggerMetric = metric
		})
		e.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: fmt.Sprintf("Task paused by result-based stop-loss (%s reached with %d/%d qualifying findings)", metricLabel, count, committedMinFindings),
		})
		e.m.wakeScheduler()
		// Keep deadlineCoordinator alive in its paused-wait branch so a later
		// resume re-arms both the rebased stop-loss window and TimeoutSeconds.
		return false
	}

	// Skip runFinalPlannerRound so zero additional LLM calls happen on stop-loss.
	t.updateLifecycle(func(state *taskLifecycleState) {
		state.Status = "timeout"
		if state.CompletedAt == 0 {
			state.CompletedAt = nowUnix
		}
		state.EndReason = db.EndReasonNoResult
		if persistedActive > 0 {
			state.ActiveRunSeconds = persistedActive
		} else if state.RunSegmentStartedAt > 0 && nowUnix > state.RunSegmentStartedAt {
			state.ActiveRunSeconds += nowUnix - state.RunSegmentStartedAt
		}
		state.RunSegmentStartedAt = 0
		state.StopLossCheckedAt = checkedAt.Unix()
		state.StopLossTriggerMetric = metric
	})
	e.emitActivity(t, db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("Task stopped by result-based stop-loss (%s reached with %d/%d qualifying findings)", metricLabel, count, lc.StopLoss.MinFindings),
	})
	e.retireTaskLoops(t.ID)
	e.m.wakeScheduler()
	return true
}
