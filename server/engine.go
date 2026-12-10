package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"
)

func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503, parent exploration does not exist)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

func preview(s string, n int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

const (
	modelErrorRetries           = 2
	modelErrorExhaustedRetries  = 3
	modelErrorRetryBackoff      = 3 * time.Second
	maxAutoReopenPerIntent      = 6
	maxQuotaAutoReopenPerIntent = 3
	workControlWaitTimeout      = 30 * time.Second
	defaultEmptyTurnNudges      = 2
	emptyTurnNudge              = "[Idle-turn reminder] Your last turn produced only thinking — no body reply and no tool calls — " +
		"so this turn yielded nothing. Execute the next step you just planned: either call a tool or write your conclusion. Do not repeat the thinking."
)

var (
	autoReopenLadder         = []time.Duration{45 * time.Second, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 30 * time.Minute}
	quotaAutoReopenLadder    = []time.Duration{3 * time.Minute, 10 * time.Minute, 30 * time.Minute}
	plannerErrorRetryLadder  = []time.Duration{15 * time.Second, 30 * time.Second, 60 * time.Second, 2 * time.Minute, 5 * time.Minute}
	emptyFrontierRetryLadder = []time.Duration{30 * time.Second, 60 * time.Second, 2 * time.Minute, 5 * time.Minute}
	errWorkControlConflict   = errors.New("work control conflict")
)

func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err) && !errors.Is(err, agent.ErrNoaBudget) && !llm.IsSafeguardRefusal(err)
}

// Engine drives the event-driven planner + N worker exploration loops.
type Engine struct {
	m        *Manager
	debounce time.Duration
	bc       *Broadcaster

	started, lastAct, llmCalls, goalFP, paused, deleting, dropCnt, plannerRound sync.Map
	settling, stamped, inflight, coordStarted, budgets, stopLossTokens          sync.Map
	preReconDone, wafNotified                                                   sync.Map

	// Lock order: deleteMu -> runtimeMu -> taskRuntime.workersMu.
	deleteMu                                                                                                    sync.RWMutex
	runtimeMu, bootstrapMu, execMu, workMu, steerMu, usageMu, autoRecoverMu                                     sync.Mutex
	wafStepDownMu                                                                                               sync.Mutex
	lastWafStepDown                                                                                             time.Time
	watchdogCheckOverride, watchdogStallOverride                                                                time.Duration
	draining, resolveAuthoritative                                                                              bool
	runtimes                                                                                                    map[string]*taskRuntime
	retiring                                                                                                    map[string][]*taskRuntime
	bootstrapping                                                                                               map[string]chan struct{}
	execCancel                                                                                                  map[string]context.CancelCauseFunc
	execCtx                                                                                                     map[string]context.Context
	work                                                                                                        map[int64]*workExecution
	steerBox                                                                                                    map[int64][]string
	deadlinePollOverride, settlePlannerWaitOverride, stopLossDrainGraceOverride, stopLossVerifyDrainCapOverride time.Duration
	terminalCleanupReserveOverride, antiStagnationTimeoutOverride                                               time.Duration
	resolve                                                                                                     func(t *Task) (*agent.Planner, *agent.Worker)
	readiness                                                                                                   func() bool
	deltaHub                                                                                                    *DeltaHub
	llmHealth                                                                                                   *llmpool.Registry
	recoverTaskChain                                                                                            func(t *Task) bool
	selectIntentProfile                                                                                         func(taskID string, intent *db.Node) (int64, bool)
	globalProfileID                                                                                             func() int64
	onTechDiscovered                                                                                            func(taskID, assetID int64, technologies []string)
	antiStagnationAdvisor                                                                                       func(ctx context.Context, t *Task, intentID int64) (string, error)
	usageQ                                                                                                      chan usageActivityWrite
	autoRecover                                                                                                 map[string]map[int64]int
	quotaAutoRecover                                                                                            map[string]map[int64]int
	quotaBlockErr                                                                                               map[string]map[int64]string
}

type usageActivityWrite struct {
	t    *Task
	r    db.Activity
	done chan struct{}
}
type taskRuntime struct {
	ctx         context.Context
	cancel      context.CancelCauseFunc
	wg          sync.WaitGroup
	retired     chan struct{}
	workersMu   sync.Mutex
	nextSlotGen uint64
	activeSlots map[int]uint64
}
type workExecution struct {
	taskID, action string
	cancel         context.CancelCauseFunc
	done           chan error
}

func (e *Engine) SetDeltaHub(h *DeltaHub)                    { e.deltaHub = h }
func (e *Engine) SetLLMHealth(r *llmpool.Registry)           { e.llmHealth = r }
func (e *Engine) SetTaskChainRecovery(fn func(t *Task) bool) { e.recoverTaskChain = fn }

func (e *Engine) SetIntentProfileSelector(fn func(taskID string, intent *db.Node) (int64, bool)) {
	e.selectIntentProfile = fn
}
func (e *Engine) SetGlobalProfileIDResolver(fn func() int64) {
	e.globalProfileID = fn
}
func (e *Engine) SetOnTechDiscovered(fn func(taskID, assetID int64, technologies []string)) {
	e.onTechDiscovered = fn
}
func (e *Engine) SetAntiStagnationAdvisor(fn func(ctx context.Context, t *Task, intentID int64) (string, error)) {
	e.antiStagnationAdvisor = fn
}
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }
func (e *Engine) Broadcaster() *Broadcaster   { return e.bc }
func (e *Engine) Ready() bool                 { return e.readiness != nil && e.readiness() }
func (e *Engine) touch(taskID string)         { e.lastAct.Store(taskID, time.Now().Unix()) }
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve, e.resolveAuthoritative = fn, false
}
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve, e.resolveAuthoritative = fn, true
}
func (e *Engine) IsDeleting(taskID string) bool { _, ok := e.deleting.Load(taskID); return ok }
func (e *Engine) Started(taskID string) bool    { _, ok := e.started.Load(taskID); return ok }
func (e *Engine) IsPaused(taskID string) bool   { v, ok := e.paused.Load(taskID); return ok && v.(bool) }
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}
func (e *Engine) isBootstrapping(taskID string) bool { return e.bootstrapDone(taskID) != nil }
func (e *Engine) ReadyFor(t *Task) bool              { p, w := e.snapshotFor(t); return p != nil && w != nil }
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		if p, w := e.resolve(t); (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.resetAutoRecoverForTask(taskID)
	e.clearTaskEgressState(taskID)
	e.clearWafNotifiedForTask(taskID)
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	// Clear deleting before paused under deleteMu.Lock() so lock-free readers never see !paused && deleting.
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			e.ReconcileTaskWorkers(t)
			t.Notify()
		}
	}
}

func (e *Engine) bootstrapDone(taskID string) <-chan struct{} {
	if e == nil {
		return nil
	}
	e.bootstrapMu.Lock()
	ch := e.bootstrapping[taskID]
	e.bootstrapMu.Unlock()
	return ch
}
func (e *Engine) tryBeginBootstrap(taskID string) (chan struct{}, bool) {
	if e == nil {
		return nil, false
	}
	e.bootstrapMu.Lock()
	defer e.bootstrapMu.Unlock()
	if e.bootstrapping == nil {
		e.bootstrapping = map[string]chan struct{}{}
	}
	if _, active := e.bootstrapping[taskID]; active {
		return nil, false
	}
	done := make(chan struct{})
	e.bootstrapping[taskID] = done
	return done, true
}
func (e *Engine) claimBootstrap(taskID string) (prevDone, done chan struct{}) {
	e.bootstrapMu.Lock()
	defer e.bootstrapMu.Unlock()
	if e.bootstrapping == nil {
		e.bootstrapping = map[string]chan struct{}{}
	}
	prevDone, done = e.bootstrapping[taskID], make(chan struct{})
	e.bootstrapping[taskID] = done
	return prevDone, done
}
func (e *Engine) isCurrentBootstrap(taskID string, done chan struct{}) bool {
	if e == nil || done == nil {
		return false
	}
	e.bootstrapMu.Lock()
	cur := e.bootstrapping[taskID]
	e.bootstrapMu.Unlock()
	return cur == done
}
func (e *Engine) endBootstrap(taskID string, done chan struct{}) {
	if e == nil || done == nil {
		return
	}
	e.bootstrapMu.Lock()
	if e.bootstrapping[taskID] == done {
		delete(e.bootstrapping, taskID)
	}
	e.bootstrapMu.Unlock()
	close(done)
}

func (e *Engine) IsPausedOutsideDelete(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	return e.IsPaused(taskID) && !e.IsDeleting(taskID)
}
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}
func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		if p := v.(*int64); atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}
func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

// registerTaskRoutines reserves count goroutines; callers hold deleteMu.RLock.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	if e.draining {
		return nil
	}
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancelCause(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel, activeSlots: map[int]uint64{}}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func (e *Engine) effectiveTaskWorkers(t *Task) int {
	if t != nil {
		if n := t.MaxWorkers(); n > 0 {
			return n
		}
	}
	if e != nil && e.m != nil {
		if n := e.m.Workers(); n > 0 {
			return n
		}
	}
	return defaultWorkers
}

func (e *Engine) ReconcileTaskWorkers(t *Task) {
	if e == nil || t == nil {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) || !e.Started(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	e.runtimeMu.Lock()
	rt := e.runtimes[t.ID]
	if e.draining || rt == nil || rt.ctx.Err() != nil {
		e.runtimeMu.Unlock()
		e.deleteMu.RUnlock()
		return
	}
	type slotSpawn struct {
		slot int
		gen  uint64
	}
	rt.workersMu.Lock()
	if rt.activeSlots == nil {
		rt.activeSlots = map[int]uint64{}
	}
	desired := e.effectiveTaskWorkers(t)
	var toSpawn []slotSpawn
	for slot := 1; slot <= desired; slot++ {
		if _, active := rt.activeSlots[slot]; !active {
			rt.nextSlotGen++
			rt.activeSlots[slot] = rt.nextSlotGen
			rt.wg.Add(1)
			toSpawn = append(toSpawn, slotSpawn{slot, rt.nextSlotGen})
		}
	}
	rt.workersMu.Unlock()
	e.runtimeMu.Unlock()
	e.deleteMu.RUnlock()
	for _, sp := range toSpawn {
		s, g := sp.slot, sp.gen
		go func() {
			defer func() {
				rt.workersMu.Lock()
				if rt.activeSlots[s] == g {
					delete(rt.activeSlots, s)
				}
				rt.workersMu.Unlock()
				rt.wg.Done()
			}()
			e.workerLoop(rt.ctx, t, rt, s, g)
		}()
	}
	t.WakeWorkers()
}

func (e *Engine) shouldExitWorkerSlot(rt *taskRuntime, t *Task, slot int, gen uint64) bool {
	if rt == nil {
		return false
	}
	rt.workersMu.Lock()
	defer rt.workersMu.Unlock()
	if slot > e.effectiveTaskWorkers(t) {
		if rt.activeSlots[slot] == gen {
			delete(rt.activeSlots, slot)
		}
		return true
	}
	return false
}
func (e *Engine) activeWorkerSlots(taskID string) int {
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	e.runtimeMu.Unlock()
	if rt == nil {
		return 0
	}
	rt.workersMu.Lock()
	defer rt.workersMu.Unlock()
	return len(rt.activeSlots)
}
func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() { defer rt.wg.Done(); fn(rt.ctx) }()
}

// retireTaskLoops cancels task loops on terminal state and tracks retiring runtimes until WaitGroup drains.
func (e *Engine) retireTaskLoops(taskID string) {
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	var retired chan struct{}
	if rt != nil {
		delete(e.runtimes, taskID)
		if rt.retired == nil {
			rt.retired = make(chan struct{})
		}
		retired = rt.retired
		if e.retiring == nil {
			e.retiring = map[string][]*taskRuntime{}
		}
		e.retiring[taskID] = append(e.retiring[taskID], rt)
		e.started.Delete(taskID)
	}
	e.runtimeMu.Unlock()
	e.settling.Delete(taskID)
	e.clearTaskEgressState(taskID)
	if rt != nil {
		rt.cancel(agent.AbortGoalMet)
		go func() {
			rt.wg.Wait()
			e.runtimeMu.Lock()
			list := e.retiring[taskID]
			for i, r := range list {
				if r == rt {
					list = append(list[:i], list[i+1:]...)
					break
				}
			}
			if len(list) == 0 {
				delete(e.retiring, taskID)
			} else {
				e.retiring[taskID] = list
			}
			close(retired)
			e.runtimeMu.Unlock()
		}()
	}
}

func (e *Engine) waitRetiringTask(ctx context.Context, taskID string) error {
	for {
		e.runtimeMu.Lock()
		list := append([]*taskRuntime(nil), e.retiring[taskID]...)
		e.runtimeMu.Unlock()
		if len(list) == 0 {
			return nil
		}
		for _, rt := range list {
			if rt == nil {
				continue
			}
			if rt.retired != nil {
				select {
				case <-rt.retired:
				case <-ctx.Done():
					return ctx.Err()
				}
			} else if err := waitGroup(ctx, &rt.wg); err != nil {
				return err
			}
		}
	}
}

func (e *Engine) Wait(ctx context.Context) error {
	if e == nil {
		return nil
	}
	e.runtimeMu.Lock()
	e.draining = true
	groups := make([]*sync.WaitGroup, 0, len(e.runtimes)+len(e.retiring))
	addRT := func(rt *taskRuntime) {
		if rt != nil {
			if rt.cancel != nil {
				rt.cancel(agent.AbortShutdown)
			}
			groups = append(groups, &rt.wg)
		}
	}
	for _, rt := range e.runtimes {
		addRT(rt)
	}
	for _, list := range e.retiring {
		for _, rt := range list {
			addRT(rt)
		}
	}
	e.runtimeMu.Unlock()
	for _, wg := range groups {
		if err := waitGroup(ctx, wg); err != nil {
			return err
		}
	}
	for e.inflightTotal() > 0 {
		if sleepCtx(ctx, 20*time.Millisecond) {
			return ctx.Err()
		}
	}
	e.FlushUsageActivities()
	return nil
}

func waitGroup(ctx context.Context, wg *sync.WaitGroup) error {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	toWait := append([]*taskRuntime(nil), e.retiring[taskID]...)
	if rt != nil {
		toWait = append([]*taskRuntime{rt}, toWait...)
	}
	for _, r := range toWait {
		if r != nil && r.cancel != nil {
			r.cancel(agent.AbortTaskDeleted)
		}
	}
	e.runtimeMu.Unlock()
	for _, r := range toWait {
		if r != nil {
			r.wg.Wait()
		}
	}
	if tid, perr := strconv.ParseInt(taskID, 10, 64); perr == nil && tid > 0 && e.m != nil {
		e.m.teardownTaskTrafficSuite(tid)
	}
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()
	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()
	e.bootstrapMu.Lock()
	delete(e.bootstrapping, taskID)
	e.bootstrapMu.Unlock()
	for _, m := range []*sync.Map{&e.started, &e.lastAct, &e.llmCalls, &e.goalFP, &e.paused, &e.dropCnt, &e.plannerRound, &e.settling, &e.stamped, &e.inflight, &e.coordStarted, &e.budgets, &e.stopLossTokens, &e.preReconDone} {
		m.Delete(taskID)
	}
	e.resetAutoRecoverForTask(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}
func (e *Engine) Resume(t *Task) {
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if !e.IsDeleting(t.ID) {
		e.paused.Delete(t.ID)
		t.Notify()
	}
}
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID], e.execCancel[taskID] = c, cancel
	return c
}

func plannerDebounceDuration() time.Duration {
	if ms, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_PLANNER_DEBOUNCE_MS"))); err == nil && ms > 0 {
		return time.Duration(ms) * time.Millisecond
	}
	return 2000 * time.Millisecond
}

func NewEngine(m *Manager) *Engine {
	e := &Engine{
		m: m, debounce: plannerDebounceDuration(), bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}, bootstrapping: map[string]chan struct{}{},
	}
	if m != nil {
		fn := e.stopLossTokenSpend
		m.liveTokenSpendFn.Store(&fn)
	}
	e.bindEgressQuarantine()
	return e
}

func (e *Engine) registerWork(taskID string, intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{taskID: taskID, cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}
func (e *Engine) activeWorkCount(taskID string) int {
	e.workMu.Lock()
	defer e.workMu.Unlock()
	n := 0
	for _, w := range e.work {
		if w.taskID == taskID {
			n++
		}
	}
	return n
}
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID)
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}
func (e *Engine) claimWorkControl(intentID int64, action string, cause error) (*workExecution, error) {
	e.workMu.Lock()
	defer e.workMu.Unlock()
	run := e.work[intentID]
	if run == nil {
		return nil, fmt.Errorf("%w: intent %d currently has no running work (it may have finished or was never claimed)", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		return nil, fmt.Errorf("%w: intent %d is executing the %s operation", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	run.cancel(cause)
	return run, nil
}
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run, err := e.claimWorkControl(intentID, action, cause)
	if err != nil {
		return err
	}
	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-run.done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d %s to settle: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d %s to settle: %w", intentID, action, context.DeadlineExceeded)
	}
}
func (e *Engine) hasRunningWork(intentID int64) bool {
	if e == nil {
		return false
	}
	e.workMu.Lock()
	_, ok := e.work[intentID]
	e.workMu.Unlock()
	return ok
}
func (e *Engine) RequestPauseWork(intentID int64) error {
	_, err := e.claimWorkControl(intentID, "pause", agent.AbortWaitingForOperator)
	return err
}
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if cur := e.work[intentID]; cur == run && cur.action == action {
		cur.action = ""
	}
	e.workMu.Unlock()
}
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("steering message must not be empty")
	}
	if !e.hasRunningWork(intentID) {
		return fmt.Errorf("intent %d currently has no running work (it may have finished or was never claimed)", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return q[0], true
}
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("intent %d currently has no running work (it may have finished or was never claimed)", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

type steerHooks struct {
	inner  harness.HookRunner
	drain  func() (string, bool)
	nudges *atomic.Int64 // shared pointer across harness copies
	limit  int
	label  string
	budget *agent.IntentMeter
}

func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		if m := messages[i]; m.Role == llm.RoleAssistant {
			return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
		}
	}
	return false
}
func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if msg, ok := h.drain(); ok {
		return true, "[Planner real-time steering] " + msg +
			"\n(This is the planner's immediate instruction for this intent; the tool call was not executed — adjust your next step accordingly. If it conflicts with your current plan, this takes precedence.)", nil
	}
	if h.budget != nil && agent.BudgetWrapupBlocks(name) && h.budget.Exhausted() {
		return true, agent.WorkerBudgetWrapup, nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}
func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var prevent bool
	var blocking []string
	var msg string
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	if stop := agent.LastStopReason(ctx); agent.IsRefusalStop(stop) {
		log.Printf("[work %s] provider refused the turn (stop_reason=%s), not injecting an idle-turn rerun", h.label, stop)
		return prevent, blocking, msg
	}
	if n := h.nudges.Add(1); n > int64(h.limit) {
		log.Printf("[work %s] idle turns (thinking only, no body text, no tools) reached the rerun cap %d, letting it finish", h.label, h.limit)
		return prevent, blocking, msg
	} else {
		log.Printf("[work %s] idle turn (thinking only, no body text, no tools), injecting rerun instruction (%d/%d)", h.label, n, h.limit)
		return false, []string{emptyTurnNudge}, ""
	}
}

const (
	stallRepeatThreshold         = 4
	stallErrorThreshold          = 6
	stallSideQuestionThreshold   = 4
	stallZeroGainDefault         = 8
	stallTurnsAfterNudgeWrap     = 3
	antiStagnationDefaultTimeout = 15 * time.Second
	stallNudgeMessage            = "[Stall detector] You have repeated the same tool call or encountered consecutive errors without recording verified progress. Stop repeating the same probe: change strategy, inspect a different endpoint or parameter, or persist any discovered facts/findings and finish."
	stallZeroGainNudge           = "[Progress detector] You have executed 8+ non-writing tool calls without recording any new fact, asset, credential, or finding. Either persist what you confirmed (including negative results/dead-ends) and change approach, or finish cleanly now."
	stallWrapupMessage           = "[Stall wrap-up] Intent stalled without productive progress after course-correction. Do not run more probes; record any verified findings/facts/coverage and summarize your results in plain text now."
)

type workerStallHook struct {
	inner             harness.HookRunner
	mu                sync.Mutex
	lastSig           string
	repeatCount       int
	consecErrors      int
	turnsSinceGain    int
	zeroGainThreshold int
	sideThreshold     int
	sideTriggered     bool
	onAntiStagnation  func(ctx context.Context, turnsSinceGain int)
	nudged            bool
	turnsSinceNudge   int
	terminated        bool
}

func resolveStallZeroGainThreshold() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_STALL_ZERO_GAIN_TURNS"))
	if raw == "" {
		return stallZeroGainDefault
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return stallZeroGainDefault
	}
	if n <= 0 {
		return 0
	}
	return n
}

func newWorkerStallHook(inner harness.HookRunner) *workerStallHook {
	return &workerStallHook{
		inner:             inner,
		zeroGainThreshold: resolveStallZeroGainThreshold(),
		sideThreshold:     stallSideQuestionThreshold,
	}
}

func isStallIgnoredPlanningTool(name string) bool {
	switch name {
	case "update_plan", "add_hint", "get_task_graph", "graph_overview", "TodoWrite":
		return true
	}
	return false
}

func isStallProductiveWriteTool(name string) bool {
	if !agent.BudgetWrapupBlocks(name) {
		return true
	}
	switch name {
	case "add_finding", "ingest_bbot", "ingest_scan_output", "save_task_credential", "clean_slate_checkpoint", "record_planted_artifact", "mark_artifact_cleaned":
		return true
	}
	return false
}

func normalizeStallToolSig(name string, input []byte) string {
	trimmed := bytes.TrimSpace(input)
	norm := string(trimmed)
	if len(trimmed) > 0 {
		var v any
		if json.Unmarshal(trimmed, &v) == nil {
			if canon, err := json.Marshal(v); err == nil {
				norm = string(canon)
			}
		}
	}
	sum := sha256.Sum256([]byte(name + "\x00" + norm))
	return hex.EncodeToString(sum[:])
}

func (h *workerStallHook) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	var innerUpdated []byte
	if h.inner != nil {
		if block, msg, updated := h.inner.PreToolUse(ctx, name, input); block {
			return true, msg, updated
		} else if len(updated) > 0 {
			innerUpdated = updated
		}
	}
	if isStallIgnoredPlanningTool(name) || isStallProductiveWriteTool(name) {
		return false, "", innerUpdated
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.terminated {
		if agent.BudgetWrapupBlocks(name) {
			return true, stallWrapupMessage, nil
		}
		return false, "", innerUpdated
	}
	if h.nudged {
		if h.turnsSinceNudge >= stallTurnsAfterNudgeWrap {
			h.terminated = true
			if agent.BudgetWrapupBlocks(name) {
				return true, stallWrapupMessage, nil
			}
		}
		return false, "", innerUpdated
	}
	if h.repeatCount >= stallRepeatThreshold || h.consecErrors >= stallErrorThreshold {
		h.nudged = true
		h.turnsSinceNudge = 0
		return true, stallNudgeMessage, nil
	}
	if h.zeroGainThreshold > 0 && h.turnsSinceGain >= h.zeroGainThreshold {
		h.nudged = true
		h.turnsSinceNudge = 0
		return true, stallZeroGainNudge, nil
	}
	return false, "", innerUpdated
}

func (h *workerStallHook) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
	if isStallIgnoredPlanningTool(name) {
		return
	}
	var triggerFn func(context.Context, int)
	var triggerTurns int
	h.mu.Lock()
	if !isErr && isStallProductiveWriteTool(name) {
		h.lastSig = ""
		h.repeatCount = 0
		h.consecErrors = 0
		h.turnsSinceGain = 0
		h.sideTriggered = false
		h.nudged = false
		h.turnsSinceNudge = 0
		h.terminated = false
		h.mu.Unlock()
		return
	}
	sig := normalizeStallToolSig(name, input)
	if sig == h.lastSig {
		h.repeatCount++
	} else {
		h.lastSig = sig
		h.repeatCount = 1
	}
	if isErr {
		h.consecErrors++
	} else {
		h.consecErrors = 0
	}
	h.turnsSinceGain++
	if h.nudged && !h.terminated {
		h.turnsSinceNudge++
	}
	if !h.sideTriggered && !h.terminated && h.sideThreshold > 0 && h.turnsSinceGain >= h.sideThreshold && h.onAntiStagnation != nil {
		h.sideTriggered = true
		triggerFn = h.onAntiStagnation
		triggerTurns = h.turnsSinceGain
	}
	h.mu.Unlock()
	if triggerFn != nil {
		go triggerFn(ctx, triggerTurns)
	}
}

func (e *Engine) triggerWorkerAntiStagnation(workCtx context.Context, t *Task, intentID int64, turns int) {
	if e == nil || e.antiStagnationAdvisor == nil || t == nil || intentID <= 0 || workCtx.Err() != nil {
		return
	}
	timeout := antiStagnationDefaultTimeout
	if e.antiStagnationTimeoutOverride > 0 {
		timeout = e.antiStagnationTimeoutOverride
	}
	advCtx, cancel := context.WithTimeout(workCtx, timeout)
	defer cancel()
	hypothesis, err := e.antiStagnationAdvisor(advCtx, t, intentID)
	if err != nil {
		log.Printf("[anti-stagnation] task %s intent #%d sidequestion skipped: %v", t.ID, intentID, err)
		return
	}
	hypothesis = strings.TrimSpace(hypothesis)
	if hypothesis == "" || workCtx.Err() != nil {
		return
	}
	msg := "[Anti-stagnation second opinion] " + hypothesis
	if serr := e.SteerWork(intentID, msg); serr != nil {
		log.Printf("[anti-stagnation] task %s intent #%d steer skipped: %v", t.ID, intentID, serr)
		return
	}
	iid := intentID
	e.emitActivity(t, db.Activity{
		NodeID:  &iid,
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("Injected anti-stagnation sidequestion hypothesis into intent #%d after %d zero-gain probes", intentID, turns),
		Detail:  msg,
	})
}

func (h *workerStallHook) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	h.mu.Lock()
	term := h.terminated
	h.mu.Unlock()
	if term {
		return true, nil, "worker stalled without productive progress; wrapping up"
	}
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

// usageWriteQueue lazily starts the async usage writer (must call emitActivitySync, never emitActivity).
func (e *Engine) usageWriteQueue() chan usageActivityWrite {
	e.usageMu.Lock()
	defer e.usageMu.Unlock()
	if e.usageQ == nil {
		q := make(chan usageActivityWrite, 256)
		e.usageQ = q
		go func() {
			for w := range q {
				if w.done != nil {
					close(w.done)
					continue
				}
				e.emitActivitySync(w.t, w.r)
			}
		}()
	}
	return e.usageQ
}

func (e *Engine) FlushUsageActivities() {
	if e == nil {
		return
	}
	e.usageMu.Lock()
	q := e.usageQ
	e.usageMu.Unlock()
	if q != nil {
		done := make(chan struct{})
		q <- usageActivityWrite{done: done}
		<-done
	}
}

type actEmitter struct {
	write      func(db.Activity)
	writeBatch func([]db.Activity)
	ch         chan db.Activity
	done       chan struct{}
	mu         sync.Mutex
	closed     bool
}

func newActEmitter(write func(db.Activity)) *actEmitter { return newBatchActEmitter(write, nil) }
func newBatchActEmitter(write func(db.Activity), writeBatch func([]db.Activity)) *actEmitter {
	e := &actEmitter{write: write, writeBatch: writeBatch, ch: make(chan db.Activity, 256), done: make(chan struct{})}
	go func() {
		defer close(e.done)
		batch := make([]db.Activity, 0, 16)
		for first := range e.ch {
			batch = append(batch[:0], first)
		drain:
			for len(batch) < 16 {
				select {
				case next, ok := <-e.ch:
					if !ok {
						break drain
					}
					batch = append(batch, next)
				default:
					break drain
				}
			}
			if len(batch) > 1 && e.writeBatch != nil {
				e.writeBatch(batch)
			} else {
				for _, r := range batch {
					e.write(r)
				}
			}
		}
	}()
	return e
}
func (e *actEmitter) emit(r db.Activity) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		e.write(r)
	} else {
		e.ch <- r
	}
}
func (e *actEmitter) flush() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		<-e.done
		return
	}
	e.closed = true
	e.mu.Unlock()
	close(e.ch)
	<-e.done
}

func (e *Engine) newTaskEmitter(t *Task) *actEmitter {
	return newBatchActEmitter(func(r db.Activity) { e.emitActivity(t, r) }, func(batch []db.Activity) { e.emitActivitiesBatch(t, batch) })
}
func (e *Engine) attachDeltaSink(ctx context.Context, taskID, worker string, intentID *int64) context.Context {
	if e.deltaHub == nil {
		return ctx
	}
	return agent.WithDeltaSink(ctx, func(ev agent.DeltaEvent) {
		e.deltaHub.Publish("task:"+taskID, DeltaMsg{Event: "delta", Data: DeltaFrame{Worker: worker, IntentID: intentID, Kind: ev.Kind, Text: ev.Text}})
	})
}

func (e *Engine) publishPersistedActivities(t *Task, items []db.Activity) {
	now, wakeSched, wakeNotify := time.Now(), false, false
	for _, r := range items {
		if r.CreatedAt.IsZero() {
			r.CreatedAt = now
		}
		e.bc.Publish(t.ID, r)
		if r.Kind == "tool_result" {
			wakeSched = true
			wakeNotify = wakeNotify || r.Tool == "report_finding"
		}
	}
	e.touch(t.ID)
	if wakeSched {
		e.m.wakeScheduler()
	}
	if wakeNotify {
		e.m.wakeNotifier()
	}
}

func (e *Engine) emitActivitiesBatch(t *Task, items []db.Activity) {
	persistable := make([]db.Activity, 0, len(items))
	for _, r := range items {
		if r.Kind == "usage" {
			e.emitActivity(t, r)
		} else {
			persistable = append(persistable, r)
		}
	}
	if len(persistable) <= 1 {
		if len(persistable) == 1 {
			e.emitActivity(t, persistable[0])
		}
		return
	}
	ids, err := t.Store.AppendActivitiesBatch(persistable)
	if err != nil {
		for _, r := range persistable {
			e.emitActivity(t, r)
		}
		return
	}
	for i := range persistable {
		persistable[i].ID = ids[i]
	}
	e.publishPersistedActivities(t, persistable)
}

func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	if r.Kind == "usage" {
		select {
		case e.usageWriteQueue() <- usageActivityWrite{t: t, r: r}:
		default:
			log.Printf("[activity] task %s usage write queue full; dropping usage row", t.ID)
		}
		return r
	}
	return e.emitActivitySync(t, r)
}

func (e *Engine) emitActivitySync(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		v, _ := e.dropCnt.LoadOrStore(t.ID, new(int64))
		n, diag := atomic.AddInt64(v.(*int64), 1), ""
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK diagnostic query failed (store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK diagnosis: store.expID=%d task.ExpID=%d exploration exists=%v tasks referencing it=%d MAX(exploration.id)=%d", storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s dropping activity record (%d dropped for this task so far) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		if t.Store != nil {
			if qerr := t.Store.EnqueueActivity(r, err.Error()); qerr != nil {
				log.Printf("[activity] task %s outbox: %v", t.ID, qerr)
			}
		}
		notice := r
		notice.IsError = true
		if notice.Summary == "" {
			notice.Summary = "activity was not stored"
		} else {
			notice.Summary += " (not stored)"
		}
		if e.bc != nil {
			e.bc.Publish(t.ID, notice)
		}
		e.touch(t.ID)
		return r
	}
	r.ID = id
	e.publishPersistedActivities(t, []db.Activity{r})
	return r
}

func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s write retry %d succeeded (worker=%s kind=%s tool=%s)", t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s write failed (attempt %d/3, worker=%s kind=%s tool=%s expID=%d): %v", t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

func (e *Engine) Run(ctx context.Context, t *Task) {
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		e.ReconcileTaskWorkers(t)
		e.startDeadlineCoordinator(ctx, t)
		t.Notify()
		return
	}
	e.deleteMu.RUnlock()
	if e.waitRetiringTask(ctx, t.ID) != nil {
		e.started.Delete(t.ID)
		return
	}
	e.deleteMu.RLock()
	var rt *taskRuntime
	if !e.IsDeleting(t.ID) {
		rt = e.registerTaskRoutines(ctx, t.ID, 3)
	}
	e.deleteMu.RUnlock()
	if rt == nil {
		e.started.Delete(t.ID)
		return
	}
	if e.m != nil && e.m.UnattendedMode() {
		ensureAutonomousNoiseProfile(e.m.pg)
	}
	applyCharterEgressCap(t)
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	runTaskRoutine(rt, func(loopCtx context.Context) { e.claimSweepLoop(loopCtx, t) })
	runTaskRoutine(rt, func(loopCtx context.Context) { e.autonomousWatchdogLoop(loopCtx, t) })
	e.ReconcileTaskWorkers(t)
	e.startDeadlineCoordinator(ctx, t)
	if !e.IsPaused(t.ID) && !isTerminalStatus(t.lifecycleSnapshot().Status) {
		e.kickInitialEnrich(ctx, t)
	}
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify()
	}
}

func (e *Engine) kickInitialEnrich(ctx context.Context, t *Task) {
	if e.m == nil || e.m.enrich == nil || e.m.assets == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	assets, err := e.m.assets.QueryByTask(taskID, "", 64, 0)
	if err != nil || len(assets) == 0 {
		return
	}
	probeCtx := e.plannerGateContext(ctx, t, 0)
	for _, a := range assets {
		if a.Domain != "" {
			e.m.enrich.ResolveDomain(a.ID, a.Domain)
		}
		if a.URL != "" {
			e.m.enrich.ProbeSite(probeCtx, a.ID, a.URL)
		}
	}
}

func (e *Engine) runInitialPreRecon(ctx context.Context, t *Task) {
	if e == nil || e.m == nil || e.m.enrich == nil || e.m.assets == nil || t == nil || t.Store == nil {
		return
	}
	if e.IsDeleting(t.ID) || e.IsPaused(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return
	}
	if _, loaded := e.preReconDone.LoadOrStore(t.ID, true); loaded {
		return
	}
	if existing, ferr := t.Store.ListByKind(db.KindFact, 50); ferr == nil {
		for _, n := range existing {
			if n.Origin == "prerecon" {
				return
			}
		}
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	assets, _ := e.m.assets.QueryByTask(taskID, "", 64, 0)
	var targets []enrich.PreReconTarget
	var seeds []enrich.BootstrapSeed
	seenSeed := map[string]bool{}
	addSeed := func(assetID int64, kind, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		k := kind + "\x00" + strings.ToLower(val)
		if seenSeed[k] {
			return
		}
		seenSeed[k] = true
		seeds = append(seeds, enrich.BootstrapSeed{AssetID: assetID, Kind: kind, Value: val})
	}
	for _, a := range assets {
		if a.Domain != "" {
			e.m.enrich.ResolveDomain(a.ID, a.Domain)
		}
		if a.URL != "" {
			targets = append(targets, enrich.PreReconTarget{AssetID: a.ID, URL: a.URL})
			continue
		}
		switch strings.ToLower(strings.TrimSpace(a.Type)) {
		case "root_domain", "subdomain", "ip":
			val := a.Domain
			if a.Type == "ip" || val == "" {
				val = a.IP
			}
			addSeed(a.ID, a.Type, val)
		default:
			if a.Domain != "" {
				addSeed(a.ID, "subdomain", a.Domain)
			} else if a.IP != "" {
				addSeed(a.ID, "ip", a.IP)
			}
		}
	}
	if len(targets) == 0 {
		if scopes, serr := e.m.assets.ListTaskScope(taskID); serr == nil {
			for _, sc := range scopes {
				switch sc.Kind {
				case "cidr":
					val := strings.TrimSpace(sc.Net)
					if val == "" {
						val = strings.TrimSpace(sc.Value)
					}
					addSeed(0, "cidr", val)
				case "root_domain", "subdomain":
					val := strings.TrimSpace(sc.Domain)
					if val == "" {
						val = strings.TrimSpace(sc.Value)
					}
					addSeed(0, sc.Kind, val)
				case "ip":
					val := strings.TrimSpace(sc.Net)
					if val == "" {
						val = strings.TrimSpace(sc.Value)
					}
					addSeed(0, "ip", val)
				}
			}
		}
		if len(seeds) > 0 {
			bootCtx := e.plannerGateContext(ctx, t, 0)
			targets = e.m.enrich.BootstrapPreReconTargets(bootCtx, taskID, seeds, nil)
		}
	}
	if len(targets) == 0 {
		return
	}
	preCtx, cancel := context.WithTimeout(e.plannerGateContext(ctx, t, 0), 12*time.Second)
	defer cancel()
	rep := e.m.enrich.RunPreRecon(preCtx, taskID, targets)
	if ctx.Err() != nil {
		e.preReconDone.Delete(t.ID)
		return
	}
	if len(rep.Sites) == 0 {
		return
	}

	techSeen := map[string]bool{}
	var allTech []string
	anchorSeen := map[int64]bool{}
	var anchors []int64
	for _, s := range rep.Sites {
		if s.AssetID > 0 && !anchorSeen[s.AssetID] {
			anchorSeen[s.AssetID] = true
			anchors = append(anchors, s.AssetID)
		}
		for _, tech := range s.Technologies {
			k := strings.ToLower(tech)
			if !techSeen[k] {
				techSeen[k] = true
				allTech = append(allTech, tech)
			}
		}
	}
	payload := map[string]any{
		"summary":        rep.SummaryMarkdown(),
		"source":         "prerecon_v1",
		"technologies":   allTech,
		"ranked_surface": rep.RankedSurface,
	}
	if _, aerr := t.Store.AddNode(db.KindFact, payload, 8, "confirmed", "prerecon", anchors); aerr != nil {
		log.Printf("[prerecon] task %s persist fact: %v", t.ID, aerr)
		return
	}
	if e.onTechDiscovered != nil {
		dispatched := false
		for _, s := range rep.Sites {
			if len(s.Technologies) > 0 {
				e.onTechDiscovered(taskID, s.AssetID, s.Technologies)
				dispatched = true
			}
		}
		if !dispatched && len(allTech) > 0 {
			e.onTechDiscovered(taskID, 0, allTech)
		}
	}
	e.recordTaskSurfaceMemory(preCtx, t)
	e.emitActivity(t, db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("Deterministic pre-recon mapped %d site(s), %d prioritized surface lead(s) in %dms", len(rep.Sites), len(rep.RankedSurface), rep.DurationMS),
	})
}

func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

func (e *Engine) quietSkipEdge(t *Task) bool {
	fp, err := t.Store.OpenGoalFingerprint()
	if err != nil {
		return false
	}
	if last, ok := e.goalFP.Load(t.ID); !ok || last != fp {
		return false
	}
	openCount, runningCount, err := t.Store.ActiveIntentCounts()
	return err == nil && (openCount > 0 || (runningCount > 0 && runningCount >= e.effectiveTaskWorkers(t)))
}

func (e *Engine) plannerGateContext(ctx context.Context, t *Task, wait time.Duration) context.Context {
	emit := func(a db.Activity) { a.Worker = "planner"; e.emitActivity(t, a) }
	return intercept.WithTargetScope(intercept.WithTaskContext(ctx, t.ID, "planner", emit), t.targetScope(wait))
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := time.Duration(max(t.PlanHeartbeatSeconds, db.MinPlanHeartbeatSeconds)) * time.Second
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()
	var planErrStreak, emptyFrontierStreak int

	runRound := func(src string) (nextWait time.Duration) {
		nextWait = interval
		if e.debounce > 0 && e.activeWorkCount(t.ID) > 0 && !t.hasUrgentTrigger() {
			timer := time.NewTimer(e.debounce)
		drain:
			for {
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-t.notify:
					if t.hasUrgentTrigger() {
						timer.Stop()
						break drain
					}
				case <-timer.C:
					break drain
				}
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) || e.isSettling(t.ID) {
			return
		}
		if gate := t.goalsGateChan(); gate != nil {
			select {
			case <-gate:
				t.clearGoalsGate(gate)
			case <-ctx.Done():
				return
			}
		}
		for done := e.bootstrapDone(t.ID); done != nil; done = e.bootstrapDone(t.ID) {
			select {
			case <-done:
			case <-ctx.Done():
				return
			}
			if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
				return
			}
		}
		// Goalless branch: settle done once all direct-injected intents drain; never invoke planner.Plan.
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			t.drainTriggers()
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				if e.maybeScheduleAutonomousCleanup(t) {
					log.Printf("[goalless] task %s scheduled autonomous cleanup intent before closing", t.ID)
					return
				}
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done", ""); err != nil {
					log.Printf("[goalless] task %s failed to settle into done: %v", t.ID, err)
				} else if won {
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "All goals have been met, the direct-injected intents have finished executing, and the task is over"})
					e.retireTaskLoops(t.ID)
				}
			}
			return
		}
		if e.budgetStop(ctx, t) {
			return
		}
		if src == "edge" && t.lifecycleSnapshot().PlanQuietMode && !t.hasUrgentTrigger() && e.quietSkipEdge(t) {
			t.drainTriggers()
			log.Printf("[planner] task %s quiet: work in flight, goals unchanged, edge round skipped", t.ID)
			return
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t)
		e.touch(t.ID)
		em := e.newTaskEmitter(t)
		defer em.flush()
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false)
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		log.Printf("[planner] task %s planning… (trigger: %s)", t.ID, src)
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round", Summary: fmt.Sprintf("Planning round %d", e.nextPlannerRound(t.ID))})
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		planWait := intercept.DefaultTargetWaitBound
		if e.m != nil && e.m.UnattendedMode() {
			planWait = 0
		}
		pctx := e.attachDeltaSink(e.budgetRoundCtx(e.plannerGateContext(ectx, t, planWait), t, false), t.ID, "planner", nil)
		if taskIDInt > 0 && t.ExpID > 0 {
			pctx = sidequestion.WithContextCapture(pctx, sidequestion.Parent{TaskID: taskIDInt, ExplorationID: t.ExpID, Role: "planner"}, true)
		}
		e.BeginLLMCall(t.ID)
		met, reason, err := planner.Plan(pctx, taskIDInt, e.m.assets, t.Store, t.Goal, t.drainTriggers(), t.TargetGuard.Hooks(), em.emit)
		e.EndLLMCall(t.ID)
		defer func() { t.WakeWorkers(); e.touch(t.ID) }()
		switch {
		case err != nil && ectx.Err() == nil:
			emptyFrontierStreak = 0
			if !e.IsPaused(t.ID) && !e.isSettling(t.ID) && !errors.Is(err, agent.ErrNoaBudget) && !isTaskLLMChainExhausted(err) && !llm.IsSafeguardRefusal(err) {
				planErrStreak++
				nextWait = e.plannerErrorRetryDelay(planErrStreak, interval)
				log.Printf("[planner] task %s planning error (streak %d), retrying in %v: %v", t.ID, planErrStreak, nextWait, err)
			} else {
				log.Printf("[planner] task %s planning error: %v", t.ID, err)
			}
			return nextWait
		case met:
			planErrStreak, emptyFrontierStreak = 0, 0
			if e.maybeScheduleAutonomousCleanup(t) {
				log.Printf("[planner] task %s goals met; scheduled autonomous cleanup intent before closing", t.ID)
				return nextWait
			}
			log.Printf("[planner] task %s judged all goals met: %s", t.ID, reason)
			if err := e.m.SetTaskStatus(t.ID, "done"); err != nil {
				log.Printf("[planner] task %s failed to persist completion: %v", t.ID, err)
			}
			e.cancelExec(t.ID, agent.AbortGoalMet)
			e.retireTaskLoops(t.ID)
		default:
			planErrStreak = 0
			log.Printf("[planner] task %s planning finished", t.ID)
			if !e.IsPaused(t.ID) && !e.isSettling(t.ID) && !e.budgetBlocksClaim(t.ID) {
				hasGoal, gErr := t.Store.HasOpenGoal()
				hasActive, aErr := t.Store.HasActiveIntent()
				if gErr == nil && hasGoal && aErr == nil && !hasActive {
					emptyFrontierStreak++
					nextWait = min(emptyFrontierRetryLadder[min(emptyFrontierStreak-1, len(emptyFrontierRetryLadder)-1)], interval)
					log.Printf("[planner] task %s open goals remain with empty frontier (streak %d), retrying in %v", t.ID, emptyFrontierStreak, nextWait)
					return nextWait
				}
			}
			emptyFrontierStreak = 0
		}
		if fp, err := t.Store.OpenGoalFingerprint(); err == nil {
			e.goalFP.Store(t.ID, fp)
		}
		if e.budgetBlocksClaim(t.ID) {
			t.Notify()
		}
		return nextWait
	}
	for {
		var nextWait time.Duration
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			nextWait = runRound("edge")
		case <-heartbeat.C:
			nextWait = runRound("heartbeat")
		}
		resetPlannerTimer(heartbeat, nextWait)
	}
}

func (e *Engine) plannerErrorRetryDelay(streak int, maxInterval time.Duration) time.Duration {
	if maxInterval <= 0 {
		maxInterval = time.Duration(db.MinPlanHeartbeatSeconds) * time.Second
	}
	delay := plannerErrorRetryLadder[min(max(streak-1, 0), len(plannerErrorRetryLadder)-1)]
	if e != nil && e.llmHealth != nil {
		if reopen := e.llmHealth.EarliestReopen(nil); reopen > 0 && reopen < maxInterval {
			if aligned := max(reopen+2*time.Second, 10*time.Second); aligned < delay || streak == 1 {
				delay = min(aligned, 5*time.Minute)
			}
		}
	}
	return min(delay, maxInterval)
}

func (e *Engine) autoRecoverAttempt(taskID string, intentID int64) int {
	e.autoRecoverMu.Lock()
	defer e.autoRecoverMu.Unlock()
	return e.autoRecover[taskID][intentID]
}
func (e *Engine) bumpAutoRecoverAttempt(taskID string, intentID int64) int {
	e.autoRecoverMu.Lock()
	defer e.autoRecoverMu.Unlock()
	if e.autoRecover == nil {
		e.autoRecover = map[string]map[int64]int{}
	}
	if e.autoRecover[taskID] == nil {
		e.autoRecover[taskID] = map[int64]int{}
	}
	e.autoRecover[taskID][intentID]++
	return e.autoRecover[taskID][intentID]
}
func (e *Engine) clearAutoRecoverIntent(taskID string, intentID int64) {
	if e == nil {
		return
	}
	e.autoRecoverMu.Lock()
	if m := e.autoRecover[taskID]; m != nil {
		delete(m, intentID)
		if len(m) == 0 {
			delete(e.autoRecover, taskID)
		}
	}
	if qm := e.quotaAutoRecover[taskID]; qm != nil {
		delete(qm, intentID)
		if len(qm) == 0 {
			delete(e.quotaAutoRecover, taskID)
		}
	}
	if em := e.quotaBlockErr[taskID]; em != nil {
		delete(em, intentID)
		if len(em) == 0 {
			delete(e.quotaBlockErr, taskID)
		}
	}
	e.autoRecoverMu.Unlock()
}
func (e *Engine) resetAutoRecoverForTask(taskID string) {
	if e != nil {
		e.autoRecoverMu.Lock()
		delete(e.autoRecover, taskID)
		delete(e.quotaAutoRecover, taskID)
		delete(e.quotaBlockErr, taskID)
		e.autoRecoverMu.Unlock()
	}
}
func (e *Engine) quotaAutoRecoverAttempt(taskID string, intentID int64) int {
	e.autoRecoverMu.Lock()
	defer e.autoRecoverMu.Unlock()
	return e.quotaAutoRecover[taskID][intentID]
}
func (e *Engine) bumpQuotaAutoRecoverAttempt(taskID string, intentID int64) int {
	e.autoRecoverMu.Lock()
	defer e.autoRecoverMu.Unlock()
	if e.quotaAutoRecover == nil {
		e.quotaAutoRecover = map[string]map[int64]int{}
	}
	if e.quotaAutoRecover[taskID] == nil {
		e.quotaAutoRecover[taskID] = map[int64]int{}
	}
	e.quotaAutoRecover[taskID][intentID]++
	return e.quotaAutoRecover[taskID][intentID]
}
func (e *Engine) recordQuotaBlockError(taskID string, intentID int64, err error) {
	if e == nil || taskID == "" || intentID <= 0 || err == nil {
		return
	}
	e.autoRecoverMu.Lock()
	if e.quotaBlockErr == nil {
		e.quotaBlockErr = map[string]map[int64]string{}
	}
	if e.quotaBlockErr[taskID] == nil {
		e.quotaBlockErr[taskID] = map[int64]string{}
	}
	e.quotaBlockErr[taskID][intentID] = err.Error()
	e.autoRecoverMu.Unlock()
}
func (e *Engine) quotaBlockError(taskID string, intentID int64) string {
	if e == nil || taskID == "" || intentID <= 0 {
		return ""
	}
	e.autoRecoverMu.Lock()
	defer e.autoRecoverMu.Unlock()
	return e.quotaBlockErr[taskID][intentID]
}
func (e *Engine) quotaAutoReopenCooldown(attempt int) time.Duration {
	return quotaAutoReopenLadder[min(max(attempt, 0), len(quotaAutoReopenLadder)-1)]
}

// isPermanentBillingError identifies deterministic billing, credit exhaustion,
// or revoked-credential errors that will never recover via backoff retries.
func isPermanentBillingError(msg string) bool {
	s := strings.ToLower(strings.TrimSpace(msg))
	if s == "" {
		return false
	}
	for _, marker := range []string{
		"insufficient_quota",
		"insufficient balance",
		"insufficient_balance",
		"insufficient credit",
		"insufficient_credits",
		"insufficient funds",
		"credit balance is too low",
		"out of credit",
		"no credits",
		"add credits",
		"purchase credits",
		"top up",
		"billing hard limit",
		"billing_not_active",
		"billing limit",
		"check your plan and billing",
		"payment required",
		"http 402",
		"status 402",
		"account_deactivated",
		"account suspended",
		"api key revoked",
		"invalid_api_key",
		"invalid api key",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// hasHealthyProfileForQuotaReopen reports whether at least one healthy or
// recovered LLM profile is available to serve reopened quota-blocked intents.
// Returns false on permanent billing/credit errors or when every candidate
// profile has an open circuit breaker.
func (e *Engine) hasHealthyProfileForQuotaReopen(t *Task) bool {
	if e == nil || t == nil {
		return false
	}
	st := t.llmStateSnapshot()
	if isPermanentBillingError(st.FailoverReason) {
		return false
	}
	if len(st.ProfileIDs) > 0 {
		if st.FailoverState == "chain_exhausted" || st.ActiveID == nil {
			return false
		}
		if e.llmHealth != nil {
			candidates := make([]int64, 0, len(st.ProfileIDs)+1)
			candidates = append(candidates, *st.ActiveID)
			for _, pid := range st.ProfileIDs {
				if pid > 0 && pid != *st.ActiveID {
					candidates = append(candidates, pid)
				}
			}
			for _, pid := range candidates {
				hs := e.llmHealth.Get(pid)
				if !hs.Open() && !isPermanentBillingError(hs.LastError) {
					return true
				}
			}
			return false
		}
		return true
	}
	if e.llmHealth != nil && e.globalProfileID != nil {
		if gid := e.globalProfileID(); gid > 0 {
			hs := e.llmHealth.Get(gid)
			if hs.Open() || isPermanentBillingError(hs.LastError) {
				return false
			}
		}
	}
	if e.resolve != nil && !e.ReadyFor(t) {
		return false
	}
	return true
}

func (e *Engine) reopenQuotaBlockedIntents(t *Task) int {
	return e.reopenQuotaBlockedIntentsWithMode(t, false)
}
func (e *Engine) reopenQuotaBlockedIntentsNow(t *Task) int {
	return e.reopenQuotaBlockedIntentsWithMode(t, true)
}

func (e *Engine) reopenQuotaBlockedIntentsWithMode(t *Task, force bool) int {
	if e == nil || t == nil || t.Store == nil || e.isSettling(t.ID) || e.budgetBlocksClaim(t.ID) {
		return 0
	}
	items, err := t.Store.ListBlockedIntentsByReason(db.IntentBlockedLLMQuota)
	if err != nil || len(items) == 0 {
		return 0
	}
	if !e.hasHealthyProfileForQuotaReopen(t) {
		return 0
	}
	reopened := 0
	for _, item := range items {
		if isPermanentBillingError(e.quotaBlockError(t.ID, item.ID)) {
			continue
		}
		attempt := e.quotaAutoRecoverAttempt(t.ID, item.ID)
		if attempt >= maxQuotaAutoReopenPerIntent || (!force && item.BlockedFor < e.quotaAutoReopenCooldown(attempt)) {
			continue
		}
		if ok, rerr := t.Store.ReopenIntent(item.ID); rerr != nil {
			log.Printf("[engine] task %s quota auto-reopen intent #%d failed: %v", t.ID, item.ID, rerr)
			continue
		} else if !ok {
			continue
		}
		nextAttempt := e.bumpQuotaAutoRecoverAttempt(t.ID, item.ID)
		e.autoRecoverMu.Lock()
		if em := e.quotaBlockErr[t.ID]; em != nil {
			delete(em, item.ID)
			if len(em) == 0 {
				delete(e.quotaBlockErr, t.ID)
			}
		}
		e.autoRecoverMu.Unlock()
		reopened++
		iid := item.ID
		e.emitActivity(t, db.Activity{NodeID: &iid, Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("Auto-reopened intent #%d after LLM quota recovery (recovery %d/%d) — resuming from saved transcript", item.ID, nextAttempt, maxQuotaAutoReopenPerIntent)})
	}
	if reopened > 0 {
		log.Printf("[engine] task %s auto-reopened %d intent(s) blocked by LLM quota", t.ID, reopened)
		t.WakeWorkers()
	}
	return reopened
}
func (e *Engine) autoReopenCooldown(attempt int) time.Duration {
	return autoReopenLadder[min(max(attempt, 0), len(autoReopenLadder)-1)]
}
func (e *Engine) reopenTransientBlockedIntents(t *Task) int {
	return e.reopenTransientBlockedIntentsWithMode(t, false)
}
func (e *Engine) reopenTransientBlockedIntentsNow(t *Task) int {
	return e.reopenTransientBlockedIntentsWithMode(t, true)
}

func (e *Engine) reopenTransientBlockedIntentsWithMode(t *Task, force bool) int {
	if e == nil || t == nil || t.Store == nil || e.isSettling(t.ID) || e.budgetBlocksClaim(t.ID) {
		return 0
	}
	items, err := t.Store.ListBlockedIntentsByReason(db.IntentBlockedLLMTransient)
	if err != nil || len(items) == 0 {
		return 0
	}
	if !force && e.llmHealth != nil {
		if open, _ := e.llmHealth.AllOpen(t.llmStateSnapshot().ProfileIDs); open {
			return 0
		}
	}
	reopened := 0
	for _, item := range items {
		attempt := e.autoRecoverAttempt(t.ID, item.ID)
		if attempt >= maxAutoReopenPerIntent || (!force && item.BlockedFor < e.autoReopenCooldown(attempt)) {
			continue
		}
		if ok, rerr := t.Store.ReopenIntent(item.ID); rerr != nil {
			log.Printf("[engine] task %s auto-reopen intent #%d failed: %v", t.ID, item.ID, rerr)
			continue
		} else if !ok {
			continue
		}
		nextAttempt := e.bumpAutoRecoverAttempt(t.ID, item.ID)
		reopened++
		iid := item.ID
		e.emitActivity(t, db.Activity{NodeID: &iid, Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("Auto-reopened intent #%d after transient LLM outage (recovery %d/%d) — resuming from saved transcript", item.ID, nextAttempt, maxAutoReopenPerIntent)})
	}
	if reopened > 0 {
		log.Printf("[engine] task %s auto-reopened %d intent(s) blocked by transient LLM outage", t.ID, reopened)
		t.WakeWorkers()
	}
	return reopened
}

func (e *Engine) claimSweepLoop(ctx context.Context, t *Task) {
	e.claimSweepLoopWithInterval(ctx, t, db.IntentClaimHeartbeatInterval)
}

func (e *Engine) claimSweepLoopWithInterval(ctx context.Context, t *Task, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
			e.retireTaskLoops(t.ID)
			return
		}
		if e.IsPaused(t.ID) {
			continue
		}
		if !e.beginTaskOperation(t.ID) {
			e.runtimeMu.Lock()
			draining := e.draining
			e.runtimeMu.Unlock()
			if draining || ctx.Err() != nil {
				return
			}
			continue
		}
		if t.Store != nil {
			if n, err := t.Store.ResetRunningIntents(); err != nil {
				log.Printf("[engine] task %s expired-claim sweep failed: %v", t.ID, err)
			} else if n > 0 {
				log.Printf("[engine] task %s returned %d expired intent claims to open", t.ID, n)
				t.WakeWorkers()
			}
		}
		if e.recoverTaskChain != nil {
			e.recoverTaskChain(t)
		}
		e.reopenTransientBlockedIntents(t)
		e.reopenQuotaBlockedIntents(t)
		e.decInflight(t.ID)
	}
}

func startClaimHeartbeat(store *db.ExplorationStore, interval time.Duration, label string, intentID int64, token string, cancel context.CancelCauseFunc) func() {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-quit:
				return
			case <-ticker.C:
			}
			if err := store.HeartbeatIntentClaim(intentID, token); errors.Is(err, db.ErrIntentClaimLost) {
				log.Printf("[worker %s] intent #%d heartbeat rejected, cancelling this run: %v", label, intentID, err)
				cancel(agent.AbortWorkClaimLost)
				return
			} else if err != nil {
				log.Printf("[worker %s] intent #%d heartbeat failed, retrying: %v", label, intentID, err)
			}
		}
	}()
	return func() { close(quit); <-done }
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, rt *taskRuntime, slot int, gen uint64) {
	name := fmt.Sprintf("work#%d", slot)
	for ctx.Err() == nil {
		// Capture wakeCh before checking predicates so concurrent wakes are never missed.
		wakeCh := t.wakeSignal()
		if e.shouldExitWorkerSlot(rt, t, slot, gen) {
			return
		}
		_, worker := e.snapshotFor(t)
		if worker != nil && !e.IsPaused(t.ID) && !e.IsDeleting(t.ID) && e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
			e.retireTaskLoops(t.ID)
			return
		}
		var pauseWait time.Duration
		switch {
		case worker == nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.budgetBlocksClaim(t.ID):
			pauseWait = 5 * time.Second
		case e.isSettling(t.ID):
			pauseWait = time.Second
		}
		if pauseWait > 0 {
			if waitWorkerWake(ctx, wakeCh, pauseWait) {
				return
			}
			continue
		}
		if e.shouldExitWorkerSlot(rt, t, slot, gen) {
			return
		}
		if !e.beginTaskOperation(t.ID) {
			e.runtimeMu.Lock()
			draining := e.draining
			e.runtimeMu.Unlock()
			if draining || waitWorkerWake(ctx, wakeCh, 5*time.Second) {
				return
			}
			continue
		}
		claimed := false
		if intent, token := e.claimNext(t, name); intent != nil {
			log.Printf("[worker %s] task %s claimed intent #%d", name, t.ID, intent.ID)
			claimed = e.runIntent(ctx, t, name, worker, intent, token, "", "")
		}
		e.decInflight(t.ID)
		if !claimed && waitWorkerWake(ctx, wakeCh, 800*time.Millisecond) {
			return
		}
	}
}

func waitWorkerWake(ctx context.Context, wakeCh <-chan struct{}, fallback time.Duration) bool {
	if wakeCh == nil {
		return sleepCtx(ctx, fallback)
	}
	timer := time.NewTimer(fallback)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-wakeCh:
		return false
	case <-timer.C:
		return false
	}
}

// intentWorkContext attaches the per-intent rotated LLM profile pin after execContextFor and pause/delete checks.
func (e *Engine) intentWorkContext(ctx context.Context, t *Task, intentID int64) (ectx, workCtx context.Context, workCancel context.CancelCauseFunc, ok bool) {
	ectx = e.clockCtx(e.execContextFor(ctx, t.ID), t, false)
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		return ectx, nil, nil, false
	}
	workCtx, workCancel = context.WithCancelCause(ectx)
	if head, pinned := t.nextRotatedProfile(intentID); pinned {
		workCtx = withLLMProfilePin(workCtx, head)
	}
	return ectx, workCtx, workCancel, true
}

func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, token, requestID, message string) bool {
	e.stampFirstRun(t)
	e.touch(t.ID)
	em := e.newTaskEmitter(t)
	defer em.flush()
	emit := em.emit
	settle := func(state, what string) error {
		err := t.Store.SettleIntentClaim(intent.ID, token, state)
		if err != nil {
			log.Printf("[worker %s] task %s intent #%d %s failed: %v", name, t.ID, intent.ID, what, err)
		}
		return err
	}
	ectx, workCtx, workCancel, ok := e.intentWorkContext(ctx, t, intent.ID)
	if !ok {
		_ = settle("open", "claim rollback")
		return true
	}
	e.registerWork(t.ID, intent.ID, workCancel)
	stopHeartbeat := startClaimHeartbeat(t.Store, db.IntentClaimHeartbeatInterval, name, intent.ID, token, workCancel)
	iid := intent.ID
	label := fmt.Sprintf("%s · #%d", name, iid)
	taskEmit := func(a db.Activity) { nid := iid; a.NodeID, a.Worker = &nid, name; emit(a) }
	workWait := intercept.DefaultTargetWaitBound
	if e.m != nil && e.m.UnattendedMode() {
		workWait = 0
	}
	workCtx = intercept.WithTargetScope(intercept.WithTaskContext(workCtx, t.ID, label, taskEmit), t.targetScope(workWait))
	wid := iid
	workCtx = e.attachDeltaSink(workCtx, t.ID, name, &wid)
	workCtx, meter := e.budgetIntent(workCtx, t.ID)
	var extra func(llm.Usage)
	if meter != nil {
		extra = meter.Record
	}
	workCtx = e.attachUsageSink(workCtx, t, extra)
	hooks := newWorkerStallHook(steerHooks{inner: t.Guard.Hooks(), drain: func() (string, bool) { return e.drainSteer(iid) }, nudges: &atomic.Int64{}, limit: e.emptyTurnNudgeLimit(), label: label, budget: meter})
	hooks.onAntiStagnation = func(_ context.Context, turns int) {
		e.triggerWorkerAntiStagnation(workCtx, t, iid, turns)
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if _, pinned := llmProfilePinFrom(workCtx); !pinned && e.selectIntentProfile != nil {
		if pinID, ok := e.selectIntentProfile(t.ID, intent); ok && pinID > 0 {
			workCtx = withLLMProfilePin(workCtx, pinID)
		}
	}
	execIntent := e.maybeAttachStaticPreScan(workCtx, t, intent)
	execOnce := func() (harness.TerminalReason, agent.WriteCounts, error) {
		e.BeginLLMCall(t.ID)
		defer e.EndLLMCall(t.ID)
		if message != "" {
			return worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, execIntent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		}
		return worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, execIntent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	reason, wrote, err := execOnce()
	maxRetries, retryBackoff, customAttempts, customInterval := e.modelErrorRetryConfig()
	for attempt := 1; retryableWorkerModelError(reason, err) && workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		limit := maxRetries
		if !customAttempts && errors.Is(err, llmpool.ErrExhausted) && limit < modelErrorExhaustedRetries {
			limit = modelErrorExhaustedRetries
		}
		if attempt > limit {
			break
		}
		wait := e.modelErrorRetryWait(attempt, retryBackoff, customInterval, err)
		log.Printf("[worker %s] task %s intent #%d finished with model_error, retrying after %v (%d/%d): %v", name, t.ID, intent.ID, wait, attempt, limit, err)
		if sleepCtx(workCtx, wait) {
			break
		}
		reason, wrote, err = execOnce()
	}
	stopHeartbeat()
	if meter != nil {
		meter.Finish()
	}
	// Capture workCause & killed BEFORE detachWork cancels workCtx.
	workCause, killed := context.Cause(workCtx), workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser), errors.Is(workCause, agent.AbortWaitingForOperator):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" || action == "cancel" {
		if controlErr = settle("paused", "persist "+action); controlErr != nil {
			return true
		}
		log.Printf("[worker %s] task %s intent #%d %s", name, t.ID, intent.ID, map[string]string{"pause": "paused", "cancel": "stopped, waiting for cancel cleanup"}[action])
		e.touch(t.ID)
		return true
	}
	if errors.Is(workCause, agent.AbortWorkClaimLost) {
		log.Printf("[worker %s] task %s intent #%d claim lost to another worker, result discarded", name, t.ID, intent.ID)
		return true
	}
	if ectx.Err() != nil {
		switch {
		case taskExecutionPaused(context.Cause(ectx)):
			_ = settle("open", "task-pause rollback")
			return true
		case e.isSettling(t.ID):
			_ = settle("exhausted", "persist timeout-settlement state")
			log.Printf("[worker %s] task %s intent #%d ended by task-timeout settlement (exhausted), wrote back %s", name, t.ID, intent.ID, wrote)
			e.touch(t.ID)
			return true
		case isTerminalStatus(e.m.TaskStatus(t.ID)):
			_ = settle("stopped", "persist terminal stop")
			log.Printf("[worker %s] task %s intent #%d cancelled because the task completed (stopped)", name, t.ID, intent.ID)
			e.touch(t.ID)
			return true
		case errors.Is(context.Cause(ectx), agent.AbortShutdown):
			log.Printf("[worker %s] task %s intent #%d shutdown: leaving the claim running", name, t.ID, intent.ID)
			return true
		}
	}
	if killed {
		_ = settle("stopped", "persist planner stop")
		log.Printf("[worker %s] task %s intent #%d killed (stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	isRefusal := reason == harness.ReasonRefusal || (reason == harness.ReasonModelError && llm.IsSafeguardRefusal(err))
	state := "done"
	switch {
	case err != nil || isRefusal:
		state = "blocked"
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		log.Printf("[worker %s] intent %d hit the turn cap (exhausted), wrote back %s", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		log.Printf("[worker %s] intent %d ran out of time (exhausted), wrote back %s after settling", name, intent.ID, wrote)
	}
	var stateErr error
	switch {
	case state == "blocked" && isRefusal:
		stateErr = t.Store.SettleIntentClaimBlocked(intent.ID, token, db.IntentBlockedLLMRefusal)
	case state == "blocked" && isTaskLLMChainExhausted(err):
		e.recordQuotaBlockError(t.ID, intent.ID, err)
		stateErr = t.Store.SettleIntentClaimBlocked(intent.ID, token, db.IntentBlockedLLMQuota)
	case state == "blocked" && retryableWorkerModelError(reason, err):
		stateErr = t.Store.SettleIntentClaimBlocked(intent.ID, token, db.IntentBlockedLLMTransient)
	default:
		stateErr = t.Store.SettleIntentClaim(intent.ID, token, state)
		if stateErr == nil && state != "blocked" {
			e.clearAutoRecoverIntent(t.ID, intent.ID)
		}
	}
	if stateErr != nil {
		log.Printf("[worker %s] task %s intent #%d failed to persist terminal state %s: %v", name, t.ID, intent.ID, state, stateErr)
		if errors.Is(stateErr, db.ErrIntentClaimLost) {
			return true
		}
	}
	log.Printf("[worker %s] task %s intent #%d finished: %s (wrote back %s)", name, t.ID, intent.ID, state, wrote)
	if state == "exhausted" {
		e.recordExhaustedHandoff(t, intent.ID, wrote)
	}
	e.touch(t.ID)
	if isRefusal {
		detail := ""
		if err != nil {
			detail = err.Error()
		} else if out, oerr := t.Store.WorkerOutputText(intent.ID); oerr == nil {
			detail = out
		}
		if r := []rune(strings.TrimSpace(detail)); len(r) > 300 {
			detail = string(r[:300])
		}
		t.NotifyRefused(intent.ID, detail)
	} else {
		t.NotifyDone(intent.ID)
	}
	return true
}

func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is not accepting work")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker not ready yet")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	token, err := t.Store.ClaimPausedIntentToken(intentID)
	if err != nil {
		return err
	}
	if token == "" {
		return fmt.Errorf("%w: intent is no longer in the paused state", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, token, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted":
		return true
	}
	return false
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

func (e *Engine) claimNext(t *Task, name string) (*db.Node, string) {
	n, token, _ := t.Store.ClaimNextIntentToken(name)
	return n, token
}

func (e *Engine) recordTaskSurfaceMemory(ctx context.Context, t *Task) {
	if e == nil || e.m == nil || e.m.pg == nil || e.m.assets == nil || t == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	RecordTaskCompanySurfaceMemory(rctx, e.m.pg, e.m.assets, taskID)
}
