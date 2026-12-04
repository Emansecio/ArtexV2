package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

type taskAgentBundle struct {
	runtime        *taskLLMRuntime // goal decomposition runtime
	plannerRuntime *taskLLMRuntime
	workerRuntime  *taskLLMRuntime
	mainRuntime    *taskLLMRuntime
	pl             *agent.Planner
	wk             *agent.Worker
	main           *agent.MainAgent
}

type llmAuditProfile struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	Model  string `json:"model"`
}

type llmTransitionAudit struct {
	Mode     string           `json:"mode"` // automatic | manual | exhausted
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}

type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit `json:"llm_transition"`
}

type taskPoolCacheKey struct {
	provGen  uint64
	revision int64
	headID   int64
	roleID   int64
	rotate   bool
}

type taskLLMRuntime struct {
	s        *Server
	taskID   string
	agentKey string

	cacheMu            sync.Mutex
	cacheGen           uint64
	cachedPT           *db.Task
	cachedAt           time.Time
	cachedPoolKey      taskPoolCacheKey
	cachedPoolProv     llm.Provider
	cachedPoolRetry    agent.RetryConfig
	cachedPoolHealthID int64
}

func (r *taskLLMRuntime) getTaskCached(taskNum int64) (*db.Task, error) {
	r.cacheMu.Lock()
	if r.cachedPT != nil && time.Since(r.cachedAt) < 1500*time.Millisecond {
		pt := r.cachedPT
		r.cacheMu.Unlock()
		return pt, nil
	}
	gen := r.cacheGen
	r.cacheMu.Unlock()

	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return pt, err
	}
	r.cacheMu.Lock()
	if r.cacheGen == gen && (r.cachedPT == nil || pt.LLMChainRevision >= r.cachedPT.LLMChainRevision) {
		r.cachedPT = pt
		r.cachedAt = time.Now()
	}
	r.cacheMu.Unlock()
	return pt, nil
}

func (r *taskLLMRuntime) invalidateCache() {
	r.cacheMu.Lock()
	r.cacheGen++
	r.cachedPT = nil
	r.cachedAt = time.Time{}
	r.cachedPoolKey = taskPoolCacheKey{}
	r.cachedPoolProv = nil
	r.cachedPoolRetry = agent.RetryConfig{}
	r.cachedPoolHealthID = 0
	r.cacheMu.Unlock()
}

func (r *taskLLMRuntime) cachedPool(key taskPoolCacheKey) (llm.Provider, agent.RetryConfig, int64, bool) {
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	if r.cachedPoolProv != nil && r.cachedPoolKey == key {
		return r.cachedPoolProv, r.cachedPoolRetry, r.cachedPoolHealthID, true
	}
	return nil, agent.RetryConfig{}, 0, false
}

func (r *taskLLMRuntime) storeCachedPool(key taskPoolCacheKey, prov llm.Provider, retry agent.RetryConfig, healthID int64) {
	r.cacheMu.Lock()
	r.cachedPoolKey = key
	r.cachedPoolProv = prov
	r.cachedPoolRetry = retry
	r.cachedPoolHealthID = healthID
	r.cacheMu.Unlock()
}

type taskLLMError struct {
	taskID         string
	chainExhausted bool
	cause          error
}

func (e *taskLLMError) Error() string {
	if e.chainExhausted {
		return fmt.Sprintf("task %s LLM profile chain exhausted: %v", e.taskID, e.cause)
	}
	return e.cause.Error()
}

func (e *taskLLMError) Unwrap() error { return e.cause }

func isTaskLLMRuntimeError(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target)
}

func isTaskLLMChainExhausted(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target) && target.chainExhausted
}

// isQuotaExhaustedError is intentionally strict. A generic 429, auth error,
// network failure, or 5xx does not rotate providers; the response must explicitly
// identify quota, credits, billing balance, or payment exhaustion.
func isQuotaExhaustedError(err error) bool {
	return err != nil && agent.IsQuotaExhaustedMessage(err.Error())
}

// Consecutive-failure escalation (ouroboros cost-tier take, #99): quota
// exhaustion already advances the chain, but a profile that keeps failing with
// plain runtime errors (bad key, persistent 5xx, broken model output) would
// otherwise burn the whole same-provider retry budget on every call. After
// llmFailStreakThreshold consecutive failed calls on the same chain profile
// the chain advances exactly like a quota exhaust, carrying the true reason.
// Deliberately escalation-only: no auto-downgrade (a mid-task model swap-down
// risks behavior drift and flapping; the operator can reset the chain).
const llmFailStreakThreshold = 3

type llmFailStreak struct {
	count        int
	lastFailedAt time.Time
}

var llmFailStreaks = struct {
	sync.Mutex
	m map[string]llmFailStreak
}{m: map[string]llmFailStreak{}}

func llmFailKey(taskID string, profileID int64) string {
	return taskID + ":" + strconv.FormatInt(profileID, 10)
}

// noteLLMCallFailure records one failed call on (task, profile) and reports
// whether the escalation threshold was just reached. Overlapping calls that
// started before the previous recorded failure belong to the same concurrent
// burst and do not advance the consecutive counter.
func noteLLMCallFailure(taskID string, profileID int64, callStartedAt time.Time) bool {
	llmFailStreaks.Lock()
	defer llmFailStreaks.Unlock()
	k := llmFailKey(taskID, profileID)
	st := llmFailStreaks.m[k]
	if !st.lastFailedAt.IsZero() && !callStartedAt.IsZero() && callStartedAt.Before(st.lastFailedAt) {
		return false
	}
	st.count++
	st.lastFailedAt = time.Now()
	if st.count >= llmFailStreakThreshold {
		delete(llmFailStreaks.m, k) // armed and consumed — next failure starts a fresh streak
		return true
	}
	llmFailStreaks.m[k] = st
	return false
}

// resetLLMFailStreaksForTest clears every streak; test isolation only (the
// escalation counter is package-global in-memory state).
func resetLLMFailStreaksForTest() {
	llmFailStreaks.Lock()
	llmFailStreaks.m = map[string]llmFailStreak{}
	llmFailStreaks.Unlock()
}

func resetLLMFailStreak(taskID string, profileID int64) {
	llmFailStreaks.Lock()
	defer llmFailStreaks.Unlock()
	delete(llmFailStreaks.m, llmFailKey(taskID, profileID))
}

func clearTaskLLMFailStreaks(taskID string) {
	if taskID == "" {
		return
	}
	prefix := taskID + ":"
	llmFailStreaks.Lock()
	for k := range llmFailStreaks.m {
		if strings.HasPrefix(k, prefix) {
			delete(llmFailStreaks.m, k)
		}
	}
	llmFailStreaks.Unlock()
}

type taskLLMSelection struct {
	task      *Task
	profileID int64
	// healthProfileID is the llm_profiles row whose breaker state the calls on
	// this selection update. It equals profileID on the task-chain path; a bound
	// agent or the global provider carries its own id here while profileID stays
	// 0 (no chain semantics). 0 means "do not report": either there is no
	// profile (environment-only configuration) or the provider is already the
	// failover Pool, which updates the registry itself.
	healthProfileID int64
	revision int64
	provider llm.Provider
	// lastReadyInChain reports whether profileID is the sole remaining usable
	// entry in the task's explicit chain. When true, transient errors must not
	// permanently set active_llm_profile_id=NULL and freeze the task.
	lastReadyInChain bool
	// retry holds the retry parameters resolved for the profile selected this time (profile override → global policy → built-in default).
	// Same-provider safe-window retries follow it, so switching profiles switches the retry cadence.
	retry agent.RetryConfig
}

// llmProfilePin carries a per-run chain-head override through the call stack
// (#85 per-intent rotation). The engine sets it when launching a worker run;
// resolution stays within the task's chain and never bypasses failover state.
type llmProfilePinKey struct{}

func withLLMProfilePin(ctx context.Context, profileID int64) context.Context {
	return context.WithValue(ctx, llmProfilePinKey{}, profileID)
}

func llmProfilePinFrom(ctx context.Context) (int64, bool) {
	if ctx == nil {
		return 0, false
	}
	id, ok := ctx.Value(llmProfilePinKey{}).(int64)
	return id, ok
}

type taskLLMStreamHooks struct {
	current    func(context.Context) (taskLLMSelection, error)
	exhaust    func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	transition func(taskLLMSelection, db.TaskLLMTransition, error)
	// recordHealth reports one physical provider attempt to the process-wide
	// breaker. It keeps /system/llm/ truthful for every selection whose provider
	// is not already the failover Pool (the chain, a bound agent, the global
	// profile). Optional: test literals leave it nil and the call sites skip it.
	recordHealth func(ctx context.Context, profileID int64, stream, committed bool, err error)
}

// healthIDFor returns the profile whose breaker state a call on this provider
// should update. It returns 0 when there is no profile, or when the provider is
// the failover Pool, which records every member attempt itself.
func healthIDFor(prov llm.Provider, profileID int64) int64 {
	if profileID == 0 {
		return 0
	}
	if _, pooled := prov.(*llmpool.Pool); pooled {
		return 0
	}
	return profileID
}

// taskRoleOverrideProfileID resolves a task's per-role LLM profile override.
// The "goals" decomposition role inherits from "planner" when not explicitly set.
func taskRoleOverrideProfileID(roles map[string]int64, agentKey string) (int64, bool) {
	if len(roles) == 0 {
		return 0, false
	}
	if id := roles[agentKey]; id > 0 {
		return id, true
	}
	if agentKey == "goals" {
		if id := roles["planner"]; id > 0 {
			return id, true
		}
	}
	return 0, false
}

// orderReadyChain builds an ordered failover slice starting at headID followed
// by remaining ready profile IDs. When wrap is false, entries preceding headID
// in ready are omitted (respecting an explicit mid-chain cursor); when wrap is
// true (rotation pins or role overrides), all other ready profiles follow.
func orderReadyChain(headID int64, ready []int64, wrap bool) []int64 {
	if headID <= 0 {
		return nil
	}
	out := []int64{headID}
	headIdx := -1
	for i, id := range ready {
		if id == headID {
			headIdx = i
			break
		}
	}
	if headIdx < 0 {
		for _, id := range ready {
			if id > 0 && id != headID {
				out = append(out, id)
			}
		}
		return out
	}
	for i := headIdx + 1; i < len(ready); i++ {
		if id := ready[i]; id > 0 && id != headID {
			out = append(out, id)
		}
	}
	if wrap {
		for i := 0; i < headIdx; i++ {
			if id := ready[i]; id > 0 && id != headID {
				out = append(out, id)
			}
		}
	}
	return out
}

func isMultiMemberPool(prov llm.Provider) bool {
	pool, ok := prov.(*llmpool.Pool)
	return ok && len(pool.Members()) > 1
}

// currentFor resolves the provider this role runs on, by unified precedence:
// 1. Task per-role override (tasks.role_llm_profiles; "goals" inherits "planner")
// 2. Task LLM profile chain (task_llm_profiles, honoring per-intent rotation pins)
// 3. Global role binding (agents.llm_profile_id; "goals" falls back to "planner")
// 4. Global active profile / environment configuration.
//
// Task choices always outrank global defaults. Multi-profile task chains and
// role overrides paired with a task chain wrap in an ordered llmpool.Pool so
// transient 504/429/5xx errors fail over immediately on the same call and
// recover automatically after cooldown instead of stalling workers.
func (r *taskLLMRuntime) currentFor(ctx context.Context) (taskLLMSelection, error) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return taskLLMSelection{}, err
	}
	pt, err := r.getTaskCached(taskNum)
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	t, _ := r.s.m.Task(r.taskID)
	sel := taskLLMSelection{task: t, revision: pt.LLMChainRevision}
	provGen := r.s.providerCacheGen()
	// 1. Task per-role override (outranks task chain and global bindings).
	if roleID, hasOverride := taskRoleOverrideProfileID(pt.RoleLLMProfiles, r.agentKey); hasOverride {
		cacheKey := taskPoolCacheKey{provGen: provGen, revision: pt.LLMChainRevision, headID: roleID, roleID: roleID, rotate: true}
		if prov, retry, healthID, ok := r.cachedPool(cacheKey); ok {
			sel.provider, sel.retry, sel.healthProfileID = prov, retry, healthID
			return sel, nil
		}
		prov, cfg, ok := r.s.providerForProfile(roleID)
		if !ok {
			return sel, fmt.Errorf("LLM profile #%d assigned to role %q is missing or invalid", roleID, r.agentKey)
		}
		if ordered := orderReadyChain(roleID, pt.ReadyLLMProfileIDs, true); len(ordered) >= 2 {
			prov = r.s.poolForTaskChain(ordered, prov, cfg)
		} else {
			prov = r.s.poolForBinding(roleID, prov, cfg)
		}
		healthID := healthIDFor(prov, roleID)
		r.storeCachedPool(cacheKey, prov, cfg.Retry, healthID)
		sel.provider, sel.retry = prov, cfg.Retry
		sel.healthProfileID = healthID
		return sel, nil
	}
	// 2. Task general LLM chain (outranks global role bindings).
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID == nil {
			return sel, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("all selected profiles are quota exhausted")}
		}
		sel.profileID = *pt.ActiveLLMProfileID
		if pin, ok := llmProfilePinFrom(ctx); ok && pin != sel.profileID {
			for _, id := range pt.ReadyLLMProfileIDs {
				if id == pin {
					sel.profileID = pin
					break
				}
			}
		}
		ordered := orderReadyChain(sel.profileID, pt.ReadyLLMProfileIDs, pt.LLMRotate)
		sel.lastReadyInChain = len(ordered) <= 1
		cacheKey := taskPoolCacheKey{provGen: provGen, revision: pt.LLMChainRevision, headID: sel.profileID, rotate: pt.LLMRotate}
		if prov, retry, healthID, ok := r.cachedPool(cacheKey); ok {
			sel.provider, sel.retry, sel.healthProfileID = prov, retry, healthID
			return sel, nil
		}
		prov, cfg, ok := r.s.providerForProfile(sel.profileID)
		if !ok {
			return sel, fmt.Errorf("LLM profile #%d is missing or invalid", sel.profileID)
		}
		if len(ordered) >= 2 {
			prov = r.s.poolForTaskChain(ordered, prov, cfg)
		} else {
			prov = r.s.poolForBinding(sel.profileID, prov, cfg)
		}
		healthID := healthIDFor(prov, sel.profileID)
		r.storeCachedPool(cacheKey, prov, cfg.Retry, healthID)
		sel.provider, sel.retry = prov, cfg.Retry
		sel.healthProfileID = healthID
		return sel, nil
	}
	// 3. Global role default (agents.llm_profile_id).
	if prov, cfg, id, ok := r.s.agentBindingProvider(r.agentKey); ok {
		sel.provider, sel.retry = prov, cfg.Retry
		sel.healthProfileID = healthIDFor(prov, id)
		return sel, nil
	}
	// 4. Global active profile / environment fallback.
	prov, cfg, id, ok := r.s.globalProviderWithProfile()
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider", r.taskID)
	}
	sel.provider, sel.retry = prov, cfg.Retry
	sel.healthProfileID = healthIDFor(prov, id)
	return sel, nil
}

// activeCfg resolves the task's currently-active LLM config, mirroring currentFor()'s
// source precedence (task role override → task chain → global role binding → global).
func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return agent.Config{}, false
	}
	pt, err := r.getTaskCached(taskNum)
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if roleID, hasOverride := taskRoleOverrideProfileID(pt.RoleLLMProfiles, r.agentKey); hasOverride {
		if _, cfg, ok := r.s.providerForProfile(roleID); ok {
			return cfg, true
		}
		return agent.Config{}, false
	}
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID != nil {
			if _, cfg, ok := r.s.providerForProfile(*pt.ActiveLLMProfileID); ok {
				return cfg, true
			}
		}
		return agent.Config{}, false
	}
	if _, cfg, _, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg, true
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

// nonStreaming reports whether the task's currently-active LLM source is set to
// non-streaming. Unresolvable → streaming (false), the safe default.
func (r *taskLLMRuntime) nonStreaming() bool {
	cfg, ok := r.activeCfg()
	return ok && !cfg.Stream
}

// maxTokens returns the currently-active source's per-reply output cap.
// Unresolvable → 0, i.e. send no cap, matching the pre-setting behaviour.
func (r *taskLLMRuntime) maxTokens() int {
	cfg, _ := r.activeCfg() // zero value 0 when no configuration resolves
	return cfg.MaxTokens
}

// midStreamRetry returns the Stream retry parameters (attempts, fixed interval)
// for harness mid-stream recovery, following the task role's active profile
// override → global retry policy → built-in default (2).
func (r *taskLLMRuntime) midStreamRetry() (int, time.Duration) {
	if cfg, ok := r.activeCfg(); ok {
		return cfg.Retry.StreamAttempts, cfg.Retry.StreamInterval
	}
	if r.s != nil {
		rule := r.s.retryPolicy().Stream
		return rule.Attempts, rule.Interval()
	}
	return 0, 0
}

func parseTaskID(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid task id %q", id)
	}
	return n, nil
}

// streamHooks builds the failover/exhaustion callbacks shared by Stream and
// Complete: how to read the current profile selection, how to mark it quota
// exhausted, how to emit a failover transition, and how to report breaker
// health for providers that are not the failover Pool.
func (r *taskLLMRuntime) streamHooks() taskLLMStreamHooks {
	return taskLLMStreamHooks{
		current: func(ctx context.Context) (taskLLMSelection, error) { return r.currentFor(ctx) },
		recordHealth: func(ctx context.Context, profileID int64, stream, committed bool, err error) {
			if profileID == 0 || r.s == nil || r.s.llmHealth == nil {
				return
			}
			if tripped, msg := r.s.llmHealth.RecordCall(ctx, profileID, stream, committed, err); tripped {
				log.Printf("[task-llm] profile #%d breaker tripped: %s", profileID, msg)
			}
		},
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			r.invalidateCache()
			if r.s != nil {
				r.s.invalidateTaskLLMCaches(r.taskID)
			}
			taskNum, _ := parseTaskID(r.taskID)
			transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, selection.profileID, selection.revision, cause.Error())
			if err != nil {
				return transition, err
			}
			r.cacheMu.Lock()
			gen := r.cacheGen
			r.cacheMu.Unlock()
			if pt, getErr := r.s.m.pg.GetTask(taskNum); getErr == nil && pt != nil {
				r.s.syncTaskLLMState(pt)
				r.cacheMu.Lock()
				if r.cacheGen == gen && (r.cachedPT == nil || pt.LLMChainRevision >= r.cachedPT.LLMChainRevision) {
					r.cachedPT = pt
					r.cachedAt = time.Now()
				}
				r.cacheMu.Unlock()
			}
			return transition, nil
		},
		transition: func(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMTransition(selection.task, transition, cause)
		},
	}
}

func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return streamTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

// Complete is the non-streaming counterpart of Stream. A non-streaming call is
// atomic — it never delivers partial output — so every failure is safe to retry
// on the same provider or fail over to the next profile without risking
// duplicated model output or tool execution (the "committed" bookkeeping the
// streaming path needs is unnecessary here).
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return completeTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) (llm.Message, string, llm.Usage, error) {
	// total is the usage of the logical call: the sum of every physical attempt
	// (same-provider retries and profile failover). Each attempt is already billed
	// once by the recorder below; this sum only feeds the caller's accounting.
	var total llm.Usage
	for {
		selection, err := hooks.current(ctx)
		if err != nil {
			return llm.Message{}, "", total, err
		}
		var (
			msg     llm.Message
			sr      string
			usage   llm.Usage
			callErr error
		)
		// Same-provider safe-window retry: a non-streaming call either succeeds or
		// fails as a whole — no partially delivered output — so any transient failure can be retried verbatim.
		callStartedAt := time.Now()
		retries, backoffOf := effectiveRetryPolicy(selection)
		for attempt := 0; ; attempt++ {
			callCtx := callAttemptContext(ctx, attempt)
			msg, sr, usage, callErr = selection.provider.Complete(callCtx, req)
			total.Add(usage)
			if hooks.recordHealth != nil {
				hooks.recordHealth(ctx, selection.healthProfileID, false, false, callErr)
			}
			if callErr != nil && ctx.Err() == nil &&
				((attempt < retries && isRetryableStreamError(callErr)) || shouldRetryExhaustedPool(selection, attempt, callErr)) {
				base := backoffOf(attempt)
				if errors.Is(callErr, llmpool.ErrExhausted) && base > 0 && base < 2*time.Second {
					base = 2 * time.Second
				}
				backoff := jitteredRetryWait(base, callErr, selection.retry.StreamInterval > 0)
				log.Printf("[task-llm] task %s non-streaming call failed, retrying after %v (%d/%d): %v",
					taskID, backoff, attempt+1, max(retries, attempt+1), callErr)
				if sleepCtx(ctx, backoff) {
					return llm.Message{}, "", total, ctx.Err() // cancelled during backoff → stop
				}
				continue
			}
			break
		}
		if callErr == nil {
			resetLLMFailStreak(taskID, selection.profileID)
			return msg, sr, total, nil
		}
		// Non-quota failures on a bare (non-pooled) chain profile escalate after a
		// consecutive streak (#99). Multi-member pools already fail over per-call
		// and cool profiles down transiently without permanently marking them
		// quota_exhausted in task_llm_profiles.
		if selection.profileID != 0 && !isMultiMemberPool(selection.provider) && !isQuotaExhaustedError(callErr) && ctx.Err() == nil {
			// Never permanently exhaust the last ready profile in a task chain on a
			// transient rate-limit/network/5xx outage: surface the error so the worker
			// parks in blocked(llm_transient) and self-heals once the provider recovers.
			if selection.lastReadyInChain && llm.IsTransientError(callErr) {
				return llm.Message{}, "", total, callErr
			}
			if noteLLMCallFailure(taskID, selection.profileID, callStartedAt) {
				cause := fmt.Errorf("profile #%d failed %d consecutive calls (last: %w)", selection.profileID, llmFailStreakThreshold, callErr)
				transition, markErr := hooks.exhaust(selection, cause)
				if markErr != nil {
					return llm.Message{}, "", total, fmt.Errorf("mark profile exhausted after %v: %w", callErr, markErr)
				}
				if transition.Advanced && !transition.Stale && hooks.transition != nil {
					hooks.transition(selection, transition, callErr)
				}
				if !transition.Stale && transition.NextProfileID == nil {
					return llm.Message{}, "", total, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: callErr}
				}
				continue // replay the same logical request on the next profile
			}
			return llm.Message{}, "", total, callErr
		}
		// profileID=0, pooled multi-member chain (per-member breaker already updated),
		// or non-quota error: surface as-is without mutating task_llm_profiles cursor.
		if selection.profileID == 0 || isMultiMemberPool(selection.provider) || !isQuotaExhaustedError(callErr) {
			return llm.Message{}, "", total, callErr
		}
		transition, markErr := hooks.exhaust(selection, callErr)
		if markErr != nil {
			return llm.Message{}, "", total, fmt.Errorf("mark profile quota exhausted after %v: %w", callErr, markErr)
		}
		if transition.Advanced && !transition.Stale && hooks.transition != nil {
			hooks.transition(selection, transition, callErr)
		}
		if !transition.Stale && transition.NextProfileID == nil {
			return llm.Message{}, "", total, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: callErr}
		}
		// No output has been delivered to the caller, so replaying the same logical request on the next profile is safe.
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for {
			selection, err := hooks.current(ctx)
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			committed := false
			var pending []llm.StreamEvent
			var streamErr error
			// The caller's llm.Accumulator sums usage across the whole logical call
			// (every attempt and profile): message_start is added, message_delta is
			// folded with MergeEcho. Folding one attempt's echo against the sum of
			// earlier attempts would lose input/cache tokens, so each attempt's echoes
			// are normalized here against that attempt alone and only the increment
			// is passed on, as a message_start. The recorder below already billed the
			// physical attempt; this only shapes what the caller adds up.
			var attemptUsage llm.Usage
			forward := func(event llm.StreamEvent) bool {
				switch event.Type {
				case llm.SEMessageStart:
					attemptUsage.Add(event.Usage)
				case llm.SEMessageDelta:
					next := attemptUsage
					next.MergeEcho(event.Usage)
					inc := llm.Usage{
						InputTokens:      next.InputTokens - attemptUsage.InputTokens,
						OutputTokens:     next.OutputTokens - attemptUsage.OutputTokens,
						CacheReadTokens:  next.CacheReadTokens - attemptUsage.CacheReadTokens,
						CacheWriteTokens: next.CacheWriteTokens - attemptUsage.CacheWriteTokens,
					}
					attemptUsage = next
					if inc != (llm.Usage{}) && !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: inc}, nil) {
						return false
					}
					event.Usage = llm.Usage{}
				}
				return yield(event, nil)
			}
			callStartedAt := time.Now()
			retries, backoffOf := effectiveRetryPolicy(selection)
			// Same-provider safe-window retry: a transient failure before committed
			// (nothing delivered to the caller yet) can be replayed verbatim without
			// duplicating model output or tool executions. After committed, on ctx cancellation, or on deterministic/quota errors it breaks out to the original pass-through/failover logic below.
			for attempt := 0; ; attempt++ {
				committed = false
				pending = nil
				streamErr = nil
				attemptUsage = llm.Usage{}
				callCtx := callAttemptContext(ctx, attempt)
				for event, err := range selection.provider.Stream(callCtx, req) {
					if err != nil {
						streamErr = err
						break
					}
					if !committed && !streamEventCommitsOutput(event) {
						pending = append(pending, event)
						continue
					}
					if !committed {
						for _, buffered := range pending {
							if !forward(buffered) {
								return
							}
						}
						pending = nil
						committed = true
					}
					if !forward(event) {
						return
					}
				}
				if hooks.recordHealth != nil {
					hooks.recordHealth(ctx, selection.healthProfileID, true, committed, streamErr)
				}
				if streamErr != nil && !committed {
					// A failed uncommitted attempt delivers none of its events (they are
					// never replayed), but the usage it reported survives as one
					// message_start so the logical call still counts it.
					if u := pendingUsage(pending); u != (llm.Usage{}) && !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: u}, nil) {
						return
					}
					pending = nil
				}
				if streamErr != nil && !committed && ctx.Err() == nil &&
					((attempt < retries && isRetryableStreamError(streamErr)) || shouldRetryExhaustedPool(selection, attempt, streamErr)) {
					base := backoffOf(attempt)
					if errors.Is(streamErr, llmpool.ErrExhausted) && base > 0 && base < 2*time.Second {
						base = 2 * time.Second
					}
					backoff := jitteredRetryWait(base, streamErr, selection.retry.StreamInterval > 0)
					log.Printf("[task-llm] task %s pre-commit stream failure, retrying after %v (%d/%d): %v",
						taskID, backoff, attempt+1, max(retries, attempt+1), streamErr)
					if sleepCtx(ctx, backoff) {
						yield(llm.StreamEvent{}, ctx.Err()) // cancelled during backoff → stop
						return
					}
					continue
				}
				break
			}
			if streamErr == nil {
				resetLLMFailStreak(taskID, selection.profileID)
				for _, buffered := range pending {
					if !forward(buffered) {
						return
					}
				}
				return
			}
			// Non-quota failures on a bare (non-pooled) chain profile escalate after a
			// consecutive streak (#99). Multi-member pools fail over per-call and use
			// auto-recovering breaker cooldowns instead of permanent quota_exhausted.
			if selection.profileID != 0 && !isMultiMemberPool(selection.provider) && !committed && !isQuotaExhaustedError(streamErr) && ctx.Err() == nil {
				// Never permanently exhaust the last ready profile in a task chain on a
				// transient rate-limit/network/5xx outage: surface the error so the worker
				// parks in blocked(llm_transient) and self-heals once the provider recovers.
				if selection.lastReadyInChain && llm.IsTransientError(streamErr) {
					yield(llm.StreamEvent{}, streamErr)
					return
				}
				if noteLLMCallFailure(taskID, selection.profileID, callStartedAt) {
					cause := fmt.Errorf("profile #%d failed %d consecutive calls (last: %w)", selection.profileID, llmFailStreakThreshold, streamErr)
					transition, markErr := hooks.exhaust(selection, cause)
					if markErr != nil {
						yield(llm.StreamEvent{}, fmt.Errorf("mark profile exhausted after %v: %w", streamErr, markErr))
						return
					}
					if transition.Advanced && !transition.Stale && hooks.transition != nil {
						hooks.transition(selection, transition, streamErr)
					}
					if !transition.Stale && transition.NextProfileID == nil {
						yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr})
						return
					}
					continue // nothing delivered — safe to replay on the next profile
				}
			}
			// profileID=0, pooled multi-member chain (breaker already tripped per member),
			// or non-quota error: surface without mutating task_llm_profiles cursor.
			if selection.profileID == 0 || isMultiMemberPool(selection.provider) || !isQuotaExhaustedError(streamErr) {
				yield(llm.StreamEvent{}, streamErr)
				return
			}
			transition, markErr := hooks.exhaust(selection, streamErr)
			if markErr != nil {
				cause := fmt.Errorf("mark profile quota exhausted after %v: %w", streamErr, markErr)
				if committed {
					// Output may already have driven tool execution. Report the persistence
					// failure, but classify it as router-handled so the worker does not
					// replay the entire intent and duplicate those side effects.
					yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, cause: cause})
				} else {
					yield(llm.StreamEvent{}, cause)
				}
				return
			}
			if transition.Advanced && !transition.Stale && hooks.transition != nil {
				hooks.transition(selection, transition, streamErr)
			}
			if committed || (!transition.Stale && transition.NextProfileID == nil) {
				yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr})
				return
			}
			// No event reached the caller, so replaying the same logical request on
			// the next profile cannot duplicate model output or tool execution.
		}
	}
}

// pendingUsage is the usage the buffered (uncommitted) events of one attempt
// reported. Only message_start can be buffered: message_delta commits.
func pendingUsage(pending []llm.StreamEvent) llm.Usage {
	var u llm.Usage
	for _, ev := range pending {
		if ev.Type == llm.SEMessageStart {
			u.Add(ev.Usage)
		}
	}
	return u
}

// streamEventCommitsOutput reports whether delivering event makes the attempt
// unreplayable. Signed and redacted thinking and tool-use signatures are opaque
// output the model bound to this exact response, so they commit like text.
func streamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON,
		llm.SEThinkingSignature, llm.SERedactedThinking, llm.SEToolUseSignature:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	default:
		return false
	}
}

// The [default] retry count against the same provider within the pre-commit safe
// window. The SDK's doStream retries only the connection phase (before the 200); once
// the stream starts, mid-stream drops / overloaded / in-stream 429 and other transient
// faults bubble straight up as model_error with zero retries. As long as not one token has been handed to the caller (!committed), replaying the exact same request duplicates no model output or tool side effects, so this adds a same-provider backoff retry layer to absorb such jitter before the whole intent re-runs.
// Overridable by an LLM profile's retry overrides / the global retry policy.
const sameProviderStreamRetries = 2

// sameProviderRetryBackoff is the [default] backoff before retry attempt #attempt
// (0.5s, 1s…, capped at 4s) — same style as the SDK's exponential ladder but with a
// smaller cap so worker wrap-up/cancellation responsiveness is not dragged out. Exposed as variables so tests can zero the backoff.
var sameProviderRetryBackoff = func(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

// sameProviderRetryPolicy resolves which same-provider retry parameters this call
// uses: a configured count wins (negative = turn this retry layer off), a configured
// interval swaps exponential backoff for a fixed interval, and with neither set it stays byte-for-byte identical to before it was configurable.
func sameProviderRetryPolicy(r agent.RetryConfig) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderStreamRetries, sameProviderRetryBackoff
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		d := r.StreamInterval
		backoff = func(int) time.Duration { return d }
	}
	return retries, backoff
}

// effectiveRetryPolicy prevents 3-layer retry multiplication when selection is
// already backed by a multi-member failover Pool (unless StreamAttempts is set).
func effectiveRetryPolicy(sel taskLLMSelection) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderRetryPolicy(sel.retry)
	if sel.retry.StreamAttempts == 0 {
		if pool, ok := sel.provider.(*llmpool.Pool); ok && len(pool.Members()) > 1 {
			retries = 0
		}
	}
	return retries, backoff
}

// callAttemptContext lets attempt 0 honor the provider's configured L1 connect
// retries (ConnectError prevents L4 from multiplying them if L1 exhausts), while
// suppressing nested L1 connect loops on post-200 stream replays (attempt > 0).
func callAttemptContext(ctx context.Context, attempt int) context.Context {
	if attempt > 0 {
		return llm.WithMaxRetries(ctx, 0)
	}
	return ctx
}

func jitteredRetryWait(base time.Duration, err error, fixed bool) time.Duration {
	wait := base
	if !fixed && wait > 0 {
		half := wait / 2
		if half > 0 {
			wait = half + time.Duration(rand.Int64N(int64(half)+1))
		}
	}
	return llm.ClampRetryAfter(wait, llm.RetryAfterOf(err), 15*time.Second)
}

// isRetryableStreamError decides whether a pre-commit stream failure is worth
// replaying on the same provider. Connect-phase errors that already exhausted
// (or were disabled at) L1 are skipped so L1 and L4 never multiply.
func isRetryableStreamError(err error) bool {
	if err == nil || llm.IsConnectRetriesExhausted(err) {
		return false
	}
	return llm.IsTransientError(err)
}

// poolExhaustedCause extracts the underlying provider error wrapped alongside
// llmpool.ErrExhausted (joined via fmt.Errorf("%w: %w", ErrExhausted, lastErr)).
func poolExhaustedCause(err error) error {
	type multiUnwrap interface{ Unwrap() []error }
	for e := err; e != nil; {
		if mu, ok := e.(multiUnwrap); ok {
			for _, sub := range mu.Unwrap() {
				if sub != nil && !errors.Is(sub, llmpool.ErrExhausted) {
					return sub
				}
			}
			return nil
		}
		e = errors.Unwrap(e)
	}
	return nil
}

// shouldRetryExhaustedPool allows one brief full-pool retry when every member
// of a multi-member pool failed due to a transient blip (e.g. momentary Wi-Fi/DNS
// or simultaneous 504/429), rescuing ChatAgent/MainAgent/Planner/Goals that do
// not have a worker intent rerun loop. Permanent 401/402/403/quota errors never
// qualify, and StreamAttempts < 0 disables it.
func shouldRetryExhaustedPool(sel taskLLMSelection, attempt int, err error) bool {
	if attempt > 0 || !isMultiMemberPool(sel.provider) || sel.retry.StreamAttempts < 0 {
		return false
	}
	if !errors.Is(err, llmpool.ErrExhausted) {
		return false
	}
	cause := poolExhaustedCause(err)
	return cause != nil && llm.IsTransientError(cause)
}

type chatRetryProvider struct {
	label string
	hooks taskLLMStreamHooks
}

func (p *chatRetryProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return streamTaskLLM(ctx, p.label, req, p.hooks)
}

func (p *chatRetryProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return completeTaskLLM(ctx, p.label, req, p.hooks)
}

// wrapChatProvider applies the same pre-commit safe-window retry and breaker
// health recording used by task agents to standalone ChatAgent providers.
func (s *Server) wrapChatProvider(label string, prov llm.Provider, healthProfileID int64, retry agent.RetryConfig) llm.Provider {
	if prov == nil {
		return nil
	}
	if _, isPool := prov.(*llmpool.Pool); isPool {
		healthProfileID = 0 // Pool records breaker health itself
	}
	sel := taskLLMSelection{
		healthProfileID: healthProfileID,
		provider:        prov,
		retry:           retry,
	}
	return &chatRetryProvider{
		label: label,
		hooks: taskLLMStreamHooks{
			current: func(context.Context) (taskLLMSelection, error) { return sel, nil },
			recordHealth: func(ctx context.Context, profileID int64, stream, committed bool, err error) {
				if profileID == 0 || s == nil || s.llmHealth == nil {
					return
				}
				if tripped, msg := s.llmHealth.RecordCall(ctx, profileID, stream, committed, err); tripped {
					log.Printf("[chat-llm] profile #%d breaker tripped: %s", profileID, msg)
				}
			},
		},
	}
}

// CompactionWindow mirrors currentFor()'s precedence so the context window always
// matches the provider the role will actually stream on.
func (r *taskLLMRuntime) CompactionWindow() int {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	pt, err := r.getTaskCached(taskNum)
	if err == nil && pt != nil {
		if roleID, hasOverride := taskRoleOverrideProfileID(pt.RoleLLMProfiles, r.agentKey); hasOverride {
			if cfg, ok := r.s.loadProfileConfig(roleID); ok {
				return cfg.CompactionWindow()
			}
			return (agent.Config{}).CompactionWindow()
		}
		if len(pt.LLMProfileIDs) > 0 {
			minimum := 0
			for _, profileID := range pt.LLMProfileIDs {
				if cfg, ok := r.s.loadProfileConfig(profileID); ok {
					window := cfg.CompactionWindow()
					if minimum == 0 || window < minimum {
						minimum = window
					}
				}
			}
			if minimum > 0 {
				return minimum
			}
			return (agent.Config{}).CompactionWindow()
		}
	}
	if _, cfg, _, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg.CompactionWindow()
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg.CompactionWindow()
	}
	return (agent.Config{}).CompactionWindow()
}

// agentBindingProvider resolves the global role default (agents.llm_profile_id),
// falling back from "goals" to "planner" when "goals" has no usable binding.
// Used after task role overrides and the task chain. A bound profile stays
// exclusive unless llm_pool_bind_fallback is on, which poolForBinding encodes.
func (s *Server) agentBindingProvider(agentKey string) (llm.Provider, agent.Config, int64, bool) {
	lookupKeys := []string{agentKey}
	if agentKey == "goals" {
		lookupKeys = append(lookupKeys, "planner")
	}
	for _, key := range lookupKeys {
		id := s.effectiveProfileForAgent(key, nil)
		if id == nil {
			continue
		}
		prov, cfg, ok := s.providerForProfile(*id)
		if !ok {
			continue
		}
		return s.poolForBinding(*id, prov, cfg), cfg, *id, true
	}
	return nil, agent.Config{}, 0, false
}

// globalProvider returns the process-wide provider (persisted active profile or
// environment config) — the last resort once a role has neither a binding nor a
// task chain.
func (s *Server) globalProvider() (llm.Provider, agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, false
	}
	return s.llmProv, s.llmCfg, true
}

// globalProviderWithProfile is globalProvider plus the llm_profiles row the
// provider was built from (0 for an environment-only configuration). The id is
// read under the same lock as the provider so the pair cannot be mixed across
// an applyLLM rebuild.
func (s *Server) globalProviderWithProfile() (llm.Provider, agent.Config, int64, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, 0, false
	}
	return s.llmProv, s.llmCfg, s.llmHealthProfileID, true
}

// taskRuntimeAvailable reports whether every listed role can resolve a provider
// under the unified precedence in currentFor():
// task role override → task chain → global role binding → global.
// An exhausted chain is a hard stop for roles without a task-role override.
func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	hasChain := len(state.ProfileIDs) > 0
	var (
		chainChecked  bool
		chainReady    bool
		globalChecked bool
		globalReady   bool
	)
	for _, key := range agentKeys {
		if roleID, hasOverride := taskRoleOverrideProfileID(state.RoleProfiles, key); hasOverride {
			if _, _, ok := s.providerForProfile(roleID); !ok {
				return false
			}
			continue
		}
		if hasChain {
			if !chainChecked {
				chainChecked = true
				if state.ActiveID != nil {
					_, _, chainReady = s.providerForProfile(*state.ActiveID)
				}
			}
			if !chainReady {
				return false
			}
			continue
		}
		if _, _, _, ok := s.agentBindingProvider(key); ok {
			continue
		}
		if !globalChecked {
			globalChecked = true
			_, _, globalReady = s.globalProvider()
		}
		if !globalReady {
			return false
		}
	}
	return true
}

func invalidateTaskBundleCaches(bundle *taskAgentBundle) {
	if bundle == nil {
		return
	}
	for _, rt := range []*taskLLMRuntime{bundle.runtime, bundle.plannerRuntime, bundle.workerRuntime, bundle.mainRuntime} {
		if rt != nil {
			rt.invalidateCache()
		}
	}
}

func (s *Server) invalidateTaskAgents() {
	s.taskAgentMu.Lock()
	old := s.taskAgents
	s.taskAgents = map[string]*taskAgentBundle{}
	s.taskAgentMu.Unlock()
	for _, bundle := range old {
		invalidateTaskBundleCaches(bundle)
	}
}

func (s *Server) invalidateTaskLLMCaches(taskID string) {
	s.taskAgentMu.Lock()
	bundle := s.taskAgents[taskID]
	s.taskAgentMu.Unlock()
	invalidateTaskBundleCaches(bundle)
}

func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		return bundle
	}
	goalRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "goals"}
	plannerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
	workerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker"}
	mainRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "mainagent"}
	tx := s.sharedTranscriptStore()
	window := workerRuntime.CompactionWindow()
	lessonsNonce := agent.NewTaskNonce()
	summaryProv, summaryModel, hasSummary := agent.SummaryProviderFromEnv()
	probeCache := agent.NewTaskProbeCache()

	wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns("worker"))
	wk.SetFindingRecorder(s.findingRecorder())
	wk.SetCompactionWindowResolver(workerRuntime.CompactionWindow)
	wk.SetNonStreaming(workerRuntime.nonStreaming) // per the task's currently active profile streaming switch (read every turn)
	wk.SetMaxTokens(workerRuntime.maxTokens)       // as above, the output cap also follows the currently active profile
	wk.SetMidStreamRetry(workerRuntime.midStreamRetry)
	wk.SetNoaEnabled(s.m.NoaCompactionEnabled)     // experimental: noa context compaction (platform-level switch, read every run)
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	wk.SetProxy(s.m.ProxyAddrForTask(t.ID), s.m.ProxyCACert())
	wk.SetWebSearch(s.webSearchFor("worker"))
	wk.SetConstraintInject(s.constraintInjectWorker) // operation-constraint injection into the worker (configurable, on by default)
	wk.SetCharterResolver(t.EngagementCharter)
	wk.SetLessonsNonce(lessonsNonce)
	wk.SetProbeCache(probeCache)
	if hasSummary {
		wk.SetSummaryProvider(summaryProv)
	}
	pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetFindingRecorder(s.findingRecorder())
	pl.SetCompactionWindowResolver(plannerRuntime.CompactionWindow)
	pl.SetNonStreaming(plannerRuntime.nonStreaming)
	pl.SetMaxTokens(plannerRuntime.maxTokens)
	pl.SetMidStreamRetry(plannerRuntime.midStreamRetry)
	pl.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (platform-level switch, read every run)
	pl.SetRunTimeout(time.Duration(s.agentRunSeconds("planner")) * time.Second)
	pl.SetKillWork(s.engine.KillWork)
	pl.SetSteerWork(s.engine.SteerWork)
	pl.SetOnIntentCreated(t.WakeWorkers)
	pl.SetProxy(s.m.ProxyAddrForTask(t.ID), s.m.ProxyCACert())
	pl.SetWebSearch(s.webSearchFor("planner"))
	pl.SetConstraintInject(s.constraintInjectPlanner) // operation-constraint injection into the planner (configurable, on by default)
	pl.SetCharterResolver(t.EngagementCharter)
	pl.SetLessonsNonce(lessonsNonce)
	if hasSummary {
		pl.SetSummaryProvider(summaryProv)
		pl.SetCompactor(agent.NewCompactor(summaryProv, summaryModel))
	} else {
		// cold-digest §7: background compaction of cold nodes. This per-task planner set
		// (agentsForTask) is exactly what the engine actually drives through the authoritative
		// resolver, so the Compactor must hook in here. The planner provider goes through task routing (§4: same model as the agent, resolved with the task's LLM chain); compaction uses Complete to generate the body in one shot.
		pl.SetCompactor(agent.NewCompactor(plannerRuntime, "task-router"))
	}
	// RSI shadow mode: select evidence-backed lessons for this task. Off by
	// default; shadow logs what would be shown, inject appends the block.
	s.wireTaskLessons(t, wk, pl)
	main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
	main.SetFindingRecorder(s.findingRecorder())
	main.SetCompactionWindowResolver(mainRuntime.CompactionWindow)
	main.SetNonStreaming(mainRuntime.nonStreaming)
	main.SetMaxTokens(mainRuntime.maxTokens)
	main.SetMidStreamRetry(mainRuntime.midStreamRetry)
	main.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (platform-level switch, read every run)
	main.SetRunTimeout(time.Duration(s.agentRunSeconds("mainagent")) * time.Second)
	main.SetProxy(s.m.ProxyAddrForTask(t.ID), s.m.ProxyCACert())
	main.SetWebSearch(s.webSearchFor("mainagent"))
	main.SetSteerWork(s.engine.SteerWork) // steer_work: real-time course correction on running work by a human
	if hasSummary {
		main.SetSummaryProvider(summaryProv)
	}
	bundle := &taskAgentBundle{
		runtime: goalRuntime, plannerRuntime: plannerRuntime, workerRuntime: workerRuntime,
		mainRuntime: mainRuntime, pl: pl, wk: wk, main: main,
	}
	s.taskAgents[t.ID] = bundle
	return bundle
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt == nil || s.m == nil {
		return
	}
	id := fmt.Sprintf("%d", pt.ID)
	if task, ok := s.m.Task(id); ok {
		task.setLLMStateFromDB(pt)
	}
}

func (s *Server) emitTaskLLMTransition(t *Task, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	previous := s.llmAuditProfile(transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfile(*transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	summary := fmt.Sprintf("%s quota exhausted", llmAuditProfileLabel(previous))
	if transition.NextProfileID != nil {
		summary += fmt.Sprintf(", subsequent calls switched to %s", llmAuditProfileLabel(next))
	} else {
		mode = "exhausted"
		kind = "llm_failover"
		summary += ", profile chain exhausted"
	}
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: mode, Reason: cause.Error(), Previous: previous, Next: next,
	}})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: kind, IsError: transition.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return &llmAuditProfile{ID: id, Name: fmt.Sprintf("profile #%d", id)}
	}
	return &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
}

func llmAuditProfileLabel(profile *llmAuditProfile) string {
	if profile == nil {
		return "default profile"
	}
	name := profile.Name
	if name == "" {
		name = fmt.Sprintf("profile #%d", profile.ID)
	}
	detail := []string{}
	if profile.Format != "" {
		detail = append(detail, profile.Format)
	}
	if profile.Model != "" {
		detail = append(detail, profile.Model)
	}
	if len(detail) == 0 {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, strings.Join(detail, " / "))
}

func sameOptionalID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Server) emitManualTaskLLMSwitch(t *Task, previousID, nextID *int64) db.Activity {
	previous := (*llmAuditProfile)(nil)
	next := (*llmAuditProfile)(nil)
	if previousID != nil {
		previous = s.llmAuditProfile(*previousID)
	}
	if nextID != nil {
		next = s.llmAuditProfile(*nextID)
	}
	summary := fmt.Sprintf("user manually switched the task LLM from %s to %s", llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "manual", Reason: "user manually switched the task LLM", Previous: previous, Next: next,
	}})
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
}
