package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

type taskAgentBundle struct {
	runtime, plannerRuntime, workerRuntime, mainRuntime *taskLLMRuntime
	pl                                                  *agent.Planner
	wk                                                  *agent.Worker
	main                                                *agent.MainAgent
}

type llmAuditProfile struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	Model  string `json:"model"`
}
type llmTransitionAudit struct {
	Mode     string           `json:"mode"`
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}
type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit `json:"llm_transition"`
}
type taskPoolCacheKey struct {
	provGen                  uint64
	revision, headID, roleID int64
	rotate                   bool
}
type taskLLMRuntime struct {
	s                  *Server
	taskID, agentKey   string
	cacheMu            sync.Mutex
	cacheGen           uint64
	cachedPT           *db.Task
	cachedAt           time.Time
	cachedPoolKey      taskPoolCacheKey
	cachedPoolProv     llm.Provider
	cachedPoolRetry    agent.RetryConfig
	cachedPoolHealthID int64
}

func (r *taskLLMRuntime) loadTask() (*db.Task, error) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return nil, err
	}
	return r.getTaskCached(taskNum)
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
		r.cachedPT, r.cachedAt = pt, time.Now()
	}
	r.cacheMu.Unlock()
	return pt, nil
}
func (r *taskLLMRuntime) invalidateCache() {
	r.cacheMu.Lock()
	r.cacheGen++
	r.cachedPT, r.cachedAt = nil, time.Time{}
	r.cachedPoolKey, r.cachedPoolProv, r.cachedPoolRetry, r.cachedPoolHealthID = taskPoolCacheKey{}, nil, agent.RetryConfig{}, 0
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
	r.cachedPoolKey, r.cachedPoolProv, r.cachedPoolRetry, r.cachedPoolHealthID = key, prov, retry, healthID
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
func isQuotaExhaustedError(err error) bool {
	return err != nil && agent.IsQuotaExhaustedMessage(err.Error())
}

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
		delete(llmFailStreaks.m, k)
		return true
	}
	llmFailStreaks.m[k] = st
	return false
}
func resetLLMFailStreaksForTest() {
	llmFailStreaks.Lock()
	llmFailStreaks.m = map[string]llmFailStreak{}
	llmFailStreaks.Unlock()
}
func resetLLMFailStreak(taskID string, profileID int64) {
	llmFailStreaks.Lock()
	delete(llmFailStreaks.m, llmFailKey(taskID, profileID))
	llmFailStreaks.Unlock()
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
	task                       *Task
	profileID, healthProfileID int64
	revision                   int64
	provider                   llm.Provider
	lastReadyInChain           bool
	retry                      agent.RetryConfig
}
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
	current      func(context.Context) (taskLLMSelection, error)
	exhaust      func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	transition   func(taskLLMSelection, db.TaskLLMTransition, error)
	recordHealth func(ctx context.Context, profileID int64, stream, committed bool, err error)
}

func healthIDFor(prov llm.Provider, profileID int64) int64 {
	if _, pooled := prov.(*llmpool.Pool); profileID == 0 || pooled {
		return 0
	}
	return profileID
}
func taskRoleOverrideProfileID(roles map[string]int64, agentKey string) (int64, bool) {
	if id := roles[agentKey]; id > 0 {
		return id, true
	}
	if agentKey == "goals" && roles["planner"] > 0 {
		return roles["planner"], true
	}
	return 0, false
}
func isMultiMemberPool(prov llm.Provider) bool {
	pool, ok := prov.(*llmpool.Pool)
	return ok && len(pool.Members()) > 1
}

func orderReadyChain(headID int64, ready []int64, wrap bool) []int64 {
	if headID <= 0 {
		return nil
	}
	out, headIdx := []int64{headID}, -1
	for i, id := range ready {
		if id == headID {
			headIdx = i
			break
		}
	}
	add := func(s []int64) {
		for _, id := range s {
			if id > 0 && id != headID {
				out = append(out, id)
			}
		}
	}
	if headIdx < 0 {
		add(ready)
		return out
	}
	add(ready[headIdx+1:])
	if wrap {
		add(ready[:headIdx])
	}
	return out
}

func (r *taskLLMRuntime) resolvePooledProfile(sel *taskLLMSelection, key taskPoolCacheKey, headID int64, ordered []int64, missingErr string) error {
	if prov, retry, healthID, ok := r.cachedPool(key); ok {
		sel.provider, sel.retry, sel.healthProfileID = prov, retry, healthID
		return nil
	}
	prov, cfg, ok := r.s.providerForProfile(headID)
	if !ok {
		return errors.New(missingErr)
	}
	if len(ordered) >= 2 {
		prov = r.s.poolForTaskChain(ordered, prov, cfg)
	} else {
		prov = r.s.poolForBinding(headID, prov, cfg)
	}
	healthID := healthIDFor(prov, headID)
	r.storeCachedPool(key, prov, cfg.Retry, healthID)
	sel.provider, sel.retry, sel.healthProfileID = prov, cfg.Retry, healthID
	return nil
}

// currentFor resolves provider precedence: task role override -> task chain -> global role binding -> global.
func (r *taskLLMRuntime) currentFor(ctx context.Context) (taskLLMSelection, error) {
	pt, err := r.loadTask()
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	t, _ := r.s.m.Task(r.taskID)
	sel, provGen := taskLLMSelection{task: t, revision: pt.LLMChainRevision}, r.s.providerCacheGen()

	if roleID, ok := taskRoleOverrideProfileID(pt.RoleLLMProfiles, r.agentKey); ok {
		return sel, r.resolvePooledProfile(&sel,
			taskPoolCacheKey{provGen: provGen, revision: pt.LLMChainRevision, headID: roleID, roleID: roleID, rotate: true},
			roleID, orderReadyChain(roleID, pt.ReadyLLMProfileIDs, true),
			fmt.Sprintf("LLM profile #%d assigned to role %q is missing or invalid", roleID, r.agentKey))
	}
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
		return sel, r.resolvePooledProfile(&sel,
			taskPoolCacheKey{provGen: provGen, revision: pt.LLMChainRevision, headID: sel.profileID, rotate: pt.LLMRotate},
			sel.profileID, ordered, fmt.Sprintf("LLM profile #%d is missing or invalid", sel.profileID))
	}
	if prov, cfg, id, ok := r.s.agentBindingProvider(r.agentKey); ok {
		sel.provider, sel.retry, sel.healthProfileID = prov, cfg.Retry, healthIDFor(prov, id)
		return sel, nil
	}
	prov, cfg, id, ok := r.s.globalProviderWithProfile()
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider", r.taskID)
	}
	sel.provider, sel.retry, sel.healthProfileID = prov, cfg.Retry, healthIDFor(prov, id)
	return sel, nil
}

func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	pt, err := r.loadTask()
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if roleID, ok := taskRoleOverrideProfileID(pt.RoleLLMProfiles, r.agentKey); ok {
		_, cfg, ok := r.s.providerForProfile(roleID)
		return cfg, ok
	}
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID != nil {
			_, cfg, ok := r.s.providerForProfile(*pt.ActiveLLMProfileID)
			return cfg, ok
		}
		return agent.Config{}, false
	}
	if _, cfg, _, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg, true
	}
	_, cfg, ok := r.s.globalProvider()
	return cfg, ok
}
func (r *taskLLMRuntime) nonStreaming() bool { cfg, ok := r.activeCfg(); return ok && !cfg.Stream }
func (r *taskLLMRuntime) maxTokens() int     { cfg, _ := r.activeCfg(); return cfg.MaxTokens }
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

func (s *Server) healthRecorder(tag string) func(context.Context, int64, bool, bool, error) {
	return func(ctx context.Context, profileID int64, stream, committed bool, err error) {
		if profileID == 0 || s == nil || s.llmHealth == nil {
			return
		}
		if tripped, msg := s.llmHealth.RecordCall(ctx, profileID, stream, committed, err); tripped {
			log.Printf("[%s] profile #%d breaker tripped: %s", tag, profileID, msg)
		}
	}
}

func (r *taskLLMRuntime) streamHooks() taskLLMStreamHooks {
	return taskLLMStreamHooks{
		current:      r.currentFor,
		recordHealth: r.s.healthRecorder("task-llm"),
		exhaust: func(sel taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			r.invalidateCache()
			if r.s != nil {
				r.s.invalidateTaskLLMCaches(r.taskID)
			}
			taskNum, _ := parseTaskID(r.taskID)
			tr, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, sel.profileID, sel.revision, cause.Error())
			if err != nil {
				return tr, err
			}
			r.cacheMu.Lock()
			gen := r.cacheGen
			r.cacheMu.Unlock()
			if pt, getErr := r.s.m.pg.GetTask(taskNum); getErr == nil && pt != nil {
				r.s.syncTaskLLMState(pt)
				r.cacheMu.Lock()
				if r.cacheGen == gen && (r.cachedPT == nil || pt.LLMChainRevision >= r.cachedPT.LLMChainRevision) {
					r.cachedPT, r.cachedAt = pt, time.Now()
				}
				r.cacheMu.Unlock()
			}
			return tr, nil
		},
		transition: func(sel taskLLMSelection, tr db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMTransition(sel.task, tr, cause)
		},
	}
}
func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return streamTaskLLM(llmrec.WithTaskID(ctx, r.taskID), r.taskID, req, r.streamHooks())
}
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return completeTaskLLM(llmrec.WithTaskID(ctx, r.taskID), r.taskID, req, r.streamHooks())
}

func waitSameProviderRetry(ctx context.Context, taskID, kind string, sel taskLLMSelection, attempt, retries int, callErr error, backoffOf func(int) time.Duration) (retry, cancelled bool) {
	if callErr == nil || ctx.Err() != nil ||
		!((attempt < retries && isRetryableStreamError(callErr)) || shouldRetryExhaustedPool(sel, attempt, callErr)) {
		return false, false
	}
	base := backoffOf(attempt)
	if errors.Is(callErr, llmpool.ErrExhausted) && base > 0 && base < 2*time.Second {
		base = 2 * time.Second
	}
	backoff := jitteredRetryWait(base, callErr, sel.retry.StreamInterval > 0)
	log.Printf("[task-llm] task %s %s, retrying after %v (%d/%d): %v", taskID, kind, backoff, attempt+1, max(retries, attempt+1), callErr)
	if sleepCtx(ctx, backoff) {
		return false, true
	}
	return true, false
}

// handleTaskLLMFailure advances/exhausts a bare task chain on quota or streak failure and reports whether to replay.
func handleTaskLLMFailure(ctx context.Context, taskID string, sel taskLLMSelection, hooks taskLLMStreamHooks, callErr error, callStartedAt time.Time, committed bool) (bool, error) {
	if sel.profileID == 0 || isMultiMemberPool(sel.provider) {
		return false, callErr
	}
	exhaustCause, errPrefix := callErr, "mark profile quota exhausted"
	if !isQuotaExhaustedError(callErr) {
		if committed || ctx.Err() != nil || (sel.lastReadyInChain && llm.IsTransientError(callErr)) || !noteLLMCallFailure(taskID, sel.profileID, callStartedAt) {
			return false, callErr
		}
		exhaustCause = fmt.Errorf("profile #%d failed %d consecutive calls (last: %w)", sel.profileID, llmFailStreakThreshold, callErr)
		errPrefix = "mark profile exhausted"
	}
	tr, markErr := hooks.exhaust(sel, exhaustCause)
	if markErr != nil {
		cause := fmt.Errorf("%s after %v: %w", errPrefix, callErr, markErr)
		if committed {
			return false, &taskLLMError{taskID: taskID, cause: cause}
		}
		return false, cause
	}
	if tr.Advanced && !tr.Stale && hooks.transition != nil {
		hooks.transition(sel, tr, callErr)
	}
	if committed || (!tr.Stale && tr.NextProfileID == nil) {
		return false, &taskLLMError{taskID: taskID, chainExhausted: tr.ChainExhausted, cause: callErr}
	}
	return true, nil
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) (llm.Message, string, llm.Usage, error) {
	var total llm.Usage
	for {
		sel, err := hooks.current(ctx)
		if err != nil {
			return llm.Message{}, "", total, err
		}
		var (
			msg     llm.Message
			sr      string
			usage   llm.Usage
			callErr error
		)
		started := time.Now()
		retries, backoffOf := effectiveRetryPolicy(sel)
		for attempt := 0; ; attempt++ {
			msg, sr, usage, callErr = sel.provider.Complete(callAttemptContext(ctx, attempt), req)
			total.Add(usage)
			if hooks.recordHealth != nil {
				hooks.recordHealth(ctx, sel.healthProfileID, false, false, callErr)
			}
			retry, cancelled := waitSameProviderRetry(ctx, taskID, "non-streaming call failed", sel, attempt, retries, callErr, backoffOf)
			if cancelled {
				return llm.Message{}, "", total, ctx.Err()
			}
			if !retry {
				break
			}
		}
		if callErr == nil {
			resetLLMFailStreak(taskID, sel.profileID)
			return msg, sr, total, nil
		}
		if replay, outErr := handleTaskLLMFailure(ctx, taskID, sel, hooks, callErr, started, false); !replay {
			return llm.Message{}, "", total, outErr
		}
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for {
			sel, err := hooks.current(ctx)
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			var committed bool
			var pending []llm.StreamEvent
			var streamErr error
			var attemptUsage llm.Usage
			forward := func(event llm.StreamEvent) bool {
				switch event.Type {
				case llm.SEMessageStart:
					attemptUsage.Add(event.Usage)
				case llm.SEMessageDelta:
					next := attemptUsage
					next.MergeEcho(event.Usage)
					inc := llm.Usage{
						InputTokens: next.InputTokens - attemptUsage.InputTokens, OutputTokens: next.OutputTokens - attemptUsage.OutputTokens,
						CacheReadTokens: next.CacheReadTokens - attemptUsage.CacheReadTokens, CacheWriteTokens: next.CacheWriteTokens - attemptUsage.CacheWriteTokens,
					}
					attemptUsage = next
					if inc != (llm.Usage{}) && !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: inc}, nil) {
						return false
					}
					event.Usage = llm.Usage{}
				}
				return yield(event, nil)
			}
			started := time.Now()
			retries, backoffOf := effectiveRetryPolicy(sel)
			for attempt := 0; ; attempt++ {
				committed, pending, streamErr, attemptUsage = false, nil, nil, llm.Usage{}
				for event, err := range sel.provider.Stream(callAttemptContext(ctx, attempt), req) {
					if err != nil {
						streamErr = err
						break
					}
					if !committed && !streamEventCommitsOutput(event) {
						pending = append(pending, event)
						continue
					}
					if !committed {
						for _, b := range pending {
							if !forward(b) {
								return
							}
						}
						pending, committed = nil, true
					}
					if !forward(event) {
						return
					}
				}
				if hooks.recordHealth != nil {
					hooks.recordHealth(ctx, sel.healthProfileID, true, committed, streamErr)
				}
				if streamErr != nil && !committed {
					if u := pendingUsage(pending); u != (llm.Usage{}) && !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: u}, nil) {
						return
					}
					pending = nil
				}
				if committed {
					break
				}
				retry, cancelled := waitSameProviderRetry(ctx, taskID, "pre-commit stream failure", sel, attempt, retries, streamErr, backoffOf)
				if cancelled {
					yield(llm.StreamEvent{}, ctx.Err())
					return
				}
				if !retry {
					break
				}
			}
			if streamErr == nil {
				resetLLMFailStreak(taskID, sel.profileID)
				for _, b := range pending {
					if !forward(b) {
						return
					}
				}
				return
			}
			if replay, outErr := handleTaskLLMFailure(ctx, taskID, sel, hooks, streamErr, started, committed); !replay {
				yield(llm.StreamEvent{}, outErr)
				return
			}
		}
	}
}

func pendingUsage(pending []llm.StreamEvent) (u llm.Usage) {
	for _, ev := range pending {
		if ev.Type == llm.SEMessageStart {
			u.Add(ev.Usage)
		}
	}
	return u
}
func streamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON,
		llm.SEThinkingSignature, llm.SERedactedThinking, llm.SEToolUseSignature:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	}
	return false
}

const sameProviderStreamRetries = 2

var sameProviderRetryBackoff = func(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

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
func effectiveRetryPolicy(sel taskLLMSelection) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderRetryPolicy(sel.retry)
	if sel.retry.StreamAttempts == 0 && isMultiMemberPool(sel.provider) {
		retries = 0
	}
	return retries, backoff
}
func callAttemptContext(ctx context.Context, attempt int) context.Context {
	if attempt > 0 {
		return llm.WithMaxRetries(ctx, 0)
	}
	return ctx
}
func jitteredRetryWait(base time.Duration, err error, fixed bool) time.Duration {
	wait := base
	if !fixed && wait > 0 {
		if half := wait / 2; half > 0 {
			wait = half + time.Duration(rand.Int64N(int64(half)+1))
		}
	}
	return llm.ClampRetryAfter(wait, llm.RetryAfterOf(err), 15*time.Second)
}
func isRetryableStreamError(err error) bool {
	return err != nil && !llm.IsConnectRetriesExhausted(err) && llm.IsTransientError(err)
}
func poolExhaustedCause(err error) error {
	type multiUnwrap interface{ Unwrap() []error }
	for e := err; e != nil; e = errors.Unwrap(e) {
		if mu, ok := e.(multiUnwrap); ok {
			for _, sub := range mu.Unwrap() {
				if sub != nil && !errors.Is(sub, llmpool.ErrExhausted) {
					return sub
				}
			}
			return nil
		}
	}
	return nil
}
func shouldRetryExhaustedPool(sel taskLLMSelection, attempt int, err error) bool {
	if attempt > 0 || !isMultiMemberPool(sel.provider) || sel.retry.StreamAttempts < 0 || !errors.Is(err, llmpool.ErrExhausted) {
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
func (s *Server) wrapChatProvider(label string, prov llm.Provider, healthProfileID int64, retry agent.RetryConfig) llm.Provider {
	if prov == nil {
		return nil
	}
	sel := taskLLMSelection{healthProfileID: healthIDFor(prov, healthProfileID), provider: prov, retry: retry}
	return &chatRetryProvider{
		label: label,
		hooks: taskLLMStreamHooks{
			current:      func(context.Context) (taskLLMSelection, error) { return sel, nil },
			recordHealth: s.healthRecorder("chat-llm"),
		},
	}
}

func (r *taskLLMRuntime) CompactionWindow() int {
	return r.CompactionWindowFor(context.Background())
}

func (r *taskLLMRuntime) CompactionWindowFor(ctx context.Context) int {
	defWindow := (agent.Config{}).CompactionWindow()
	if pt, err := r.loadTask(); err == nil && pt != nil {
		if roleID, ok := taskRoleOverrideProfileID(pt.RoleLLMProfiles, r.agentKey); ok {
			if cfg, ok := r.s.loadProfileConfig(roleID); ok {
				return cfg.CompactionWindow()
			}
			return defWindow
		}
		if len(pt.LLMProfileIDs) > 0 {
			if pin, ok := llmProfilePinFrom(ctx); ok && pin > 0 {
				allowed := pt.ActiveLLMProfileID != nil && *pt.ActiveLLMProfileID == pin
				if !allowed {
					for _, pid := range pt.ReadyLLMProfileIDs {
						if pid == pin {
							allowed = true
							break
						}
					}
				}
				if allowed {
					if cfg, ok := r.s.loadProfileConfig(pin); ok {
						return cfg.CompactionWindow()
					}
				}
			}
			if pt.ActiveLLMProfileID != nil {
				if cfg, ok := r.s.loadProfileConfig(*pt.ActiveLLMProfileID); ok {
					return cfg.CompactionWindow()
				}
			}
			for _, pid := range pt.ReadyLLMProfileIDs {
				if cfg, ok := r.s.loadProfileConfig(pid); ok {
					return cfg.CompactionWindow()
				}
			}
			for _, pid := range pt.LLMProfileIDs {
				if cfg, ok := r.s.loadProfileConfig(pid); ok {
					return cfg.CompactionWindow()
				}
			}
			return defWindow
		}
	}
	if _, cfg, _, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg.CompactionWindow()
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg.CompactionWindow()
	}
	return defWindow
}

func (s *Server) agentBindingProvider(agentKey string) (llm.Provider, agent.Config, int64, bool) {
	keys := []string{agentKey}
	if agentKey == "goals" {
		keys = append(keys, "planner")
	}
	for _, key := range keys {
		if id := s.effectiveProfileForAgent(key, nil); id != nil {
			if prov, cfg, ok := s.providerForProfile(*id); ok {
				return s.poolForBinding(*id, prov, cfg), cfg, *id, true
			}
		}
	}
	return nil, agent.Config{}, 0, false
}
func (s *Server) globalProvider() (llm.Provider, agent.Config, bool) {
	prov, cfg, _, ok := s.globalProviderWithProfile()
	return prov, cfg, ok
}
func (s *Server) globalProviderWithProfile() (llm.Provider, agent.Config, int64, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, 0, false
	}
	return s.llmProv, s.llmCfg, s.llmHealthProfileID, true
}

func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	hasChain := len(state.ProfileIDs) > 0
	var chainChecked, chainReady, globalChecked, globalReady bool
	for _, key := range agentKeys {
		if roleID, ok := taskRoleOverrideProfileID(state.RoleProfiles, key); ok {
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

type commonTaskAgent interface {
	SetFindingRecorder(agent.FindingRecorder)
	SetCompactionWindowResolver(func() int)
	SetCompactionWindowCtxResolver(func(context.Context) int)
	SetNonStreaming(func() bool)
	SetMaxTokens(func() int)
	SetMidStreamRetry(func() (int, time.Duration))
	SetNoaEnabled(func() bool)
	SetRunTimeout(time.Duration)
	SetProxy(string, string)
	SetWebSearch(agent.WebSearchOpts)
	SetSummaryProvider(llm.Provider)
	SetReferenceDirsResolver(func() []db.ReferenceDir)
	SetSecretDenyFiles([]string)
}

func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		return bundle
	}
	mkRT := func(key string) *taskLLMRuntime { return &taskLLMRuntime{s: s, taskID: t.ID, agentKey: key} }
	goalRT, plannerRT, workerRT, mainRT := mkRT("goals"), mkRT("planner"), mkRT("worker"), mkRT("mainagent")
	tx, lessonsNonce, probeCache := s.sharedTranscriptStore(), agent.NewTaskNonce(), agent.NewTaskProbeCache()
	summaryProv, summaryModel, hasSummary := s.resolveEffectiveSummaryProvider()
	proxyAddr, proxyCA := s.m.ProxyAddrForTask(t.ID), s.m.ProxyCACert()
	configure := func(a commonTaskAgent, rt *taskLLMRuntime, key string) {
		a.SetFindingRecorder(s.findingRecorder())
		a.SetCompactionWindowResolver(rt.CompactionWindow)
		a.SetCompactionWindowCtxResolver(rt.CompactionWindowFor)
		a.SetNonStreaming(rt.nonStreaming)
		a.SetMaxTokens(rt.maxTokens)
		a.SetMidStreamRetry(rt.midStreamRetry)
		a.SetNoaEnabled(s.m.NoaCompactionEnabled)
		a.SetRunTimeout(time.Duration(s.agentRunSeconds(key)) * time.Second)
		a.SetProxy(proxyAddr, proxyCA)
		a.SetWebSearch(s.webSearchFor(key))
		a.SetReferenceDirsResolver(t.ReferenceDirsCopy)
		a.SetSecretDenyFiles(sensitiveArtexSecretFiles(s.keyDir, config.Path()))
		if hasSummary {
			a.SetSummaryProvider(summaryProv)
		}
	}
	wk := agent.NewWorker(workerRT, "task-router", s.m.dir, tx, workerRT.CompactionWindow(), s.agentMaxTurns("worker"))
	configure(wk, workerRT, "worker")
	wk.SetConstraintInject(s.constraintInjectWorker)
	wk.SetCharterResolver(t.EngagementCharter)
	wk.SetLessonsNonce(lessonsNonce)
	wk.SetProbeCache(probeCache)
	wk.SetTrafficOverviewProvider(s.trafficOverviewForTask)
	wk.SetResumeTrafficSyncProvider(s.resumeTrafficSyncForTask)
	wk.SetOnTechDiscovered(s.triggerSecragPackageEnrich)

	pl := agent.NewPlanner(plannerRT, "task-router", s.m.dir, tx, plannerRT.CompactionWindow(), s.agentMaxTurns("planner"))
	configure(pl, plannerRT, "planner")
	pl.SetStagnationKBProvider(s.lookupStagnationKBRefs)
	pl.SetKillWork(s.engine.KillWork)
	pl.SetSteerWork(s.engine.SteerWork)
	pl.SetOnIntentCreated(t.WakeWorkers)
	pl.SetConstraintInject(s.constraintInjectPlanner)
	pl.SetCharterResolver(t.EngagementCharter)
	pl.SetLessonsNonce(lessonsNonce)
	pl.SetTrafficOverviewProvider(s.trafficOverviewForTask)
	pl.SetOnTechDiscovered(s.triggerSecragPackageEnrich)
	pl.SetBountyEligibleHost(func(host string) bool {
		return s.m.IsBountyEligibleHostForTask(t, host)
	})
	if hasSummary {
		pl.SetCompactor(agent.NewCompactor(summaryProv, summaryModel))
	} else {
		pl.SetCompactor(agent.NewCompactor(plannerRT, "task-router"))
	}
	s.wireTaskLessons(t, wk, pl)

	main := agent.NewMainAgent(mainRT, "task-router", s.m.dir, tx, mainRT.CompactionWindow(), s.agentMaxTurns("mainagent"))
	configure(main, mainRT, "mainagent")
	main.SetSteerWork(s.engine.SteerWork)
	main.SetCharterResolver(t.EngagementCharter)
	main.SetTrafficOverviewProvider(s.trafficOverviewForTask)
	main.SetOnTechDiscovered(s.triggerSecragPackageEnrich)

	bundle := &taskAgentBundle{runtime: goalRT, plannerRuntime: plannerRT, workerRuntime: workerRT, mainRuntime: mainRT, pl: pl, wk: wk, main: main}
	s.taskAgents[t.ID] = bundle
	return bundle
}

func (s *Server) trafficOverviewForTask(ctx context.Context, taskID int64) agent.TrafficOverviewData {
	var out agent.TrafficOverviewData
	if s == nil || s.m == nil || taskID <= 0 {
		return out
	}
	if s.m.traffic != nil {
		if sum, err := s.m.traffic.TaskSurfaceSummary(strconv.FormatInt(taskID, 10), 12); err == nil && (len(sum.Hosts) > 0 || len(sum.Routes) > 0 || sum.TotalUniqueRoutes > 0) {
			routes := make([]agent.TrafficSurfaceRoute, 0, len(sum.Routes))
			for _, r := range sum.Routes {
				routes = append(routes, agent.TrafficSurfaceRoute{
					Host:        r.Host,
					Method:      r.Method,
					URLTemplate: r.URLTemplate,
					Statuses:    r.Statuses,
					Hits:        r.Hits,
					SampleID:    r.SampleID,
				})
			}
			out.SurfaceSummary = &agent.TrafficSurfaceSummary{
				Hosts:           sum.Hosts,
				UniqueTemplates: sum.TotalUniqueRoutes,
				Routes:          routes,
			}
		}
	}
	if snap := egress.Current().Snapshot(); len(snap) > 0 {
		taskHosts := map[string]bool{}
		addTaskHost := func(raw string) {
			if nh := hostWithoutPort(raw); nh != "" {
				taskHosts[nh] = true
			}
		}
		if out.SurfaceSummary != nil {
			for _, h := range out.SurfaceSummary.Hosts {
				addTaskHost(h)
			}
		}
		if s.m.assets != nil && taskID > 0 {
			if scopedHosts, err := s.m.assets.HostsByTaskWithSources(taskID); err == nil {
				for _, h := range scopedHosts {
					addTaskHost(h)
				}
			}
		}
		now := time.Now().UTC()
		var degraded []agent.TrafficEgressHealth
		for _, hn := range snap {
			status := ""
			var cooldownSec int
			switch {
			case hn.Quarantined:
				status = "quarantined"
				if t, err := time.Parse(time.RFC3339, hn.QuarantineUntil); err == nil {
					if rem := int(time.Until(t).Seconds()); rem > 0 {
						cooldownSec = rem
					}
				}
			case hn.BackoffUntil != "":
				status = "backoff"
				if t, err := time.Parse(time.RFC3339, hn.BackoffUntil); err == nil {
					if rem := int(t.Sub(now).Seconds()); rem > 0 {
						cooldownSec = rem
					}
				}
			case hn.MaxLimit > 0 && hn.CurLimit < hn.MaxLimit:
				status = "throttled"
			default:
				continue
			}
			if len(taskHosts) == 0 || !taskHosts[hostWithoutPort(hn.Host)] {
				continue
			}
			degraded = append(degraded, agent.TrafficEgressHealth{
				Host:             hn.Host,
				Status:           status,
				WAFVendor:        hn.WAFVendor,
				CurLimit:         hn.CurLimit,
				MaxLimit:         hn.MaxLimit,
				Rate403:          hn.Rate403,
				Rate429:          hn.Rate429,
				CooldownSec:      cooldownSec,
				QuarantineReason: hn.QuarantineReason,
			})
			if len(degraded) >= 8 {
				break
			}
		}
		if len(degraded) > 0 {
			out.EgressHealth = degraded
		}
	}
	if s.m.passiveIntel != nil && s.m.passiveIntel.engine != nil {
		if st := s.m.passiveIntel.engine.Stats(); st != nil {
			as := &agent.TrafficAnalyzerStats{
				Enqueued:       st.Enqueued.Load(),
				Analyzed:       st.Analyzed.Load(),
				SignalsEmitted: st.SignalsEmitted.Load(),
				Dropped:        st.Dropped.Load(),
				Timeouts:       st.Timeouts.Load(),
				DedupHits:      st.DedupHits.Load(),
			}
			if as.Enqueued > 0 || as.Analyzed > 0 || as.SignalsEmitted > 0 || as.Dropped > 0 || as.Timeouts > 0 || as.DedupHits > 0 {
				out.AnalyzerStats = as
				if as.Dropped > 0 || as.Timeouts > 0 {
					log.Printf("[passive-analyzer] task=%d enqueued=%d analyzed=%d signals=%d dropped=%d timeouts=%d",
						taskID, as.Enqueued, as.Analyzed, as.SignalsEmitted, as.Dropped, as.Timeouts)
				}
			}
		}
	}
	if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil && t.Guard != nil {
		if attrs := t.Guard.Attributions(); len(attrs) > 0 {
			out.GuardAttributions = attrs
		}
	}
	if s.m.pg == nil {
		return out
	}
	if profiles, err := s.m.pg.ListTaskAuthProfileSummaries(taskID); err == nil && len(profiles) > 0 {
		sessions := make([]agent.TrafficSessionSummary, 0, len(profiles))
		for _, p := range profiles {
			sessions = append(sessions, agent.TrafficSessionSummary{
				Name:   p.Name,
				Role:   p.Role,
				Domain: p.Domain,
				Status: p.Status,
			})
		}
		out.Sessions = sessions
	}
	if unconsumed, err := s.m.pg.CountUnconsumedOOBInteractions(taskID); err == nil && unconsumed > 0 {
		recent, _ := s.m.pg.ListOOBInteractions(taskID, "", true, 5)
		items := make([]agent.TrafficOOBInteraction, 0, len(recent))
		for _, r := range recent {
			items = append(items, agent.TrafficOOBInteraction{
				CorrID:          r.CorrID,
				Protocol:        r.Protocol,
				OriginTrafficID: r.OriginTrafficID,
				Param:           r.Param,
				VulnClass:       r.VulnClass,
				Summary:         r.Summary,
				ReceivedAt:      r.ReceivedAt.UTC().Format(time.RFC3339),
			})
		}
		out.OOB = &agent.TrafficOOBOverview{
			UnconsumedCount: unconsumed,
			Recent:          items,
		}
	}
	var names []string
	if rules, err := s.m.pg.ListTaskRewriteRules(taskID); err == nil {
		for _, r := range rules {
			if r.Enabled {
				names = append(names, r.Name)
			}
		}
	}
	if hooks, err := s.m.pg.ListTaskTamperHooks(taskID); err == nil {
		for _, h := range hooks {
			if h.Enabled {
				names = append(names, h.Name)
			}
		}
	}
	var tripNotices []string
	if hs := s.m.taskHookSet(taskID); hs != nil {
		for _, n := range hs.DrainTripNotices() {
			if msg := strings.TrimSpace(n.Message); msg != "" {
				tripNotices = append(tripNotices, msg)
			}
		}
	}
	if len(names) > 0 || len(tripNotices) > 0 {
		out.ActiveRewrites = &agent.TrafficRewritesOverview{
			Count:       len(names),
			Names:       names,
			TripNotices: tripNotices,
		}
	}
	if findings, err := s.m.pg.ListTaskFindingsWithTraffic(ctx, taskID); err == nil && len(findings) >= 2 {
		if chains := BuildExploitChainCandidates(findings); len(chains) > 0 {
			if len(chains) > 6 {
				chains = chains[:6]
			}
			out.ChainCandidates = chains
		}
	}
	if adv, err := s.AdvisoryCompanySurfaceMemoryForTask(ctx, taskID, 16); err == nil && adv != nil && len(adv.Entries) > 0 {
		items := make([]agent.SurfaceMemoryAdvisoryItem, 0, len(adv.Entries))
		for _, it := range adv.Entries {
			items = append(items, agent.SurfaceMemoryAdvisoryItem{
				Host:       it.Host,
				Endpoint:   it.Endpoint,
				Method:     it.Method,
				AuthRole:   it.AuthRole,
				Summary:    it.Summary,
				LastSeenAt: it.LastSeenAt,
			})
		}
		out.CompanySurfaceMemory = &agent.SurfaceMemoryAdvisory{
			CompanyID:     adv.CompanyID,
			ReadOnly:      true,
			AdvisoryOnly:  true,
			SuppressTests: false,
			MarksClean:    false,
			Policy:        adv.Policy,
			Notice:        adv.Notice,
			TTLDays:       adv.TTLDays,
			Entries:       items,
		}
	}
	return out
}

func hostWithoutPort(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(s, "[]")
}

func (s *Server) resumeTrafficSyncForTask(_ context.Context, in agent.ResumeTrafficSyncInput) string {
	if s == nil || s.m == nil || s.m.pg == nil || in.TaskID <= 0 {
		return ""
	}
	var notes []string
	if cnt, err := s.m.pg.CountUnconsumedOOBInteractions(in.TaskID); err == nil && cnt > 0 {
		notes = append(notes, fmt.Sprintf("%d unconsumed OOB callback(s) arrived — call traffic_oob(action='poll') to inspect", cnt))
	}
	if profiles, err := s.m.pg.ListTaskAuthProfileSummaries(in.TaskID); err == nil {
		var staleNames []string
		for _, p := range profiles {
			if p.Status == "stale" || p.Status == "failed" {
				staleNames = append(staleNames, fmt.Sprintf("%s (%s)", p.Name, p.Status))
			}
		}
		if len(staleNames) > 0 {
			notes = append(notes, "stale/failed auth profiles: "+strings.Join(staleNames, ", ")+" — verify or refresh via traffic_session")
		}
	}
	if !in.HasTrafficHistory && s.m.traffic != nil && s.m.TrafficEnabled() {
		if sum, err := s.m.traffic.TaskSurfaceSummary(strconv.FormatInt(in.TaskID, 10), 4); err == nil && sum.TotalUniqueRoutes > 0 {
			notes = append(notes, fmt.Sprintf("native traffic suite active with %d captured endpoint template(s) across %s — prefer traffic_sitemap/traffic_search/traffic_replay", sum.TotalUniqueRoutes, strings.Join(sum.Hosts, ", ")))
		}
	}
	if len(notes) == 0 {
		return ""
	}
	return strings.Join(notes, "; ")
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt != nil && s.m != nil {
		if task, ok := s.m.Task(strconv.FormatInt(pt.ID, 10)); ok {
			task.setLLMStateFromDB(pt)
		}
	}
}
func (s *Server) llmAuditProfilePtr(id *int64) *llmAuditProfile {
	if id == nil {
		return nil
	}
	return s.llmAuditProfile(*id)
}
func marshalLLMAudit(mode, reason string, prev, next *llmAuditProfile) json.RawMessage {
	b, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{Mode: mode, Reason: reason, Previous: prev, Next: next}})
	return b
}
func (s *Server) emitTaskLLMTransition(t *Task, tr db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	prev, next := s.llmAuditProfile(tr.PreviousProfileID), s.llmAuditProfilePtr(tr.NextProfileID)
	mode, kind, summary := "automatic", "llm_switch", fmt.Sprintf("%s quota exhausted", llmAuditProfileLabel(prev))
	if next != nil {
		summary += fmt.Sprintf(", subsequent calls switched to %s", llmAuditProfileLabel(next))
	} else {
		mode, kind, summary = "exhausted", "llm_failover", summary+", profile chain exhausted"
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: kind, IsError: tr.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: marshalLLMAudit(mode, cause.Error(), prev, next)})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}
func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	if p, err := s.m.pg.ProfileByID(id); err == nil && p != nil {
		return &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
	}
	return &llmAuditProfile{ID: id, Name: fmt.Sprintf("profile #%d", id)}
}
func llmAuditProfileLabel(p *llmAuditProfile) string {
	if p == nil {
		return "default profile"
	}
	name := p.Name
	if name == "" {
		name = fmt.Sprintf("profile #%d", p.ID)
	}
	var detail []string
	if p.Format != "" {
		detail = append(detail, p.Format)
	}
	if p.Model != "" {
		detail = append(detail, p.Model)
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
	prev, next := s.llmAuditProfilePtr(previousID), s.llmAuditProfilePtr(nextID)
	summary := fmt.Sprintf("user manually switched the task LLM from %s to %s", llmAuditProfileLabel(prev), llmAuditProfileLabel(next))
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: marshalLLMAudit("manual", "user manually switched the task LLM", prev, next)})
}
