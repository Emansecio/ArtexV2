package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/hook"
)

const (
	defaultWatchdogCheckInterval  = 60 * time.Second
	defaultWatchdogStallLimit     = 10 * time.Minute
	wafStepDownCooldown           = 5 * time.Minute
	defaultTerminalCleanupReserve = 45 * time.Second
)

func (e *Engine) watchdogTiming() (checkInterval, stallLimit time.Duration) {
	checkInterval = defaultWatchdogCheckInterval
	if e.watchdogCheckOverride > 0 {
		checkInterval = e.watchdogCheckOverride
	} else if raw := strings.TrimSpace(os.Getenv("ARTEX_WATCHDOG_CHECK_SEC")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			checkInterval = time.Duration(n) * time.Second
		}
	}
	stallLimit = defaultWatchdogStallLimit
	if e.watchdogStallOverride > 0 {
		stallLimit = e.watchdogStallOverride
	} else if raw := strings.TrimSpace(os.Getenv("ARTEX_WATCHDOG_STALL_MIN")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			if n <= 0 {
				return checkInterval, 0
			}
			stallLimit = time.Duration(n) * time.Minute
		}
	}
	return checkInterval, stallLimit
}

func (e *Engine) lastActivityTime(taskID string) time.Time {
	if v, ok := e.lastAct.Load(taskID); ok {
		if sec, ok := v.(int64); ok && sec > 0 {
			return time.Unix(sec, 0)
		}
	}
	return time.Time{}
}

// autonomousWatchdogLoop monitors an unattended running task for sustained
// silence (stalled planner/workers or exhausted retries) and triggers automatic
// recovery without human intervention.
func (e *Engine) autonomousWatchdogLoop(ctx context.Context, t *Task) {
	checkInterval, stallLimit := e.watchdogTiming()
	if stallLimit <= 0 {
		return
	}
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	consecutiveRecoveries := 0
	var lastRecoveryAt time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if e.m == nil || !e.m.UnattendedMode() {
				consecutiveRecoveries = 0
				lastRecoveryAt = time.Time{}
				continue
			}
			if e.IsPaused(t.ID) || e.isSettling(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
				consecutiveRecoveries = 0
				lastRecoveryAt = time.Time{}
				continue
			}
			last := e.lastActivityTime(t.ID)
			if last.IsZero() {
				continue
			}
			// Only reset consecutive recovery count when real non-watchdog activity
			// happened strictly after the previous recovery's emit/touch window.
			if !lastRecoveryAt.IsZero() && last.After(lastRecoveryAt.Add(2*time.Second)) {
				consecutiveRecoveries = 0
			}
			ref := last
			if !lastRecoveryAt.IsZero() && lastRecoveryAt.After(ref) {
				ref = lastRecoveryAt
			}
			if time.Since(ref) < stallLimit {
				continue
			}
			if t.Store == nil {
				continue
			}
			hasGoal, err := t.Store.HasOpenGoal()
			if err != nil || !hasGoal {
				continue
			}
			consecutiveRecoveries++
			e.recoverStalledTaskOnce(t, time.Since(ref).Round(time.Second), consecutiveRecoveries)
			lastRecoveryAt = time.Now()
		}
	}
}

func (e *Engine) recoverStalledTaskOnce(t *Task, silentFor time.Duration, recoveryCount int) {
	summary := fmt.Sprintf("[watchdog] no task progress for %v (attempt %d); triggering autonomous recovery", silentFor, recoveryCount)
	log.Printf("[watchdog] task %s: %s", t.ID, summary)
	e.emitActivity(t, db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: summary,
	})
	hasQuotaBlocked := false
	if t.Store != nil {
		if qItems, qErr := t.Store.ListBlockedIntentsByReason(db.IntentBlockedLLMQuota); qErr == nil && len(qItems) > 0 {
			hasQuotaBlocked = true
		}
	}
	// Attempt LLM chain recovery before reopening quota-blocked intents so
	// reopened intents do not immediately hit an exhausted/tripped profile.
	if (hasQuotaBlocked || recoveryCount >= 2) && e.recoverTaskChain != nil {
		if rotated := e.recoverTaskChain(t); rotated {
			log.Printf("[watchdog] task %s: rotated/recovered LLM chain after stall", t.ID)
			e.emitActivity(t, db.Activity{
				Worker:  "system",
				Kind:    "text",
				Summary: "[watchdog] rotated active LLM profile after sustained stall",
			})
		}
	}
	if t.Store != nil {
		_, _ = t.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMTransient)
	}
	// Quota-blocked intents are only reopened when a healthy/recovered profile
	// is available, never on permanent billing/credit errors, and subject to ceiling.
	e.reopenQuotaBlockedIntentsNow(t)
	e.touch(t.ID)
	t.WakeWorkers()
	t.Notify()
}

// bindEgressQuarantine registers the Engine as listener for egress WAF/timeout
// quarantine transitions so unattended tasks adapt stealth automatically.
func (e *Engine) bindEgressQuarantine() {
	if e == nil {
		return
	}
	egress.Current().SetOnQuarantine(e.handleEgressQuarantine)
}

func (e *Engine) handleEgressQuarantine(host, reason string) {
	if e == nil || e.m == nil || reason != "waf_challenge_burst" {
		return
	}
	newProfile := egress.CurrentProfile().Name
	if e.m.UnattendedMode() {
		e.wafStepDownMu.Lock()
		canStep := e.lastWafStepDown.IsZero() || time.Since(e.lastWafStepDown) >= wafStepDownCooldown
		if canStep {
			if oldName, stepped, changed := egress.StepDownProfile(); changed {
				e.lastWafStepDown = time.Now()
				newProfile = stepped
				log.Printf("[stealth] WAF challenge burst on %s: automatically stepped down noise profile %s -> %s", host, oldName, stepped)
			}
		}
		e.wafStepDownMu.Unlock()
	}
	e.m.mu.RLock()
	tasks := make([]*Task, 0, len(e.m.tasks))
	for _, t := range e.m.tasks {
		tasks = append(tasks, t)
	}
	e.m.mu.RUnlock()
	for _, t := range tasks {
		if t == nil || t.Store == nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
			continue
		}
		if !e.taskTargetsHost(t, host) {
			continue
		}
		dedupKey := t.ID + "\x00" + strings.ToLower(strings.TrimSpace(host))
		if _, already := e.wafNotified.LoadOrStore(dedupKey, true); already {
			continue
		}
		payload := map[string]any{
			"summary": fmt.Sprintf("WAF challenge burst detected on %s; active noise profile is %q. Switch to low-rate evasion payloads and avoid parallel brute force.", host, newProfile),
			"host":    host,
			"reason":  reason,
			"profile": newProfile,
		}
		if _, err := t.Store.AddNode(db.KindFact, payload, 8, "confirmed", "waf_stealth", nil); err != nil {
			e.wafNotified.Delete(dedupKey)
			log.Printf("[stealth] task %s record waf_stealth fact for %s failed: %v", t.ID, host, err)
			continue
		}
		t.Notify()
	}
}

func (e *Engine) clearWafNotifiedForTask(taskID string) {
	if e == nil || taskID == "" {
		return
	}
	prefix := taskID + "\x00"
	e.wafNotified.Range(func(k, _ any) bool {
		if ks, ok := k.(string); ok && strings.HasPrefix(ks, prefix) {
			e.wafNotified.Delete(k)
		}
		return true
	})
}

func (e *Engine) clearTaskEgressState(taskID string) {
	if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && id > 0 {
		egress.Current().SetTaskAuthMaxAttempts(id, 0)
	}
}

// applyCharterEgressCap restores per-task auth attempt caps onto the in-memory
// egress governor when a task starts or resumes after a server restart.
func applyCharterEgressCap(t *Task) {
	if t == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	c := t.EngagementCharter()
	maxAuth := c.MaxAuthAttempts
	if maxAuth <= 0 {
		texts := append([]string{t.Goal, t.Description}, c.TestingBounds...)
		maxAuth = extractMaxAuthAttemptsFromText(texts...)
	}
	egress.Current().SetTaskAuthMaxAttempts(taskID, maxAuth)
}

func (e *Engine) taskTargetsHost(t *Task, host string) bool {
	if t == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndex(h, ":"); idx > 0 && !strings.Contains(h, "]") {
		h = h[:idx]
	}
	if h == "" {
		return false
	}
	c := t.EngagementCharter()
	for _, entry := range c.InScope {
		if charterHostMatches(h, entry) {
			return true
		}
	}
	if containsHostBoundary(strings.ToLower(t.Goal), h) || containsHostBoundary(strings.ToLower(t.Description), h) {
		return true
	}
	if e.m != nil && e.m.assets != nil {
		if tid, err := strconv.ParseInt(t.ID, 10, 64); err == nil && tid > 0 {
			if assets, aerr := e.m.assets.QueryByTask(tid, h, 1, 0); aerr == nil && len(assets) > 0 {
				return true
			}
		}
	}
	return false
}

func containsHostBoundary(haystack, host string) bool {
	if haystack == "" || host == "" {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], host)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(host)
		leftOK := true
		if start > 0 {
			r, _ := utf8.DecodeLastRuneInString(haystack[:start])
			leftOK = !isHostChar(r)
		}
		rightOK := true
		if end < len(haystack) {
			r, _ := utf8.DecodeRuneInString(haystack[end:])
			rightOK = !isHostChar(r)
		}
		if leftOK && rightOK {
			return true
		}
		_, step := utf8.DecodeRuneInString(haystack[start:])
		offset = start + max(step, 1)
		if offset >= len(haystack) {
			return false
		}
	}
}

func isHostChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '.' || r == '_'
}

// recordExhaustedHandoff persists a compact dead-end summary fact when an intent
// ends exhausted without writing any facts or findings, preventing follow-up
// workers from repeating identical dead-end probes.
func (e *Engine) recordExhaustedHandoff(t *Task, intentID int64, wrote agent.WriteCounts) {
	if t == nil || t.Store == nil || intentID <= 0 || wrote.Facts > 0 || wrote.Findings > 0 {
		return
	}
	out, err := t.Store.WorkerOutputText(intentID)
	if err != nil {
		return
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return
	}
	if r := []rune(trimmed); len(r) > 600 {
		trimmed = string(r[:600]) + "..."
	}
	payload := map[string]any{
		"summary":   fmt.Sprintf("Intent #%d exhausted without persisting facts/findings. Last worker summary (avoid repeating dead ends): %s", intentID, trimmed),
		"intent_id": intentID,
		"source":    "exhausted_handoff",
	}
	if id, aerr := t.Store.AddNode(db.KindFact, payload, 6, "confirmed", "exhausted_handoff", nil); aerr == nil && id > 0 {
		_ = t.Store.Link(intentID, db.RelYields, id)
	}
}

// maybeScheduleAutonomousCleanup schedules at most one final cleanup intent when
// the task's charter requires CleanupOnFinish and active planted artifacts exist.
func (e *Engine) maybeScheduleAutonomousCleanup(t *Task) bool {
	if t == nil || t.Store == nil {
		return false
	}
	if !t.EngagementCharter().CleanupOnFinish {
		return false
	}
	// Run at most once per task so failed cleanups can never loop infinitely.
	// While the cleanup intent is still open or claimed, keep the task open so
	// the planner cannot prematurely close and cancel the running cleanup worker.
	// Once it has reached a terminal state, emit an explicit warning if active
	// planted artifacts remain.
	if existing, err := t.Store.FindLatestNodeByOrigin(db.KindIntent, "autonomous_cleanup"); err == nil && existing != nil {
		if existing.State == "open" || existing.State == "claimed" || existing.State == "running" {
			return true
		}
		if remaining := activePlantedArtifacts(t.Store); len(remaining) > 0 {
			if warned, werr := t.Store.FindLatestNodeByOrigin(db.KindFact, "autonomous_cleanup_warning"); werr == nil && warned == nil {
				var remLines []string
				for _, a := range remaining {
					remLines = append(remLines, fmt.Sprintf("node#%d [%s] host=%s location=%s", a.NodeID, a.Kind, a.Host, a.Location))
				}
				msg := fmt.Sprintf("WARNING: autonomous cleanup intent #%d finished with %d planted artifact(s) still active — manual cleanup required: %s", existing.ID, len(remaining), strings.Join(remLines, "; "))
				_, _ = t.Store.AddNode(db.KindFact, map[string]any{
					"summary":             msg,
					"cleanup_intent_id":   existing.ID,
					"remaining_artifacts": len(remaining),
				}, 10, "confirmed", "autonomous_cleanup_warning", nil)
				e.emitActivity(t, db.Activity{
					Worker:  "system",
					Kind:    "text",
					Summary: msg,
				})
				log.Printf("[cleanup] task %s: %s", t.ID, msg)
			}
		}
		return false
	}
	artifacts := activePlantedArtifacts(t.Store)
	if len(artifacts) == 0 {
		return false
	}
	var lines []string
	for _, a := range artifacts {
		line := fmt.Sprintf("- node#%d [%s] host=%s location=%s", a.NodeID, a.Kind, a.Host, a.Location)
		if a.CleanupCmd != "" {
			line += " cleanup_cmd=" + a.CleanupCmd
		}
		lines = append(lines, line)
	}
	intentText := "Autonomous pre-close cleanup: remove all active planted artifacts recorded during this engagement, verify removal, and call mark_artifact_cleaned for each item:\n" + strings.Join(lines, "\n")
	payload := map[string]any{
		"summary": fmt.Sprintf("Autonomous pre-close cleanup (%d active planted artifact(s))", len(artifacts)),
		"text":    intentText,
		"mode":    agent.IntentModeActiveVerification,
	}
	id, err := t.Store.AddIntent(payload, 10, nil, "autonomous_cleanup")
	if err != nil || id <= 0 {
		log.Printf("[cleanup] task %s create autonomous cleanup intent failed: %v", t.ID, err)
		return false
	}
	e.emitActivity(t, db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("Scheduled autonomous cleanup intent #%d for %d active planted artifact(s)", id, len(artifacts)),
	})
	t.WakeWorkers()
	return true
}

func (e *Engine) terminalCleanupReserve() time.Duration {
	if e != nil && e.terminalCleanupReserveOverride > 0 {
		return e.terminalCleanupReserveOverride
	}
	return defaultTerminalCleanupReserve
}

// runTerminalAutonomousCleanup schedules and executes the one-shot autonomous
// cleanup intent with a short bounded time/budget reserve across non-goal-met
// terminal exit paths (timeout, budget, stop-loss) whenever Charter.CleanupOnFinish
// is enabled. Because maybeScheduleAutonomousCleanup runs at most once per task,
// this never loops even if cleanup fails or leaves artifacts behind.
func (e *Engine) runTerminalAutonomousCleanup(parentCtx context.Context, t *Task, exitKind string) bool {
	if e == nil || t == nil || t.Store == nil || e.IsDeleting(t.ID) {
		return false
	}
	if !e.maybeScheduleAutonomousCleanup(t) {
		return false
	}
	cleanupIntent, err := t.Store.FindLatestNodeByOrigin(db.KindIntent, "autonomous_cleanup")
	if err != nil || cleanupIntent == nil {
		return false
	}
	if cleanupIntent.State != "open" {
		// Cleanup is already claimed/running or terminal; never duplicate or loop.
		return false
	}
	_, worker := e.snapshotFor(t)
	if worker == nil {
		log.Printf("[cleanup] task %s (%s): worker unavailable for terminal cleanup intent #%d; marking exhausted", t.ID, exitKind, cleanupIntent.ID)
		_, _ = t.Store.CompareAndSetIntentState(cleanupIntent.ID, "open", "exhausted")
		_ = e.maybeScheduleAutonomousCleanup(t)
		return true
	}
	token, err := t.Store.ClaimIntentToken(cleanupIntent.ID, "cleanup")
	if err != nil || token == "" {
		log.Printf("[cleanup] task %s (%s): failed to claim terminal cleanup intent #%d: %v", t.ID, exitKind, cleanupIntent.ID, err)
		return false
	}
	if !e.beginTaskOperation(t.ID) {
		_ = t.Store.SettleIntentClaim(cleanupIntent.ID, token, "exhausted")
		_ = e.maybeScheduleAutonomousCleanup(t)
		return true
	}
	defer e.decInflight(t.ID)

	reserve := e.terminalCleanupReserve()
	baseCtx := parentCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	// Detach from task loop cancellation (e.g. stop-loss retireTaskLoops) while
	// keeping a strict short reserve deadline so terminal cleanup can run cleanly.
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), reserve)
	defer cancel()

	em := e.newTaskEmitter(t)
	defer em.flush()
	iid := cleanupIntent.ID
	taskEmit := func(a db.Activity) { nid := iid; a.NodeID, a.Worker = &nid, "cleanup"; em.emit(a) }
	cleanCtx = e.attachDeltaSink(cleanCtx, t.ID, "cleanup", &iid)
	cleanWait := intercept.DefaultTargetWaitBound
	if e.m != nil && e.m.UnattendedMode() {
		cleanWait = 0
	}
	cleanCtx = intercept.WithTargetScope(
		intercept.WithTaskContext(cleanCtx, t.ID, fmt.Sprintf("cleanup · #%d", iid), taskEmit),
		t.targetScope(cleanWait),
	)
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	var assets *db.AssetStore
	var enricher *enrich.Engine
	if e.m != nil {
		assets = e.m.assets
		enricher = e.m.enrich
	}
	var guardHooks *hook.Registry
	if t.Guard != nil {
		guardHooks = t.Guard.Hooks()
	}
	if guardHooks == nil {
		guardHooks = hook.NewRegistry()
	}
	log.Printf("[cleanup] task %s (%s): running terminal cleanup intent #%d with %s reserve", t.ID, exitKind, iid, reserve)
	e.BeginLLMCall(t.ID)
	reason, _, runErr := worker.Execute(cleanCtx, "cleanup", wTaskID, assets, t.Store, cleanupIntent, guardHooks, taskEmit, enricher, nil)
	e.EndLLMCall(t.ID)

	state := "done"
	switch {
	case runErr != nil || reason == harness.ReasonRefusal:
		state = "blocked"
	case reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout || cleanCtx.Err() != nil:
		state = "exhausted"
	}
	if serr := t.Store.SettleIntentClaim(iid, token, state); serr != nil {
		log.Printf("[cleanup] task %s (%s): settle terminal cleanup intent #%d (%s) failed: %v", t.ID, exitKind, iid, state, serr)
	}
	// Re-invoke once so remaining active artifacts emit an explicit warning and
	// confirm that cleanup will not be re-scheduled.
	_ = e.maybeScheduleAutonomousCleanup(t)
	return true
}

type plantedArtifactSummary struct {
	NodeID     int64
	Kind       string
	Host       string
	Location   string
	CleanupCmd string
}

func activePlantedArtifacts(ts *db.ExplorationStore) []plantedArtifactSummary {
	nodes, err := ts.ListNodesByOrigin(db.KindFact, "planted_artifact", 500)
	if err != nil {
		return nil
	}
	var out []plantedArtifactSummary
	for _, n := range nodes {
		var p struct {
			Kind       string `json:"artifact_kind"`
			Host       string `json:"host"`
			Location   string `json:"location"`
			CleanupCmd string `json:"cleanup_cmd"`
			Status     string `json:"status"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(p.Status), "cleaned") {
			continue
		}
		out = append(out, plantedArtifactSummary{
			NodeID:     n.ID,
			Kind:       p.Kind,
			Host:       p.Host,
			Location:   p.Location,
			CleanupCmd: p.CleanupCmd,
		})
	}
	return out
}
