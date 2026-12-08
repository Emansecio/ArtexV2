package agent

import (
	"strings"
	"sync"

	"github.com/Autumn-27/norma/harness"
)

var (
	wrapupHooksMu                  sync.RWMutex
	wrapupOverride                 func(agentKey string) (string, bool)
	wrapupMaxTurnsOverride         func(agentKey string) (int, bool)
	wrapupTaskTimeoutOverride      func(agentKey string) (string, bool)
	wrapupTaskTimeoutTurnsOverride func(agentKey string) (int, bool)
)

func SetWrapupOverride(f func(agentKey string) (string, bool)) {
	wrapupHooksMu.Lock()
	wrapupOverride = f
	wrapupHooksMu.Unlock()
}
func WrapupOverride() func(agentKey string) (string, bool) {
	wrapupHooksMu.RLock()
	defer wrapupHooksMu.RUnlock()
	return wrapupOverride
}
func SetWrapupMaxTurnsOverride(f func(agentKey string) (int, bool)) {
	wrapupHooksMu.Lock()
	wrapupMaxTurnsOverride = f
	wrapupHooksMu.Unlock()
}
func WrapupMaxTurnsOverride() func(agentKey string) (int, bool) {
	wrapupHooksMu.RLock()
	defer wrapupHooksMu.RUnlock()
	return wrapupMaxTurnsOverride
}
func SetWrapupTaskTimeoutOverride(f func(agentKey string) (string, bool)) {
	wrapupHooksMu.Lock()
	wrapupTaskTimeoutOverride = f
	wrapupHooksMu.Unlock()
}
func WrapupTaskTimeoutOverride() func(agentKey string) (string, bool) {
	wrapupHooksMu.RLock()
	defer wrapupHooksMu.RUnlock()
	return wrapupTaskTimeoutOverride
}
func SetWrapupTaskTimeoutTurnsOverride(f func(agentKey string) (int, bool)) {
	wrapupHooksMu.Lock()
	wrapupTaskTimeoutTurnsOverride = f
	wrapupHooksMu.Unlock()
}
func WrapupTaskTimeoutTurnsOverride() func(agentKey string) (int, bool) {
	wrapupHooksMu.RLock()
	defer wrapupHooksMu.RUnlock()
	return wrapupTaskTimeoutTurnsOverride
}

const (
	genericWrapupTurns        = 3
	plannerWrapUpDefault      = "Your turn budget for THIS planning round is about to run out — note that only [this round] ends; the system will wake you again as the situation changes to keep planning, the task is not terminated, and you don't need to converge the whole plan here. Land the conclusions this round has already figured out — don't let this round go to waste — but [don't force intents just for the wrap-up] (0 intents this round is still a perfectly normal outcome): (1) if you've identified exploration directions [due for dispatch now], submit them with one add_intent batch call (don't sit on ones you've figured out); (2) for goals proven met by some finding/fact, call prove_goal to mark met (don't miss any); (3) if you've identified a serial exploit chain needing steps, record it with TodoWrite so you can continue dispatching at the next wake. Finish the round directly when done; no summary text needed."
	mainAgentWrapUpDefault    = "Your turn budget is about to run out and this interaction is about to end. Do not start any new exploration/operation. Please summarize for the user **in a single standalone sentence of plain text**: current progress, key conclusions, and the suggested next step."
	genericWrapUpDefault      = "You are about to be terminated because your budget is exhausted. First write back completed-but-unpersisted results, then summarize **in a single standalone sentence of plain text** what you did and which key conclusions you reached (this sentence is shown as this run's result)."
	workerTaskTimeoutDefault  = "**The entire task has reached its timeout limit and is about to end** (not your run's budget — the whole engagement is out of time). This is the last chance: (1) write back [ALL] content you've identified but not yet persisted — new assets with insert_assets, exploration conclusions/facts with record_fact, confirmed findings with report_finding; (2) do not start any new commands/probes; (3) **finally, in a single standalone sentence of plain text** summarize your key conclusions on this intent."
	plannerTaskTimeoutDefault = "**The entire task has reached its timeout limit and is about to end** (not this round — the whole task terminates). Based on the current [full] set of facts and findings, make the final goal judgment: for goals proven met by evidence, call prove_goal to mark met (don't miss any). **Do not generate any new intents** (any intent dispatched now won't be executed). Conclude once judged; no summary text needed."
)

var (
	wrapupDefaults            = map[string]string{"worker": settleWrapUpPrompt, "planner": plannerWrapUpDefault, "mainagent": mainAgentWrapUpDefault}
	wrapupTurnDefaults        = map[string]int{"worker": 3, "planner": 3, "mainagent": 3}
	taskTimeoutWrapupDefaults = map[string]string{"worker": workerTaskTimeoutDefault, "planner": plannerTaskTimeoutDefault}
)

func WrapupDefault(agentKey string) string {
	if d, ok := wrapupDefaults[agentKey]; ok {
		return d
	}
	return genericWrapUpDefault
}

func WrapupTurnsDefault(agentKey string) int {
	if n, ok := wrapupTurnDefaults[agentKey]; ok {
		return n
	}
	return genericWrapupTurns
}

func TaskTimeoutWrapupDefault(agentKey string) string { return taskTimeoutWrapupDefaults[agentKey] }

func resolveWrapup(agentKey string) string {
	if fn := WrapupOverride(); fn != nil {
		if t, ok := fn(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return WrapupDefault(agentKey)
}

func resolveWrapupTurns(agentKey string) int {
	if fn := WrapupMaxTurnsOverride(); fn != nil {
		if v, ok := fn(agentKey); ok && v > 0 {
			return v
		}
	}
	return WrapupTurnsDefault(agentKey)
}

func resolveTaskTimeoutWrapup(agentKey string) string {
	if fn := WrapupTaskTimeoutOverride(); fn != nil {
		if t, ok := fn(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return TaskTimeoutWrapupDefault(agentKey)
}

func resolveTaskTimeoutTurns(agentKey string) int {
	if fn := WrapupTaskTimeoutTurnsOverride(); fn != nil {
		if v, ok := fn(agentKey); ok && v > 0 {
			return v
		}
	}
	return resolveWrapupTurns(agentKey)
}

func wrapupSettlement(agentKey string, disabledTools []string) *harness.Settlement {
	return &harness.Settlement{Prompt: resolveWrapup(agentKey), DisabledTools: disabledTools, MaxTurns: resolveWrapupTurns(agentKey)}
}

func wrapupSettlementForTask(agentKey string, disabledTools []string, clamped bool) *harness.Settlement {
	perRun := resolveWrapup(agentKey)
	st := &harness.Settlement{Prompt: perRun, DisabledTools: disabledTools, MaxTurns: resolveWrapupTurns(agentKey)}
	if clamped {
		if tt := resolveTaskTimeoutWrapup(agentKey); tt != "" {
			st.PromptByReason = map[harness.TerminalReason]string{harness.ReasonTimeout: tt, harness.ReasonMaxTurns: perRun}
			st.MaxTurns = resolveTaskTimeoutTurns(agentKey)
		}
	}
	return st
}
