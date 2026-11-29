package agent

import (
	"context"
	"slices"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestMainAgentAndPlannerDeferExecutionBuiltins(t *testing.T) {
	t.Setenv("ARTEX_DEFER_BUILTIN_TOOLS", "1")
	dir := t.TempDir()
	base := withWebFetch(context.Background(), defaultTools(dir), "", "")

	mainDef := deferBuiltinTools(base, DeferredInfo{Unlock: actool.NewUnlockSet()}, mainagentDeferredBuiltins)
	for _, name := range []string{"Bash", "WebFetch", "Write", "Edit"} {
		if !slices.Contains(mainDef.Deferred, name) {
			t.Errorf("mainagent should defer %q, deferred=%v", name, mainDef.Deferred)
		}
		if !mainDef.Unlock.Has(name) {
			t.Errorf("mainagent deferred %q should remain unlocked for on-demand use", name)
		}
	}

	planDef := deferBuiltinTools(base, DeferredInfo{Unlock: actool.NewUnlockSet()}, plannerDeferredBuiltins)
	for _, name := range []string{"Bash", "WebFetch", "Write", "Edit", "MultiEdit", "Glob", "Grep", "sleep"} {
		if !slices.Contains(planDef.Deferred, name) {
			t.Errorf("planner should defer %q, deferred=%v", name, planDef.Deferred)
		}
		if !planDef.Unlock.Has(name) {
			t.Errorf("planner deferred %q should remain unlocked for round-1 fallback", name)
		}
	}
}

func TestPlannerPruneHookBlocksDeferredExecTools(t *testing.T) {
	h := &plannerPruneHook{}
	for _, name := range []string{"Bash", "WebFetch", "Write", "Edit", "Grep"} {
		blocked, msg, _ := h.PreToolUse(context.Background(), name, []byte(`{}`))
		if !blocked || msg == "" {
			t.Errorf("plannerPruneHook should block %q after facts exist", name)
		}
	}
	if blocked, _, _ := h.PreToolUse(context.Background(), "add_intent", []byte(`{}`)); blocked {
		t.Error("plannerPruneHook must allow add_intent")
	}
}
