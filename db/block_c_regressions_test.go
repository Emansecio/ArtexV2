package db

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestGlobalRewriteAndHookMutationsRejectTaskScopedAndQuotaIgnoresExpired(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("c4 scoped rewrite/hook test", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	rule, err := d.CreateTaskRewriteRule(task.ID, TrafficRewriteRule{
		Name: "task-rule", Enabled: true, Phase: "request", Priority: 1,
		Matchers: json.RawMessage(`{}`), Actions: json.RawMessage(`[]`),
	})
	if err != nil {
		t.Fatalf("CreateTaskRewriteRule: %v", err)
	}
	if _, err := d.UpdateTrafficRewriteRule(rule.ID, func(s TrafficRewriteRule) (TrafficRewriteRule, error) { return s, nil }); !errors.Is(err, ErrTaskScopedRule) {
		t.Fatalf("UpdateTrafficRewriteRule on task rule = %v, want ErrTaskScopedRule", err)
	}
	if err := d.ToggleTrafficRewriteRule(rule.ID, false); !errors.Is(err, ErrTaskScopedRule) {
		t.Fatalf("ToggleTrafficRewriteRule on task rule = %v, want ErrTaskScopedRule", err)
	}
	if err := d.DeleteTrafficRewriteRule(rule.ID); !errors.Is(err, ErrTaskScopedRule) {
		t.Fatalf("DeleteTrafficRewriteRule on task rule = %v, want ErrTaskScopedRule", err)
	}

	hook, err := d.CreateTaskTamperHook(task.ID, TrafficTamperHook{
		Name: "task-hook", Enabled: true, Phase: "request", Priority: 1,
		Matchers: json.RawMessage(`{}`), Source: "def on_request(req): pass",
	})
	if err != nil {
		t.Fatalf("CreateTaskTamperHook: %v", err)
	}
	if _, err := d.UpdateTrafficTamperHook(hook.ID, func(s TrafficTamperHook) (TrafficTamperHook, error) { return s, nil }); !errors.Is(err, ErrTaskScopedRule) {
		t.Fatalf("UpdateTrafficTamperHook on task hook = %v, want ErrTaskScopedRule", err)
	}
	if err := d.ToggleTrafficTamperHook(hook.ID, false); !errors.Is(err, ErrTaskScopedRule) {
		t.Fatalf("ToggleTrafficTamperHook on task hook = %v, want ErrTaskScopedRule", err)
	}
	if _, err := d.RollbackTrafficTamperHook(hook.ID, 1); !errors.Is(err, ErrTaskScopedRule) {
		t.Fatalf("RollbackTrafficTamperHook on task hook = %v, want ErrTaskScopedRule", err)
	}
	if err := d.DeleteTrafficTamperHook(hook.ID); !errors.Is(err, ErrTaskScopedRule) {
		t.Fatalf("DeleteTrafficTamperHook on task hook = %v, want ErrTaskScopedRule", err)
	}

	// Expired task rules must not count toward MaxTaskRewriteRules.
	past := time.Now().Add(-1 * time.Hour)
	for i := 0; i < MaxTaskRewriteRules; i++ {
		if _, err := d.CreateTaskRewriteRule(task.ID, TrafficRewriteRule{
			Name: "expired-rule", Enabled: true, Phase: "request", Priority: 10,
			ExpiresAt: &past, Matchers: json.RawMessage(`{}`), Actions: json.RawMessage(`[]`),
		}); err != nil {
			t.Fatalf("insert expired rule #%d failed (expired counted against quota): %v", i, err)
		}
	}
}
