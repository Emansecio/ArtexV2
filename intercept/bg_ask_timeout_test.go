package intercept

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestHandleAskAppliesBackgroundTimeoutCap(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("ARTEX_PG_DSN not configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	t.Setenv("ARTEX_BG_ASK_TIMEOUT_SEC", "1")
	ic := New(d)
	ic.SetAskTimeoutUnitForTest(30 * time.Millisecond)

	ctx := WithTaskContext(context.Background(), "bg-timeout-test", "worker", nil)
	dec := Decision{
		Action:         "ask",
		RuleName:       "test-unbounded-ask",
		Message:        "approval needed",
		TimeoutEnabled: false,
		TimeoutAction:  "allow", // background safety cap must force fail-closed "deny"
	}

	start := time.Now()
	allowed := ic.HandleAsk(ctx, 0, dec, "create_skill", []byte(`{"name":"demo"}`))
	elapsed := time.Since(start)

	if allowed {
		t.Fatal("background ask safety cap must fail closed (allowed=false)")
	}
	if elapsed < 20*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("unexpected wait duration %v (want ~1s)", elapsed)
	}

	var pendingID int64
	if err := d.QueryRow(`SELECT id FROM intercept_pending
WHERE task_id = 'bg-timeout-test' AND tool_name = 'create_skill'
ORDER BY id DESC LIMIT 1`).Scan(&pendingID); err != nil {
		t.Fatalf("query pending row: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id = 'bg-timeout-test'`)
	})
	detail, err := d.GetInterceptDetail(pendingID)
	if err != nil || detail == nil {
		t.Fatalf("GetInterceptDetail(%d): %v", pendingID, err)
	}
	if detail.Status != "timeout" || detail.Audit == nil || detail.Audit.EffectiveAction != "deny" {
		t.Fatalf("pending row = (status=%q, audit=%+v), want (timeout, deny)", detail.Status, detail.Audit)
	}
}
