package intercept

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestUnattendedModeFastDeniesAskAndPersistenceWithout300sWait(t *testing.T) {
	t.Run("no_db_fast_denies_ask_and_emits_activity", func(t *testing.T) {
		t.Setenv("ARTEX_BG_ASK_TIMEOUT_SEC", "300")
		ic := New(nil)
		ic.SetUnattendedChecker(func() (bool, string) { return true, "" })

		on, ceiling := ic.UnattendedPolicy()
		if !on || ceiling != DefaultUnattendedCeiling {
			t.Fatalf("UnattendedPolicy() = (%v, %q), want (true, %q)", on, ceiling, DefaultUnattendedCeiling)
		}

		var emitted []db.Activity
		ctx := WithTaskContext(context.Background(), "unattended-no-db", "worker", func(a db.Activity) {
			emitted = append(emitted, a)
		})
		dec := Decision{
			Action:         "ask",
			RuleName:       "unattended-test-ask",
			Message:        "manual approval needed",
			TimeoutEnabled: false,
		}

		start := time.Now()
		allowed := ic.HandleAsk(ctx, 0, dec, "Bash", []byte(`{"command":"id"}`))
		elapsed := time.Since(start)

		if allowed {
			t.Fatal("unattended HandleAsk must fast-deny (allowed=false)")
		}
		if elapsed >= time.Second {
			t.Fatalf("unattended HandleAsk took %v, want < 1s", elapsed)
		}
		if len(emitted) != 1 {
			t.Fatalf("emitted %d activities, want 1", len(emitted))
		}
		wantMarker := "[UNATTENDED - FAST-DENIED: ceiling=active_bounded]"
		if !strings.Contains(emitted[0].Summary, wantMarker) || !strings.Contains(emitted[0].Detail, wantMarker) {
			t.Fatalf("emitted activity missing fast-deny marker %q: %+v", wantMarker, emitted[0])
		}
	})

	t.Run("db_records_denied_no_pending_row", func(t *testing.T) {
		dsn, _, err := db.DSN()
		if err != nil {
			t.Skip("ARTEX_PG_DSN not configured")
		}
		d, err := db.Open(dsn)
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		t.Cleanup(func() { d.Close() })

		const taskID = "unattended-pg-fast-deny"
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id = $1`, taskID)
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id = $1`, taskID) })

		t.Setenv("ARTEX_BG_ASK_TIMEOUT_SEC", "300")
		ic := New(d)
		ic.SetUnattendedChecker(func() (bool, string) { return true, "active_bounded" })

		var emitted []db.Activity
		ctx := WithTaskContext(context.Background(), taskID, "worker", func(a db.Activity) {
			emitted = append(emitted, a)
		})

		cases := []struct {
			tool  string
			input []byte
			dec   Decision
		}{
			{
				tool:  "Bash",
				input: []byte(`{"command":"sensitive"}`),
				dec:   Decision{Action: "ask", RuleName: "ask-rule", Message: "requires approval"},
			},
			{
				tool:  "create_skill",
				input: []byte(`{"name":"persist-demo"}`),
				dec:   Decision{Action: "ask", RuleName: "[built-in] Persistent change: create_skill", Message: "persistence approval"},
			},
		}

		for _, tc := range cases {
			start := time.Now()
			allowed := ic.HandleAsk(ctx, 0, tc.dec, tc.tool, tc.input)
			elapsed := time.Since(start)
			if allowed {
				t.Fatalf("%s: HandleAsk returned allowed=true, want false", tc.tool)
			}
			if elapsed >= time.Second {
				t.Fatalf("%s: HandleAsk took %v, want < 1s", tc.tool, elapsed)
			}
		}

		var pendingCount int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id = $1 AND status = 'pending'`, taskID).Scan(&pendingCount); err != nil {
			t.Fatalf("count pending rows: %v", err)
		}
		if pendingCount != 0 {
			t.Fatalf("pending rows = %d, want 0 (unattended mode must not insert blocking pending rows)", pendingCount)
		}

		rows, err := d.Query(`SELECT id, status, reason FROM intercept_pending WHERE task_id = $1 ORDER BY id`, taskID)
		if err != nil {
			t.Fatalf("query decided rows: %v", err)
		}
		defer rows.Close()
		var count int
		const wantMarker = "[UNATTENDED - FAST-DENIED: ceiling=active_bounded]"
		for rows.Next() {
			var id int64
			var status, reason string
			if err := rows.Scan(&id, &status, &reason); err != nil {
				t.Fatalf("scan row: %v", err)
			}
			count++
			if status != "denied" {
				t.Fatalf("row %d status = %q, want denied", id, status)
			}
			if !strings.Contains(reason, wantMarker) {
				t.Fatalf("row %d reason = %q, want marker %q", id, reason, wantMarker)
			}
			detail, err := d.GetInterceptDetail(id)
			if err != nil || detail == nil || detail.Audit == nil || detail.Audit.EffectiveAction != "deny" {
				t.Fatalf("row %d detail = %+v, err=%v; want EffectiveAction=deny", id, detail, err)
			}
		}
		if count != len(cases) {
			t.Fatalf("decided row count = %d, want %d", count, len(cases))
		}
		if len(emitted) != len(cases) {
			t.Fatalf("emitted activities = %d, want %d", len(emitted), len(cases))
		}
	})

	t.Run("request_targets_fast_returns_pending_without_wait", func(t *testing.T) {
		d := targetTestDB(t)
		ic := New(d)
		ic.SetUnattendedChecker(func() (bool, string) { return true, "active_bounded" })
		scope := taskScope(t, d, ic, DefaultTargetWaitBound) // 300s wait bound

		tgt := target("unattended-target.example.com", 443, "203.0.113.42")
		start := time.Now()
		res := ic.RequestTargets(context.Background(), scope, "WebFetch", webFetchInput,
			[]TargetRequest{tgt}, &Decision{Action: "ask", Message: "rule asks"})
		elapsed := time.Since(start)

		if elapsed >= time.Second {
			t.Fatalf("RequestTargets under unattended mode took %v, want < 1s", elapsed)
		}
		if res.Code != TargetApprovalPending || res.PendingID == 0 || res.AskMerged {
			t.Fatalf("RequestTargets = %+v, want immediate %s with non-zero PendingID and AskMerged=false", res, TargetApprovalPending)
		}
	})
}

func TestUnattendedCheckerThreadSafe(t *testing.T) {
	ic := New(nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for n := 0; n < 100; n++ {
				if idx%2 == 0 {
					ic.SetUnattendedChecker(func() (bool, string) { return true, "active_bounded" })
				} else {
					ic.SetUnattendedChecker(nil)
				}
				_, _ = ic.UnattendedPolicy()
			}
		}(g)
	}
	wg.Wait()
}
