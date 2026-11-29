package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSliceWorkerOverviewForIntent(t *testing.T) {
	t.Setenv("ARTEX_WORKER_COMPACT_OVERVIEW", "1")
	t.Setenv("ARTEX_WORKER_GRAPH_SLICE", "1")

	intent := &db.Node{
		ID:      10,
		Kind:    db.KindIntent,
		Payload: json.RawMessage(`{"summary":"Review auth bundle on alpha.example.com","asset_ids":[101]}`),
	}
	assets := []*db.Asset{
		{ID: 101, Domain: "alpha.example.com", URL: "https://alpha.example.com/app.js"},
	}
	mkData := func() map[string]any {
		return map[string]any{
			"task":  map[string]any{"description": "Assess example.com", "goal": "Audit apps"},
			"goals": []map[string]any{{"id": 1, "state": "open", "text": "Audit auth"}},
			"hints": []map[string]any{},
			"open_intents": []map[string]any{
				{"id": 10, "summary": "Review auth bundle on alpha.example.com", "asset_ids": []int64{101}, "parents": []int64{50}},
				{"id": 11, "summary": "Test SQLi on beta.other.com", "asset_ids": []int64{202}},
			},
			"recent_facts": []map[string]any{
				{"id": 50, "summary": "Parent fact for alpha bundle"},
				{"id": 51, "summary": "Observed endpoint on alpha.example.com/login"},
				{"id": 52, "summary": "Unrelated RCE note on beta.other.com"},
			},
			"finding_list": []map[string]any{
				{"id": 60, "summary": "Auth token leak on alpha.example.com"},
				{"id": 61, "summary": "SQLi on beta.other.com"},
			},
			"recent_done_intents": []map[string]any{
				{"id": 9, "summary": "Fetched alpha.example.com assets", "yields": []int64{50}},
				{"id": 8, "summary": "Scanned beta.other.com"},
			},
		}
	}

	sliced := renderWorkerGraphOverviewForIntent(mkData(), newDataEnvelope(), intent, nil, assets, false)
	if !strings.Contains(sliced, "Parent fact for alpha bundle") || !strings.Contains(sliced, "alpha.example.com/login") {
		t.Fatalf("sliced overview dropped lineage/host-relevant facts:\n%s", sliced)
	}
	if !strings.Contains(sliced, "Auth token leak on alpha.example.com") {
		t.Fatalf("sliced overview dropped host-relevant finding:\n%s", sliced)
	}
	if strings.Contains(sliced, "Unrelated RCE note on beta.other.com") || strings.Contains(sliced, "SQLi on beta.other.com") {
		t.Fatalf("sliced overview leaked unrelated host facts/findings:\n%s", sliced)
	}
	if !strings.Contains(sliced, "other_task_context") || !strings.Contains(sliced, `"omitted_facts":1`) {
		t.Fatalf("sliced overview missing other_task_context counts:\n%s", sliced)
	}

	// Opt-out flag restores legacy compact behavior.
	t.Setenv("ARTEX_WORKER_GRAPH_SLICE", "0")
	unsliced := renderWorkerGraphOverviewForIntent(mkData(), newDataEnvelope(), intent, nil, assets, false)
	if !strings.Contains(unsliced, "Unrelated RCE note on beta.other.com") {
		t.Fatalf("ARTEX_WORKER_GRAPH_SLICE=0 should include global facts")
	}
}

func TestResolveIntentMode(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{
			name:    "explicit_static",
			payload: `{"summary":"Analyze app","mode":"static_analysis"}`,
			want:    IntentModeStaticAnalysis,
		},
		{
			name:    "explicit_reporting",
			payload: `{"summary":"Finalize findings","mode":"REPORTING"}`,
			want:    IntentModeReporting,
		},
		{
			name:    "inferred_static_from_summary",
			payload: `{"summary":"Perform static analysis and source code review of uploaded IPA bundle"}`,
			want:    IntentModeStaticAnalysis,
		},
		{
			name:    "inferred_reporting_from_summary",
			payload: `{"summary":"Triage findings and deduplicate findings for final summary"}`,
			want:    IntentModeReporting,
		},
		{
			name:    "active_signal_overrides_static_fail_open",
			payload: `{"summary":"Review JS bundle and curl /api/users to test IDOR live"}`,
			want:    IntentModeActiveVerification,
		},
		{
			name:    "unknown_mode_falls_back_to_active",
			payload: `{"summary":"Check /api/orders","mode":"bogus"}`,
			want:    IntentModeActiveVerification,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := &db.Node{ID: 1, Kind: db.KindIntent, Payload: json.RawMessage(tc.payload)}
			if got := ResolveIntentMode(n); got != tc.want {
				t.Fatalf("ResolveIntentMode(%s) = %q, want %q", tc.payload, got, tc.want)
			}
		})
	}
	if IntentModeUsesActiveToolbox(IntentModeStaticAnalysis) || IntentModeUsesActiveToolbox(IntentModeReporting) {
		t.Fatal("static_analysis and reporting must not load active scanner toolbox notes")
	}
	if !IntentModeUsesActiveToolbox("") || !IntentModeUsesActiveToolbox(IntentModeActiveVerification) || !IntentModeUsesActiveToolbox(IntentModePassiveDiscovery) {
		t.Fatal("active/passive/empty modes must fail open to active toolbox")
	}
}

func TestWorkerCacheKeyByMode(t *testing.T) {
	if got := workerCacheKey(42, IntentModeActiveVerification); got != "artex-task-42-worker" {
		t.Fatalf("active cache key = %q, want artex-task-42-worker", got)
	}
	if got := workerCacheKey(42, ""); got != "artex-task-42-worker" {
		t.Fatalf("empty mode cache key = %q, want artex-task-42-worker", got)
	}
	if got := workerCacheKey(42, IntentModeStaticAnalysis); got != "artex-task-42-worker-static_analysis" {
		t.Fatalf("static cache key = %q, want artex-task-42-worker-static_analysis", got)
	}
}
