package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type stubInspectProvider struct{ reply string }

func (s stubInspectProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: s.reply}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (s stubInspectProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range s.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestWorkerStopHookBlocksOnceWhenNoWrites(t *testing.T) {
	writes := WriteCounts{}
	h := &workerStopHook{writesFn: func() WriteCounts { return writes }}

	// Fewer than 3 probes -> allowed to stop.
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	h.PostToolUse(context.Background(), "Read", nil, nil, false)
	if block, _, _ := h.Stop(context.Background(), nil); block {
		t.Fatal("should not block with <3 probes")
	}

	// 3rd probe with 0 writes -> blocks once.
	h.PostToolUse(context.Background(), "traffic_get", nil, nil, false)
	if block, reasons, msg := h.Stop(context.Background(), nil); !block || len(reasons) == 0 || !strings.Contains(msg, "record_fact") {
		t.Fatalf("expected 1st stop block, got block=%v reasons=%v msg=%q", block, reasons, msg)
	}
	// Second stop attempt must NOT loop infinitely.
	if block, _, _ := h.Stop(context.Background(), nil); block {
		t.Fatal("workerStopHook must block at most once")
	}

	// Fresh hook with writes > 0 -> never blocks.
	writes = WriteCounts{Facts: 1}
	h2 := &workerStopHook{writesFn: func() WriteCounts { return writes }}
	for range 4 {
		h2.PostToolUse(context.Background(), "Bash", nil, nil, false)
	}
	if block, _, _ := h2.Stop(context.Background(), nil); block {
		t.Fatal("should not block when worker already persisted writes")
	}
}

func TestPlannerStopHookBlocksOnceWhenFrontierEmpty(t *testing.T) {
	openGoal, activeIntent, goalMet := true, false, false
	h := &plannerStopHook{
		hasGoal:   func() (bool, error) { return openGoal, nil },
		hasActive: func() (bool, error) { return activeIntent, nil },
		goalMet:   func() (bool, string) { return goalMet, "" },
	}
	if block, reasons, _ := h.Stop(context.Background(), nil); !block || len(reasons) == 0 {
		t.Fatalf("expected plannerStopHook to block on empty frontier with open goal, got block=%v reasons=%v", block, reasons)
	}
	// Must block at most once.
	if block, _, _ := h.Stop(context.Background(), nil); block {
		t.Fatal("plannerStopHook must block at most once")
	}

	// When goalMet=true or activeIntent=true, never blocks.
	h2 := &plannerStopHook{
		hasGoal:   func() (bool, error) { return true, nil },
		hasActive: func() (bool, error) { return true, nil },
		goalMet:   func() (bool, string) { return false, "" },
	}
	if block, _, _ := h2.Stop(context.Background(), nil); block {
		t.Fatal("should not block when active intents exist")
	}
}

func TestInspectSubagentReadOnlyToolSubset(t *testing.T) {
	mk := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name: name,
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		})
	}
	parent := []actool.CoreTool{
		mk("Read"), mk("Grep"), mk("traffic_get"),
		mk("Bash"), mk("Write"), mk("Edit"), mk("traffic_replay"), mk("report_finding"),
	}
	_, names := filterReadOnlyToolsForInspect(parent)
	if len(names) != 3 {
		t.Fatalf("expected exactly 3 read-only tools, got %v", names)
	}
	for _, forbidden := range []string{"Bash", "Write", "Edit", "traffic_replay", "report_finding"} {
		for _, got := range names {
			if got == forbidden {
				t.Fatalf("forbidden mutating tool %q leaked into inspect_subagent", forbidden)
			}
		}
	}

	subTool := buildInspectSubagentTool(stubInspectProvider{reply: "extracted 2 endpoints"}, parent, t.TempDir())
	if subTool == nil || subTool.Name() != inspectSubagentToolName {
		t.Fatalf("unexpected inspect_subagent tool: %v", subTool)
	}
	res, err := subTool.Call(context.Background(), json.RawMessage(`{"prompt":"inspect bundle.js"}`), &actool.ToolContext{WorkingDir: t.TempDir()})
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "extracted 2 endpoints") {
		t.Fatalf("inspect_subagent call failed: err=%v out=%s", err, res.Flatten())
	}
}

func TestDetectStagnationSemanticByAssetAndVulnClass(t *testing.T) {
	mkNode := func(id int64, summary string, assetID int64) *db.Node {
		raw, _ := json.Marshal(map[string]any{
			"summary":   summary,
			"asset_ids": []int64{assetID},
		})
		return &db.Node{ID: id, Kind: db.KindIntent, Payload: raw}
	}
	// Three differently worded intents targeting the same asset #42 for SQLi.
	done := []*db.Node{
		mkNode(10, "Test error-based SQL injection on login username", 42),
		mkNode(11, "Probe boolean blind SQLi via sort query parameter", 42),
		mkNode(12, "Attempt time-based SQL injection payload on search filter", 42),
	}
	warnings := detectStagnation(done, nil)
	if len(warnings) == 0 {
		t.Fatal("expected semantic stagnation warning for 3 paraphrased SQLi intents on asset #42")
	}
	found := false
	for _, w := range warnings {
		if dir, _ := w["direction"].(string); strings.Contains(dir, "asset #42 (sqli)") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected 'asset #42 (sqli)' in stagnation warnings, got %+v", warnings)
	}
}
