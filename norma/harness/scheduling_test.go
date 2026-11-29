package harness

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// concurrencyProbe records the peak number of simultaneous executions.
type concurrencyProbe struct {
	mu      sync.Mutex
	active  int
	maxSeen int
}

func (p *concurrencyProbe) enter() {
	p.mu.Lock()
	p.active++
	if p.active > p.maxSeen {
		p.maxSeen = p.active
	}
	p.mu.Unlock()
}
func (p *concurrencyProbe) leave() {
	p.mu.Lock()
	p.active--
	p.mu.Unlock()
}

func probeTool(name string, safe bool, p *concurrencyProbe) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:       name,
		Schema:     map[string]any{"type": "object"},
		ReadOnly:   func(json.RawMessage) bool { return safe },
		Concurrent: func(json.RawMessage) bool { return safe },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			p.enter()
			time.Sleep(25 * time.Millisecond) // widen the overlap window
			p.leave()
			return tool.Text("ok"), nil
		},
	})
}

func twoToolTurn(name string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: name},
		{Type: llm.SEToolInputJSON, Text: `{}`},
		{Type: llm.SEToolUseStart, ToolID: "t2", ToolName: name},
		{Type: llm.SEToolInputJSON, Text: `{}`},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		{Type: llm.SEMessageStop},
	}
}

func TestSafeToolsRunConcurrently(t *testing.T) {
	p := &concurrencyProbe{}
	m := &scriptedModel{turns: [][]llm.StreamEvent{twoToolTurn("safe"), textTurn("done")}}
	in := QueryInput{
		Messages: []llm.Message{llm.UserText("go")}, PermissionMode: permission.ModeBypass,
		Tools: tool.NewRegistry(probeTool("safe", true, p)),
	}
	drain(t, in, QueryDeps{CallModel: m.call})
	if p.maxSeen != 2 {
		t.Fatalf("concurrency-safe tools should overlap (maxSeen=%d, want 2)", p.maxSeen)
	}
}

func TestNonSafeToolsRunExclusively(t *testing.T) {
	p := &concurrencyProbe{}
	m := &scriptedModel{turns: [][]llm.StreamEvent{twoToolTurn("excl"), textTurn("done")}}
	in := QueryInput{
		Messages: []llm.Message{llm.UserText("go")}, PermissionMode: permission.ModeBypass,
		Tools: tool.NewRegistry(probeTool("excl", false, p)),
	}
	drain(t, in, QueryDeps{CallModel: m.call})
	if p.maxSeen != 1 {
		t.Fatalf("non-concurrency-safe tools must run exclusively (maxSeen=%d, want 1)", p.maxSeen)
	}
}

func TestExclusiveToolActsAsOrderingBarrier(t *testing.T) {
	var mu sync.Mutex
	var order []string
	record := func(tag string) tool.CoreTool {
		safe := tag != "excl"
		return tool.Build(tool.Spec{
			Name:       tag,
			Schema:     map[string]any{"type": "object"},
			ReadOnly:   func(json.RawMessage) bool { return safe },
			Concurrent: func(json.RawMessage) bool { return safe },
			Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
				return permission.Allowed()
			},
			Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				time.Sleep(20 * time.Millisecond)
				mu.Lock()
				order = append(order, tag)
				mu.Unlock()
				return tool.Text("ok"), nil
			},
		})
	}
	turn := []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: "s1", ToolName: "safe1", ToolIndex: 0},
		{Type: llm.SEToolInputJSON, Text: `{}`, ToolIndex: 0},
		{Type: llm.SEToolUseStop, ToolIndex: 0},
		{Type: llm.SEToolUseStart, ToolID: "e1", ToolName: "excl", ToolIndex: 1},
		{Type: llm.SEToolInputJSON, Text: `{}`, ToolIndex: 1},
		{Type: llm.SEToolUseStop, ToolIndex: 1},
		{Type: llm.SEToolUseStart, ToolID: "s2", ToolName: "safe2", ToolIndex: 2},
		{Type: llm.SEToolInputJSON, Text: `{}`, ToolIndex: 2},
		{Type: llm.SEToolUseStop, ToolIndex: 2},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		{Type: llm.SEMessageStop},
	}
	m := &scriptedModel{turns: [][]llm.StreamEvent{turn, textTurn("done")}}
	in := QueryInput{
		Messages: []llm.Message{llm.UserText("go")}, PermissionMode: permission.ModeBypass,
		Tools: tool.NewRegistry(record("safe1"), record("excl"), record("safe2")),
	}
	drain(t, in, QueryDeps{CallModel: m.call})
	if len(order) != 3 || order[0] != "safe1" || order[1] != "excl" || order[2] != "safe2" {
		t.Fatalf("exclusive tool must preserve causality barrier (order=%v, want [safe1 excl safe2])", order)
	}
}

// RT4-01: Interleaved parallel tool calls must be registered with streamExec
// strictly in model-declared order so a later safe tool that finishes streaming
// first (via SEToolUseStop or complete JSON before a later SEToolUseStart)
// cannot bypass an earlier exclusive tool's FIFO barrier.
func TestInterleavedParallelToolCallsPreserveFIFOBarrier(t *testing.T) {
	runCase := func(t *testing.T, turn []llm.StreamEvent, wantCount int) {
		t.Helper()
		var mu sync.Mutex
		var order []string
		exclFinished := false
		safeBeforeExcl := ""
		record := func(tag string, safe bool) tool.CoreTool {
			return tool.Build(tool.Spec{
				Name:       tag,
				Schema:     map[string]any{"type": "object"},
				ReadOnly:   func(json.RawMessage) bool { return safe },
				Concurrent: func(json.RawMessage) bool { return safe },
				Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
					return permission.Allowed()
				},
				Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
					if !safe {
						time.Sleep(35 * time.Millisecond)
						mu.Lock()
						exclFinished = true
						order = append(order, tag)
						mu.Unlock()
					} else {
						mu.Lock()
						if !exclFinished && safeBeforeExcl == "" {
							safeBeforeExcl = tag
						}
						order = append(order, tag)
						mu.Unlock()
					}
					return tool.Text("ok"), nil
				},
			})
		}
		m := &scriptedModel{turns: [][]llm.StreamEvent{turn, textTurn("done")}}
		in := QueryInput{
			Messages:       []llm.Message{llm.UserText("go")},
			PermissionMode: permission.ModeBypass,
			Tools:          tool.NewRegistry(record("excl", false), record("safe1", true), record("safe2", true)),
		}
		drain(t, in, QueryDeps{CallModel: m.call})
		if safeBeforeExcl != "" {
			t.Fatalf("FIFO barrier bypassed: safe tool %q started before excl finished (order=%v)", safeBeforeExcl, order)
		}
		if len(order) != wantCount || order[0] != "excl" {
			t.Fatalf("unexpected execution order=%v (want excl first and %d tools)", order, wantCount)
		}
	}

	t.Run("SEToolUseStop_out_of_order", func(t *testing.T) {
		// Index 0 (exclusive) starts first with partial JSON; index 1 (safe)
		// completes and emits SEToolUseStop before index 0 finishes.
		turn := []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "e0", ToolName: "excl", ToolIndex: 0},
			{Type: llm.SEToolInputJSON, Text: `{"a":`, ToolIndex: 0},
			{Type: llm.SEToolUseStart, ToolID: "s1", ToolName: "safe1", ToolIndex: 1},
			{Type: llm.SEToolInputJSON, Text: `{}`, ToolIndex: 1},
			{Type: llm.SEToolUseStop, ToolIndex: 1},
			{Type: llm.SEToolInputJSON, Text: `1}`, ToolIndex: 0},
			{Type: llm.SEToolUseStop, ToolIndex: 0},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		}
		runCase(t, turn, 2)
	})

	t.Run("SEToolUseStart_does_not_skip_incomplete_head", func(t *testing.T) {
		// Index 0 (exclusive) is still incomplete when index 1 (safe1) has
		// valid JSON and index 2 (safe2) starts. Neither safe1 nor safe2 may
		// dispatch ahead of index 0.
		turn := []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "e0", ToolName: "excl", ToolIndex: 0},
			{Type: llm.SEToolInputJSON, Text: `{"a":`, ToolIndex: 0},
			{Type: llm.SEToolUseStart, ToolID: "s1", ToolName: "safe1", ToolIndex: 1},
			{Type: llm.SEToolInputJSON, Text: `{}`, ToolIndex: 1},
			{Type: llm.SEToolUseStart, ToolID: "s2", ToolName: "safe2", ToolIndex: 2},
			{Type: llm.SEToolInputJSON, Text: `{}`, ToolIndex: 2},
			{Type: llm.SEToolInputJSON, Text: `1}`, ToolIndex: 0},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		}
		runCase(t, turn, 3)
	})
}
