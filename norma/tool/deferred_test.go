package tool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// echoTool is a trivial deferred tool that echoes its "msg" param.
func echoTool() CoreTool {
	return Build(Spec{
		Name:        "echo",
		Description: "Echoes the msg parameter back.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"msg": map[string]any{"type": "string"}},
			"required":   []any{"msg"},
		},
		Run: func(_ context.Context, in json.RawMessage, _ *ToolContext) (Result, error) {
			var a struct {
				Msg string `json:"msg"`
			}
			_ = json.Unmarshal(in, &a)
			return Text("echo:" + a.Msg), nil
		},
	})
}

func TestUnlockSet(t *testing.T) {
	s := NewUnlockSet("a", "b")
	if !s.Has("a") || !s.Has("b") || s.Has("c") {
		t.Fatalf("seed wrong: %v", s.List())
	}
	s.Add("c")
	if !s.Has("c") {
		t.Fatal("Add failed")
	}
	if got := s.List(); len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("List not sorted/complete: %v", got)
	}
}

func TestRenderDeferredToolsBlock(t *testing.T) {
	if RenderDeferredToolsBlock(nil) != "" {
		t.Fatal("empty names should render empty")
	}
	out := RenderDeferredToolsBlock([]string{"mcp__b__y", "mcp__a__x"})
	if !strings.Contains(out, "<available-deferred-tools>") ||
		!strings.Contains(out, "mcp__a__x") || !strings.Contains(out, "mcp__b__y") ||
		!strings.Contains(out, ExecuteExtraToolName) {
		t.Fatalf("block missing parts:\n%s", out)
	}
	// sorted: a before b
	if strings.Index(out, "mcp__a__x") > strings.Index(out, "mcp__b__y") {
		t.Fatal("names not sorted")
	}
}

func TestSearchExtraTools(t *testing.T) {
	reg := NewRegistry(echoTool())
	search := NewSearchExtraTools(reg, []string{"echo"})

	// exact select
	r, _ := search.Call(context.Background(), json.RawMessage(`{"query":"select:echo"}`), nil)
	txt := r.Content[0].Text
	if !strings.Contains(txt, "## echo") || !strings.Contains(txt, "params schema") {
		t.Fatalf("select:echo missing schema:\n%s", txt)
	}
	// keyword
	r, _ = search.Call(context.Background(), json.RawMessage(`{"query":"echoes"}`), nil)
	if !strings.Contains(r.Content[0].Text, "## echo") {
		t.Fatalf("keyword search failed:\n%s", r.Content[0].Text)
	}
	// non-deferred name → not found (registry has it but it is not in deferred list)
	reg2 := NewRegistry(echoTool())
	search2 := NewSearchExtraTools(reg2, []string{"other"})
	r, _ = search2.Call(context.Background(), json.RawMessage(`{"query":"select:echo"}`), nil)
	if !strings.Contains(r.Content[0].Text, "No matching") {
		t.Fatalf("non-deferred should not surface:\n%s", r.Content[0].Text)
	}
}

func TestExecuteExtraTool(t *testing.T) {
	reg := NewRegistry(echoTool())
	unlock := NewUnlockSet("echo")
	exec := NewExecuteExtraTool(reg, unlock)

	// unlocked → runs
	r, _ := exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":{"msg":"hi"}}`), nil)
	if r.IsError || r.Content[0].Text != "echo:hi" {
		t.Fatalf("expected echo:hi, got %+v", r)
	}

	// locked → rejected
	locked := NewExecuteExtraTool(reg, NewUnlockSet())
	r, _ = locked.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":{"msg":"hi"}}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "not unlocked") {
		t.Fatalf("locked tool should be rejected, got %+v", r)
	}

	// unknown tool
	r, _ = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"nope","params":{}}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "unknown tool") {
		t.Fatalf("unknown tool should error, got %+v", r)
	}

	// invalid params (missing required msg) → schema validation error
	r, _ = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":{}}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "invalid params") {
		t.Fatalf("invalid params should error, got %+v", r)
	}
}

// Regression test for RT5-02: ExecuteExtraTool must honor AcceptsRawInput()
// opt-out from schema validation and normalize null/omitted params to "{}".
func TestExecuteExtraToolRawInputAndNullParams(t *testing.T) {
	var rawReceived string
	rawTool := Build(Spec{
		Name:        "raw_record",
		Description: "Accepts legacy raw input outside published schema.",
		RawInput:    true,
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"facts": map[string]any{"type": "array"}},
			"required":   []any{"facts"},
		},
		Run: func(_ context.Context, in json.RawMessage, _ *ToolContext) (Result, error) {
			rawReceived = string(in)
			return Text("raw:" + rawReceived), nil
		},
	})
	var nullReceived string
	noReqTool := Build(Spec{
		Name:        "no_req",
		Description: "Accepts empty object.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		Run: func(_ context.Context, in json.RawMessage, _ *ToolContext) (Result, error) {
			nullReceived = string(in)
			return Text("ok:" + nullReceived), nil
		},
	})

	reg := NewRegistry(rawTool, noReqTool, echoTool())
	exec := NewExecuteExtraTool(reg, NewUnlockSet("raw_record", "no_req", "echo"))

	// RawInput tool accepts legacy single-fact payload violating published schema.
	r, err := exec.Call(context.Background(), json.RawMessage(`{"tool_name":"raw_record","params":{"summary":"legacy"}}`), nil)
	if err != nil || r.IsError {
		t.Fatalf("expected raw_record to accept raw input, got res=%+v err=%v", r, err)
	}
	if rawReceived != `{"summary":"legacy"}` {
		t.Fatalf("rawReceived = %q, want legacy JSON", rawReceived)
	}

	// "params": null is normalized to "{}".
	r, err = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"no_req","params":null}`), nil)
	if err != nil || r.IsError {
		t.Fatalf("expected params:null to normalize to {}, got res=%+v err=%v", r, err)
	}
	if nullReceived != "{}" {
		t.Fatalf("nullReceived = %q, want {}", nullReceived)
	}

	// Non-RawInput tool with required fields still rejects params:null.
	r, _ = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":null}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "invalid params") {
		t.Fatalf("expected non-raw echo tool to reject params:null, got %+v", r)
	}
}

func TestRenderDeferredToolsBlockWithMetaAndSearchUnlockRanking(t *testing.T) {
	block := RenderDeferredToolsBlockWithMeta(
		[]string{"mcp__secrag__kb_stats", "mcp__browser__browser_navigate"},
		map[string]string{
			"secrag": "Local <reference> KB\nline2",
			"unused": "Should not render when server has no deferred tool",
		},
	)
	if !strings.Contains(block, "# secrag: Local (reference) KB line2") {
		t.Fatalf("expected sanitized server note in deferred block, got:\n%s", block)
	}
	if strings.Contains(block, "unused") {
		t.Fatalf("unexpected note for server without deferred tools:\n%s", block)
	}

	lockedTool := Build(Spec{
		Name:        "mcp__rea__diff_binary",
		Description: "Diff patched and unpatched binaries.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"target": map[string]any{"type": "string", "description": "binary path"}}},
	})
	browserNav := Build(Spec{
		Name:        "mcp__browser__browser_navigate",
		Description: "Navigate to a URL",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"network_capture": map[string]any{"type": "boolean", "description": "Capture network responses"},
			},
		},
	})
	reg := NewRegistry(lockedTool, browserNav)
	unlock := NewUnlockSet("mcp__browser__browser_navigate")
	hints := map[string]string{"mcp__rea__diff_binary": "rea"}
	search := NewSearchExtraToolsWithUnlock(reg, []string{"mcp__rea__diff_binary", "mcp__browser__browser_navigate"}, unlock, hints)

	// Multi-word query combining name + inputSchema description + one missing token falls back partially to unlocked browser tool.
	res, _ := search.Call(context.Background(), json.RawMessage(`{"query":"browser playwright navigate network"}`), nil)
	txt := res.Content[0].Text
	if !strings.Contains(txt, "## mcp__browser__browser_navigate") {
		t.Fatalf("expected schema+partial ranking to match browser_navigate, got:\n%s", txt)
	}

	// Keyword match hitting only locked tool gives unlock hint instead of callable schema.
	res, _ = search.Call(context.Background(), json.RawMessage(`{"query":"diff binary"}`), nil)
	if !strings.Contains(res.Content[0].Text, `Skill("rea")`) {
		t.Fatalf("expected locked tool skill unlock hint, got:\n%s", res.Content[0].Text)
	}

	// Locked select: also marks locked + Skill hint.
	res, _ = search.Call(context.Background(), json.RawMessage(`{"query":"select:mcp__rea__diff_binary"}`), nil)
	if !strings.Contains(res.Content[0].Text, `[locked: call Skill("rea") first to unlock]`) {
		t.Fatalf("expected locked marker on select:, got:\n%s", res.Content[0].Text)
	}

	// ExecuteExtraToolWithHints names the unlocking skill.
	exec := NewExecuteExtraToolWithHints(reg, unlock, hints)
	r, _ := exec.Call(context.Background(), json.RawMessage(`{"tool_name":"mcp__rea__diff_binary","params":{}}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, `Skill("rea")`) {
		t.Fatalf("expected Skill(\"rea\") error on locked ExecuteExtraTool, got %+v", r)
	}

	// Typo in ExecuteExtraTool suggests closest matching tool name.
	typo, _ := exec.Call(context.Background(), json.RawMessage(`{"tool_name":"mcp__browser__browser_navgate","params":{}}`), nil)
	if !typo.IsError || !strings.Contains(typo.Content[0].Text, "Did you mean:") || !strings.Contains(typo.Content[0].Text, "mcp__browser__browser_navigate") {
		t.Fatalf("expected Did you mean suggestion on typo, got %+v", typo)
	}

	// Zero-match SearchExtraTools returns fuzzy suggestions when close, or available server prefixes when distant.
	missFuzzy, _ := search.Call(context.Background(), json.RawMessage(`{"query":"browzr_navgate"}`), nil)
	if !strings.Contains(missFuzzy.Content[0].Text, "Did you mean:") || !strings.Contains(missFuzzy.Content[0].Text, "mcp__browser__browser_navigate") {
		t.Fatalf("expected fuzzy suggestions on close zero-match, got:\n%s", missFuzzy.Content[0].Text)
	}
	missFar, _ := search.Call(context.Background(), json.RawMessage(`{"query":"zzzz_nonexistent"}`), nil)
	if !strings.Contains(missFar.Content[0].Text, "Available MCP server prefixes:") {
		t.Fatalf("expected server prefixes on distant zero-match, got:\n%s", missFar.Content[0].Text)
	}
}

func TestValidateInputEnumRangeAndCompactSchemaHint(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"query": map[string]any{"type": "string"},
			"focus": map[string]any{"type": "string", "enum": []any{"bounty", "cloud"}},
			"top_k": map[string]any{"type": "integer", "minimum": float64(1), "maximum": float64(8)},
		},
		"required": []any{"query"},
	}

	if err := ValidateInput(schema, json.RawMessage(`{"query":"oauth","focus":"bounty","top_k":5}`)); err != nil {
		t.Fatalf("expected valid input to pass, got %v", err)
	}
	if err := ValidateInput(schema, json.RawMessage(`{"query":"oauth","focus":"invalid"}`)); err == nil ||
		!strings.Contains(err.Error(), "allowed:") || !strings.Contains(err.Error(), "expected params:") {
		t.Fatalf("expected enum error with compact schema hint, got %v", err)
	}
	if err := ValidateInput(schema, json.RawMessage(`{"query":"oauth","top_k":20}`)); err == nil ||
		!strings.Contains(err.Error(), "exceeds maximum 8") {
		t.Fatalf("expected maximum bound error, got %v", err)
	}
	if err := ValidateInput(schema, json.RawMessage(`{"query":"oauth","top_k":0}`)); err == nil ||
		!strings.Contains(err.Error(), "below minimum 1") {
		t.Fatalf("expected minimum bound error, got %v", err)
	}
}
