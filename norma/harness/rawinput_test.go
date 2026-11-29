package harness

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// A tool's InputSchema does two unrelated jobs: it tells the model what to send,
// and it decides what gets through. Most tools want both. A tool that repairs
// malformed arguments itself wants only the first — the gate would reject the
// very calls it exists to repair, because a truncated or fence-wrapped call is
// not valid JSON.
//
// These tests cover both sides of the opt-out.

// recordingSpec builds a tool that remembers the bytes it was handed.
func recordingSpec(name string, raw bool, got *json.RawMessage) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:   name,
		Schema: map[string]any{"type": "object", "required": []any{"content"}},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Decision{Behavior: permission.Allow}
		},
		RawInput: raw,
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			*got = in
			return tool.Result{Content: []llm.ContentBlock{llm.TextBlock("ran")}}, nil
		},
	})
}

func execWith(t *testing.T, ct tool.CoreTool, input string) llm.ContentBlock {
	t.Helper()
	l := &loop{ctx: context.Background(), in: QueryInput{
		Tools:          tool.NewRegistry(ct),
		PermissionMode: permission.ModeBypass,
	}}
	res, _ := l.execOne(llm.ContentBlock{
		Type: llm.BlockToolUse, ID: "toolu_1", Name: ct.Name(), Input: json.RawMessage(input),
	}, nil)
	return res
}

// The default: invalid JSON is answered with a validation error and Run is never
// reached. This is the behaviour every other tool relies on.
func TestSchemaGateStillRejectsForOrdinaryTools(t *testing.T) {
	var got json.RawMessage
	res := execWith(t, recordingSpec("Ordinary", false, &got), `{"content":[{"a`)

	if !res.IsError {
		t.Fatal("malformed input produced a success result for a tool that did not opt out")
	}
	if !strings.Contains(res.Content[0].Text, "invalid tool input") {
		t.Fatalf("result = %q, want the schema validation error", res.Content[0].Text)
	}
	if got != nil {
		t.Fatalf("Run was reached with %q despite failing validation", got)
	}
}

// The opt-out: the same bytes reach Run untouched, so the tool can repair them.
func TestRawInputToolReceivesMalformedArgumentsVerbatim(t *testing.T) {
	cases := map[string]string{
		"truncated mid-object": `{"content":[{"startId":"m00001","end`,
		"fenced in markdown":   "```json\n{\"content\":[]}\n```",
		"trailing comma":       `{"content":[{"a":1,},],}`,
		"not an object":        `"just a string"`,
		"missing required":     `{"topic":"t"}`,
		"empty":                ``,
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			var got json.RawMessage
			res := execWith(t, recordingSpec("Lenient", true, &got), input)

			if res.IsError {
				t.Fatalf("the harness rejected input the tool opted in to handle: %q", res.Content[0].Text)
			}
			if string(got) != input {
				t.Fatalf("Run received %q, want the bytes the model sent, %q", got, input)
			}
		})
	}
}

// Opting out of validation must not opt out of anything else. Permission is the
// one that matters: a tool that skips the schema check still answers to the same
// permission decision.
func TestRawInputToolStillHonoursPermissions(t *testing.T) {
	var got json.RawMessage
	denied := tool.Build(tool.Spec{
		Name:     "Denied",
		Schema:   map[string]any{"type": "object"},
		RawInput: true,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Decision{Behavior: permission.Deny, Message: "nope"}
		},
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			got = in
			return tool.Result{}, nil
		},
	})
	res := execWith(t, denied, `{"garbage`)

	if !res.IsError {
		t.Fatal("a denied raw-input tool produced a success result")
	}
	if got != nil {
		t.Fatal("a denied raw-input tool was executed anyway")
	}
}

// A tool that does not implement the optional interface at all — the shape every
// host-supplied CoreTool has — must keep being validated.
type bareTool struct{ tool.CoreTool }

func TestToolsWithoutTheOptionalInterfaceAreValidated(t *testing.T) {
	var got json.RawMessage
	res := execWith(t, bareTool{recordingSpec("Bare", true, &got)}, `{"content":[{"a`)

	if !res.IsError {
		t.Fatal("a CoreTool that does not implement AcceptsRawInput skipped validation; " +
			"the assertion is matching something it should not")
	}
}

// Regression test for RT3-01: streaming tool finalization must preserve
// non-empty malformed JSON bytes for tool dispatch (defaulting only empty
// arguments to "{}"), while acc.Message() keeps valid JSON in conversation
// history for replay.
func TestStreamingMalformedToolInput(t *testing.T) {
	t.Run("raw_input_receives_malformed_streamed_bytes", func(t *testing.T) {
		for name, rawJSON := range map[string]string{
			"truncated": `{"content":[{"startId":"m00001","end`,
			"fenced":    "```json\n{\"content\":[]}\n```",
		} {
			t.Run(name, func(t *testing.T) {
				var got json.RawMessage
				ct := recordingSpec("Compress", true, &got)
				var turn int32
				var secondTurnReqs []llm.CompletionRequest
				callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					n := atomic.AddInt32(&turn, 1)
					if n > 1 {
						secondTurnReqs = append(secondTurnReqs, req)
					}
					return func(yield func(llm.StreamEvent, error) bool) {
						if n > 1 {
							yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
							yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
							yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
							return
						}
						yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolIndex: 0, ToolID: "tu_1", ToolName: "Compress"}, nil)
						yield(llm.StreamEvent{Type: llm.SEToolInputJSON, ToolIndex: 0, Text: rawJSON[:len(rawJSON)/2]}, nil)
						yield(llm.StreamEvent{Type: llm.SEToolInputJSON, ToolIndex: 0, Text: rawJSON[len(rawJSON)/2:]}, nil)
						yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: 0}, nil)
						yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
						yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
					}
				}

				in := QueryInput{
					Messages:       []llm.Message{llm.UserText("go")},
					Tools:          tool.NewRegistry(ct),
					PermissionMode: permission.ModeBypass,
				}
				var toolRes *llm.ContentBlock
				for ev, err := range Query(context.Background(), in, QueryDeps{CallModel: callModel}) {
					if err != nil {
						t.Fatalf("query error: %v", err)
					}
					if ev.Kind == KindToolResult {
						toolRes = ev.ToolResult
					}
				}
				if toolRes == nil || toolRes.IsError {
					t.Fatalf("raw-input tool failed on streaming path: %+v", toolRes)
				}
				if string(got) != rawJSON {
					t.Fatalf("Run received %q, want verbatim streamed bytes %q", got, rawJSON)
				}
				// Replay history must still hold valid JSON ("{}") via acc.Message().
				if len(secondTurnReqs) != 1 {
					t.Fatalf("second turn requests = %d, want 1", len(secondTurnReqs))
				}
				asstUses := secondTurnReqs[0].Messages[1].ToolUses()
				if len(asstUses) != 1 || string(asstUses[0].Input) != "{}" {
					t.Fatalf("replayed tool_use input = %q, want valid fallback {}", asstUses[0].Input)
				}
			})
		}
	})

	t.Run("ordinary_optional_schema_rejects_malformed_streamed_json", func(t *testing.T) {
		var ran atomic.Bool
		optionalTool := tool.Build(tool.Spec{
			Name: "LS",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string"},
				},
			},
			Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
				return permission.Allowed()
			},
			Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				ran.Store(true)
				return tool.Text("listed"), nil
			},
		})
		var turn int32
		callModel := func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			n := atomic.AddInt32(&turn, 1)
			return func(yield func(llm.StreamEvent, error) bool) {
				if n > 1 {
					yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
					yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
					return
				}
				yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolIndex: 0, ToolID: "tu_ls", ToolName: "LS"}, nil)
				yield(llm.StreamEvent{Type: llm.SEToolInputJSON, ToolIndex: 0, Text: `{"path":"/tmp`}, nil)
				yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: 0}, nil)
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		}

		in := QueryInput{
			Messages:       []llm.Message{llm.UserText("list")},
			Tools:          tool.NewRegistry(optionalTool),
			PermissionMode: permission.ModeBypass,
		}
		var toolRes *llm.ContentBlock
		for ev, err := range Query(context.Background(), in, QueryDeps{CallModel: callModel}) {
			if err != nil {
				t.Fatalf("query error: %v", err)
			}
			if ev.Kind == KindToolResult {
				toolRes = ev.ToolResult
			}
		}
		if ran.Load() {
			t.Fatal("ordinary tool with optional schema executed on truncated JSON instead of failing validation")
		}
		if toolRes == nil || !toolRes.IsError || !strings.Contains(toolRes.Content[0].Text, "invalid tool input") {
			t.Fatalf("tool result = %+v, want invalid tool input error", toolRes)
		}
	})

	t.Run("ordinary_zero_arg_empty_stream_still_defaults_to_empty_object", func(t *testing.T) {
		var got json.RawMessage
		zeroArg := tool.Build(tool.Spec{
			Name:   "TaskList",
			Schema: map[string]any{"type": "object"},
			Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
				return permission.Allowed()
			},
			Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				got = in
				return tool.Text("empty"), nil
			},
		})
		var turn int32
		callModel := func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			n := atomic.AddInt32(&turn, 1)
			return func(yield func(llm.StreamEvent, error) bool) {
				if n > 1 {
					yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
					yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
					return
				}
				yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolIndex: 0, ToolID: "tu_tl", ToolName: "TaskList"}, nil)
				yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: 0}, nil)
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		}

		in := QueryInput{
			Messages:       []llm.Message{llm.UserText("tasks")},
			Tools:          tool.NewRegistry(zeroArg),
			PermissionMode: permission.ModeBypass,
		}
		var toolRes *llm.ContentBlock
		for ev, err := range Query(context.Background(), in, QueryDeps{CallModel: callModel}) {
			if err != nil {
				t.Fatalf("query error: %v", err)
			}
			if ev.Kind == KindToolResult {
				toolRes = ev.ToolResult
			}
		}
		if toolRes == nil || toolRes.IsError {
			t.Fatalf("zero-arg tool failed on empty streamed input: %+v", toolRes)
		}
		if string(got) != "{}" {
			t.Fatalf("Run received %q, want {}", got)
		}
	})
}
