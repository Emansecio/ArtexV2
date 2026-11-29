package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Gemini's OpenAI-compatible endpoint attaches a thought_signature to a
// tool_calls entry as {"extra_content":{"google":{"thought_signature":"..."}}}.
// A thinking model rejects a replayed tool call that doesn't echo this value
// back verbatim ("Function call is missing a thought_signature in functionCall
// parts"), so the non-streaming adapter must capture it on the tool_use block.
func TestOpenAIResponseCapturesThoughtSignature(t *testing.T) {
	msg, _, _, err := parseOpenAIResponse([]byte(`{"choices":[{"message":{"content":"","tool_calls":[
		{"id":"call-1","type":"function","function":{"name":"graph_overview","arguments":"{}"},
		 "extra_content":{"google":{"thought_signature":"sig-abc"}}}
	]},"finish_reason":"tool_calls"}]}`))
	if err != nil {
		t.Fatalf("parse err: %v", err)
	}
	uses := msg.ToolUses()
	if len(uses) != 1 {
		t.Fatalf("tooluse=%+v", uses)
	}
	if uses[0].ThoughtSignature != "sig-abc" {
		t.Fatalf("ThoughtSignature=%q, want %q", uses[0].ThoughtSignature, "sig-abc")
	}
}

// A tool call with no extra_content (every non-Gemini gateway) must not
// synthesize a signature out of thin air.
func TestOpenAIResponseWithoutThoughtSignature(t *testing.T) {
	msg, _, _, err := parseOpenAIResponse([]byte(`{"choices":[{"message":{"content":"","tool_calls":[
		{"id":"call-1","type":"function","function":{"name":"list_files","arguments":"{}"}}
	]},"finish_reason":"tool_calls"}]}`))
	if err != nil {
		t.Fatalf("parse err: %v", err)
	}
	if got := msg.ToolUses()[0].ThoughtSignature; got != "" {
		t.Fatalf("ThoughtSignature=%q, want empty", got)
	}
}

// Replaying the turn in the next request must echo the signature back
// verbatim on the same tool call, in the shape Gemini expects it.
func TestToOpenAIMessagesReplaysThoughtSignature(t *testing.T) {
	msgs := []Message{
		{Role: RoleAssistant, Content: []ContentBlock{
			{Type: BlockToolUse, ID: "call-1", Name: "graph_overview", Input: []byte(`{}`), ThoughtSignature: "sig-abc"},
		}},
	}
	out := toOpenAIMessages("", msgs)
	if len(out) != 1 || len(out[0].ToolCalls) != 1 {
		t.Fatalf("out=%+v", out)
	}
	tc := out[0].ToolCalls[0]
	if tc.ExtraContent == nil || tc.ExtraContent.Google == nil {
		t.Fatalf("ExtraContent not set: %+v", tc)
	}
	if got := tc.ExtraContent.Google.ThoughtSignature; got != "sig-abc" {
		t.Fatalf("ThoughtSignature=%q, want %q", got, "sig-abc")
	}
}

// A tool_use block with no signature (every non-Gemini turn) must not grow an
// extra_content wrapper that other gateways don't expect.
func TestToOpenAIMessagesOmitsExtraContentWhenNoSignature(t *testing.T) {
	msgs := []Message{
		{Role: RoleAssistant, Content: []ContentBlock{
			{Type: BlockToolUse, ID: "call-1", Name: "list_files", Input: []byte(`{}`)},
		}},
	}
	out := toOpenAIMessages("", msgs)
	tc := out[0].ToolCalls[0]
	if tc.ExtraContent != nil {
		t.Fatalf("ExtraContent=%+v, want nil", tc.ExtraContent)
	}
}

// End-to-end: a streamed tool call whose final delta carries extra_content
// must accumulate into a tool_use block with ThoughtSignature set, matching
// how SEThinkingSignature attaches to a thinking block.
func TestOpenAIStreamThoughtSignatureRoundTrip(t *testing.T) {
	body := sse(
		`data: {"choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}`,
		``,
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"id":"call-1","type":"function","index":0,"function":{"name":"graph_overview"}}]}}]}`,
		``,
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"},"extra_content":{"google":{"thought_signature":"sig-abc"}}}]}}]}`,
		``,
		`data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		``,
		`data: [DONE]`,
		``,
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()
	p, _ := NewProvider(Config{Format: FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m"})
	msg := collect(t, p, CompletionRequest{Messages: []Message{UserText("go")}})
	uses := msg.ToolUses()
	if len(uses) != 1 || uses[0].Name != "graph_overview" {
		t.Fatalf("tooluse=%+v", uses)
	}
	if uses[0].ThoughtSignature != "sig-abc" {
		t.Fatalf("ThoughtSignature=%q, want %q", uses[0].ThoughtSignature, "sig-abc")
	}
}

// LLM-R3-09: Gateways like Gemini OpenAI-compat and Ollama may omit "index" or
// emit colliding index:0 across parallel tool calls with distinct IDs. Each
// distinct tool ID must get its own collision-free ToolIndex across Start,
// InputJSON, ThoughtSignature, and Stop events.
func TestOpenAIStreamParallelToolCallsCollidingWireIndex(t *testing.T) {
	t.Run("omitted_and_colliding_index_zero_with_signatures", func(t *testing.T) {
		body := sse(
			`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"id":"call_a","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a.go\"}"},"extra_content":{"google":{"thought_signature":"sig-a"}}},{"id":"call_b","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"b.go\"}"},"extra_content":{"google":{"thought_signature":"sig-b"}}}]}}]}`,
			``,
			`data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
			``,
			`data: [DONE]`,
			``,
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("content-type", "text/event-stream")
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()

		p, err := NewProvider(Config{Format: FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m"})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		acc := NewAccumulator()
		var stopIndices []int
		for ev, err := range p.Stream(context.Background(), CompletionRequest{Messages: []Message{UserText("go")}}) {
			if err != nil {
				t.Fatalf("Stream err: %v", err)
			}
			if ev.Type == SEToolUseStop {
				stopIndices = append(stopIndices, ev.ToolIndex)
			}
			acc.Add(ev)
		}
		if len(stopIndices) != 2 || stopIndices[0] != 0 || stopIndices[1] != 1 {
			t.Fatalf("stopIndices = %v, want [0 1]", stopIndices)
		}
		uses := acc.Message().ToolUses()
		if len(uses) != 2 {
			t.Fatalf("got %d tool uses, want 2: %+v", len(uses), uses)
		}
		if uses[0].ID != "call_a" || string(uses[0].Input) != `{"path":"a.go"}` || uses[0].ThoughtSignature != "sig-a" {
			t.Fatalf("tool 0 corrupted: %+v input=%s", uses[0], string(uses[0].Input))
		}
		if uses[1].ID != "call_b" || string(uses[1].Input) != `{"path":"b.go"}` || uses[1].ThoughtSignature != "sig-b" {
			t.Fatalf("tool 1 corrupted: %+v input=%s", uses[1], string(uses[1].Input))
		}
	})

	t.Run("chunked_colliding_index_zero_then_explicit_index_one", func(t *testing.T) {
		body := sse(
			`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"alpha","arguments":"{\"a\":"}}]}}]}`,
			``,
			`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]}}]}`,
			``,
			`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_2","type":"function","function":{"name":"beta","arguments":"{\"b\":"}}]}}]}`,
			``,
			`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"2}"}}]}}]}`,
			``,
			`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_3","type":"function","function":{"name":"gamma","arguments":"{\"c\":3}"}}]}}]}`,
			``,
			`data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
			``,
			`data: [DONE]`,
			``,
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("content-type", "text/event-stream")
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()

		p, err := NewProvider(Config{Format: FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m"})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		msg := collect(t, p, CompletionRequest{Messages: []Message{UserText("go")}})
		uses := msg.ToolUses()
		if len(uses) != 3 {
			t.Fatalf("got %d tool uses, want 3: %+v", len(uses), uses)
		}
		if uses[0].ID != "call_1" || uses[0].Name != "alpha" || string(uses[0].Input) != `{"a":1}` {
			t.Fatalf("tool 0 = %+v input=%s", uses[0], string(uses[0].Input))
		}
		if uses[1].ID != "call_2" || uses[1].Name != "beta" || string(uses[1].Input) != `{"b":2}` {
			t.Fatalf("tool 1 = %+v input=%s", uses[1], string(uses[1].Input))
		}
		if uses[2].ID != "call_3" || uses[2].Name != "gamma" || string(uses[2].Input) != `{"c":3}` {
			t.Fatalf("tool 2 = %+v input=%s", uses[2], string(uses[2].Input))
		}
	})
}
