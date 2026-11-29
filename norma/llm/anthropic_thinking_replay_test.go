package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Issue #181: with thinking display omitted, a non-streaming response carries
// {"type":"thinking","thinking":"","signature":...}. Replayed after a tool_use
// round trip, the block must keep its "thinking" key; without it the API (or a
// strict gateway) rejects the request with "missing field `thinking`".
func TestAnthropicReplayEmptyThinkingBeforeToolUse(t *testing.T) {
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, raw)
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"type":"message","content":[{"type":"thinking","thinking":"","signature":"SIG_EMPTY"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"ls"}}],"stop_reason":"tool_use"}`))
	}))
	defer srv.Close()

	p, _ := NewProvider(Config{Format: FormatAnthropic, BaseURL: srv.URL, APIKey: "k", Model: "m", APIVersion: "2023-06-01", ThinkingType: "enabled"})
	ctx := context.Background()
	history := []Message{UserText("go")}
	asst, _, _, err := p.Complete(ctx, CompletionRequest{Messages: history})
	if err != nil {
		t.Fatalf("first Complete: %v", err)
	}
	history = append(history, asst, Message{Role: RoleUser, Content: []ContentBlock{ToolResultText("t1", "ok", false)}})
	if _, _, _, err := p.Complete(ctx, CompletionRequest{Messages: history}); err != nil {
		t.Fatalf("second Complete: %v", err)
	}
	if len(bodies) != 2 {
		t.Fatalf("requests=%d, want 2", len(bodies))
	}

	var req struct {
		Messages []struct {
			Role    string           `json:"role"`
			Content []map[string]any `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(bodies[1], &req); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, bodies[1])
	}
	thinking := 0
	for _, m := range req.Messages {
		for _, b := range m.Content {
			if b["type"] != "thinking" {
				continue
			}
			thinking++
			th, ok := b["thinking"]
			if !ok {
				t.Fatalf("incomplete thinking block replayed (no \"thinking\" field): %v\n%s", b, bodies[1])
			}
			if th != "" || b["signature"] != "SIG_EMPTY" {
				t.Fatalf("thinking block altered on replay: %v", b)
			}
		}
	}
	if thinking != 1 {
		t.Fatalf("thinking blocks=%d, want 1\n%s", thinking, bodies[1])
	}
	if c := req.Messages[1].Content; len(c) != 2 || c[0]["type"] != "thinking" || c[1]["type"] != "tool_use" {
		t.Fatalf("assistant turn=%v, want [thinking, tool_use]", c)
	}
}

func TestAnthropicStripsUnsignedThinkingBlocksOnCrossProviderFailover(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"type":"message","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}`))
	}))
	defer srv.Close()

	p, err := NewProvider(Config{
		Format: FormatAnthropic, BaseURL: srv.URL, APIKey: "k", Model: "m", APIVersion: "2023-06-01",
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	history := []Message{
		UserText("q1"),
		{Role: RoleAssistant, Content: []ContentBlock{
			{Type: BlockThinking, Thinking: "devin reasoning without signature"},
			{Type: BlockText, Text: "answer1"},
		}},
		UserText("q2"),
	}
	if _, _, _, err := p.Complete(context.Background(), CompletionRequest{Messages: history}); err != nil {
		t.Fatalf("Complete failed: %v", err)
	}

	var req struct {
		Messages []struct {
			Role    string           `json:"role"`
			Content []map[string]any `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, body)
	}
	if len(req.Messages) != 3 {
		t.Fatalf("wire messages = %d, want 3\n%s", len(req.Messages), body)
	}
	for i, m := range req.Messages {
		if len(m.Content) == 0 {
			t.Fatalf("message %d has empty content", i)
		}
		for _, b := range m.Content {
			if b["type"] == "thinking" {
				t.Fatalf("unsigned thinking block leaked into wire request: %s", body)
			}
		}
	}
	if got := req.Messages[1].Content[0]["text"]; got != "answer1" {
		t.Fatalf("assistant[1] text = %v, want answer1", got)
	}

	// Direct wire check: an assistant turn containing only unsigned thinking
	// falls back to a placeholder text block instead of emitting empty content.
	wire := toAnthropicWireMessages([]Message{
		{Role: RoleAssistant, Content: []ContentBlock{
			{Type: BlockThinking, Thinking: "only unsigned thinking"},
		}},
	}, nil)
	if len(wire) != 1 || len(wire[0].Content) != 1 || wire[0].Content[0].Text != "(thinking omitted)" {
		t.Fatalf("thinking-only wire = %+v, want single '(thinking omitted)' text block", wire)
	}
}

func TestAnthropicRetriesWithoutThinkingOnForeignSignature400(t *testing.T) {
	for _, streamMode := range []bool{false, true} {
		name := "complete"
		if streamMode {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			var secondBody []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				if hits.Add(1) == 1 {
					w.Header().Set("content-type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0.thinking.signature: Invalid signature"}}`))
					return
				}
				secondBody = raw
				if streamMode {
					w.Header().Set("content-type", "text/event-stream")
					_, _ = w.Write([]byte("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"))
					_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"recovered\"}}\n\n"))
					_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n"))
					_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
					return
				}
				w.Header().Set("content-type", "application/json")
				_, _ = w.Write([]byte(`{"type":"message","content":[{"type":"text","text":"recovered"}],"stop_reason":"end_turn"}`))
			}))
			defer srv.Close()

			p, err := NewProvider(Config{
				Format: FormatAnthropic, BaseURL: srv.URL, APIKey: "k", Model: "m", APIVersion: "2023-06-01",
			})
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
			req := CompletionRequest{
				Messages: []Message{
					UserText("go"),
					{Role: RoleAssistant, Content: []ContentBlock{
						{Type: BlockThinking, Thinking: "foreign thought", Signature: "foreign-provider-sig"},
						{Type: BlockText, Text: "prior"},
					}},
					UserText("next"),
				},
			}
			var gotText string
			if streamMode {
				var sb strings.Builder
				for ev, err := range p.Stream(context.Background(), req) {
					if err != nil {
						t.Fatalf("Stream failed: %v", err)
					}
					if ev.Type == SETextDelta {
						sb.WriteString(ev.Text)
					}
				}
				gotText = sb.String()
			} else {
				msg, _, _, err := p.Complete(context.Background(), req)
				if err != nil {
					t.Fatalf("Complete failed: %v", err)
				}
				gotText = msg.Text()
			}
			if gotText != "recovered" {
				t.Fatalf("gotText=%q, want recovered", gotText)
			}
			if hits.Load() != 2 {
				t.Fatalf("hits=%d, want 2 (1 initial 400 + 1 retry stripped)", hits.Load())
			}
			if strings.Contains(string(secondBody), `"type":"thinking"`) {
				t.Fatalf("second request still contained thinking blocks: %s", secondBody)
			}
		})
	}
}

// LLM-R3-03: On Anthropic HTTP 400 thinking-signature or missing-thinking-before-tool_use
// errors, both Stream and Complete must disable thinking (thinking.type="disabled") on
// the one-shot recovery retry so trailing assistant tool_use turns succeed.
func TestAnthropicThinkingReplay400DisablesThinkingAndRecovers(t *testing.T) {
	cases := []struct {
		name           string
		thinkingType   string
		assistantBlock ContentBlock // thinking block attached before tool_use
		firstErrBody   string
	}{
		{
			name:           "foreign_signature_with_thinking_enabled",
			thinkingType:   "enabled",
			assistantBlock: ContentBlock{Type: BlockThinking, Thinking: "foreign thought", Signature: "foreign-sig"},
			firstErrBody:   `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0.thinking.signature: Invalid signature"}}`,
		},
		{
			name:           "unsigned_thinking_dropped_before_tool_use_with_adaptive",
			thinkingType:   "adaptive",
			assistantBlock: ContentBlock{Type: BlockThinking, Thinking: "unsigned cross-provider thought"},
			firstErrBody:   `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Expected ` + "`thinking`" + ` or ` + "`redacted_thinking`" + `, but found ` + "`tool_use`" + `."}}`,
		},
	}

	for _, tc := range cases {
		for _, streamMode := range []bool{false, true} {
			mode := "complete"
			if streamMode {
				mode = "stream"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				var hits atomic.Int32
				var secondBody []byte
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw, _ := io.ReadAll(r.Body)
					n := hits.Add(1)
					if n == 1 {
						w.Header().Set("content-type", "application/json")
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(tc.firstErrBody))
						return
					}
					secondBody = raw
					// Simulate Anthropic rejecting tool_use without thinking unless thinking is disabled.
					var parsed struct {
						Thinking *struct {
							Type string `json:"type"`
						} `json:"thinking"`
					}
					_ = json.Unmarshal(raw, &parsed)
					if parsed.Thinking == nil || parsed.Thinking.Type != "disabled" {
						w.Header().Set("content-type", "application/json")
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(`{"type":"error","error":{"type":"invalid_request_error","message":"Expected thinking or redacted_thinking, but found tool_use"}}`))
						return
					}
					if streamMode {
						w.Header().Set("content-type", "text/event-stream")
						_, _ = w.Write([]byte("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"))
						_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"recovered-tool-turn\"}}\n\n"))
						_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n"))
						_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
						return
					}
					w.Header().Set("content-type", "application/json")
					_, _ = w.Write([]byte(`{"type":"message","content":[{"type":"text","text":"recovered-tool-turn"}],"stop_reason":"end_turn"}`))
				}))
				defer srv.Close()

				p, err := NewProvider(Config{
					Format:       FormatAnthropic,
					BaseURL:      srv.URL,
					APIKey:       "k",
					Model:        "m",
					APIVersion:   "2023-06-01",
					ThinkingType: tc.thinkingType,
				})
				if err != nil {
					t.Fatalf("NewProvider: %v", err)
				}
				req := CompletionRequest{
					Messages: []Message{
						UserText("run bash"),
						{Role: RoleAssistant, Content: []ContentBlock{
							tc.assistantBlock,
							{Type: BlockToolUse, ID: "toolu_1", Name: "Bash", Input: json.RawMessage(`{"command":"id"}`)},
						}},
						{Role: RoleUser, Content: []ContentBlock{
							ToolResultText("toolu_1", "uid=0", false),
						}},
					},
				}

				var gotText string
				if streamMode {
					var sb strings.Builder
					for ev, err := range p.Stream(context.Background(), req) {
						if err != nil {
							t.Fatalf("Stream failed: %v", err)
						}
						if ev.Type == SETextDelta {
							sb.WriteString(ev.Text)
						}
					}
					gotText = sb.String()
				} else {
					msg, _, _, err := p.Complete(context.Background(), req)
					if err != nil {
						t.Fatalf("Complete failed: %v", err)
					}
					gotText = msg.Text()
				}
				if gotText != "recovered-tool-turn" {
					t.Fatalf("gotText=%q, want recovered-tool-turn", gotText)
				}
				if hits.Load() != 2 {
					t.Fatalf("hits=%d, want 2", hits.Load())
				}
				if strings.Contains(string(secondBody), `"type":"thinking"`) {
					t.Fatalf("retry body still contained thinking blocks: %s", secondBody)
				}
			})
		}
	}
}
