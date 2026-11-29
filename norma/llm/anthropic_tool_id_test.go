package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestAnthropicSanitizesCrossProviderToolUseIDs(t *testing.T) {
	validRE := regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

	devinID := "call_900be67603cb9400#1990c8b0cdf6441c935d23a4cc13ae77"
	colonID := "fc:1.2/3"
	collideA := "call_x#1"
	collideB := "call_x:1"
	longID := "call_" + strings.Repeat("abcdef0123456789", 6) // >64 chars
	alreadyValid := "toolu_01AbC_def-987654"

	msgs := []Message{
		UserText("run tools"),
		{
			Role: RoleAssistant,
			Content: []ContentBlock{
				{Type: BlockToolUse, ID: devinID, Name: "Bash", Input: []byte(`{"command":"echo 1"}`)},
				{Type: BlockToolUse, ID: colonID, Name: "Bash", Input: []byte(`{"command":"echo 2"}`)},
				{Type: BlockToolUse, ID: collideA, Name: "Bash", Input: []byte(`{"command":"echo 3"}`)},
				{Type: BlockToolUse, ID: collideB, Name: "Bash", Input: []byte(`{"command":"echo 4"}`)},
				{Type: BlockToolUse, ID: longID, Name: "Bash", Input: []byte(`{"command":"echo 5"}`)},
				{Type: BlockToolUse, ID: alreadyValid, Name: "Bash", Input: []byte(`{"command":"echo 6"}`)},
			},
		},
		{
			Role: RoleUser,
			Content: []ContentBlock{
				ToolResultText(devinID, "out1", false),
				ToolResultText(colonID, "out2", false),
				ToolResultText(collideA, "out3", false),
				ToolResultText(collideB, "out4", false),
				ToolResultText(longID, "out5", false),
				ToolResultText(alreadyValid, "out6", false),
			},
		},
	}

	p := &anthropicProvider{cfg: Config{Format: FormatAnthropic, Model: "claude-sonnet-4"}}
	raw, err := p.buildBody(CompletionRequest{
		System:   []string{"sys"},
		Messages: msgs,
	}, true)
	if err != nil {
		t.Fatalf("buildBody: %v", err)
	}

	var doc struct {
		Messages []struct {
			Role    string           `json:"role"`
			Content []map[string]any `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(doc.Messages) != 3 {
		t.Fatalf("messages len = %d, want 3", len(doc.Messages))
	}

	asstBlocks := doc.Messages[1].Content
	userBlocks := doc.Messages[2].Content
	if len(asstBlocks) != 6 || len(userBlocks) != 6 {
		t.Fatalf("blocks = %d / %d, want 6 / 6", len(asstBlocks), len(userBlocks))
	}

	seen := map[string]bool{}
	for i := range asstBlocks {
		useID, _ := asstBlocks[i]["id"].(string)
		resID, _ := userBlocks[i]["tool_use_id"].(string)
		if !validRE.MatchString(useID) {
			t.Errorf("block %d tool_use.id %q violates Anthropic regex", i, useID)
		}
		if useID != resID {
			t.Errorf("block %d mismatch: tool_use.id=%q != tool_result.tool_use_id=%q", i, useID, resID)
		}
		if seen[useID] {
			t.Errorf("block %d produced colliding sanitized id %q", i, useID)
		}
		seen[useID] = true
	}

	// Fast-path: already-valid Anthropic ID must be preserved byte-for-byte.
	if got := asstBlocks[5]["id"]; got != alreadyValid {
		t.Fatalf("valid id modified: got %q, want %q", got, alreadyValid)
	}
	// Invalid Devin ID must not contain '#'.
	if got, _ := asstBlocks[0]["id"].(string); strings.Contains(got, "#") {
		t.Fatalf("devin id still contains '#': %q", got)
	}
}

func TestAnthropicStreamSkipsToolUseStopForNonToolBlocks(t *testing.T) {
	t.Run("text_and_thinking_only_emit_no_tool_use_stop", func(t *testing.T) {
		sseBody := strings.Join([]string{
			`data: {"type":"message_start","message":{"usage":{"input_tokens":10,"output_tokens":1}}}`,
			``,
			`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking"}}`,
			``,
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm"}}`,
			``,
			`data: {"type":"content_block_stop","index":0}`,
			``,
			`data: {"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"opaque"}}`,
			``,
			`data: {"type":"content_block_stop","index":1}`,
			``,
			`data: {"type":"content_block_start","index":2,"content_block":{"type":"text"}}`,
			``,
			`data: {"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"hello"}}`,
			``,
			`data: {"type":"content_block_stop","index":2}`,
			``,
			`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}`,
			``,
			`data: {"type":"message_stop"}`,
			``,
		}, "\n")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("content-type", "text/event-stream")
			_, _ = w.Write([]byte(sseBody))
		}))
		defer srv.Close()

		p, err := NewProvider(Config{Format: FormatAnthropic, BaseURL: srv.URL, APIKey: "k", Model: "claude-sonnet-4"})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		for ev, err := range p.Stream(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}}) {
			if err != nil {
				t.Fatalf("stream err: %v", err)
			}
			if ev.Type == SEToolUseStop {
				t.Fatalf("unexpected SEToolUseStop for non-tool block index %d", ev.ToolIndex)
			}
		}
	})

	t.Run("mixed_blocks_emit_tool_use_stop_only_for_tool_indices", func(t *testing.T) {
		sseBody := strings.Join([]string{
			`data: {"type":"content_block_start","index":0,"content_block":{"type":"text"}}`,
			``,
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"running"}}`,
			``,
			`data: {"type":"content_block_stop","index":0}`,
			``,
			`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash"}}`,
			``,
			`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{}"}}`,
			``,
			`data: {"type":"content_block_stop","index":1}`,
			``,
			`data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_2","name":"Read"}}`,
			``,
			`data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{}"}}`,
			``,
			`data: {"type":"content_block_stop","index":2}`,
			``,
			`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":10}}`,
			``,
			`data: {"type":"message_stop"}`,
			``,
		}, "\n")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("content-type", "text/event-stream")
			_, _ = w.Write([]byte(sseBody))
		}))
		defer srv.Close()

		p, err := NewProvider(Config{Format: FormatAnthropic, BaseURL: srv.URL, APIKey: "k", Model: "claude-sonnet-4"})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		var stopped []int
		for ev, err := range p.Stream(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}}) {
			if err != nil {
				t.Fatalf("stream err: %v", err)
			}
			if ev.Type == SEToolUseStop {
				stopped = append(stopped, ev.ToolIndex)
			}
		}
		if len(stopped) != 2 || stopped[0] != 1 || stopped[1] != 2 {
			t.Fatalf("SEToolUseStop indices = %v, want [1 2]", stopped)
		}
	})
}
