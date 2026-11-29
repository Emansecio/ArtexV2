package llm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// LLM-R2-01: anthropicProvider.Stream must return a wrapped io.ErrUnexpectedEOF
// (transient / failover-eligible) when the HTTP stream closes with io.EOF before
// message_stop/message_delta or with unclosed tool_use blocks before message_stop.
func TestAnthropicStreamUnexpectedEOFReturnsTransientError(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "empty_eof",
			body: "",
		},
		{
			name: "mid_stream_text_eof",
			body: sse(
				`data: {"type":"message_start","message":{"usage":{"input_tokens":5,"output_tokens":1}}}`,
				``,
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"text"}}`,
				``,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"partial"}}`,
				``,
			),
		},
		{
			name: "mid_tool_use_eof",
			body: sse(
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu1","name":"Bash"}}`,
				``,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"cmd\":"}}`,
				``,
			),
		},
		{
			name: "open_tool_after_delta_without_message_stop",
			body: sse(
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu1","name":"Bash"}}`,
				``,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"cmd\":"}}`,
				``,
				`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":3}}`,
				``,
			),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("content-type", "text/event-stream")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			p, err := NewProvider(Config{Format: FormatAnthropic, BaseURL: srv.URL, APIKey: "k", Model: "m"})
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
			var gotErr error
			for _, err := range p.Stream(context.Background(), CompletionRequest{Messages: []Message{UserText("go")}}) {
				if err != nil {
					gotErr = err
				}
			}
			if !errors.Is(gotErr, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, want wrapped io.ErrUnexpectedEOF", gotErr)
			}
			if !IsTransientError(gotErr) {
				t.Fatalf("IsTransientError(%v) = false, want true", gotErr)
			}
		})
	}
}

// LLM-R2-02: openaiResponsesProvider.Stream must return wrapped io.ErrUnexpectedEOF
// when EOF occurs before response.completed or response.incomplete.
func TestOpenAIResponsesStreamUnexpectedEOFReturnsTransientError(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "empty_eof",
			body: "",
		},
		{
			name: "partial_text_without_completed",
			body: sse2(
				event("response.created", `{"type":"response.created"}`),
				event("response.output_text.delta", `{"type":"response.output_text.delta","delta":"partial"}`),
			),
		},
		{
			name: "partial_function_call_without_completed",
			body: sse2(
				event("response.created", `{"type":"response.created"}`),
				event("response.output_item.added", `{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"call_1","name":"Read"}}`),
				event("response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"file_path\":"}`),
			),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("content-type", "text/event-stream")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			p, err := NewProvider(Config{Format: FormatOpenAIResponses, BaseURL: srv.URL, APIKey: "k", Model: "m"})
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
			var gotErr error
			for _, err := range p.Stream(context.Background(), CompletionRequest{Messages: []Message{UserText("go")}}) {
				if err != nil {
					gotErr = err
				}
			}
			if !errors.Is(gotErr, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, want wrapped io.ErrUnexpectedEOF", gotErr)
			}
			if !IsTransientError(gotErr) {
				t.Fatalf("IsTransientError(%v) = false, want true", gotErr)
			}
		})
	}
}

// LLM-R2-02: openaiProvider.Stream must return wrapped io.ErrUnexpectedEOF when
// EOF occurs without [DONE] and without any finish_reason instead of synthesizing
// SEToolUseStop / SEMessageStop.
func TestOpenAIStreamUnexpectedEOFReturnsTransientError(t *testing.T) {
	t.Run("partial_tool_use_without_done_or_finish_reason", func(t *testing.T) {
		body := sse(
			`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"Read","arguments":"{\"file"}}]}}]}`,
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
		var gotErr error
		var sawToolStop, sawMsgStop bool
		for ev, err := range p.Stream(context.Background(), CompletionRequest{Messages: []Message{UserText("go")}}) {
			if err != nil {
				gotErr = err
				continue
			}
			if ev.Type == SEToolUseStop {
				sawToolStop = true
			}
			if ev.Type == SEMessageStop {
				sawMsgStop = true
			}
		}
		if !errors.Is(gotErr, io.ErrUnexpectedEOF) {
			t.Fatalf("err = %v, want wrapped io.ErrUnexpectedEOF", gotErr)
		}
		if !IsTransientError(gotErr) {
			t.Fatalf("IsTransientError(%v) = false, want true", gotErr)
		}
		if sawToolStop || sawMsgStop {
			t.Fatalf("must not synthesize stop events on truncated EOF: sawToolStop=%v sawMsgStop=%v", sawToolStop, sawMsgStop)
		}
	})

	t.Run("empty_eof_without_done_or_finish_reason", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("content-type", "text/event-stream")
		}))
		defer srv.Close()

		p, err := NewProvider(Config{Format: FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m"})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		var gotErr error
		for _, err := range p.Stream(context.Background(), CompletionRequest{Messages: []Message{UserText("go")}}) {
			if err != nil {
				gotErr = err
			}
		}
		if !errors.Is(gotErr, io.ErrUnexpectedEOF) {
			t.Fatalf("err = %v, want wrapped io.ErrUnexpectedEOF", gotErr)
		}
	})

	t.Run("finish_reason_without_done_completes_cleanly", func(t *testing.T) {
		body := sse(
			`data: {"choices":[{"delta":{"content":"hello"},"finish_reason":"stop"}]}`,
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
		if msg.Text() != "hello" {
			t.Fatalf("text = %q, want hello", msg.Text())
		}
	})
}
