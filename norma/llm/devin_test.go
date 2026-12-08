package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDevinCredentialAndToolCallID(t *testing.T) {
	if got := encodeDevinCredential("a.b.c"); got != "devin-session-token$a.b.c" {
		t.Fatalf("expected prefixed JWT, got %q", got)
	}
	if got := encodeDevinCredential("sk-ws-abc"); got != "sk-ws-abc" {
		t.Fatalf("expected raw key, got %q", got)
	}
	if got := encodeDevinCredential("devin-session-token$a.b.c"); got != "devin-session-token$a.b.c" {
		t.Fatalf("expected unchanged prefixed JWT, got %q", got)
	}

	short := devinWireToolCallID("call.1/2:3")
	if short != "call_1_2_3" {
		t.Fatalf("unexpected short sanitized id: %q", short)
	}
	long1 := devinWireToolCallID(strings.Repeat("a", 50) + "1")
	long2 := devinWireToolCallID(strings.Repeat("a", 50) + "2")
	if len(long1) != 40 || len(long2) != 40 || long1 == long2 {
		t.Fatalf("expected distinct 40-char hashed ids, got %q and %q", long1, long2)
	}
}

func TestDevinSchemaNormalization(t *testing.T) {
	raw := map[string]any{
		"type":  "object",
		"anyOf": []any{map[string]any{"required": []any{"a"}}},
		"properties": map[string]any{
			"count": map[string]any{
				"type": []any{"integer", "null"},
			},
		},
	}
	scaled := scalarizeSchemaTypes(raw).(map[string]any)
	props := scaled["properties"].(map[string]any)
	count := props["count"].(map[string]any)
	if count["type"] != "integer" || count["nullable"] != true {
		t.Fatalf("expected scalarized nullable integer, got %#v", count)
	}
	stripped := stripTopLevelCombinators(raw)
	if _, exists := stripped["anyOf"]; exists {
		t.Fatalf("expected top-level anyOf to be stripped")
	}
}

func TestDevinCatalogCollapseAndVariants(t *testing.T) {
	encodeFamily := func(label string, entries []struct {
		k string
		o uint64
		n string
	}, isDef bool) []byte {
		var b []byte
		b = protoAppendStringField(b, 1, label)
		for _, e := range entries {
			var val []byte
			val = protoAppendVarintField(val, 1, e.o)
			val = protoAppendStringField(val, 2, e.n)
			var pair []byte
			pair = protoAppendStringField(pair, 1, e.k)
			pair = protoAppendLenField(pair, 2, val)
			b = protoAppendLenField(b, 2, pair)
		}
		b = protoAppendBoolField(b, 3, isDef)
		return b
	}
	encodeCfg := func(uid, label string, ctxWin, maxOut uint64, fam []byte, defInFam bool) []byte {
		var info []byte
		info = protoAppendVarintField(info, 4, ctxWin)
		info = protoAppendVarintField(info, 13, maxOut)
		var b []byte
		b = protoAppendStringField(b, 1, label)
		b = protoAppendVarintField(b, 18, ctxWin)
		b = protoAppendStringField(b, 22, uid)
		b = protoAppendLenField(b, 23, info)
		b = protoAppendLenField(b, 30, fam)
		b = protoAppendBoolField(b, 31, defInFam)
		return b
	}

	var resp []byte
	// Standard Claude family (low + high)
	resp = protoAppendLenField(resp, 1, encodeCfg(
		"claude-sonnet-4-6-low", "Claude Sonnet 4.6 Low", 200_000, 64_000,
		encodeFamily("Claude Sonnet 4.6", []struct {
			k string
			o uint64
			n string
		}{{"Effort", 1, "Low"}}, false), false,
	))
	resp = protoAppendLenField(resp, 1, encodeCfg(
		"claude-sonnet-4-6-high", "Claude Sonnet 4.6 High", 200_000, 64_000,
		encodeFamily("Claude Sonnet 4.6", []struct {
			k string
			o uint64
			n string
		}{{"Effort", 2, "High"}}, false), true,
	))
	// 1M Fast variant must remain a distinct logical model
	resp = protoAppendLenField(resp, 1, encodeCfg(
		"claude-sonnet-4-6-1m-fast-high", "Claude Sonnet 4.6 1M Fast", 1_000_000, 64_000,
		encodeFamily("Claude Sonnet 4.6", []struct {
			k string
			o uint64
			n string
		}{
			{"1M Context", 1, "1M"},
			{"Fast Mode", 1, "Fast"},
			{"Effort", 2, "High"},
		}, false), true,
	))

	entries := NormalizeDevinModelConfigs(resp)
	if len(entries) != 2 {
		t.Fatalf("expected 2 collapsed entries, got %d: %#v", len(entries), entries)
	}
	byID := map[string]DevinCatalogEntry{}
	for _, e := range entries {
		byID[e.ID] = e
	}
	std, ok := byID["claude-sonnet-4-6"]
	if !ok {
		t.Fatalf("missing claude-sonnet-4-6 in %#v", byID)
	}
	if std.ChatModelUID("low") != "claude-sonnet-4-6-low" || std.ChatModelUID("high") != "claude-sonnet-4-6-high" {
		t.Fatalf("unexpected effort routing: %#v", std.EffortRoutes)
	}
	if len(std.ReasoningLevels) != 2 || std.ReasoningLevels[0] != "low" || std.ReasoningLevels[1] != "high" {
		t.Fatalf("unexpected reasoning levels: %#v", std.ReasoningLevels)
	}
	fast1m, ok := byID["claude-sonnet-4-6-1m-fast"]
	if !ok || fast1m.ContextWindow != 1_000_000 {
		t.Fatalf("expected 1M Fast variant with 1M context, got %#v", fast1m)
	}
}

func TestDevinStreamCachingUsageAndErrors(t *testing.T) {
	var seenCascadeIDs []string
	var seenPromptCache bool
	var jwtCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case devinAuthPath:
			jwtCalls.Add(1)
			var out []byte
			out = protoAppendStringField(out, 1, "header.eyJleHAiOjQxMDI0NDQ4MDB9.sig")
			w.Header().Set("content-type", "application/proto")
			_, _ = w.Write(out)
		case devinChatMessagePath:
			// Unwrap 5-byte Connect envelope
			if len(body) < 5 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fields := decodeProtoFields(body[5:])
			for _, f := range fields {
				if f.number == 13 && len(f.bytes) > 0 {
					seenPromptCache = true
				}
				if f.number == 16 {
					seenCascadeIDs = append(seenCascadeIDs, f.str())
				}
			}

			// Emit thinking + text + tool call + usage + clean trailer
			var frame1 []byte
			frame1 = protoAppendStringField(frame1, 9, "thinking step")
			frame1 = protoAppendStringField(frame1, 10, "sig_abc")
			frame1 = protoAppendStringField(frame1, 3, "hello ")

			var usageProto []byte
			usageProto = protoAppendVarintField(usageProto, 2, 120)
			usageProto = protoAppendVarintField(usageProto, 3, 45)
			usageProto = protoAppendVarintField(usageProto, 4, 300)
			usageProto = protoAppendVarintField(usageProto, 5, 900)

			var frame2 []byte
			frame2 = protoAppendStringField(frame2, 3, "world")
			frame2 = protoAppendLenField(frame2, 7, usageProto)

			var buf bytes.Buffer
			buf.Write(frameConnectMessage(frame1))
			buf.Write(frameConnectMessage(frame2))
			// EndStream trailer (flags=0x02) with empty JSON {}
			trailer := frameConnectMessage([]byte(`{}`))
			trailer[0] = connectFlagEndStream
			buf.Write(trailer)

			w.Header().Set("content-type", "application/connect+proto")
			_, _ = w.Write(buf.Bytes())
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Config{
		Format:  FormatDevin,
		BaseURL: srv.URL,
		APIKey:  "test-devin-key",
		Model:   "swe-1-6",
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	req := CompletionRequest{
		System:         []string{"You are helpful."},
		Messages:       []Message{UserText("hi")},
		PromptCacheKey: "session-42",
	}
	msg, stop, usage, err := p.Complete(context.Background(), req)
	if err != nil {
		t.Fatalf("Complete 1: %v", err)
	}
	if msg.Text() != "hello world" || stop != "end_turn" {
		t.Fatalf("unexpected reply: text=%q stop=%q", msg.Text(), stop)
	}
	if usage.InputTokens != 120 || usage.OutputTokens != 45 || usage.CacheWriteTokens != 300 || usage.CacheReadTokens != 900 {
		t.Fatalf("unexpected usage: %+v", usage)
	}
	if !seenPromptCache {
		t.Fatalf("expected prompt_cache_options field 13 to be sent")
	}

	// Second call with same PromptCacheKey should reuse cached JWT and emit identical cascade_id.
	_, _, _, err = p.Complete(context.Background(), req)
	if err != nil {
		t.Fatalf("Complete 2: %v", err)
	}
	if jwtCalls.Load() != 1 {
		t.Fatalf("expected JWT cache hit (1 call), got %d", jwtCalls.Load())
	}
	if len(seenCascadeIDs) != 2 || seenCascadeIDs[0] == "" || seenCascadeIDs[0] != seenCascadeIDs[1] {
		t.Fatalf("expected deterministic matching cascade_id, got %#v", seenCascadeIDs)
	}
}

func TestDevinTrailerErrorMapsToHTTPStatusError(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"code":    "resource_exhausted",
			"message": "rate limit reached",
		},
	})
	err := parseDevinTrailerError(payload, false, 0)
	var hse *HTTPStatusError
	if !errors.As(err, &hse) || hse.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 HTTPStatusError, got %v", err)
	}
}

func TestDevinParallelToolCallsAndColdStartCatalogResolution(t *testing.T) {
	var seenModelUID string
	var catalogCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case devinAuthPath:
			resp := protoAppendStringField(nil, 1, "jwt.coldstart.sig")
			_, _ = w.Write(resp)
		case devinModelConfigsPath:
			catalogCalls.Add(1)
			encodeCfg := func(uid, label, famLabel, effortName string, defInFam bool) []byte {
				var val []byte
				val = protoAppendVarintField(val, 1, 1)
				val = protoAppendStringField(val, 2, effortName)
				var pair []byte
				pair = protoAppendStringField(pair, 1, "effort")
				pair = protoAppendLenField(pair, 2, val)
				var fam []byte
				fam = protoAppendStringField(fam, 1, famLabel)
				fam = protoAppendLenField(fam, 2, pair)
				var info []byte
				info = protoAppendVarintField(info, 4, 200_000)
				info = protoAppendVarintField(info, 13, 64_000)
				var b []byte
				b = protoAppendStringField(b, 1, label)
				b = protoAppendVarintField(b, 18, 200_000)
				b = protoAppendStringField(b, 22, uid)
				b = protoAppendLenField(b, 23, info)
				b = protoAppendLenField(b, 30, fam)
				b = protoAppendBoolField(b, 31, defInFam)
				return b
			}
			var payload []byte
			payload = protoAppendLenField(payload, 1, encodeCfg("claude-sonnet-4-6-low", "Claude Sonnet 4.6 Low", "Claude Sonnet 4.6", "Low", true))
			payload = protoAppendLenField(payload, 1, encodeCfg("claude-sonnet-4-6-high", "Claude Sonnet 4.6 High", "Claude Sonnet 4.6", "High", false))
			_, _ = w.Write(payload)
		case devinChatMessagePath:
			body, _ := io.ReadAll(r.Body)
			if len(body) >= 5 {
				for _, f := range decodeProtoFields(body[5:]) {
					if f.number == 21 {
						seenModelUID = f.str()
					}
				}
			}
			var buf bytes.Buffer
			// Tool 0 starts with empty args (backfilled at end of stream)
			var f1 []byte
			f1 = protoAppendLenField(f1, 6, encodeDevinToolCall("call_empty", "ping", ""))
			buf.Write(frameConnectMessage(f1))
			// Tool 1 starts with partial args
			var f2 []byte
			f2 = protoAppendLenField(f2, 6, encodeDevinToolCall("call_args", "echo", `{"msg":`))
			buf.Write(frameConnectMessage(f2))
			// Tool 2 interleaved delta
			var f3 []byte
			f3 = protoAppendLenField(f3, 6, encodeDevinToolCall("call_two", "sum", `{"x":1}`))
			buf.Write(frameConnectMessage(f3))
			// Tool 1 receives remaining args AFTER tool 2 started
			var f4 []byte
			f4 = protoAppendLenField(f4, 6, encodeDevinToolCall("call_args", "", `"hello"}`))
			buf.Write(frameConnectMessage(f4))

			trailer := frameConnectMessage([]byte(`{}`))
			trailer[0] = connectFlagEndStream
			buf.Write(trailer)
			w.Header().Set("content-type", "application/connect+proto")
			_, _ = w.Write(buf.Bytes())
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Ensure catalog cache is cold (simulates server restart).
	devinCatalogMu.Lock()
	clear(devinCatalogCache)
	devinCatalogMu.Unlock()

	p, err := NewProvider(Config{
		Format:          FormatDevin,
		BaseURL:         srv.URL,
		APIKey:          "cold-start-key",
		Model:           "claude-sonnet-4-6",
		ReasoningEffort: "high",
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	msg, stop, _, err := p.Complete(context.Background(), CompletionRequest{
		Messages: []Message{UserText("run tools")},
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if catalogCalls.Load() != 1 {
		t.Fatalf("expected lazy catalog fetch (1 call), got %d", catalogCalls.Load())
	}
	if seenModelUID != "claude-sonnet-4-6-high" {
		t.Fatalf("expected resolved wire chat_model_uid claude-sonnet-4-6-high, got %q", seenModelUID)
	}
	if stop != "tool_use" {
		t.Fatalf("expected tool_use stop reason, got %q", stop)
	}
	uses := msg.ToolUses()
	if len(uses) != 3 {
		t.Fatalf("expected 3 tool uses, got %d: %+v", len(uses), uses)
	}
	if uses[0].ID != "call_empty" || string(uses[0].Input) != "{}" {
		t.Fatalf("tool 0 corrupted: %+v input=%s", uses[0], string(uses[0].Input))
	}
	if uses[1].ID != "call_args" || string(uses[1].Input) != `{"msg":"hello"}` {
		t.Fatalf("tool 1 corrupted: %+v input=%s", uses[1], string(uses[1].Input))
	}
	if uses[2].ID != "call_two" || string(uses[2].Input) != `{"x":1}` {
		t.Fatalf("tool 2 corrupted: %+v input=%s", uses[2], string(uses[2].Input))
	}
}

func TestDevinClearAssignmentsOnUnexpectedEOFButNotContextCancel(t *testing.T) {
	p := &devinProvider{
		assignMemo: map[[32]byte]cachedDevinAssignment{},
	}
	key := [32]byte{1, 2, 3}
	seed := func() {
		p.assignMu.Lock()
		p.assignMemo[key] = cachedDevinAssignment{
			modelUID:      "swe-1-6",
			assignmentJWT: "jwt-1",
			expiresAt:     time.Now().Add(time.Hour),
		}
		p.assignMu.Unlock()
	}

	// 1. Truncated Connect frame header (3 bytes instead of 5) returns io.ErrUnexpectedEOF
	// and must flush cached router assignments.
	seed()
	var gotErr error
	p.consumeConnectStream(context.Background(), io.NopCloser(bytes.NewReader([]byte{0x00, 0x00, 0x01})), "", 0, func(_ StreamEvent, err error) bool {
		if err != nil {
			gotErr = err
		}
		return true
	})
	if !errors.Is(gotErr, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated stream err = %v, want io.ErrUnexpectedEOF", gotErr)
	}
	if _, _, ok := p.getMemoAssignment(key); ok {
		t.Fatal("assignMemo was not cleared on io.ErrUnexpectedEOF")
	}

	// 2. Context cancellation must NOT flush cached router assignments.
	seed()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	gotErr = nil
	p.consumeConnectStream(ctx, io.NopCloser(bytes.NewReader([]byte{0x00, 0x00, 0x01})), "", 0, func(_ StreamEvent, err error) bool {
		if err != nil {
			gotErr = err
		}
		return true
	})
	if !errors.Is(gotErr, context.Canceled) {
		t.Fatalf("cancelled stream err = %v, want context.Canceled", gotErr)
	}
	if _, _, ok := p.getMemoAssignment(key); !ok {
		t.Fatal("assignMemo should be preserved on context.Canceled")
	}
}

func TestDevinUnaryRPCRetryAndChatStream401Refresh(t *testing.T) {
	var authCalls atomic.Int32
	var chatCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case devinAuthPath:
			n := authCalls.Add(1)
			if n == 1 {
				// First GetUserJwt hits a transient 503 — unaryRPC must retry it.
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("temporary outage"))
				return
			}
			// Return a JWT string (cached for 2nd call, refreshed on 3rd).
			resp := protoAppendStringField(nil, 1, fmt.Sprintf("jwt.attempt-%d.sig", n))
			_, _ = w.Write(resp)
		case devinChatMessagePath:
			n := chatCalls.Add(1)
			if n == 1 {
				// First chat stream rejects the JWT with 401 — Stream must
				// invalidate cache, refresh JWT, and retry once automatically.
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("expired jwt"))
				return
			}
			var buf bytes.Buffer
			var frame []byte
			frame = protoAppendStringField(frame, 3, "recovered-after-refresh")
			buf.Write(frameConnectMessage(frame))
			trailer := frameConnectMessage([]byte(`{}`))
			trailer[0] = connectFlagEndStream
			buf.Write(trailer)
			w.Header().Set("content-type", "application/connect+proto")
			_, _ = w.Write(buf.Bytes())
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Config{
		Format:        FormatDevin,
		BaseURL:       srv.URL,
		APIKey:        "devin-retry-test-key",
		Model:         "swe-1-6",
		MaxRetries:    2,
		RetryInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	msg, stop, _, err := p.Complete(context.Background(), CompletionRequest{
		Messages: []Message{UserText("ping")},
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	if msg.Text() != "recovered-after-refresh" || stop != "end_turn" {
		t.Fatalf("unexpected reply: text=%q stop=%q", msg.Text(), stop)
	}
	// Auth calls: 1 (503) + 2 (initial JWT ok) + 3 (forced refresh after chat 401) = 3.
	if got := authCalls.Load(); got != 3 {
		t.Fatalf("auth calls = %d, want 3 (1 transient retry + 1 refresh after 401)", got)
	}
	if got := chatCalls.Load(); got != 2 {
		t.Fatalf("chat calls = %d, want 2 (1 initial 401 + 1 retry with fresh JWT)", got)
	}
}

func TestDevinParseResetAfterAndTrailerRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		msg  string
		want time.Duration
	}{
		{"Reached free model rate limit for swe-2-1. Your limit will reset in 1 hour 28 minutes.", 88 * time.Minute},
		{"Your limit will reset in 2 hours.", 2 * time.Hour},
		{"Rate limited — reset in 1 minute.", time.Minute},
		{"Please retry, reset in 45 seconds", 45 * time.Second},
		{"reset in 1 hour 2 minutes 3 seconds", time.Hour + 2*time.Minute + 3*time.Second},
		{"generic rate limit error with no reset duration", 0},
	} {
		if got := parseDevinResetAfter(tc.msg); got != tc.want {
			t.Errorf("parseDevinResetAfter(%q) = %v, want %v", tc.msg, got, tc.want)
		}
	}

	trailer := []byte(`{"error":{"code":"resource_exhausted","message":"Reached free model rate limit for swe-2-1. Your limit will reset in 1 hour 28 minutes."}}`)
	err := parseDevinTrailerError(trailer, false, 0)
	if err == nil {
		t.Fatal("expected error from resource_exhausted trailer")
	}
	if code := StatusCodeOf(err); code != http.StatusTooManyRequests {
		t.Fatalf("status=%d, want 429", code)
	}
	if got := RetryAfterOf(err); got != 88*time.Minute {
		t.Fatalf("RetryAfter=%v, want 88m", got)
	}
}

func TestDevin401And403RefreshOrderAndTrailerJWTInvalidation(t *testing.T) {
	t.Run("chat_401_refreshes_user_jwt_without_force_refreshing_session_token", func(t *testing.T) {
		var tokenForceCalls atomic.Int32
		var authCalls atomic.Int32
		var chatCalls atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case devinAuthPath:
				n := authCalls.Add(1)
				_, _ = w.Write(protoAppendStringField(nil, 1, fmt.Sprintf("header.eyJleHAiOjQxMDI0NDQ4MDB9.sig%d", n)))
			case devinChatMessagePath:
				if chatCalls.Add(1) == 1 {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte("stale jwt"))
					return
				}
				var buf bytes.Buffer
				buf.Write(frameConnectMessage(protoAppendStringField(nil, 3, "ok")))
				trailer := frameConnectMessage([]byte(`{}`))
				trailer[0] = connectFlagEndStream
				buf.Write(trailer)
				w.Header().Set("content-type", "application/connect+proto")
				_, _ = w.Write(buf.Bytes())
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p, err := NewProvider(Config{
			Format:  FormatDevin,
			BaseURL: srv.URL,
			Model:   "swe-1-6",
			TokenFunc: func(_ context.Context, forceRefresh bool) (string, error) {
				if forceRefresh {
					tokenForceCalls.Add(1)
					return "", errors.New("session revoked")
				}
				return "devin-session-1yr", nil
			},
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		invalidateCachedDevinJWT(srv.URL, "devin-session-1yr")

		msg, _, _, err := p.Complete(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}})
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if msg.Text() != "ok" {
			t.Fatalf("text = %q, want ok", msg.Text())
		}
		if tokenForceCalls.Load() != 0 {
			t.Fatalf("TokenFunc(forceRefresh=true) called %d times, want 0", tokenForceCalls.Load())
		}
		if authCalls.Load() != 2 {
			t.Fatalf("GetUserJwt calls = %d, want 2", authCalls.Load())
		}
	})

	t.Run("get_user_jwt_403_does_not_force_refresh_but_401_does", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			authStatus  int
			wantForce   int32
			wantAuthCnt int32
		}{
			{"403_preserves_session_token", http.StatusForbidden, 0, 1},
			{"401_invokes_force_refresh", http.StatusUnauthorized, 1, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var tokenForceCalls atomic.Int32
				var authCalls atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == devinAuthPath {
						authCalls.Add(1)
						w.WriteHeader(tc.authStatus)
						_, _ = w.Write([]byte("denied"))
						return
					}
					w.WriteHeader(http.StatusNotFound)
				}))
				defer srv.Close()

				p, err := NewProvider(Config{
					Format:  FormatDevin,
					BaseURL: srv.URL,
					Model:   "swe-1-6",
					TokenFunc: func(_ context.Context, forceRefresh bool) (string, error) {
						if forceRefresh {
							tokenForceCalls.Add(1)
							return "", errors.New("revoked")
						}
						return "devin-session-key-" + tc.name, nil
					},
				})
				if err != nil {
					t.Fatalf("NewProvider: %v", err)
				}
				_, _, _, err = p.Complete(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}})
				if err == nil {
					t.Fatal("expected error")
				}
				if got := tokenForceCalls.Load(); got != tc.wantForce {
					t.Fatalf("TokenFunc(forceRefresh=true) calls = %d, want %d", got, tc.wantForce)
				}
				if got := authCalls.Load(); got != tc.wantAuthCnt {
					t.Fatalf("GetUserJwt calls = %d, want %d", got, tc.wantAuthCnt)
				}
			})
		}
	})

	t.Run("trailer_401_and_403_invalidate_cached_jwt", func(t *testing.T) {
		for _, code := range []string{"unauthenticated", "permission_denied"} {
			endpoint := "https://devin-trailer-test.local"
			apiKey := "devin-trailer-key-" + code
			devinJWTMu.Lock()
			devinJWTCache[devinJWTKey(endpoint, apiKey)] = cachedDevinJWT{
				userJWT:   "cached.jwt.sig",
				baseURL:   endpoint,
				expiresAt: time.Now().Add(10 * time.Minute),
			}
			devinJWTMu.Unlock()

			p := &devinProvider{
				endpoint:   endpoint,
				assignMemo: map[[32]byte]cachedDevinAssignment{},
			}
			trailer := frameConnectMessage([]byte(fmt.Sprintf(`{"error":{"code":%q,"message":"denied"}}`, code)))
			trailer[0] = connectFlagEndStream
			var gotErr error
			p.consumeConnectStream(context.Background(), io.NopCloser(bytes.NewReader(trailer)), apiKey, 0, func(_ StreamEvent, err error) bool {
				if err != nil {
					gotErr = err
				}
				return true
			})
			if gotErr == nil {
				t.Fatalf("code=%s: expected trailer error", code)
			}
			if _, _, ok := getValidCachedDevinJWT(endpoint, apiKey); ok {
				t.Fatalf("code=%s: expected devinJWTCache entry to be invalidated", code)
			}
		}
	})
}

// LLM-R2-04: Devin doChatStream and unaryRPC must honor x-should-retry: false,
// quota exhaustion, and long parseDevinResetAfter (>15s) without retrying, and
// populate HTTPStatusError.RetryAfter from parseDevinResetAfter when Retry-After
// header is absent.
func TestDevin429NoRetryAndResetAfterPropagation(t *testing.T) {
	t.Run("doChatStream_x_should_retry_false_and_reset_after", func(t *testing.T) {
		var chatCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case devinAuthPath:
				_, _ = w.Write(protoAppendStringField(nil, 1, "header.eyJleHAiOjQxMDI0NDQ4MDB9.sig"))
			case devinChatMessagePath:
				chatCalls.Add(1)
				w.Header().Set("x-should-retry", "false")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"message":"Rate limited. Your limit will reset in 1 minute."}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p, err := NewProvider(Config{
			Format: FormatDevin, BaseURL: srv.URL, APIKey: "devin-429-key-1", Model: "swe-1-6",
			MaxRetries: 3, RetryInterval: time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		_, _, _, err = p.Complete(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}})
		if StatusCodeOf(err) != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429 (err=%v)", StatusCodeOf(err), err)
		}
		if chatCalls.Load() != 1 {
			t.Fatalf("chatCalls = %d, want 1 (must not retry when x-should-retry: false)", chatCalls.Load())
		}
		if got := RetryAfterOf(err); got != time.Minute {
			t.Fatalf("RetryAfter = %v, want 1m", got)
		}
	})

	t.Run("doChatStream_quota_exhausted_no_retry", func(t *testing.T) {
		var chatCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case devinAuthPath:
				_, _ = w.Write(protoAppendStringField(nil, 1, "header.eyJleHAiOjQxMDI0NDQ4MDB9.sig"))
			case devinChatMessagePath:
				chatCalls.Add(1)
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"message":"insufficient_quota: credit balance exhausted"}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p, err := NewProvider(Config{
			Format: FormatDevin, BaseURL: srv.URL, APIKey: "devin-429-key-2", Model: "swe-1-6",
			MaxRetries: 3, RetryInterval: time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		_, _, _, err = p.Complete(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}})
		if StatusCodeOf(err) != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429 (err=%v)", StatusCodeOf(err), err)
		}
		if chatCalls.Load() != 1 {
			t.Fatalf("chatCalls = %d, want 1 (must not retry quota exhaustion)", chatCalls.Load())
		}
	})

	t.Run("doChatStream_reset_after_exceeds_cap_no_retry", func(t *testing.T) {
		var chatCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case devinAuthPath:
				_, _ = w.Write(protoAppendStringField(nil, 1, "header.eyJleHAiOjQxMDI0NDQ4MDB9.sig"))
			case devinChatMessagePath:
				chatCalls.Add(1)
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"message":"Your limit will reset in 1 hour 28 minutes."}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p, err := NewProvider(Config{
			Format: FormatDevin, BaseURL: srv.URL, APIKey: "devin-429-key-3", Model: "swe-1-6",
			MaxRetries: 3, RetryInterval: time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		_, _, _, err = p.Complete(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}})
		if StatusCodeOf(err) != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429 (err=%v)", StatusCodeOf(err), err)
		}
		if chatCalls.Load() != 1 {
			t.Fatalf("chatCalls = %d, want 1 (must not retry when reset_after > 15s)", chatCalls.Load())
		}
		if got := RetryAfterOf(err); got != 88*time.Minute {
			t.Fatalf("RetryAfter = %v, want 88m", got)
		}
	})

	t.Run("unaryRPC_reset_after_exceeds_cap_and_x_should_retry_false", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			header      string
			body        string
			wantRetryAt time.Duration
		}{
			{
				name:        "long_reset_after",
				body:        `{"message":"Your limit will reset in 2 hours."}`,
				wantRetryAt: 2 * time.Hour,
			},
			{
				name:        "x_should_retry_false",
				header:      "false",
				body:        `{"message":"Rate limited. Reset in 45 seconds."}`,
				wantRetryAt: 45 * time.Second,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var authCalls atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					authCalls.Add(1)
					if tc.header != "" {
						w.Header().Set("x-should-retry", tc.header)
					}
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				p, err := NewProvider(Config{
					Format: FormatDevin, BaseURL: srv.URL, APIKey: "devin-unary-429-" + tc.name, Model: "swe-1-6",
					MaxRetries: 3, RetryInterval: time.Millisecond,
				})
				if err != nil {
					t.Fatalf("NewProvider: %v", err)
				}
				_, _, _, err = p.Complete(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}})
				if StatusCodeOf(err) != http.StatusTooManyRequests {
					t.Fatalf("status = %d, want 429 (err=%v)", StatusCodeOf(err), err)
				}
				if authCalls.Load() != 1 {
					t.Fatalf("authCalls = %d, want 1", authCalls.Load())
				}
				if got := RetryAfterOf(err); got != tc.wantRetryAt {
					t.Fatalf("RetryAfter = %v, want %v", got, tc.wantRetryAt)
				}
			})
		}
	})
}

// LLM-R3-04: Any io.EOF before a Connect EndStream trailer frame must be treated
// as a wrapped io.ErrUnexpectedEOF truncation error (clearing assignments and
// never synthesizing SEToolUseStop / SEMessageDelta / SEMessageStop).
func TestDevinStreamUnexpectedEOFBeforeEndStreamTrailer(t *testing.T) {
	key := [32]byte{9, 8, 7}
	newProvWithMemo := func() *devinProvider {
		p := &devinProvider{
			assignMemo: map[[32]byte]cachedDevinAssignment{
				key: {
					modelUID:      "swe-1-6",
					assignmentJWT: "jwt-1",
					expiresAt:     time.Now().Add(time.Hour),
				},
			},
		}
		return p
	}

	var textAndUsageBuf bytes.Buffer
	var usageProto []byte
	usageProto = protoAppendVarintField(usageProto, 2, 10)
	usageProto = protoAppendVarintField(usageProto, 3, 5)
	var fText []byte
	fText = protoAppendStringField(fText, 3, "truncated prose")
	fText = protoAppendLenField(fText, 7, usageProto)
	textAndUsageBuf.Write(frameConnectMessage(fText))

	var partialToolBuf bytes.Buffer
	var fTool []byte
	fTool = protoAppendLenField(fTool, 6, encodeDevinToolCall("call_trunc", "Bash", `{"cmd":`))
	partialToolBuf.Write(frameConnectMessage(fTool))

	cases := []struct {
		name string
		body []byte
	}{
		{"empty_eof", nil},
		{"partial_text_and_usage_without_trailer", textAndUsageBuf.Bytes()},
		{"partial_tool_call_without_trailer", partialToolBuf.Bytes()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newProvWithMemo()
			var gotErr error
			var sawToolStop, sawMsgDelta, sawMsgStop bool
			p.consumeConnectStream(context.Background(), io.NopCloser(bytes.NewReader(tc.body)), "", 0, func(ev StreamEvent, err error) bool {
				if err != nil {
					gotErr = err
					return true
				}
				switch ev.Type {
				case SEToolUseStop:
					sawToolStop = true
				case SEMessageDelta:
					sawMsgDelta = true
				case SEMessageStop:
					sawMsgStop = true
				}
				return true
			})
			if !errors.Is(gotErr, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, want wrapped io.ErrUnexpectedEOF", gotErr)
			}
			if !IsTransientError(gotErr) {
				t.Fatalf("IsTransientError(%v) = false, want true", gotErr)
			}
			if sawToolStop || sawMsgDelta || sawMsgStop {
				t.Fatalf("must not synthesize completion events on truncated EOF: toolStop=%v msgDelta=%v msgStop=%v", sawToolStop, sawMsgDelta, sawMsgStop)
			}
			if _, _, ok := p.getMemoAssignment(key); ok {
				t.Fatal("assignMemo was not cleared on truncated EOF")
			}
		})
	}
}

// LLM-R3-08: Pre-output Connect EndStream trailer 401/403 on HTTP 200 OK must
// invalidate cached JWT, trigger one refreshUserJWT retry in Stream, and succeed.
// Post-output trailer 401/403 must NOT retry to avoid duplicating yielded events.
func TestDevinStreamPreOutputTrailer401And403RefreshesJWTAndRetries(t *testing.T) {
	for _, code := range []string{"unauthenticated", "permission_denied"} {
		t.Run("pre_output_"+code, func(t *testing.T) {
			var authCalls atomic.Int32
			var chatCalls atomic.Int32

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case devinAuthPath:
					n := authCalls.Add(1)
					_, _ = w.Write(protoAppendStringField(nil, 1, fmt.Sprintf("header.eyJleHAiOjQxMDI0NDQ4MDB9.sig%d", n)))
				case devinChatMessagePath:
					w.Header().Set("content-type", "application/connect+proto")
					if chatCalls.Add(1) == 1 {
						// HTTP 200 OK with pre-output EndStream trailer error.
						trailer := frameConnectMessage([]byte(fmt.Sprintf(`{"error":{"code":%q,"message":"jwt expired"}}`, code)))
						trailer[0] = connectFlagEndStream
						_, _ = w.Write(trailer)
						return
					}
					var buf bytes.Buffer
					buf.Write(frameConnectMessage(protoAppendStringField(nil, 3, "recovered-after-trailer-refresh")))
					trailer := frameConnectMessage([]byte(`{}`))
					trailer[0] = connectFlagEndStream
					buf.Write(trailer)
					_, _ = w.Write(buf.Bytes())
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			apiKey := "devin-trailer-retry-" + code
			invalidateCachedDevinJWT(srv.URL, apiKey)
			p, err := NewProvider(Config{
				Format:  FormatDevin,
				BaseURL: srv.URL,
				APIKey:  apiKey,
				Model:   "swe-1-6",
			})
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}

			msg, stop, _, err := p.Complete(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}})
			if err != nil {
				t.Fatalf("Complete failed: %v", err)
			}
			if msg.Text() != "recovered-after-trailer-refresh" || stop != "end_turn" {
				t.Fatalf("unexpected reply: text=%q stop=%q", msg.Text(), stop)
			}
			if authCalls.Load() != 2 {
				t.Fatalf("authCalls = %d, want 2 (initial + 1 refresh after trailer %s)", authCalls.Load(), code)
			}
			if chatCalls.Load() != 2 {
				t.Fatalf("chatCalls = %d, want 2", chatCalls.Load())
			}
		})
	}

	t.Run("post_output_trailer_401_does_not_retry", func(t *testing.T) {
		var authCalls atomic.Int32
		var chatCalls atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case devinAuthPath:
				n := authCalls.Add(1)
				_, _ = w.Write(protoAppendStringField(nil, 1, fmt.Sprintf("header.eyJleHAiOjQxMDI0NDQ4MDB9.sig%d", n)))
			case devinChatMessagePath:
				chatCalls.Add(1)
				w.Header().Set("content-type", "application/connect+proto")
				var buf bytes.Buffer
				buf.Write(frameConnectMessage(protoAppendStringField(nil, 3, "partial output")))
				trailer := frameConnectMessage([]byte(`{"error":{"code":"unauthenticated","message":"revoked mid-stream"}}`))
				trailer[0] = connectFlagEndStream
				buf.Write(trailer)
				_, _ = w.Write(buf.Bytes())
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		apiKey := "devin-post-output-trailer-401"
		invalidateCachedDevinJWT(srv.URL, apiKey)
		p, err := NewProvider(Config{
			Format:  FormatDevin,
			BaseURL: srv.URL,
			APIKey:  apiKey,
			Model:   "swe-1-6",
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}

		_, _, _, err = p.Complete(context.Background(), CompletionRequest{Messages: []Message{UserText("hi")}})
		if StatusCodeOf(err) != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401 (err=%v)", StatusCodeOf(err), err)
		}
		if chatCalls.Load() != 1 || authCalls.Load() != 1 {
			t.Fatalf("must not retry after output started: chatCalls=%d authCalls=%d", chatCalls.Load(), authCalls.Load())
		}
	})
}

// LLM-R4-06: Connect resource_exhausted trailers carrying a timed reset hint
// without literal "rate limit"/"too many requests" must stay transient 429s
// respecting RetryAfter instead of being misclassified as hard quota exhaustion,
// while genuine quota exhaustion trailers remain hard quota failures.
func TestDevinTrailerTimedResetStaysTransientWhileQuotaStaysHard(t *testing.T) {
	t.Run("timed_reset_without_rate_limit_phrase_is_transient", func(t *testing.T) {
		trailer := []byte(`{"error":{"code":"resource_exhausted","message":"Please retry, reset in 10 seconds"}}`)
		err := parseDevinTrailerError(trailer, false, 0)
		if err == nil {
			t.Fatal("expected error")
		}
		if got := StatusCodeOf(err); got != http.StatusTooManyRequests {
			t.Fatalf("StatusCodeOf = %d, want 429", got)
		}
		if got := RetryAfterOf(err); got != 10*time.Second {
			t.Fatalf("RetryAfterOf = %v, want 10s", got)
		}
		if IsQuotaExhausted(err) {
			t.Fatalf("timed reset 429 trailer misclassified as hard quota exhaustion: %v", err)
		}
		if !IsTransientError(err) {
			t.Fatalf("timed reset 429 trailer should be transient: %v", err)
		}
	})

	t.Run("explicit_quota_marker_with_reset_stays_quota_exhausted", func(t *testing.T) {
		trailer := []byte(`{"error":{"code":"resource_exhausted","message":"You have exceeded your current quota. Resets in 10 seconds."}}`)
		err := parseDevinTrailerError(trailer, false, 0)
		if !IsQuotaExhausted(err) {
			t.Fatalf("expected IsQuotaExhausted=true, got false for %v", err)
		}
		if IsTransientError(err) {
			t.Fatalf("expected IsTransientError=false, got true for %v", err)
		}
	})

	t.Run("untimed_resource_exhausted_stays_quota_exhausted", func(t *testing.T) {
		trailer := []byte(`{"error":{"code":"resource_exhausted","message":"Monthly account usage cap reached"}}`)
		err := parseDevinTrailerError(trailer, false, 0)
		if !IsQuotaExhausted(err) {
			t.Fatalf("expected IsQuotaExhausted=true, got false for %v", err)
		}
		if IsTransientError(err) {
			t.Fatalf("expected IsTransientError=false, got true for %v", err)
		}
	})
}

// LLM-R5-04: classifyDevinHTTPFailure must fast-fail 429 responses carrying a
// Retry-After header > 15s even when the body has no "reset in ..." prose.
func TestDevinClassify429FastFailsOnLongRetryAfterHeader(t *testing.T) {
	t.Run("long_header_without_prose_fails_fast", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     http.Header{"Retry-After": []string{"3600"}},
			Body:       io.NopCloser(strings.NewReader(`{"message":"rate limited"}`)),
		}
		retryable, retryAfter, _, bodyRead := classifyDevinHTTPFailure(resp, 1<<20, false)
		if retryable {
			t.Fatal("expected retryable=false for Retry-After: 3600")
		}
		if retryAfter != time.Hour {
			t.Fatalf("retryAfter = %v, want 1h", retryAfter)
		}
		if !bodyRead {
			t.Fatal("expected bodyRead=true")
		}
	})

	t.Run("short_header_stays_retryable", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     http.Header{"Retry-After": []string{"5"}},
			Body:       io.NopCloser(strings.NewReader(`{"message":"rate limited"}`)),
		}
		retryable, retryAfter, _, _ := classifyDevinHTTPFailure(resp, 1<<20, false)
		if !retryable {
			t.Fatal("expected retryable=true for Retry-After: 5")
		}
		if retryAfter != 5*time.Second {
			t.Fatalf("retryAfter = %v, want 5s", retryAfter)
		}
	})
}

// LLM-R6-03: classifyDevinHTTPFailure must enforce x-should-retry: false and
// Retry-After > 15s fast-fail checks for all retryable status codes (503/529/500).
func TestDevinClassifyNon429FastFailsOnLongRetryAfterAndShouldRetryFalse(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, 529, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("%d_long_retry_after", status), func(t *testing.T) {
			resp := &http.Response{
				StatusCode: status,
				Header:     http.Header{"Retry-After": []string{"60"}},
				Body:       io.NopCloser(strings.NewReader(`{"message":"overloaded"}`)),
			}
			retryable, retryAfter, _, _ := classifyDevinHTTPFailure(resp, 1<<20, false)
			if retryable {
				t.Fatalf("status %d with Retry-After: 60: expected retryable=false", status)
			}
			if retryAfter != 60*time.Second {
				t.Fatalf("status %d retryAfter = %v, want 60s", status, retryAfter)
			}
		})

		t.Run(fmt.Sprintf("%d_x_should_retry_false", status), func(t *testing.T) {
			resp := &http.Response{
				StatusCode: status,
				Header: http.Header{
					"X-Should-Retry": []string{"false"},
					"Retry-After":    []string{"5"},
				},
				Body: io.NopCloser(strings.NewReader(`{"message":"unavailable"}`)),
			}
			retryable, retryAfter, _, _ := classifyDevinHTTPFailure(resp, 1<<20, false)
			if retryable {
				t.Fatalf("status %d with x-should-retry: false: expected retryable=false", status)
			}
			if retryAfter != 5*time.Second {
				t.Fatalf("status %d retryAfter = %v, want 5s", status, retryAfter)
			}
		})

		t.Run(fmt.Sprintf("%d_short_retry_after_stays_retryable", status), func(t *testing.T) {
			resp := &http.Response{
				StatusCode: status,
				Header:     http.Header{"Retry-After": []string{"5"}},
				Body:       io.NopCloser(strings.NewReader(`{"message":"temporary"}`)),
			}
			retryable, retryAfter, _, _ := classifyDevinHTTPFailure(resp, 1<<20, false)
			if !retryable {
				t.Fatalf("status %d with Retry-After: 5: expected retryable=true", status)
			}
			if retryAfter != 5*time.Second {
				t.Fatalf("status %d retryAfter = %v, want 5s", status, retryAfter)
			}
		})
	}
}

// LLM-R6-04: Cumulative Cascade tool-call streams that start with a 1-byte "{"
// frame followed by a duplicate "{" or full cumulative JSON snapshot must
// deduplicate the "{" prefix rather than concatenating "{{\"cmd\":\"id\"}".
func TestDevinCumulativeToolArgsStartingWithSingleBrace(t *testing.T) {
	runCase := func(t *testing.T, frames []string, wantJSON string) {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case devinAuthPath:
				_, _ = w.Write(protoAppendStringField(nil, 1, "jwt.cumargs.sig"))
			case devinChatMessagePath:
				var buf bytes.Buffer
				for i, args := range frames {
					name := ""
					if i == 0 {
						name = "shell"
					}
					var f []byte
					f = protoAppendLenField(f, 6, encodeDevinToolCall("call_1", name, args))
					buf.Write(frameConnectMessage(f))
				}
				trailer := frameConnectMessage([]byte(`{}`))
				trailer[0] = connectFlagEndStream
				buf.Write(trailer)
				w.Header().Set("content-type", "application/connect+proto")
				_, _ = w.Write(buf.Bytes())
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p, err := NewProvider(Config{
			Format:  FormatDevin,
			BaseURL: srv.URL,
			APIKey:  "cum-args-key",
			Model:   "claude-sonnet-4-6",
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}

		msg, _, _, err := p.Complete(context.Background(), CompletionRequest{
			Messages: []Message{UserText("run id")},
		})
		if err != nil {
			t.Fatalf("Complete error: %v", err)
		}

		uses := msg.ToolUses()
		if len(uses) != 1 {
			t.Fatalf("expected 1 tool use, got %d: %+v", len(uses), uses)
		}
		got := string(uses[0].Input)
		if !json.Valid([]byte(got)) {
			t.Fatalf("accumulated tool input is invalid JSON: %q", got)
		}
		if got != wantJSON {
			t.Fatalf("tool input = %s, want %s", got, wantJSON)
		}
	}

	t.Run("single_brace_duplicate_and_cumulative_snapshot", func(t *testing.T) {
		runCase(t, []string{"{", "{", `{"cmd":"id"}`}, `{"cmd":"id"}`)
	})

	t.Run("single_brace_then_incremental_deltas", func(t *testing.T) {
		runCase(t, []string{"{", `"cmd":`, `"id"}`}, `{"cmd":"id"}`)
	})

	t.Run("single_brace_then_cumulative_empty_object", func(t *testing.T) {
		runCase(t, []string{"{", "{}"}, `{}`)
	})

	t.Run("many_small_incremental_chunks_preserve_exact_json", func(t *testing.T) {
		chunks := make([]string, 0, 102)
		chunks = append(chunks, `{"items":[`)
		var want strings.Builder
		want.WriteString(`{"items":[`)
		for i := 0; i < 100; i++ {
			frag := fmt.Sprintf(`%d`, i)
			if i > 0 {
				frag = "," + frag
			}
			chunks = append(chunks, frag)
			want.WriteString(frag)
		}
		chunks = append(chunks, `]}`)
		want.WriteString(`]}`)
		runCase(t, chunks, want.String())
	})
}
