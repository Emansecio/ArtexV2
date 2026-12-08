package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeFakeClaudeCLI(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "claude")
	if err := os.WriteFile(path, []byte("#!/usr/bin/env python3\n"+script), 0o755); err != nil {
		t.Fatalf("write fake claude: %v", err)
	}
	return path
}

func TestClaudeCLISanitizeEnv(t *testing.T) {
	base := []string{
		"HOME=/Users/tester",
		"PATH=/usr/bin",
		"ANTHROPIC_API_KEY=sk-ant-leak",
		"ANTHROPIC_BASE_URL=https://evil.example",
		"AWS_BEARER_TOKEN_BEDROCK=bedrock-secret",
		"CLAUDECODE=1",
		"CLAUDE_CODE_SESSION_ID=nested-123",
		"CLAUDE_AGENT_SDK_VERSION=0.1",
		"KEEP_ME=ok",
	}
	env := SanitizeClaudeCLIEnv(base, ClaudeCLIEnvOptions{
		PipeMode: true,
		CacheTTL: "1h",
		Proxy:    "http://127.0.0.1:8888",
	})
	m := map[string]string{}
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			m[k] = v
		}
	}
	for _, forbidden := range []string{
		"ANTHROPIC_API_KEY",
		"ANTHROPIC_BASE_URL",
		"AWS_BEARER_TOKEN_BEDROCK",
		"CLAUDECODE",
		"CLAUDE_CODE_SESSION_ID",
		"CLAUDE_AGENT_SDK_VERSION",
	} {
		if _, exists := m[forbidden]; exists {
			t.Fatalf("expected %s to be stripped from sanitized env", forbidden)
		}
	}
	if m["KEEP_ME"] != "ok" {
		t.Fatalf("expected KEEP_ME=ok, got %q", m["KEEP_ME"])
	}
	if m["DISABLE_AUTO_COMPACT"] != "1" ||
		m["DISABLE_NON_ESSENTIAL_MODEL_CALLS"] != "1" ||
		m["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] != "1" ||
		m["MAX_MCP_OUTPUT_TOKENS"] != "200000" ||
		m["MCP_TOOL_TIMEOUT"] != "3600000" ||
		m["ENABLE_PROMPT_CACHING_1H"] != "1" {
		t.Fatalf("missing pipe env vars: %+v", m)
	}
	if m["HTTPS_PROXY"] != "http://127.0.0.1:8888" {
		t.Fatalf("expected HTTPS_PROXY set, got %q", m["HTTPS_PROXY"])
	}
	if !strings.Contains(m["NO_PROXY"], "127.0.0.1") || !strings.Contains(m["NO_PROXY"], "localhost") {
		t.Fatalf("expected loopback in NO_PROXY, got %q", m["NO_PROXY"])
	}

	// CatalogProbe must omit CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC so `initialize`
	// returns the account's full model catalog while still stripping secrets/nested vars.
	probeEnv := SanitizeClaudeCLIEnv(base, ClaudeCLIEnvOptions{
		PipeMode:     true,
		CatalogProbe: true,
	})
	pm := map[string]string{}
	for _, entry := range probeEnv {
		if k, v, ok := strings.Cut(entry, "="); ok {
			pm[k] = v
		}
	}
	if _, exists := pm["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"]; exists {
		t.Fatalf("CatalogProbe must not set CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: %+v", pm)
	}
	if pm["DISABLE_NON_ESSENTIAL_MODEL_CALLS"] != "1" || pm["DISABLE_AUTO_COMPACT"] != "1" {
		t.Fatalf("CatalogProbe missing pipe guards: %+v", pm)
	}
	if _, exists := pm["ANTHROPIC_API_KEY"]; exists {
		t.Fatalf("CatalogProbe must still strip ANTHROPIC_API_KEY")
	}
}

func TestClaudeCLISessionSplitAndJSONL(t *testing.T) {
	// 1. Clean history followed by a trailing user turn + interrupted tool loop.
	msgs := []Message{
		UserText("initial goal"),
		{
			Role: RoleAssistant,
			Content: []ContentBlock{
				TextBlock("Running scan"),
				{Type: BlockToolUse, ID: "call:1", Name: "bash", Input: json.RawMessage(`{"cmd":"id"}`)},
			},
		},
		{
			Role: RoleUser,
			Content: []ContentBlock{
				ToolResultText("call:1", "uid=0", false),
			},
		},
		{Role: RoleAssistant, Content: []ContentBlock{TextBlock("Scan finished cleanly.")}},
		UserText("next step"),
		{
			Role: RoleAssistant,
			Content: []ContentBlock{
				{Type: BlockToolUse, ID: "call-2", Name: "http_get", Input: json.RawMessage(`{"url":"https://a"}`)},
			},
		},
		{
			Role: RoleUser,
			Content: []ContentBlock{
				ToolResultText("call-2", "200 OK", false),
			},
		},
	}

	history, prompt := claudeCLISplitMessages(msgs)
	if len(history) != 4 {
		t.Fatalf("expected 4 history messages ending on clean assistant reply, got %d", len(history))
	}
	if !strings.Contains(prompt, "next step") || !strings.Contains(prompt, "[tool call: http_get]") || !strings.Contains(prompt, "200 OK") {
		t.Fatalf("expected prompt to carry user turn + unfinished tool loop, got:\n%s", prompt)
	}

	lines, err := claudeCLISessionLines(history, "sess-1", "/tmp/cwd", "opus", time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("claudeCLISessionLines: %v", err)
	}
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSONL lines, got %d", len(lines))
	}

	var prevUUID string
	for i, line := range lines {
		var rec struct {
			Type       string  `json:"type"`
			UUID       string  `json:"uuid"`
			ParentUUID *string `json:"parentUuid"`
			SessionID  string  `json:"sessionId"`
			Message    struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("line %d invalid json: %v", i, err)
		}
		if rec.SessionID != "sess-1" {
			t.Fatalf("line %d wrong sessionId: %q", i, rec.SessionID)
		}
		if i == 0 && rec.ParentUUID != nil {
			t.Fatalf("line 0 expected null parentUuid, got %v", *rec.ParentUUID)
		}
		if i > 0 && (rec.ParentUUID == nil || *rec.ParentUUID != prevUUID) {
			t.Fatalf("line %d parentUuid chain broken: got %v want %q", i, rec.ParentUUID, prevUUID)
		}
		wantSanitizedID := sanitizeAnthropicToolID("call:1", map[string]string{})
		if i == 1 {
			if !strings.Contains(string(rec.Message.Content), `"name":"mcp__artex__bash"`) {
				t.Fatalf("expected mcp__artex__ prefix on historical tool_use, got %s", rec.Message.Content)
			}
			if !strings.Contains(string(rec.Message.Content), `"id":"`+wantSanitizedID+`"`) {
				t.Fatalf("expected sanitized safe tool id %s, got %s", wantSanitizedID, rec.Message.Content)
			}
		}
		if i == 2 {
			if !strings.Contains(string(rec.Message.Content), `"tool_use_id":"`+wantSanitizedID+`"`) {
				t.Fatalf("expected paired sanitized tool_result id %s, got %s", wantSanitizedID, rec.Message.Content)
			}
		}
		prevUUID = rec.UUID
	}
}

func TestClaudeCLIMCPBridgeAuthAndDelivery(t *testing.T) {
	bridge, err := startClaudeCLIMCPBridge([]ToolSchema{
		{Name: "scan", Description: "run scan", InputSchema: map[string]any{"type": "object"}},
	})
	if err != nil {
		t.Fatalf("start bridge: %v", err)
	}
	defer bridge.Close()

	post := func(token string, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, bridge.url, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post mcp: %v", err)
		}
		return resp
	}

	// 1. Missing or wrong Bearer token must return 401.
	resp := post("wrong-token", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong bearer token, got %d", resp.StatusCode)
	}

	// 2. initialize & tools/list succeed with valid token.
	resp = post(bridge.token, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"name":"scan"`) {
		t.Fatalf("unexpected tools/list response (%d): %s", resp.StatusCode, raw)
	}

	// 3. Pre-delivered result matched by _meta["claudecode/toolUseId"].
	bridge.Deliver("toolu_a", "scan", claudeCLIToolResult{Text: "alpha", IsError: false})
	bridge.Deliver("toolu_b", "scan", claudeCLIToolResult{Text: "beta", IsError: true})

	resp = post(bridge.token, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan","arguments":{},"_meta":{"claudecode/toolUseId":"toolu_b"}}}`)
	raw, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(raw), `"text":"beta"`) || !strings.Contains(string(raw), `"isError":true`) {
		t.Fatalf("expected toolu_b beta error result, got: %s", raw)
	}

	// 4. Fallback FIFO matching by tool name when _meta is absent.
	resp = post(bridge.token, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan","arguments":{}}}`)
	raw, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(raw), `"text":"alpha"`) || !strings.Contains(string(raw), `"isError":false`) {
		t.Fatalf("expected FIFO fallback alpha result, got: %s", raw)
	}

	// 5. Closing the bridge unblocks an in-flight tools/call cleanly.
	type callResult struct {
		body string
		err  error
	}
	done := make(chan callResult, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, bridge.url, strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scan","arguments":{},"_meta":{"claudecode/toolUseId":"toolu_never"}}}`))
		req.Header.Set("Authorization", "Bearer "+bridge.token)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- callResult{err: err}
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		done <- callResult{body: string(b)}
	}()
	time.Sleep(30 * time.Millisecond)
	bridge.Close()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("expected clean JSON-RPC error reply on bridge.Close(), got HTTP err: %v", res.err)
		}
		if !strings.Contains(res.body, "closed") || !strings.Contains(res.body, `"isError":true`) {
			t.Fatalf("unexpected post-close response: %s", res.body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight tools/call did not unblock on bridge.Close()")
	}
}

func TestClaudeCLIStreamTextThinkingAndParallelTools(t *testing.T) {
	ShutdownClaudeCLIPool()
	defer ShutdownClaudeCLIPool()

	t.Setenv("HOME", t.TempDir())
	t.Setenv("ARTEX_CLAUDE_CLI_DIR", t.TempDir())
	pidLog := filepath.Join(t.TempDir(), "pids.log")

	fakeScript := `
import json, os, sys, urllib.request

pid_log = os.environ["TEST_PID_LOG"]
with open(pid_log, "a") as f:
    f.write(f"{os.getpid()}\n")

# Extract mcp-config URL + Authorization header from argv.
mcp_url = ""
mcp_auth = ""
for i, arg in enumerate(sys.argv):
    if arg == "--mcp-config" and i + 1 < len(sys.argv):
        cfg = json.loads(sys.argv[i + 1])
        srv = cfg["mcpServers"]["artex"]
        mcp_url = srv["url"]
        mcp_auth = srv["headers"]["Authorization"]

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def mcp_call(tool_name, tool_use_id):
    req = urllib.request.Request(
        mcp_url,
        data=json.dumps({
            "jsonrpc": "2.0",
            "id": tool_use_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": {}, "_meta": {"claudecode/toolUseId": tool_use_id}},
        }).encode(),
        headers={"Content-Type": "application/json", "Authorization": mcp_auth},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())

turn = 0
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    t = msg.get("type")
    if t == "control_request" and msg["request"]["subtype"] == "initialize":
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": msg["request_id"], "response": {"models": []}}})
        continue
    if t == "user":
        turn += 1
        if turn == 1:
            # First emit a disallowed built-in tool request (must be denied immediately)
            emit({"type": "control_request", "request_id": "perm_builtin", "request": {"subtype": "can_use_tool", "tool_name": "Bash", "tool_use_id": "toolu_bad", "input": {"command": "id"}}})
            # Stream thinking + signature + redacted_thinking + text + TWO parallel tool calls
            emit({"type": "stream_event", "event": {"type": "message_start", "message": {"id": "msg_1", "usage": {"input_tokens": 100, "cache_read_input_tokens": 40}}}})
            emit({"type": "stream_event", "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "plan..."}}})
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "sig123"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_start", "index": 1, "content_block": {"type": "redacted_thinking", "data": "opaque"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_start", "index": 2, "content_block": {"type": "text"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 2, "delta": {"type": "text_delta", "text": "Checking."}}})
            emit({"type": "stream_event", "event": {"type": "content_block_start", "index": 3, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "mcp__artex__probe"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 3, "delta": {"type": "input_json_delta", "partial_json": "{\"host\":\"a\"}"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_stop", "index": 3}})
            emit({"type": "stream_event", "event": {"type": "content_block_start", "index": 4, "content_block": {"type": "tool_use", "id": "toolu_2", "name": "mcp__artex__probe"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 4, "delta": {"type": "input_json_delta", "partial_json": "{\"host\":\"b\"}"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_stop", "index": 4}})
            emit({"type": "stream_event", "event": {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 25}}})
            # Trailing assistant summary (must NOT be double-emitted on turn 2)
            emit({"type": "assistant", "message": {"id": "msg_1", "stop_reason": "tool_use", "content": [{"type": "text", "text": "Checking."}]}})
            # Ask permission for both host tools and wait for control_response
            emit({"type": "control_request", "request_id": "perm_1", "request": {"subtype": "can_use_tool", "tool_name": "mcp__artex__probe", "tool_use_id": "toolu_1", "input": {"host": "a"}}})
            emit({"type": "control_request", "request_id": "perm_2", "request": {"subtype": "can_use_tool", "tool_name": "mcp__artex__probe", "tool_use_id": "toolu_2", "input": {"host": "b"}}})

            got_deny = False
            allowed = set()
            for r2 in sys.stdin:
                m2 = json.loads(r2.strip())
                if m2.get("type") == "control_response":
                    rid = m2["response"]["request_id"]
                    beh = m2["response"]["response"]["behavior"]
                    if rid == "perm_builtin" and beh == "deny":
                        got_deny = True
                    elif rid in ("perm_1", "perm_2") and beh == "allow":
                        allowed.add(rid)
                    if len(allowed) == 2:
                        break
            r_a = mcp_call("probe", "toolu_1")["result"]["content"][0]["text"]
            r_b = mcp_call("probe", "toolu_2")["result"]["content"][0]["text"]
            answer = f"deny={got_deny} a={r_a} b={r_b}"
            emit({"type": "stream_event", "event": {"type": "message_start", "message": {"id": "msg_2", "usage": {"input_tokens": 150}}}})
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": answer}}})
            emit({"type": "stream_event", "event": {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 12}}})
            emit({"type": "result", "subtype": "success", "is_error": False, "result": answer})
        elif turn == 2:
            # Idle reuse on turn 3 (second top-level user message in the same PID!)
            content = msg["message"]["content"]
            reply = f"reused:{content}"
            emit({"type": "stream_event", "event": {"type": "message_start", "message": {"id": "msg_3", "usage": {"input_tokens": 180}}}})
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": reply}}})
            emit({"type": "stream_event", "event": {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 8}}})
            emit({"type": "result", "subtype": "success", "is_error": False, "result": reply})
`
	bin := writeFakeClaudeCLI(t, fakeScript)
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)
	t.Setenv("TEST_PID_LOG", pidLog)

	prov, err := NewProvider(Config{Format: FormatClaudeCLI, Model: "opus", ReasoningEffort: "high"})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	tools := []ToolSchema{{Name: "probe", Description: "probe host", InputSchema: map[string]any{"type": "object"}}}
	req1 := CompletionRequest{
		SessionID: "sess-parallel",
		System:    []string{"You are Artex."},
		Messages:  []Message{UserText("check hosts")},
		Tools:     tools,
	}

	var toolStartIdx []int
	var toolStopIdx []int
	var events []StreamEvent
	for ev, err := range prov.Stream(context.Background(), req1) {
		if err != nil {
			t.Fatalf("turn 1 stream err: %v", err)
		}
		events = append(events, ev)
		if ev.Type == SEToolUseStart {
			toolStartIdx = append(toolStartIdx, ev.ToolIndex)
		}
		if ev.Type == SEToolUseStop {
			toolStopIdx = append(toolStopIdx, ev.ToolIndex)
		}
	}
	if len(toolStartIdx) != 2 || toolStartIdx[0] == toolStartIdx[1] {
		t.Fatalf("expected 2 distinct ToolIndex values on parallel tool_use, got start=%v stop=%v", toolStartIdx, toolStopIdx)
	}
	if len(toolStopIdx) != 2 || toolStopIdx[0] != toolStartIdx[0] || toolStopIdx[1] != toolStartIdx[1] {
		t.Fatalf("ToolIndex mismatch between start=%v and stop=%v", toolStartIdx, toolStopIdx)
	}

	// Accumulate turn 1 to verify thinking, signature, redacted thinking, text, and stripped tool names.
	var acc Accumulator
	for _, ev := range events {
		acc.Add(ev)
	}
	msg1 := acc.Message()
	stop1 := acc.StopReason
	usage1 := acc.Usage
	if stop1 != "tool_use" || usage1.InputTokens != 140 || usage1.CacheReadTokens != 40 || usage1.OutputTokens != 25 {
		t.Fatalf("unexpected turn 1 result: stop=%q usage=%+v", stop1, usage1)
	}
	uses := msg1.ToolUses()
	if len(uses) != 2 || uses[0].Name != "probe" || uses[1].Name != "probe" {
		t.Fatalf("expected 2 stripped probe tool_use blocks, got %+v", uses)
	}

	// Turn 2: deliver tool results and resume the SAME parked process.
	req2 := req1
	req2.Messages = append(append([]Message(nil), req1.Messages...),
		msg1,
		Message{
			Role: RoleUser,
			Content: []ContentBlock{
				ToolResultText("toolu_1", "resA", false),
				ToolResultText("toolu_2", "resB", false),
			},
		},
	)
	msg2, stop2, _, err := prov.Complete(context.Background(), req2)
	if err != nil {
		t.Fatalf("turn 2 err: %v", err)
	}
	if stop2 != "end_turn" || msg2.Text() != "deny=True a=resA b=resB" {
		t.Fatalf("unexpected turn 2 reply: stop=%q text=%q", stop2, msg2.Text())
	}

	// Turn 3: follow-up user message reuses the SAME idle process (still 1 PID total!).
	req3 := req2
	req3.Messages = append(append([]Message(nil), req2.Messages...), msg2, UserText("follow-up"))
	msg3, stop3, _, err := prov.Complete(context.Background(), req3)
	if err != nil {
		t.Fatalf("turn 3 err: %v", err)
	}
	if stop3 != "end_turn" || msg3.Text() != "reused:follow-up" {
		t.Fatalf("unexpected turn 3 reply: stop=%q text=%q", stop3, msg3.Text())
	}

	pidBytes, err := os.ReadFile(pidLog)
	if err != nil {
		t.Fatalf("read pidLog: %v", err)
	}
	pids := strings.Fields(string(pidBytes))
	if len(pids) != 1 {
		t.Fatalf("expected 1 spawned claude process across all 3 turns, got %d (%v)", len(pids), pids)
	}
}

func TestClaudeCLIIdleProcessRecovery(t *testing.T) {
	ShutdownClaudeCLIPool()
	defer ShutdownClaudeCLIPool()

	t.Setenv("HOME", t.TempDir())
	t.Setenv("ARTEX_CLAUDE_CLI_DIR", t.TempDir())
	countFile := filepath.Join(t.TempDir(), "count")

	fakeScript := `
import json, os, sys

cf = os.environ["TEST_COUNT_FILE"]
n = 0
if os.path.exists(cf):
    n = int(open(cf).read().strip() or "0")
n += 1
with open(cf, "w") as f:
    f.write(str(n))

has_resume = any(a.startswith("--resume=") for a in sys.argv)

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    msg = json.loads(raw.strip())
    if msg.get("type") == "control_request" and msg["request"]["subtype"] == "initialize":
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": msg["request_id"], "response": {}}})
    elif msg.get("type") == "user":
        if n == 1:
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "first"}}})
            emit({"type": "result", "subtype": "success", "is_error": False, "result": "first"})
            # Die right after completing turn 1 (simulating an idle process lost on its own)
            sys.exit(0)
        else:
            ans = f"recovered:resume={has_resume}"
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": ans}}})
            emit({"type": "result", "subtype": "success", "is_error": False, "result": ans})
`
	bin := writeFakeClaudeCLI(t, fakeScript)
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)
	t.Setenv("TEST_COUNT_FILE", countFile)

	prov, err := NewProvider(Config{Format: FormatClaudeCLI, Model: "opus"})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	req1 := CompletionRequest{SessionID: "sess-recover", System: []string{"sys"}, Messages: []Message{UserText("hi")}}
	m1, _, _, err := prov.Complete(context.Background(), req1)
	if err != nil || m1.Text() != "first" {
		t.Fatalf("turn 1: m=%q err=%v", m1.Text(), err)
	}
	// Give the first process a moment to exit before turn 2.
	time.Sleep(40 * time.Millisecond)

	req2 := req1
	req2.Messages = []Message{UserText("hi"), m1, UserText("again")}
	m2, _, _, err := prov.Complete(context.Background(), req2)
	if err != nil {
		t.Fatalf("turn 2 should transparently recover from dead idle process, got err=%v", err)
	}
	if m2.Text() != "recovered:resume=True" {
		t.Fatalf("expected resumed recovery, got %q", m2.Text())
	}
}

func TestClaudeCLIErrorMapping(t *testing.T) {
	status429 := 429
	cases := []struct {
		name      string
		code      string
		text      string
		apiStatus *int
		wantCode  int
	}{
		{"auth_failed", "authentication_failed", "Please run claude auth login", nil, http.StatusUnauthorized},
		{"billing", "billing_error", "Credit balance too low", nil, http.StatusPaymentRequired},
		{"invalid_request", "invalid_request", "Invalid parameter", nil, http.StatusBadRequest},
		{"rate_limit_code", "rate_limit", "Too many requests", nil, http.StatusTooManyRequests},
		{"server_error", "server_error", "Internal failure", nil, http.StatusInternalServerError},
		{"api_status_field", "", `API Error: 429 {"type":"error","error":{"message":"slow down"}}`, &status429, http.StatusTooManyRequests},
		{"api_status_text", "", `API Error: 529 {"type":"error","error":{"message":"Overloaded"}}`, nil, 529},
		{"context_overflow", "invalid_request", "prompt is too long: 210000 tokens > 200000 maximum", nil, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mapClaudeCLIError(tc.code, tc.text, tc.apiStatus)
			var hse *HTTPStatusError
			if !errors.As(err, &hse) {
				t.Fatalf("expected *HTTPStatusError, got %T (%v)", err, err)
			}
			if hse.Prefix != "claude-cli" {
				t.Fatalf("expected prefix claude-cli, got %q", hse.Prefix)
			}
			if hse.StatusCode != tc.wantCode {
				t.Fatalf("status=%d want %d (body=%q)", hse.StatusCode, tc.wantCode, hse.Body)
			}
		})
	}
}

func TestIsSafeguardRefusal(t *testing.T) {
	cyberErr := &HTTPStatusError{
		Prefix:     "claude-cli",
		StatusCode: http.StatusBadRequest,
		Body:       "API Error: Opus 4.7's safeguards flagged this message. Learn more: https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude\n\nDetails: `[cyber]`",
	}
	if !IsSafeguardRefusal(cyberErr) {
		t.Fatalf("expected IsSafeguardRefusal=true for Anthropic cyber safeguards 400")
	}
	if IsTransientError(cyberErr) {
		t.Fatalf("expected IsTransientError=false for safeguard refusal")
	}
	if !IsSafeguardRefusalMessage("Output blocked by content filtering policy") {
		t.Fatalf("expected content filtering policy to match IsSafeguardRefusalMessage")
	}
	for _, nonRefusal := range []error{
		&HTTPStatusError{Prefix: "anthropic", StatusCode: 400, Body: "invalid_request_error: messages: required"},
		&HTTPStatusError{Prefix: "anthropic", StatusCode: 429, Body: "rate_limit_error"},
		&HTTPStatusError{Prefix: "openai", StatusCode: 503, Body: "service unavailable"},
	} {
		if IsSafeguardRefusal(nonRefusal) {
			t.Fatalf("unexpected IsSafeguardRefusal=true for %v", nonRefusal)
		}
	}
}

func TestClaudeCLIPoolConcurrencyAndShutdown(t *testing.T) {
	ShutdownClaudeCLIPool()
	defer ShutdownClaudeCLIPool()

	t.Setenv("HOME", t.TempDir())
	cliDir := t.TempDir()
	t.Setenv("ARTEX_CLAUDE_CLI_DIR", cliDir)

	fakeScript := `
import json, os, sys, time

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    msg = json.loads(raw.strip())
    if msg.get("type") == "control_request" and msg["request"]["subtype"] == "initialize":
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": msg["request_id"], "response": {}}})
    elif msg.get("type") == "user":
        content = msg["message"]["content"]
        if content == "hang":
            time.sleep(30)
        reply = f"pid={os.getpid()}:{content}"
        emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": reply}}})
        emit({"type": "result", "subtype": "success", "is_error": False, "result": reply})
`
	bin := writeFakeClaudeCLI(t, fakeScript)
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)

	prov, err := NewProvider(Config{Format: FormatClaudeCLI, Model: "opus"})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	// 1. Two concurrent sessions get distinct PIDs without colliding.
	var wg sync.WaitGroup
	var out1, out2 string
	var err1, err2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		m, _, _, e := prov.Complete(context.Background(), CompletionRequest{SessionID: "worker-1", Messages: []Message{UserText("a")}})
		out1, err1 = m.Text(), e
	}()
	go func() {
		defer wg.Done()
		m, _, _, e := prov.Complete(context.Background(), CompletionRequest{SessionID: "worker-2", Messages: []Message{UserText("b")}})
		out2, err2 = m.Text(), e
	}()
	wg.Wait()
	if err1 != nil || err2 != nil {
		t.Fatalf("concurrent calls failed: err1=%v err2=%v", err1, err2)
	}
	pid1 := strings.SplitN(out1, ":", 2)[0]
	pid2 := strings.SplitN(out2, ":", 2)[0]
	if pid1 == pid2 {
		t.Fatalf("expected isolated processes per session, both got %q", pid1)
	}

	// 2. ShutdownClaudeCLISession terminates only the targeted session.
	ShutdownClaudeCLISession("worker-1")
	claudeCLIPoolMu.Lock()
	_, has1 := claudeCLIPoolSlots[claudeCLISlotKey("worker-1", "opus")]
	_, has2 := claudeCLIPoolSlots[claudeCLISlotKey("worker-2", "opus")]
	claudeCLIPoolMu.Unlock()
	if has1 || !has2 {
		t.Fatalf("expected only worker-1 removed: has1=%v has2=%v", has1, has2)
	}

	// 3. ShutdownClaudeCLIPool cancels an in-flight stream promptly and cleans scratch dirs.
	hangDone := make(chan error, 1)
	go func() {
		_, _, _, e := prov.Complete(context.Background(), CompletionRequest{SessionID: "worker-hang", Messages: []Message{UserText("hang")}})
		hangDone <- e
	}()
	time.Sleep(150 * time.Millisecond)
	ShutdownClaudeCLIPool()

	select {
	case e := <-hangDone:
		if e == nil {
			t.Fatal("expected hanging stream to abort on ShutdownClaudeCLIPool")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ShutdownClaudeCLIPool did not cancel active stream promptly")
	}

	entries, _ := os.ReadDir(filepath.Join(cliDir, "runs"))
	if len(entries) != 0 {
		t.Fatalf("expected all run scratch dirs cleaned on shutdown, left: %d", len(entries))
	}
}

func TestClaudeCLIPoolIsolatesModelsPerSession(t *testing.T) {
	fakeScript := `
import json, os, sys

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

model = "default"
for arg in sys.argv[1:]:
    if arg.startswith("--model="):
        model = arg.split("=", 1)[1]

for raw in sys.stdin:
    msg = json.loads(raw.strip())
    t = msg.get("type")
    if t == "control_request" and msg.get("request", {}).get("subtype") == "initialize":
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": msg["request_id"], "response": {}}})
    elif t == "user":
        emit({"type": "stream_event", "event": {"type": "message_start", "message": {"id": "m1", "usage": {"input_tokens": 1, "output_tokens": 0}}}})
        emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": f"{os.getpid()}:{model}"}}})
        emit({"type": "stream_event", "event": {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}}})
        emit({"type": "result", "subtype": "success", "is_error": False})
`
	bin := writeFakeClaudeCLI(t, fakeScript)
	cliDir := t.TempDir()
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)
	t.Setenv("ARTEX_CLAUDE_CLI_DIR", cliDir)
	t.Cleanup(ShutdownClaudeCLIPool)

	provOpus, err := NewProvider(Config{Format: FormatClaudeCLI, Model: "claude-opus-4-7"})
	if err != nil {
		t.Fatalf("NewProvider opus: %v", err)
	}
	provSonnet, err := NewProvider(Config{Format: FormatClaudeCLI, Model: "claude-sonnet-4-6"})
	if err != nil {
		t.Fatalf("NewProvider sonnet: %v", err)
	}

	m1, _, _, err := provSonnet.Complete(context.Background(), CompletionRequest{
		SessionID: "exp1-worker-i414",
		Messages:  []Message{UserText("turn1")},
	})
	if err != nil {
		t.Fatalf("sonnet turn1: %v", err)
	}
	sonnetPID1 := strings.SplitN(m1.Text(), ":", 2)[0]

	// Running another model on the exact same SessionID must use an isolated slot
	// and never kill Sonnet's warm process.
	mOpus, _, _, err := provOpus.Complete(context.Background(), CompletionRequest{
		SessionID: "exp1-worker-i414",
		Messages:  []Message{UserText("turn1")},
	})
	if err != nil {
		t.Fatalf("opus turn1: %v", err)
	}
	opusPID := strings.SplitN(mOpus.Text(), ":", 2)[0]
	if opusPID == sonnetPID1 {
		t.Fatalf("expected isolated subprocess per model, got shared PID %q", opusPID)
	}

	// Follow-up turn on Sonnet reuses its original warm subprocess (same PID).
	m2, _, _, err := provSonnet.Complete(context.Background(), CompletionRequest{
		SessionID: "exp1-worker-i414",
		Messages:  []Message{UserText("turn1"), {Role: RoleAssistant, Content: []ContentBlock{TextBlock(m1.Text())}}, UserText("turn2")},
	})
	if err != nil {
		t.Fatalf("sonnet turn2: %v", err)
	}
	sonnetPID2 := strings.SplitN(m2.Text(), ":", 2)[0]
	if sonnetPID2 != sonnetPID1 {
		t.Fatalf("sonnet warm subprocess was evicted by other model: pid1=%q pid2=%q", sonnetPID1, sonnetPID2)
	}

	// Sibling session with shared string prefix must not be touched by ShutdownClaudeCLISession.
	if _, _, _, err := provSonnet.Complete(context.Background(), CompletionRequest{
		SessionID: "exp1-worker-i4140",
		Messages:  []Message{UserText("other")},
	}); err != nil {
		t.Fatalf("sibling session: %v", err)
	}

	ShutdownClaudeCLISession("exp1-worker-i414")
	claudeCLIPoolMu.Lock()
	_, hasOpus := claudeCLIPoolSlots[claudeCLISlotKey("exp1-worker-i414", "claude-opus-4-7")]
	_, hasSonnet := claudeCLIPoolSlots[claudeCLISlotKey("exp1-worker-i414", "claude-sonnet-4-6")]
	_, hasSibling := claudeCLIPoolSlots[claudeCLISlotKey("exp1-worker-i4140", "claude-sonnet-4-6")]
	claudeCLIPoolMu.Unlock()
	if hasOpus || hasSonnet || !hasSibling {
		t.Fatalf("ShutdownClaudeCLISession mismatch: hasOpus=%v hasSonnet=%v hasSibling=%v", hasOpus, hasSonnet, hasSibling)
	}
}

func TestProbeClaudeCLIModels(t *testing.T) {
	fakeScript := `
import json, os, sys

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

current = "default"
for raw in sys.stdin:
    msg = json.loads(raw.strip())
    if msg.get("type") != "control_request":
        continue
    rid = msg["request_id"]
    sub = msg["request"]["subtype"]
    if sub == "initialize":
        # Simulate real Claude CLI behavior: CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
        # suppresses older/pinned models from the live account catalog.
        if os.environ.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") == "1":
            models = [
                {"value": "opus", "resolvedModel": "claude-opus-5-5", "displayName": "Opus", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"], "supportsAdaptiveThinking": True},
            ]
        else:
            models = [
                {"value": "default", "resolvedModel": "claude-opus-5-5", "displayName": "Default (recommended)", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"], "supportsAdaptiveThinking": True},
                {"value": "opus", "resolvedModel": "claude-opus-5-5", "displayName": "Opus", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-fable-5-2[1m]", "resolvedModel": "claude-fable-5-2", "displayName": "Fable", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-opus-4-8", "resolvedModel": "claude-opus-4-8", "displayName": "Opus 4.8", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-opus-4-6", "resolvedModel": "claude-opus-4-6", "displayName": "Opus 4.6", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-sonnet-4-6", "resolvedModel": "claude-sonnet-4-6", "displayName": "Sonnet 4.6", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-haiku-4-5-20251001", "resolvedModel": "claude-haiku-4-5-20251001", "displayName": "Haiku 4.5", "supportsThinkingOff": True},
            ]
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"models": models}}})
    elif sub == "set_model":
        current = msg["request"].get("model", "")
        if current == "opus":
            emit({"type": "control_response", "response": {"subtype": "error", "request_id": rid, "error": "duplicate probe for already-resolved alias opus"}})
            continue
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"model": current}}})
    elif sub == "get_context_usage":
        win = 1000000 if current in ("default", "claude-opus-4-8") else 200000
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"rawMaxTokens": win, "maxTokens": win}}})
`
	bin := writeFakeClaudeCLI(t, fakeScript)
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)

	models, err := ProbeClaudeCLIModels(context.Background(), "")
	if err != nil {
		t.Fatalf("ProbeClaudeCLIModels: %v", err)
	}
	if len(models) != 7 {
		t.Fatalf("expected full 7-model catalog (including 4.8/4.6/sonnet/haiku), got %d: %+v", len(models), models)
	}
	if models[0].ID != "default" || models[0].ContextWindow != 1_000_000 || models[0].MaxOutputTokens != 0 || !models[0].SupportsEffort {
		t.Fatalf("unexpected default entry: %+v", models[0])
	}
	// `opus` resolves to the same model as `default` and must inherit 1M context window without re-probing set_model.
	if models[1].ID != "opus" || models[1].ContextWindow != 1_000_000 || models[1].ResolvedModel != "claude-opus-5-5" || !models[1].SupportsAdaptiveThinking || !models[1].SupportsEffort {
		t.Fatalf("unexpected opus entry: %+v", models[1])
	}
	if !bytes.Contains([]byte(models[1].DisplayName), []byte("claude-opus-5-5")) {
		t.Fatalf("expected DisplayName to include resolved model, got %q", models[1].DisplayName)
	}
	if models[2].ID != "claude-fable-5-2[1m]" || models[2].ContextWindow != 1_000_000 {
		t.Fatalf("unexpected fable [1m] entry: %+v", models[2])
	}
	if models[3].ID != "claude-opus-4-8" || models[3].ContextWindow != 1_000_000 || models[3].DisplayName != "Opus 4.8" {
		t.Fatalf("unexpected opus 4.8 entry: %+v", models[3])
	}
	if models[4].ID != "claude-opus-4-6" || models[4].ContextWindow != 200_000 || models[4].DisplayName != "Opus 4.6" {
		t.Fatalf("unexpected opus 4.6 entry: %+v", models[4])
	}
	if models[5].ID != "claude-sonnet-4-6" || models[5].ContextWindow != 200_000 || models[5].DisplayName != "Sonnet 4.6" {
		t.Fatalf("unexpected sonnet 4.6 entry: %+v", models[5])
	}
	if models[6].ID != "claude-haiku-4-5-20251001" || models[6].ContextWindow != 200_000 || models[6].SupportsEffort || len(models[6].ReasoningLevels) != 0 || models[6].SupportsAdaptiveThinking {
		t.Fatalf("unexpected haiku 4.5 entry: %+v", models[6])
	}
}

func TestClaudeUsageToUsageFoldsCacheTokens(t *testing.T) {
	got := (claudeUsageW{
		InputTokens:              100,
		OutputTokens:             25,
		CacheReadInputTokens:     40,
		CacheCreationInputTokens: 15,
	}).toUsage()
	if got.InputTokens != 155 || got.OutputTokens != 25 || got.CacheReadTokens != 40 || got.CacheWriteTokens != 15 {
		t.Fatalf("toUsage() = %+v, want InputTokens=155 OutputTokens=25 CacheReadTokens=40 CacheWriteTokens=15", got)
	}
}

func TestClaudeSessionEntriesSanitizeToolIDsCollisionFreeAndBounded(t *testing.T) {
	longID := "call_" + strings.Repeat("abcdef0123456789", 6) // >64 chars
	history := []Message{
		UserText("run tools"),
		{
			Role: RoleAssistant,
			Content: []ContentBlock{
				{Type: BlockToolUse, ID: "call.1", Name: "bash", Input: json.RawMessage(`{"cmd":"a"}`)},
				{Type: BlockToolUse, ID: "call/1", Name: "bash", Input: json.RawMessage(`{"cmd":"b"}`)},
				{Type: BlockToolUse, ID: longID, Name: "bash", Input: json.RawMessage(`{"cmd":"c"}`)},
			},
		},
		{
			Role: RoleUser,
			Content: []ContentBlock{
				ToolResultText("call.1", "outA", false),
				ToolResultText("call/1", "outB", false),
				ToolResultText(longID, "outC", false),
			},
		},
	}
	entries := claudeBuildSessionEntries(history)
	if len(entries) != 3 {
		t.Fatalf("entries len = %d, want 3", len(entries))
	}
	asst := entries[1].blocks
	user := entries[2].blocks
	if len(asst) != 3 || len(user) != 3 {
		t.Fatalf("blocks = %d / %d, want 3 / 3", len(asst), len(user))
	}
	seen := map[string]bool{}
	for i := range 3 {
		useID, _ := asst[i]["id"].(string)
		resID, _ := user[i]["tool_use_id"].(string)
		if !isValidAnthropicToolID(useID) {
			t.Fatalf("block %d invalid Anthropic tool id %q (len=%d)", i, useID, len(useID))
		}
		if useID != resID {
			t.Fatalf("block %d tool_use.id %q != tool_result.tool_use_id %q", i, useID, resID)
		}
		if seen[useID] {
			t.Fatalf("block %d collided on sanitized id %q", i, useID)
		}
		seen[useID] = true
	}
}

// LLM-R2-03: message_delta(stop_reason="tool_use") arriving while all tool_use
// blocks are still open in activeTools (no content_block_stop yet) must flush
// and park them immediately instead of deadlocking until idle timeout.
func TestClaudeCLIMessageDeltaToolUseFlushesUnclosedActiveTools(t *testing.T) {
	fakeScript := `
import json, sys

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    msg = json.loads(raw.strip())
    t = msg.get("type")
    if t == "control_request" and msg.get("request", {}).get("subtype") == "initialize":
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": msg["request_id"], "response": {}}})
    elif t == "user":
        content = msg.get("message", {}).get("content", [])
        if isinstance(content, list) and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in content):
            emit({"type": "stream_event", "event": {"type": "message_start", "message": {"id": "m2", "usage": {"input_tokens": 5, "output_tokens": 0}}}})
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "all done"}}})
            emit({"type": "stream_event", "event": {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 2}}})
            emit({"type": "result", "subtype": "success", "is_error": False})
        else:
            emit({"type": "stream_event", "event": {"type": "message_start", "message": {"id": "m1", "usage": {"input_tokens": 10, "output_tokens": 0}}}})
            emit({"type": "stream_event", "event": {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_a", "name": "mcp__artex__alpha"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"k\":1}"}}})
            emit({"type": "stream_event", "event": {"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "toolu_b", "name": "mcp__artex__beta"}}})
            # Intentionally omit content_block_stop for BOTH tools before message_delta(tool_use).
            emit({"type": "stream_event", "event": {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 4}}})
`
	bin := writeFakeClaudeCLI(t, fakeScript)
	cliDir := t.TempDir()
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)
	t.Setenv("ARTEX_CLAUDE_CLI_DIR", cliDir)
	t.Cleanup(ShutdownClaudeCLIPool)

	prov, err := NewProvider(Config{Format: FormatClaudeCLI, Model: "claude-sonnet-4-6"})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	acc := NewAccumulator()
	var stoppedIndices []int
	var gotMsgStop bool
	for ev, err := range prov.Stream(ctx, CompletionRequest{
		SessionID: "unclosed-active-tools-sess",
		Messages:  []Message{UserText("run both")},
	}) {
		if err != nil {
			t.Fatalf("turn 1 stream err: %v", err)
		}
		if ev.Type == SEToolUseStop {
			stoppedIndices = append(stoppedIndices, ev.ToolIndex)
		}
		if ev.Type == SEMessageStop {
			gotMsgStop = true
		}
		acc.Add(ev)
	}
	if !gotMsgStop {
		t.Fatal("expected SEMessageStop on turn 1")
	}
	if acc.StopReason != "tool_use" {
		t.Fatalf("StopReason = %q, want tool_use", acc.StopReason)
	}
	if len(stoppedIndices) != 2 || stoppedIndices[0] != 1 || stoppedIndices[1] != 2 {
		t.Fatalf("stoppedIndices = %v, want [1 2]", stoppedIndices)
	}
	uses := acc.Message().ToolUses()
	if len(uses) != 2 || uses[0].ID != "toolu_a" || string(uses[0].Input) != `{"k":1}` || uses[1].ID != "toolu_b" || string(uses[1].Input) != `{}` {
		t.Fatalf("unexpected tool uses: %+v", uses)
	}

	// Verify both unclosed active tools were flushed into proc.parkedTools.
	claudeCLIPoolMu.Lock()
	slot := claudeCLIPoolSlots[claudeCLISlotKey("unclosed-active-tools-sess", "claude-sonnet-4-6")]
	var parked map[string]string
	if slot != nil && slot.proc != nil {
		parked = slot.proc.parkedTools
	}
	claudeCLIPoolMu.Unlock()
	if len(parked) != 2 || parked["toolu_a"] != "alpha" || parked["toolu_b"] != "beta" {
		t.Fatalf("parkedTools = %v, want {toolu_a:alpha toolu_b:beta}", parked)
	}
}

type claudeTestBufCloser struct {
	bytes.Buffer
}

func (*claudeTestBufCloser) Close() error { return nil }

// LLM-R3-01: claudeCLIDeliverParkedResults must fold trailing RoleUser text
// (e.g. skill invocation / reminder text) into the last delivered MCP tool
// result instead of writing an out-of-band {"type":"user"} line to proc.stdin
// while the parked tool-call turn is still active.
func TestClaudeCLIDeliverParkedResultsFoldsExtraUserTextIntoLastToolResult(t *testing.T) {
	bridge := &claudeCLIMCPBridge{
		resultsByID:   map[string]claudeCLIToolResult{},
		resultsByName: map[string][]claudeCLINamedResult{},
		notify:        make(chan struct{}),
		closedCh:      make(chan struct{}),
	}
	stdinBuf := &claudeTestBufCloser{}
	proc := &claudeCLIProcess{
		stdin:  stdinBuf,
		bridge: bridge,
		parkedTools: map[string]string{
			"toolu_1": "alpha",
			"toolu_2": "beta",
		},
		pendingPerms: map[string]claudeCLIPermReq{},
		approved:     map[string]bool{},
	}

	messages := []Message{
		UserText("initial prompt"),
		{
			Role: RoleAssistant,
			Content: []ContentBlock{
				{Type: BlockToolUse, ID: "toolu_1", Name: "alpha", Input: json.RawMessage(`{}`)},
				{Type: BlockToolUse, ID: "toolu_2", Name: "beta", Input: json.RawMessage(`{}`)},
			},
		},
		{
			Role: RoleUser,
			Content: []ContentBlock{
				ToolResultText("toolu_1", "first output", false),
				ToolResultText("toolu_2", "second output", false),
			},
		},
		UserText("<skill-invocation>use skill X</skill-invocation>"),
		UserText("Remember to wrap up."),
	}

	if err := claudeCLIDeliverParkedResults(proc, messages); err != nil {
		t.Fatalf("claudeCLIDeliverParkedResults: %v", err)
	}
	if strings.Contains(stdinBuf.String(), `"type":"user"`) || strings.TrimSpace(stdinBuf.String()) != "" {
		t.Fatalf("unexpected stdin write during parked tool delivery: %q", stdinBuf.String())
	}

	bridge.mu.Lock()
	res1, ok1 := bridge.resultsByID["toolu_1"]
	res2, ok2 := bridge.resultsByID["toolu_2"]
	bridge.mu.Unlock()
	if !ok1 || !ok2 {
		t.Fatalf("expected both tool results delivered: ok1=%v ok2=%v", ok1, ok2)
	}
	if res1.Text != "first output" {
		t.Fatalf("toolu_1 text = %q, want %q", res1.Text, "first output")
	}
	want2 := "second output\n\n<skill-invocation>use skill X</skill-invocation>\n\nRemember to wrap up."
	if res2.Text != want2 {
		t.Fatalf("toolu_2 text = %q, want %q", res2.Text, want2)
	}
	if len(proc.parkedTools) != 0 {
		t.Fatalf("parkedTools not cleared: %v", proc.parkedTools)
	}
}

// LLM-R4-07: When an idle claude-cli process returns an explicit API error
// (is_error:true result or assistant error frame) and then exits, Stream must
// surface that error directly instead of triggering `.idleLost` respawn.
func TestClaudeCLIIdleExplicitErrorDoesNotRespawn(t *testing.T) {
	for _, tc := range []struct {
		name       string
		turn2Mode  string
		wantStatus int
	}{
		{name: "result_is_error_429", turn2Mode: "result_429", wantStatus: http.StatusTooManyRequests},
		{name: "assistant_error_auth_401", turn2Mode: "assistant_401", wantStatus: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ShutdownClaudeCLIPool()
			defer ShutdownClaudeCLIPool()

			t.Setenv("HOME", t.TempDir())
			t.Setenv("ARTEX_CLAUDE_CLI_DIR", t.TempDir())
			countFile := filepath.Join(t.TempDir(), "spawn_count.txt")

			fakeScript := `
import json, os, sys

cf = os.environ["TEST_COUNT_FILE"]
n = 0
if os.path.exists(cf):
    n = int(open(cf).read().strip() or "0")
n += 1
with open(cf, "w") as f:
    f.write(str(n))

mode = os.environ["TEST_TURN2_MODE"]
turn = 0

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    msg = json.loads(raw.strip())
    if msg.get("type") == "control_request" and msg["request"]["subtype"] == "initialize":
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": msg["request_id"], "response": {}}})
    elif msg.get("type") == "user":
        turn += 1
        if turn == 1:
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "turn1-ok"}}})
            emit({"type": "result", "subtype": "success", "is_error": False, "result": "turn1-ok"})
        elif mode == "result_429":
            emit({"type": "result", "subtype": "error", "is_error": True, "api_error_status": 429, "result": "Rate limit exceeded"})
            sys.exit(1)
        elif mode == "assistant_401":
            emit({"type": "assistant", "error": "authentication_failed", "message": {"content": [{"type": "text", "text": "Please run claude auth login"}]}})
            sys.exit(1)
`
			bin := writeFakeClaudeCLI(t, fakeScript)
			t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)
			t.Setenv("TEST_COUNT_FILE", countFile)
			t.Setenv("TEST_TURN2_MODE", tc.turn2Mode)

			prov, err := NewProvider(Config{Format: FormatClaudeCLI, Model: "opus"})
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
			req1 := CompletionRequest{SessionID: "sess-" + tc.name, System: []string{"sys"}, Messages: []Message{UserText("hi")}}
			m1, _, _, err := prov.Complete(context.Background(), req1)
			if err != nil || m1.Text() != "turn1-ok" {
				t.Fatalf("turn 1: m=%q err=%v", m1.Text(), err)
			}

			req2 := req1
			req2.Messages = []Message{UserText("hi"), m1, UserText("next")}
			_, _, _, err = prov.Complete(context.Background(), req2)
			if err == nil {
				t.Fatal("expected explicit CLI error on turn 2")
			}
			if got := StatusCodeOf(err); got != tc.wantStatus {
				t.Fatalf("status = %d, want %d (err=%v)", got, tc.wantStatus, err)
			}
			rawCount, rerr := os.ReadFile(countFile)
			if rerr != nil {
				t.Fatalf("read spawn count: %v", rerr)
			}
			if got := strings.TrimSpace(string(rawCount)); got != "1" {
				t.Fatalf("spawn count = %s, want 1 (explicit CLI error must not trigger .idleLost respawn)", got)
			}
		})
	}
}

func TestClaudeCLIEventIdleTimeoutHonorsEnvAndNegative(t *testing.T) {
	t.Setenv("NORMA_STREAM_IDLE_TIMEOUT_SEC", "37")
	p := newClaudeCLIProvider(Config{Format: FormatClaudeCLI})
	if got := p.eventIdleTimeout(); got != 37*time.Second {
		t.Fatalf("eventIdleTimeout() with env=37 = %v, want 37s", got)
	}

	t.Setenv("NORMA_STREAM_IDLE_TIMEOUT_SEC", "0")
	if got := p.eventIdleTimeout(); got != 0 {
		t.Fatalf("eventIdleTimeout() with env=0 = %v, want 0 (disabled)", got)
	}

	pNeg := newClaudeCLIProvider(Config{Format: FormatClaudeCLI, StreamIdleTimeout: -1})
	if got := pNeg.eventIdleTimeout(); got != 0 {
		t.Fatalf("eventIdleTimeout() with StreamIdleTimeout<0 = %v, want 0", got)
	}

	pExplicit := newClaudeCLIProvider(Config{Format: FormatClaudeCLI, StreamIdleTimeout: 15 * time.Second})
	if got := pExplicit.eventIdleTimeout(); got != 15*time.Second {
		t.Fatalf("eventIdleTimeout() with explicit 15s = %v, want 15s", got)
	}
}
