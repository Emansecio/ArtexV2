package llm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeFakeQoderCLI(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake qodercli python script requires unix executable")
	}
	script := `#!/usr/bin/env python3
import json, sys, urllib.request

args = sys.argv[1:]
if len(args) >= 1 and args[0] == "status":
    print(json.dumps({
        "logged_in": True,
        "version": "1.1.108",
        "username": "Test User",
        "email": "tester@example.com",
        "user_type": "personal_ultra",
        "auth_source": "local",
    }))
    sys.exit(0)

if "--acp" not in args:
    sys.stderr.write("expected --acp\n")
    sys.exit(2)

mcp_cfg = None
current_model = "auto"

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def mcp_post(cfg, payload):
    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    for h in cfg.get("headers", []):
        headers[h["name"]] = h["value"]
    req = urllib.request.Request(cfg["url"], data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw.strip() else {}

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": 1,
            "agentCapabilities": {"mcpCapabilities": {"http": True}},
        }})
    elif method == "session/new":
        servers = params.get("mcpServers") or []
        if servers:
            mcp_cfg = servers[0]
            mcp_post(mcp_cfg, {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}})
            mcp_post(mcp_cfg, {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}})
            mcp_post(mcp_cfg, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
            mcp_post(mcp_cfg, {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "sessionId": "sess-test-1",
            "models": {
                "currentModelId": current_model,
                "availableModels": [
                    {"modelId": "auto", "name": "Auto (default)", "description": "Vision · 0.30x Credit"},
                    {"modelId": "qmodel_latest", "name": "Qwen4-Max", "description": "Reasoning · Vision · 0.40x Credit"},
                    {"modelId": "efficient", "name": "Efficient", "description": "Vision · 0.00x Credit"},
                ],
            },
            "configOptions": [
                {"id": "mode", "currentValue": "default", "options": [{"value": "default"}, {"value": "yolo"}]},
                {"id": "model", "currentValue": current_model, "options": [{"value": "auto"}, {"value": "qmodel_latest"}, {"value": "efficient"}]},
            ],
        }})
    elif method == "session/set_config_option":
        cid = params.get("configId")
        val = params.get("value")
        if cid == "model":
            current_model = val
        opts = [
            {"id": "mode", "currentValue": "yolo", "options": [{"value": "default"}, {"value": "yolo"}]},
            {"id": "model", "currentValue": current_model, "options": [{"value": "auto"}, {"value": "qmodel_latest"}, {"value": "efficient"}]},
        ]
        if current_model == "qmodel_latest":
            opts.append({
                "id": "reasoning_effort",
                "currentValue": "high",
                "options": [{"value": "xhigh"}, {"value": "high"}, {"value": "low"}, {"value": "max"}, {"value": "medium"}],
            })
        send({"jsonrpc": "2.0", "id": mid, "result": {"configOptions": opts}})
    elif method == "session/prompt":
        # Verify host denies unauthorized built-in permission requests.
        send({"jsonrpc": "2.0", "id": 999, "method": "session/request_permission", "params": {
            "toolCall": {"title": "Bash", "rawInput": {"toolName": "Bash"}},
            "options": [{"optionId": "allow_once", "kind": "allow_once"}],
        }})
        perm_line = sys.stdin.readline().strip()
        perm_resp = json.loads(perm_line)
        outcome = ((perm_resp.get("result") or {}).get("outcome") or {}).get("outcome")
        if outcome != "cancelled":
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -1, "message": f"expected cancelled, got {outcome}"}})
            continue

        send({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": "sess-test-1",
            "update": {"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "thinking..."}},
        }})
        tool_text = ""
        if mcp_cfg is not None:
            tres = mcp_post(mcp_cfg, {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "echo_num", "arguments": {"key": "alpha"}},
            })
            content = (tres.get("result") or {}).get("content") or []
            if content:
                tool_text = content[0].get("text", "")
        send({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": "sess-test-1",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "answer=" + tool_text}},
        }})
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "stopReason": "end_turn",
            "usage": {"inputTokens": 120, "outputTokens": 15, "cachedReadTokens": 40, "cachedWriteTokens": 5},
        }})
`
	bin := filepath.Join(t.TempDir(), "qodercli")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestQoderCLISanitizeEnvPreservesLoopbackNoProxy(t *testing.T) {
	env := SanitizeQoderCLIEnv([]string{"PATH=/usr/bin", "NO_PROXY=corp.internal"}, "http://proxy.example:8080")
	var noProxy, httpProxy string
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "NO_PROXY="); ok {
			noProxy = v
		}
		if v, ok := strings.CutPrefix(kv, "HTTP_PROXY="); ok {
			httpProxy = v
		}
	}
	if httpProxy != "http://proxy.example:8080" {
		t.Fatalf("HTTP_PROXY=%q, want proxy", httpProxy)
	}
	for _, must := range []string{"corp.internal", "127.0.0.1", "localhost", "::1"} {
		if !strings.Contains(noProxy, must) {
			t.Fatalf("NO_PROXY=%q missing %q", noProxy, must)
		}
	}
}

func TestQoderCLIEndToEndACPStatusCatalogAndMCPToolBridge(t *testing.T) {
	bin := writeFakeQoderCLI(t)
	t.Setenv("ARTEX_QODER_CLI_PATH", bin)
	t.Cleanup(ShutdownQoderCLIPool)

	// 1. Auth status probe
	st, err := ProbeQoderCLIAuthStatus(context.Background())
	if err != nil {
		t.Fatalf("ProbeQoderCLIAuthStatus: %v", err)
	}
	if !st.LoggedIn || st.AccountHint() != "tester@example.com (personal_ultra)" {
		t.Fatalf("unexpected auth status: %+v hint=%q", st, st.AccountHint())
	}

	// 2. Live ACP catalog probe (including secondary reasoning_effort discovery)
	catalog, err := ProbeQoderCLIModels(context.Background(), "")
	if err != nil {
		t.Fatalf("ProbeQoderCLIModels: %v", err)
	}
	if len(catalog) != 3 {
		t.Fatalf("len(catalog)=%d, want 3", len(catalog))
	}
	if catalog[0].ID != "auto" || len(catalog[0].ReasoningLevels) != 0 || !catalog[0].SupportsVision {
		t.Fatalf("unexpected auto entry: %+v", catalog[0])
	}
	wantLevels := []string{"low", "medium", "high", "xhigh", "max"}
	if catalog[1].ID != "qmodel_latest" || catalog[1].DisplayName != "Qwen4-Max" || !slices.Equal(catalog[1].ReasoningLevels, wantLevels) {
		t.Fatalf("unexpected qmodel_latest entry: %+v", catalog[1])
	}

	// 3. Full two-turn tool call through loopback HTTP MCP bridge
	prov, err := NewProvider(Config{
		Format:          FormatQoderCLI,
		Model:           "qmodel_latest",
		ReasoningEffort: "high",
	})
	if err != nil {
		t.Fatalf("NewProvider(qoder-cli): %v", err)
	}
	tools := []ToolSchema{{
		Name:        "echo_num",
		Description: "Echo test tool",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"key": map[string]any{"type": "string"}}},
	}}
	req1 := CompletionRequest{
		SessionID: "test-qoder-sess-1",
		System:    []string{"You are Artex."},
		Messages:  []Message{{Role: RoleUser, Content: []ContentBlock{{Type: BlockText, Text: "Call echo_num"}}}},
		Tools:     tools,
	}
	msg1, stop1, _, err := prov.Complete(context.Background(), req1)
	if err != nil {
		t.Fatalf("Turn 1 Complete: %v", err)
	}
	if stop1 != "tool_use" {
		t.Fatalf("Turn 1 stop=%q, want tool_use", stop1)
	}
	var toolCall ContentBlock
	var sawThinking bool
	for _, b := range msg1.Content {
		if b.Type == BlockThinking && strings.Contains(b.Thinking, "thinking...") {
			sawThinking = true
		}
		if b.Type == BlockToolUse {
			toolCall = b
		}
	}
	if !sawThinking {
		t.Fatalf("expected thinking block in Turn 1: %+v", msg1.Content)
	}
	if toolCall.Name != "echo_num" || toolCall.ID == "" {
		t.Fatalf("expected echo_num tool call, got %+v", toolCall)
	}
	var parsedArgs map[string]string
	if err := json.Unmarshal(toolCall.Input, &parsedArgs); err != nil || parsedArgs["key"] != "alpha" {
		t.Fatalf("unexpected tool input %q: %v", string(toolCall.Input), err)
	}

	// Turn 2: deliver tool result to parked MCP request and receive final text + usage.
	req2 := req1
	req2.Messages = append(append([]Message(nil), req1.Messages...), msg1, Message{
		Role: RoleUser,
		Content: []ContentBlock{{
			Type:      BlockToolResult,
			ToolUseID: toolCall.ID,
			Content:   []ContentBlock{{Type: BlockText, Text: "42"}},
		}},
	})
	msg2, stop2, usage2, err := prov.Complete(context.Background(), req2)
	if err != nil {
		t.Fatalf("Turn 2 Complete: %v", err)
	}
	if stop2 != "end_turn" || strings.TrimSpace(msg2.Text()) != "answer=42" {
		t.Fatalf("Turn 2 stop=%q text=%q, want end_turn / answer=42", stop2, msg2.Text())
	}
	if usage2.InputTokens != 120 || usage2.OutputTokens != 15 || usage2.CacheReadTokens != 40 || usage2.CacheWriteTokens != 5 {
		t.Fatalf("unexpected usage: %+v", usage2)
	}
}

func TestQoderCLIShutdownCancelsInFlightStreamPromptly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake qodercli python script requires unix executable")
	}
	script := `#!/usr/bin/env python3
import json, sys, time
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1}}), flush=True)
    elif m == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "hang-sess", "models": {"currentModelId": "auto"}}}), flush=True)
    elif m == "session/set_config_option":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"configOptions": []}}), flush=True)
    elif m == "session/prompt":
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "hang-sess", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "partial"}}}}), flush=True)
        time.sleep(60)
`
	p := filepath.Join(t.TempDir(), "qodercli")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_QODER_CLI_PATH", p)
	ShutdownQoderCLIPool()
	t.Cleanup(ShutdownQoderCLIPool)

	prov, err := NewProvider(Config{Format: FormatQoderCLI, Model: "auto"})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	gotChunk := make(chan struct{}, 1)
	doneCh := make(chan error, 1)
	go func() {
		var streamErr error
		for ev, err := range prov.Stream(context.Background(), CompletionRequest{
			SessionID: "hang-sess-key",
			Messages:  []Message{{Role: RoleUser, Content: []ContentBlock{{Type: BlockText, Text: "hi"}}}},
		}) {
			if err != nil {
				streamErr = err
				break
			}
			if ev.Type == SETextDelta {
				select {
				case gotChunk <- struct{}{}:
				default:
				}
			}
		}
		doneCh <- streamErr
	}()

	select {
	case <-gotChunk:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial stream chunk")
	}

	shutDone := make(chan struct{})
	go func() {
		ShutdownQoderCLIPool()
		close(shutDone)
	}()

	select {
	case err := <-doneCh:
		if err == nil {
			t.Fatal("expected in-flight stream to return error on ShutdownQoderCLIPool")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("ShutdownQoderCLIPool did not cancel in-flight stream promptly")
	}
	select {
	case <-shutDone:
	case <-time.After(4 * time.Second):
		t.Fatal("ShutdownQoderCLIPool blocked waiting for in-flight turn")
	}
}
