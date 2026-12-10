package llm

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	qoderMCPServerName      = "artex"
	qoderMCPToolPrefix      = "mcp__" + qoderMCPServerName + "__"
	qoderMCPProtocolVersion = "2025-03-26"
	qoderMCPMaxBodyBytes    = 16 << 20
)

type qoderMCPToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type qoderMCPToolOutput struct {
	Text    string
	IsError bool
}

type qoderParkedToolCall struct {
	CallID    string
	Name      string
	Arguments json.RawMessage
	Reply     chan qoderMCPToolOutput
}

// qoderMCPBridge is an in-process loopback Streamable-HTTP MCP server exposed to
// `qodercli --acp` via session/new.params.mcpServers. Incoming `tools/call`
// requests park on a reply channel while ArtexV2 executes the tool under its
// own guard, interceptor, and sandbox.
type qoderMCPBridge struct {
	ln       net.Listener
	srv      *http.Server
	url      string
	token    string
	tools    []qoderMCPToolDef
	known    map[string]struct{}
	callCh   chan qoderParkedToolCall
	callSeq  atomic.Uint64
	closed   chan struct{}
	closeOne sync.Once
}

func startQoderMCPBridge(tools []ToolSchema) (*qoderMCPBridge, error) {
	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return nil, fmt.Errorf("qoder-cli mcp token: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind qoder-cli mcp bridge: %w", err)
	}
	defs := make([]qoderMCPToolDef, 0, len(tools))
	known := make(map[string]struct{}, len(tools))
	for _, t := range tools {
		if t.Name == "" {
			continue
		}
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		defs = append(defs, qoderMCPToolDef{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: schema,
		})
		known[t.Name] = struct{}{}
	}
	b := &qoderMCPBridge{
		ln:     ln,
		url:    fmt.Sprintf("http://%s/mcp", ln.Addr().String()),
		token:  hex.EncodeToString(rawTok[:]),
		tools:  defs,
		known:  known,
		callCh: make(chan qoderParkedToolCall, 32),
		closed: make(chan struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", b.handleMCP)
	b.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = b.srv.Serve(ln)
	}()
	return b, nil
}

// ACPMCPServerConfig returns the entry accepted by ACP `session/new` params.mcpServers.
func (b *qoderMCPBridge) ACPMCPServerConfig() map[string]any {
	return map[string]any{
		"name": qoderMCPServerName,
		"type": "http",
		"url":  b.url,
		"headers": []map[string]string{
			{"name": "Authorization", "value": "Bearer " + b.token},
		},
	}
}

func (b *qoderMCPBridge) Close() {
	b.closeOne.Do(func() {
		close(b.closed)
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		_ = b.srv.Shutdown(ctx)
		cancel()
		_ = b.srv.Close()
		_ = b.ln.Close()
	})
}

func (b *qoderMCPBridge) authorize(r *http.Request) bool {
	want := "Bearer " + b.token
	got := r.Header.Get("Authorization")
	return len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (b *qoderMCPBridge) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !b.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, qoderMCPMaxBodyBytes))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &msg); err != nil || msg.Method == "" {
		http.Error(w, "invalid json-rpc", http.StatusBadRequest)
		return
	}
	hasID := len(msg.ID) > 0 && string(msg.ID) != "null"

	switch msg.Method {
	case "server/discover", "ping":
		if !hasID {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeMCPJSON(w, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
	case "initialize":
		if !hasID {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeMCPJSON(w, map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result": map[string]any{
				"protocolVersion": qoderMCPProtocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": qoderMCPServerName, "version": "1.0.0"},
			},
		})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		if !hasID {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeMCPJSON(w, map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result":  map[string]any{"tools": b.tools},
		})
	case "tools/call":
		if !hasID {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(msg.Params, &params)
		toolName := strings.TrimPrefix(strings.TrimSpace(params.Name), qoderMCPToolPrefix)
		if _, ok := b.known[toolName]; !ok {
			writeMCPJSON(w, map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "Unknown tool: " + toolName}},
					"isError": true,
				},
			})
			return
		}
		args := params.Arguments
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage(`{}`)
		}
		callID := fmt.Sprintf("qoder_call_%d", b.callSeq.Add(1))
		replyCh := make(chan qoderMCPToolOutput, 1)
		select {
		case b.callCh <- qoderParkedToolCall{CallID: callID, Name: toolName, Arguments: args, Reply: replyCh}:
		case <-b.closed:
			writeMCPJSON(w, map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": "tool bridge closed"}}, "isError": true},
			})
			return
		case <-r.Context().Done():
			return
		}
		select {
		case out, ok := <-replyCh:
			if !ok {
				writeMCPJSON(w, map[string]any{
					"jsonrpc": "2.0",
					"id":      msg.ID,
					"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": "session closed"}}, "isError": true},
				})
				return
			}
			writeMCPJSON(w, map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": out.Text}},
					"isError": out.IsError,
				},
			})
		case <-b.closed:
			writeMCPJSON(w, map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": "session closed"}}, "isError": true},
			})
		case <-r.Context().Done():
			return
		}
	default:
		if !hasID {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeMCPJSON(w, map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"error":   map[string]any{"code": -32601, "message": "Method not found: " + msg.Method},
		})
	}
}
