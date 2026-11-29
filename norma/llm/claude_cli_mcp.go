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
	"time"
)

const (
	claudeCLIMCPServerName      = "artex"
	claudeCLIToolPrefix         = "mcp__" + claudeCLIMCPServerName + "__"
	claudeCLIMCPProtocolVersion = "2025-03-26"
	claudeCLIMCPMaxBodyBytes    = 16 << 20
)

type claudeCLIMCPToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type claudeCLIToolResult struct {
	Text    string
	IsError bool
}

type claudeCLINamedResult struct {
	id  string
	res claudeCLIToolResult
}

// claudeCLIMCPBridge is an in-process loopback Streamable-HTTP MCP server bound
// to 127.0.0.1:0 with a per-instance random Bearer token. ArtexV2 pre-delivers
// tool results before approving `can_use_tool`, so `tools/call` completes in
// sub-millisecond time without holding HTTP requests open while tools execute.
type claudeCLIMCPBridge struct {
	ln    net.Listener
	srv   *http.Server
	url   string
	token string
	tools []claudeCLIMCPToolDef
	known map[string]struct{}

	mu            sync.Mutex
	resultsByID   map[string]claudeCLIToolResult
	resultsByName map[string][]claudeCLINamedResult
	notify        chan struct{}
	closed        bool
	closedCh      chan struct{}
	closeOnce     sync.Once
}

func startClaudeCLIMCPBridge(tools []ToolSchema) (*claudeCLIMCPBridge, error) {
	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return nil, fmt.Errorf("claude-cli mcp token: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind claude-cli mcp bridge: %w", err)
	}
	defs := make([]claudeCLIMCPToolDef, 0, len(tools))
	known := make(map[string]struct{}, len(tools))
	for _, t := range tools {
		if t.Name == "" {
			continue
		}
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		defs = append(defs, claudeCLIMCPToolDef{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: schema,
		})
		known[t.Name] = struct{}{}
	}
	b := &claudeCLIMCPBridge{
		ln:            ln,
		url:           fmt.Sprintf("http://%s/mcp", ln.Addr().String()),
		token:         hex.EncodeToString(rawTok[:]),
		tools:         defs,
		known:         known,
		resultsByID:   map[string]claudeCLIToolResult{},
		resultsByName: map[string][]claudeCLINamedResult{},
		notify:        make(chan struct{}),
		closedCh:      make(chan struct{}),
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

// MCPConfigJSON returns the inline JSON accepted by `claude --mcp-config`.
func (b *claudeCLIMCPBridge) MCPConfigJSON() (string, error) {
	cfg := map[string]any{
		"mcpServers": map[string]any{
			claudeCLIMCPServerName: map[string]any{
				"type": "http",
				"url":  b.url,
				"headers": map[string]string{
					"Authorization": "Bearer " + b.token,
				},
			},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// Deliver stores a host-executed tool result so the CLI's subsequent `tools/call`
// receives it immediately. Must be called before allowing `can_use_tool`.
func (b *claudeCLIMCPBridge) Deliver(toolUseID, toolName string, res claudeCLIToolResult) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	if toolUseID != "" {
		b.resultsByID[toolUseID] = res
	}
	if toolName != "" {
		b.resultsByName[toolName] = append(b.resultsByName[toolName], claudeCLINamedResult{
			id:  toolUseID,
			res: res,
		})
	}
	close(b.notify)
	b.notify = make(chan struct{})
	b.mu.Unlock()
}

// Close stops the HTTP bridge and unblocks any waiting `tools/call` handlers.
func (b *claudeCLIMCPBridge) Close() {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		close(b.closedCh)
		close(b.notify)
		b.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		_ = b.srv.Shutdown(ctx)
		cancel()
		_ = b.srv.Close()
		_ = b.ln.Close()
	})
}

func (b *claudeCLIMCPBridge) authorize(r *http.Request) bool {
	want := "Bearer " + b.token
	got := r.Header.Get("Authorization")
	return len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (b *claudeCLIMCPBridge) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !b.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, claudeCLIMCPMaxBodyBytes))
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
	case "initialize":
		if !hasID {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeMCPJSON(w, map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result": map[string]any{
				"protocolVersion": claudeCLIMCPProtocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": claudeCLIMCPServerName, "version": "1.0.0"},
			},
		})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		if !hasID {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeMCPJSON(w, map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result":  map[string]any{},
		})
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
			Name string         `json:"name"`
			Meta map[string]any `json:"_meta"`
		}
		_ = json.Unmarshal(msg.Params, &params)
		if _, ok := b.known[params.Name]; !ok {
			writeMCPJSON(w, map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "Unknown tool: " + params.Name}},
					"isError": true,
				},
			})
			return
		}
		toolUseID, _ := params.Meta["claudecode/toolUseId"].(string)
		out := b.waitResult(r.Context(), strings.TrimSpace(toolUseID), params.Name)
		writeMCPJSON(w, map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": out.Text}},
				"isError": out.IsError,
			},
		})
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

func (b *claudeCLIMCPBridge) waitResult(ctx context.Context, toolUseID, toolName string) claudeCLIToolResult {
	for {
		b.mu.Lock()
		if toolUseID != "" {
			if res, ok := b.resultsByID[toolUseID]; ok {
				delete(b.resultsByID, toolUseID)
				b.removeNamedLocked(toolName, toolUseID)
				b.mu.Unlock()
				return res
			}
		} else if q := b.resultsByName[toolName]; len(q) > 0 {
			entry := q[0]
			if len(q) == 1 {
				delete(b.resultsByName, toolName)
			} else {
				b.resultsByName[toolName] = q[1:]
			}
			if entry.id != "" {
				delete(b.resultsByID, entry.id)
			}
			b.mu.Unlock()
			return entry.res
		}
		if b.closed {
			b.mu.Unlock()
			return claudeCLIToolResult{Text: "Host bridge closed.", IsError: true}
		}
		waitCh := b.notify
		b.mu.Unlock()

		select {
		case <-waitCh:
		case <-b.closedCh:
			return claudeCLIToolResult{Text: "Host bridge closed.", IsError: true}
		case <-ctx.Done():
			return claudeCLIToolResult{Text: "Tool call cancelled.", IsError: true}
		}
	}
}

func (b *claudeCLIMCPBridge) removeNamedLocked(toolName, toolUseID string) {
	if toolName == "" || toolUseID == "" {
		return
	}
	q := b.resultsByName[toolName]
	for i, item := range q {
		if item.id == toolUseID {
			q = append(q[:i], q[i+1:]...)
			if len(q) == 0 {
				delete(b.resultsByName, toolName)
			} else {
				b.resultsByName[toolName] = q
			}
			return
		}
	}
}

func writeMCPJSON(w http.ResponseWriter, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}
