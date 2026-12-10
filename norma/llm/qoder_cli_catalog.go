package llm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const qoderCLICatalogProbeTimeout = 30 * time.Second

// QoderCLICatalogEntry describes one model advertised by `qodercli --acp`.
type QoderCLICatalogEntry struct {
	ID                string   `json:"id"`
	DisplayName       string   `json:"display_name"`
	Description       string   `json:"description,omitempty"`
	ContextWindow     int      `json:"context_window"`
	MaxOutputTokens   int      `json:"max_output_tokens"`
	SupportsVision    bool     `json:"supports_vision,omitempty"`
	SupportsReasoning bool     `json:"supports_reasoning,omitempty"`
	ReasoningLevels   []string `json:"reasoning_levels,omitempty"`
}

var qoderDefaultReasoningLevels = []string{"low", "medium", "high", "xhigh", "max"}

var qoderCLIBuiltinFallback = []QoderCLICatalogEntry{
	{ID: "auto", DisplayName: "Auto (default)", Description: "Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true},
	{ID: "ultimate", DisplayName: "Ultimate", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "fast", DisplayName: "Fast", Description: "Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true},
	{ID: "efficient", DisplayName: "Efficient", Description: "Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true},
	{ID: "smodel", DisplayName: "Sonus", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "cmodel", DisplayName: "Cantus", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "qmodel_latest", DisplayName: "Qwen4-Max", Description: "Reasoning · Vision", ContextWindow: 256_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "qmodel_38max", DisplayName: "Qwen3.8-Max", Description: "Reasoning · Vision", ContextWindow: 256_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "qfmodel", DisplayName: "Qwen3.8-Flash", Description: "Reasoning · Vision", ContextWindow: 256_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "mmodel_latest", DisplayName: "MiniMax-M4", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "jmodel", DisplayName: "Step-5", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "kmodel_latest", DisplayName: "Kimi-K3.1-Pro", Description: "Reasoning · Vision", ContextWindow: 256_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "kmodel", DisplayName: "Kimi-K2.8-Preview", Description: "Reasoning · Vision", ContextWindow: 256_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "gmodel_latest", DisplayName: "GLM-5.4", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "gmodel", DisplayName: "GLM-5.3", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "gfmodel", DisplayName: "GLM-5.3-Flash", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "dmodel", DisplayName: "DeepSeek-V4-Pro", Description: "Reasoning · Vision", ContextWindow: 256_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "dfmodel", DisplayName: "DeepSeek-Flash", Description: "Reasoning · Vision", ContextWindow: 256_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "mmodel", DisplayName: "MiniMax-M3.1-Flash", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
	{ID: "xmodel", DisplayName: "MiMo-V2.6-Pro", Description: "Reasoning · Vision", ContextWindow: 200_000, MaxOutputTokens: 64_000, SupportsVision: true, SupportsReasoning: true, ReasoningLevels: qoderDefaultReasoningLevels},
}

// QoderCLIFallbackCatalog returns the documented Qoder CLI model catalog used when
// a live ACP `session/new` probe is unavailable.
func QoderCLIFallbackCatalog() []QoderCLICatalogEntry {
	out := make([]QoderCLICatalogEntry, len(qoderCLIBuiltinFallback))
	for i, m := range qoderCLIBuiltinFallback {
		m.ReasoningLevels = append([]string(nil), m.ReasoningLevels...)
		out[i] = m
	}
	return out
}

type qoderACPConfigOption struct {
	ID           string `json:"id"`
	CurrentValue string `json:"currentValue"`
	Options      []struct {
		Value       string `json:"value"`
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"options"`
}

func extractQoderReasoningLevels(opts []qoderACPConfigOption) []string {
	var raw []string
	for _, opt := range opts {
		if opt.ID != "reasoning_effort" {
			continue
		}
		for _, item := range opt.Options {
			v := strings.ToLower(strings.TrimSpace(item.Value))
			if v != "" && !slices.Contains(raw, v) {
				raw = append(raw, v)
			}
		}
	}
	if len(raw) == 0 {
		return nil
	}
	order := []string{"low", "medium", "high", "xhigh", "max"}
	ordered := make([]string, 0, len(raw))
	for _, lvl := range order {
		if slices.Contains(raw, lvl) {
			ordered = append(ordered, lvl)
		}
	}
	for _, lvl := range raw {
		if !slices.Contains(ordered, lvl) {
			ordered = append(ordered, lvl)
		}
	}
	return ordered
}

// ProbeQoderCLIModels queries `qodercli --acp` (`initialize` + `session/new`) for
// the live model catalog and reasoning options on the signed-in account. Zero LLM
// inference calls are sent.
func ProbeQoderCLIModels(ctx context.Context, proxy string) ([]QoderCLICatalogEntry, error) {
	bin, err := ResolveQoderCLIBinary()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pctx, cancel := context.WithTimeout(ctx, qoderCLICatalogProbeTimeout)
	defer cancel()

	cmd := exec.Command(bin, "--acp", "--tools", "", "--setting-sources", "")
	cmd.Dir = os.TempDir()
	cmd.Env = SanitizeQoderCLIEnv(os.Environ(), proxy)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("qoder-cli catalog stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("qoder-cli catalog stdout: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("qoder-cli catalog stderr: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, fmt.Errorf("spawn qoder-cli for catalog: %w", err)
	}
	go func() { _, _ = io.Copy(io.Discard, stderr) }()

	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	linesCh := make(chan string, 64)
	go func() {
		defer close(linesCh)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" {
				select {
				case linesCh <- line:
				case <-pctx.Done():
					return
				}
			}
		}
	}()

	send := func(v any) error {
		raw, merr := json.Marshal(v)
		if merr != nil {
			return merr
		}
		_, werr := io.WriteString(stdin, string(raw)+"\n")
		return werr
	}
	waitResp := func(id uint64) (json.RawMessage, error) {
		for {
			select {
			case <-pctx.Done():
				return nil, pctx.Err()
			case line, ok := <-linesCh:
				if !ok {
					return nil, errors.New("qodercli --acp closed before response")
				}
				var env struct {
					ID     uint64          `json:"id"`
					Method string          `json:"method"`
					Result json.RawMessage `json:"result"`
					Error  json.RawMessage `json:"error"`
				}
				if json.Unmarshal([]byte(line), &env) != nil || env.Method != "" || env.ID != id {
					continue
				}
				if len(env.Error) > 0 && string(env.Error) != "null" {
					return nil, fmt.Errorf("qodercli --acp error: %s", string(env.Error))
				}
				return env.Result, nil
			}
		}
	}

	if err := send(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion":    1,
			"clientCapabilities": map[string]any{},
			"clientInfo":         map[string]any{"name": "artex-catalog", "version": "1.0"},
		},
	}); err != nil {
		return nil, err
	}
	if _, err := waitResp(1); err != nil {
		return nil, fmt.Errorf("qoder-cli initialize: %w", err)
	}

	if err := send(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "session/new",
		"params": map[string]any{
			"cwd":        os.TempDir(),
			"mcpServers": []any{},
		},
	}); err != nil {
		return nil, err
	}
	rawSess, err := waitResp(2)
	if err != nil {
		return nil, fmt.Errorf("qoder-cli session/new: %w", err)
	}

	var sess struct {
		SessionID string `json:"sessionId"`
		Models    struct {
			AvailableModels []struct {
				ModelID     string `json:"modelId"`
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"availableModels"`
		} `json:"models"`
		ConfigOptions []qoderACPConfigOption `json:"configOptions"`
	}
	if err := json.Unmarshal(rawSess, &sess); err != nil {
		return nil, fmt.Errorf("parse qoder-cli session/new: %w", err)
	}
	if len(sess.Models.AvailableModels) == 0 {
		return nil, errors.New("qoder-cli returned no available models")
	}

	reasoningLevels := extractQoderReasoningLevels(sess.ConfigOptions)
	if len(reasoningLevels) == 0 && sess.SessionID != "" {
		// Current default model may not expose reasoning_effort; probe one reasoning-capable model.
		for _, m := range sess.Models.AvailableModels {
			if strings.Contains(strings.ToLower(m.Description), "reasoning") {
				if send(map[string]any{
					"jsonrpc": "2.0",
					"id":      3,
					"method":  "session/set_config_option",
					"params": map[string]any{
						"sessionId": sess.SessionID,
						"configId":  "model",
						"value":     m.ModelID,
					},
				}) == nil {
					if rawCfg, cerr := waitResp(3); cerr == nil {
						var cfgRes struct {
							ConfigOptions []qoderACPConfigOption `json:"configOptions"`
						}
						if json.Unmarshal(rawCfg, &cfgRes) == nil {
							reasoningLevels = extractQoderReasoningLevels(cfgRes.ConfigOptions)
						}
					}
				}
				break
			}
		}
	}
	if len(reasoningLevels) == 0 {
		reasoningLevels = qoderDefaultReasoningLevels
	}

	out := make([]QoderCLICatalogEntry, 0, len(sess.Models.AvailableModels))
	for _, m := range sess.Models.AvailableModels {
		id := strings.TrimSpace(m.ModelID)
		if id == "" {
			continue
		}
		name := strings.TrimSpace(m.Name)
		if name == "" {
			name = id
		}
		desc := strings.TrimSpace(m.Description)
		lowDesc := strings.ToLower(desc)
		hasReasoning := strings.Contains(lowDesc, "reasoning")
		hasVision := strings.Contains(lowDesc, "vision")
		var levels []string
		if hasReasoning {
			levels = append([]string(nil), reasoningLevels...)
		}
		out = append(out, QoderCLICatalogEntry{
			ID:                id,
			DisplayName:       name,
			Description:       desc,
			SupportsVision:    hasVision,
			SupportsReasoning: hasReasoning,
			ReasoningLevels:   levels,
		})
	}
	return out, nil
}
