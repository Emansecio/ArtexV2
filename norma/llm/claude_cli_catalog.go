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
	"strings"
	"time"
)

const claudeCLICatalogProbeTimeout = 45 * time.Second

// ClaudeCLICatalogEntry describes one model advertised by the local `claude` CLI.
type ClaudeCLICatalogEntry struct {
	ID                       string   `json:"id"`
	ResolvedModel            string   `json:"resolved_model,omitempty"`
	DisplayName              string   `json:"display_name"`
	Description              string   `json:"description,omitempty"`
	ContextWindow            int      `json:"context_window"`
	MaxOutputTokens          int      `json:"max_output_tokens"`
	SupportsEffort           bool     `json:"supports_effort,omitempty"`
	ReasoningLevels          []string `json:"reasoning_levels,omitempty"`
	SupportsAdaptiveThinking bool     `json:"supports_adaptive_thinking,omitempty"`
}

var claudeCLIBuiltinFallback = []ClaudeCLICatalogEntry{
	{
		ID:                       "default",
		DisplayName:              "Default (recommended)",
		ContextWindow:            200_000,
		MaxOutputTokens:          64_000,
		SupportsEffort:           true,
		ReasoningLevels:          []string{"low", "medium", "high", "xhigh", "max"},
		SupportsAdaptiveThinking: true,
	},
	{
		ID:                       "opus",
		DisplayName:              "Opus (latest)",
		ContextWindow:            200_000,
		MaxOutputTokens:          64_000,
		SupportsEffort:           true,
		ReasoningLevels:          []string{"low", "medium", "high", "xhigh", "max"},
		SupportsAdaptiveThinking: true,
	},
	{
		ID:                       "sonnet",
		DisplayName:              "Sonnet (latest)",
		ContextWindow:            200_000,
		MaxOutputTokens:          64_000,
		SupportsEffort:           true,
		ReasoningLevels:          []string{"low", "medium", "high", "xhigh", "max"},
		SupportsAdaptiveThinking: true,
	},
	{
		ID:                       "haiku",
		DisplayName:              "Haiku (latest)",
		ContextWindow:            200_000,
		MaxOutputTokens:          64_000,
		SupportsEffort:           true,
		ReasoningLevels:          []string{"low", "medium", "high", "xhigh", "max"},
		SupportsAdaptiveThinking: true,
	},
	{
		ID:                       "claude-opus-4-8",
		ResolvedModel:            "claude-opus-4-8",
		DisplayName:              "Opus 4.8",
		ContextWindow:            1_000_000,
		MaxOutputTokens:          128_000,
		SupportsEffort:           true,
		ReasoningLevels:          []string{"low", "medium", "high", "xhigh", "max"},
		SupportsAdaptiveThinking: true,
	},
	{
		ID:                       "claude-opus-4-7",
		ResolvedModel:            "claude-opus-4-7",
		DisplayName:              "Opus 4.7",
		ContextWindow:            1_000_000,
		MaxOutputTokens:          128_000,
		SupportsEffort:           true,
		ReasoningLevels:          []string{"low", "medium", "high", "xhigh", "max"},
		SupportsAdaptiveThinking: true,
	},
	{
		ID:                       "claude-opus-4-6",
		ResolvedModel:            "claude-opus-4-6",
		DisplayName:              "Opus 4.6",
		ContextWindow:            200_000,
		MaxOutputTokens:          128_000,
		SupportsEffort:           true,
		ReasoningLevels:          []string{"low", "medium", "high", "max"},
		SupportsAdaptiveThinking: true,
	},
	{
		ID:                       "claude-sonnet-4-6",
		ResolvedModel:            "claude-sonnet-4-6",
		DisplayName:              "Sonnet 4.6",
		ContextWindow:            200_000,
		MaxOutputTokens:          128_000,
		SupportsEffort:           true,
		ReasoningLevels:          []string{"low", "medium", "high", "max"},
		SupportsAdaptiveThinking: true,
	},
	{
		ID:              "claude-haiku-4-5-20251001",
		ResolvedModel:   "claude-haiku-4-5-20251001",
		DisplayName:     "Haiku 4.5",
		ContextWindow:   200_000,
		MaxOutputTokens: 64_000,
	},
}

// ClaudeCLIFallbackCatalog returns the documented Claude Code CLI model aliases
// when a live `initialize` probe is unavailable.
func ClaudeCLIFallbackCatalog() []ClaudeCLICatalogEntry {
	out := make([]ClaudeCLICatalogEntry, len(claudeCLIBuiltinFallback))
	for i, m := range claudeCLIBuiltinFallback {
		m.ReasoningLevels = append([]string(nil), m.ReasoningLevels...)
		out[i] = m
	}
	return out
}

// ProbeClaudeCLIModels queries the local `claude` CLI's `initialize` control
// response for the models enabled on the user's account, then asks `set_model`
// + `get_context_usage` for each model's real context window. Zero LLM inference
// calls are sent.
func ProbeClaudeCLIModels(ctx context.Context, proxy string) ([]ClaudeCLICatalogEntry, error) {
	bin, err := ResolveClaudeCLIBinary()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pctx, cancel := context.WithTimeout(ctx, claudeCLICatalogProbeTimeout)
	defer cancel()

	cmd := exec.Command(
		bin,
		"-p",
		"--input-format", "stream-json",
		"--output-format", "stream-json",
		"--verbose",
		"--no-session-persistence",
		"--strict-mcp-config",
		"--setting-sources", "",
		"--tools", "",
	)
	cmd.Dir = os.TempDir()
	cmd.Env = SanitizeClaudeCLIEnv(os.Environ(), ClaudeCLIEnvOptions{
		PipeMode:     true,
		CatalogProbe: true,
		Proxy:        proxy,
	})

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("claude-cli catalog stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("claude-cli catalog stdout: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("claude-cli catalog stderr: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("spawn claude-cli for catalog: %w", err)
	}

	go func() { _, _ = io.Copy(io.Discard, stderr) }()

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

	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	sendControl := func(reqID, subtype, model string) error {
		req := map[string]any{"subtype": subtype}
		if subtype == "initialize" {
			req["hooks"] = nil
		}
		if model != "" {
			req["model"] = model
		}
		raw, merr := json.Marshal(map[string]any{
			"type":       "control_request",
			"request_id": reqID,
			"request":    req,
		})
		if merr != nil {
			return merr
		}
		_, werr := stdin.Write(append(raw, '\n'))
		return werr
	}

	waitControl := func(reqID string) (json.RawMessage, string, error) {
		for {
			select {
			case <-pctx.Done():
				return nil, "", pctx.Err()
			case line, ok := <-linesCh:
				if !ok {
					return nil, "", errors.New("claude-cli exited while probing models")
				}
				var env struct {
					Type     string `json:"type"`
					Response struct {
						Subtype   string          `json:"subtype"`
						RequestID string          `json:"request_id"`
						Response  json.RawMessage `json:"response"`
						Error     string          `json:"error"`
					} `json:"response"`
				}
				if json.Unmarshal([]byte(line), &env) != nil || env.Type != "control_response" || env.Response.RequestID != reqID {
					continue
				}
				if env.Response.Subtype == "error" {
					msg := env.Response.Error
					if msg == "" {
						msg = "control request rejected"
					}
					return nil, "error", errors.New(msg)
				}
				return env.Response.Response, env.Response.Subtype, nil
			}
		}
	}

	initID := "req_init_" + claudeCLIRandomHex(4)
	if err := sendControl(initID, "initialize", ""); err != nil {
		return nil, err
	}
	initResp, _, err := waitControl(initID)
	if err != nil {
		return nil, err
	}

	entries := parseClaudeCLIInitializeModels(initResp)
	if len(entries) == 0 {
		return nil, errors.New("claude-cli initialize returned no models")
	}

	// Query per-model context window sequentially (set_model -> get_context_usage).
	// Cache by resolved model ID so aliases that resolve to the same target (e.g.
	// `default` and `opus` both resolving to `claude-opus-5-5`) are only probed once.
	resolvedWindows := make(map[string]int, len(entries))
	for i := range entries {
		if entries[i].ContextWindow > 0 {
			continue
		}
		resKey := strings.ToLower(strings.TrimSpace(entries[i].ResolvedModel))
		if resKey != "" {
			if cachedWin, ok := resolvedWindows[resKey]; ok && cachedWin > 0 {
				entries[i].ContextWindow = cachedWin
				continue
			}
		}
		setID := fmt.Sprintf("req_set_%d_%s", i, claudeCLIRandomHex(3))
		if err := sendControl(setID, "set_model", entries[i].ID); err != nil {
			break
		}
		if _, sub, err := waitControl(setID); err != nil || sub != "success" {
			if pctx.Err() != nil {
				break
			}
			continue
		}
		ctxID := fmt.Sprintf("req_ctx_%d_%s", i, claudeCLIRandomHex(3))
		if err := sendControl(ctxID, "get_context_usage", ""); err != nil {
			break
		}
		usageRaw, sub, err := waitControl(ctxID)
		if err != nil || sub != "success" {
			if pctx.Err() != nil {
				break
			}
			continue
		}
		if win := parseClaudeCLIContextWindow(usageRaw); win > 0 {
			entries[i].ContextWindow = win
			if resKey != "" {
				resolvedWindows[resKey] = win
			}
		}
	}

	return entries, nil
}

func parseClaudeCLIInitializeModels(respRaw json.RawMessage) []ClaudeCLICatalogEntry {
	var doc struct {
		Models []struct {
			Value                    string   `json:"value"`
			ResolvedModel            string   `json:"resolvedModel"`
			DisplayName              string   `json:"displayName"`
			Description              string   `json:"description"`
			SupportsEffort           bool     `json:"supportsEffort"`
			SupportedEffortLevels    []string `json:"supportedEffortLevels"`
			SupportsAdaptiveThinking bool     `json:"supportsAdaptiveThinking"`
		} `json:"models"`
	}
	if err := json.Unmarshal(respRaw, &doc); err != nil {
		return nil
	}
	out := make([]ClaudeCLICatalogEntry, 0, len(doc.Models))
	seen := make(map[string]struct{}, len(doc.Models))
	for _, m := range doc.Models {
		id := strings.TrimSpace(m.Value)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}

		resolved := strings.TrimSpace(m.ResolvedModel)
		name := strings.TrimSpace(m.DisplayName)
		if name == "" {
			name = id
		}
		if resolved != "" && resolved != id && !strings.Contains(strings.ToLower(name), strings.ToLower(resolved)) {
			name = fmt.Sprintf("%s (%s)", name, resolved)
		}
		var window int
		if strings.HasSuffix(strings.ToLower(id), "[1m]") {
			window = 1_000_000
		}
		levels := make([]string, 0, len(m.SupportedEffortLevels))
		for _, lvl := range m.SupportedEffortLevels {
			lvl = strings.ToLower(strings.TrimSpace(lvl))
			if lvl != "" {
				levels = append(levels, lvl)
			}
		}
		out = append(out, ClaudeCLICatalogEntry{
			ID:                       id,
			ResolvedModel:            resolved,
			DisplayName:              name,
			Description:              strings.TrimSpace(m.Description),
			ContextWindow:            window,
			SupportsEffort:           m.SupportsEffort || len(levels) > 0,
			ReasoningLevels:          levels,
			SupportsAdaptiveThinking: m.SupportsAdaptiveThinking,
		})
	}
	return out
}

func parseClaudeCLIContextWindow(respRaw json.RawMessage) int {
	var doc struct {
		RawMaxTokens int `json:"rawMaxTokens"`
		MaxTokens    int `json:"maxTokens"`
	}
	if err := json.Unmarshal(respRaw, &doc); err != nil {
		return 0
	}
	if doc.RawMaxTokens > 0 {
		return doc.RawMaxTokens
	}
	if doc.MaxTokens > 0 {
		return doc.MaxTokens
	}
	return 0
}
