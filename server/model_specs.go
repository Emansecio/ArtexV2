package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

type modelDetail struct {
	ID                     string   `json:"id"`
	Label                  string   `json:"label,omitempty"`
	ContextWindow          int      `json:"context_window,omitempty"`
	ContextWindowK         int      `json:"context_window_k,omitempty"`
	MaxOutputTokens        int      `json:"max_output_tokens,omitempty"`
	ReasoningLevels        []string `json:"reasoning_levels,omitempty"`
	DefaultReasoningEffort string   `json:"default_reasoning_effort,omitempty"`
	ThinkingType           string   `json:"thinking_type,omitempty"`
	MaxTokensField         string   `json:"max_tokens_field,omitempty"`
	PriceInputPerM         float64  `json:"price_input_per_m,omitempty"`
	PriceOutputPerM        float64  `json:"price_output_per_m,omitempty"`
	PriceCacheReadPerM     float64  `json:"price_cache_read_per_m,omitempty"`
	PriceCacheWritePerM    float64  `json:"price_cache_write_per_m,omitempty"`
	ReleaseDate            string   `json:"release_date,omitempty"`
	SupportsTools          *bool    `json:"supports_tools,omitempty"`
	SupportsVision         *bool    `json:"supports_vision,omitempty"`
	NonChat                bool     `json:"non_chat,omitempty"`
	Source                 string   `json:"source,omitempty"`
}

type knownModelRule struct {
	matches                []string
	contextWindow          int
	maxOutputTokens        int
	reasoningLevels        []string
	defaultReasoningEffort string
	defaultThinkingType    string
	usesMaxCompletion      bool
}

var (
	rl5  = []string{"low", "medium", "high", "xhigh", "max"}
	rl4m = []string{"low", "medium", "high", "max"}
	rl4x = []string{"low", "medium", "high", "xhigh"}
	rl3  = []string{"low", "medium", "high"}
	rlMH = []string{"medium", "high"}
	rlLH = []string{"low", "high"}
)

func rPref(ctx, out int, lvls []string, defEff, think string, maxComp bool, matches ...string) knownModelRule {
	return knownModelRule{matches, ctx, out, lvls, defEff, think, maxComp}
}

// knownModelRules are ordered from most specific to most general.
var knownModelRules = []knownModelRule{
	// Anthropic Claude
	rPref(1_000_000, 128_000, rl5, "high", "adaptive", false, "claude-fable-5", "claude-opus-5", "claude-sonnet-5", "claude-haiku-5", "claude-opus-4-8", "claude-opus-4.8", "claude-opus-4-7", "claude-opus-4.7"),
	rPref(200_000, 128_000, rl4m, "high", "adaptive", false, "claude-opus-4-6", "claude-opus-4.6"),
	rPref(200_000, 64_000, rl3, "high", "enabled", false, "claude-opus-4-5", "claude-opus-4.5"),
	rPref(200_000, 32_000, rl3, "high", "enabled", false, "claude-opus-4"),
	rPref(200_000, 128_000, rl4m, "high", "adaptive", false, "claude-sonnet-4-6", "claude-sonnet-4.6"),
	rPref(200_000, 64_000, rl3, "high", "enabled", false, "claude-sonnet-4-5", "claude-sonnet-4.5", "claude-sonnet-4"),
	rPref(200_000, 64_000, rl3, "", "enabled", false, "claude-haiku-4", "claude-3-7-sonnet", "claude-3.7-sonnet"),
	rPref(200_000, 8_192, nil, "", "", false, "claude-3-5-", "claude-3.5-"),
	rPref(200_000, 4_096, nil, "", "", false, "claude-3-"),
	// OpenAI GPT / Codex / o-series
	rPref(1_000_000, 128_000, rl4x, "high", "", true, "gpt-6", "gpt-5.4"),
	rPref(272_000, 128_000, rl4x, "high", "", true, "gpt-5-4"),
	rPref(400_000, 128_000, rl4x, "high", "", true, "gpt-5.3", "gpt-5.2"),
	rPref(400_000, 128_000, rl3, "high", "", true, "gpt-5.1", "gpt-5"),
	rPref(200_000, 100_000, rl3, "", "", true, "codex-mini"),
	rPref(200_000, 100_000, rl3, "medium", "", true, "o4-mini", "o3-mini"),
	rPref(200_000, 100_000, rl3, "high", "", true, "o3-pro", "o3"),
	rPref(128_000, 65_536, nil, "", "", true, "o1-mini"),
	rPref(200_000, 100_000, rl3, "", "", true, "o1"),
	rPref(1_000_000, 32_768, nil, "", "", false, "gpt-4.1"),
	rPref(128_000, 16_384, nil, "", "", false, "gpt-4o", "chatgpt-4o"),
	rPref(128_000, 4_096, nil, "", "", false, "gpt-4-turbo"),
	rPref(8_192, 4_096, nil, "", "", false, "gpt-4"),
	rPref(16_384, 4_096, nil, "", "", false, "gpt-3.5"),
	rPref(128_000, 32_768, rl3, "", "", false, "gpt-oss-"),
	// Google Gemini
	rPref(1_000_000, 65_536, rl4x, "high", "", false, "gemini-4-carbon", "gemini-4-neon"),
	rPref(1_048_576, 32_768, rl3, "medium", "", false, "gemini-4-argon"),
	rPref(1_048_576, 65_536, rl3, "medium", "", false, "gemini-4-hydrogen"),
	rPref(1_000_000, 65_536, rl4x, "high", "", false, "gemini-4"),
	rPref(1_000_000, 65_536, rl3, "medium", "", false, "gemini-3.8"),
	rPref(1_000_000, 65_536, rl3, "high", "", false, "gemini-3"),
	rPref(1_000_000, 65_536, rl3, "medium", "", false, "gemini-2.5"),
	rPref(1_000_000, 8_192, nil, "", "", false, "gemini-2.0"),
	rPref(2_000_000, 8_192, nil, "", "", false, "gemini-1.5-pro"),
	rPref(1_000_000, 8_192, nil, "", "", false, "gemini-1.5"),
	// DeepSeek / Grok / Qwen / Kimi / GLM / MiniMax / SWE / Llama / Mistral / Gemma
	rPref(2_000_000, 64_000, rl3, "", "", false, "grok-4-fast"),
	rPref(256_000, 64_000, rl3, "", "", false, "deepseek-v4", "deepseek-flash", "grok-4"),
	rPref(128_000, 64_000, rlMH, "", "", false, "deepseek-r1", "deepseek-reasoner"),
	rPref(128_000, 64_000, rl3, "", "", false, "deepseek-v3.2"),
	rPref(128_000, 8_192, nil, "", "", false, "deepseek-v3", "deepseek-chat", "qwen2.5", "llama-3.3", "llama3.3", "llama-3.2", "llama3.2", "llama-3.1", "llama3.1", "gemma3", "gemma-3"),
	rPref(131_000, 16_384, rlLH, "", "", false, "grok-3"),
	rPref(256_000, 64_000, rl3, "", "", false, "qwen4", "qwen-4", "qwen3.8", "qwen-3.8"),
	rPref(262_000, 65_536, nil, "", "", false, "qwen3-coder"),
	rPref(131_000, 32_768, rl3, "", "", false, "qwen3"),
	rPref(131_000, 32_768, nil, "", "", false, "qwq"),
	rPref(256_000, 64_000, rl3, "", "", false, "kimi-k3"),
	rPref(256_000, 32_768, rl3, "", "", false, "kimi-k2"),
	rPref(200_000, 64_000, rl3, "", "", false, "glm-5", "minimax-m4", "minimax-m3", "step-5", "mimo-v2"),
	rPref(200_000, 32_768, rl3, "", "", false, "glm-4.7", "glm-4.6"),
	rPref(128_000, 16_384, nil, "", "", false, "glm-4.5", "devstral", "mistral-large"),
	rPref(200_000, 32_768, nil, "", "", false, "minimax-m2"),
	rPref(1_000_000, 32_768, nil, "", "", false, "minimax-m1"),
	rPref(262_144, 128_000, rl3, "high", "", false, "swe-2"),
	rPref(200_000, 64_000, nil, "", "", false, "swe-1"),
	rPref(1_000_000, 16_384, nil, "", "", false, "llama-4", "llama4"),
	rPref(256_000, 16_384, nil, "", "", false, "codestral"),
}

func normalizeModelKey(modelID string) string {
	s := strings.ToLower(strings.TrimSpace(modelID))
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		s = s[idx+1:]
	}
	for _, sep := range []string{":", "["} {
		if idx := strings.Index(s, sep); idx >= 0 {
			s = s[:idx]
		}
	}
	return strings.TrimSpace(s)
}

func stripModel1MSuffix(modelID string) (string, bool) {
	trimmed := strings.TrimSpace(modelID)
	if strings.HasSuffix(strings.ToLower(trimmed), "[1m]") {
		return strings.TrimSpace(trimmed[:len(trimmed)-4]), true
	}
	return trimmed, false
}

func tokensToK(tokens int) int {
	if tokens <= 0 {
		return 0
	}
	return max(1, (tokens+500)/1000)
}

var (
	nonChatPrefixes = []string{
		"whisper", "tts-", "dall-e", "gpt-image", "chatgpt-image",
		"text-embedding", "embedding-", "omni-moderation", "text-moderation",
		"sora", "babbage", "davinci", "curie", "ada",
		"text-davinci", "text-curie", "text-babbage", "text-ada",
		"code-davinci", "code-cushman", "gpt-audio", "gpt-realtime",
	}
	nonChatSubstrings = []string{
		"-realtime", "-transcribe", "-tts", "-embedding", "moderation",
		"-image-preview", "-image-1", "audio-preview", "computer-use-preview",
	}
)

func isNonChatModel(modelID string) bool {
	norm := normalizeModelKey(modelID)
	if norm == "" {
		return false
	}
	for _, p := range nonChatPrefixes {
		if strings.HasPrefix(norm, p) {
			return true
		}
	}
	for _, sub := range nonChatSubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	return false
}

var modelGenRank = []struct {
	score    int
	prefixes []string
}{
	{100, []string{"gpt-6"}},
	{98, []string{"claude-opus-5"}},
	{97, []string{"claude-fable-5"}},
	{96, []string{"claude-opus-4-8", "claude-opus-4.8"}},
	{95, []string{"gpt-5.4"}},
	{94, []string{"claude-opus-4-7", "claude-opus-4.7", "gemini-4-carbon", "gemini-4-neon"}},
	{92, []string{"claude-sonnet-5", "claude-opus-4-6", "claude-opus-4.6"}},
	{90, []string{"gpt-5.3", "gpt-5.2", "gpt-5.1", "gpt-5"}},
	{89, []string{"claude-sonnet-4-6", "claude-sonnet-4.6"}},
	{88, []string{"swe-1"}},
	{87, []string{"gemini-4", "gemini-3.8"}},
	{86, []string{"claude-haiku-5"}},
	{85, []string{"o4-", "o3"}},
	{84, []string{"claude-opus-4", "claude-sonnet-4"}},
	{82, []string{"deepseek-v4", "grok-4"}},
	{80, []string{"gpt-4.1"}},
	{78, []string{"claude-haiku-4", "gemini-2.5"}},
	{75, []string{"deepseek-r1", "deepseek-v3", "kimi-k2", "glm-5", "glm-4.7", "qwen3"}},
	{70, []string{"gpt-4o", "o1"}},
	{65, []string{"claude-3-7", "claude-3.7", "claude-3-5", "claude-3.5"}},
	{55, []string{"gpt-4"}},
	{40, []string{"gpt-3.5"}},
}

func modelGenerationScore(modelID string) int {
	norm := normalizeModelKey(modelID)
	for _, row := range modelGenRank {
		for _, p := range row.prefixes {
			if strings.HasPrefix(norm, p) {
				return row.score
			}
		}
	}
	return 50
}

func looksDatedSnapshot(id string) bool {
	n := len(id)
	if n >= 11 && id[n-11] == '-' && id[n-6] == '-' && id[n-3] == '-' {
		return true
	}
	if n >= 9 && id[n-9] == '-' && strings.HasPrefix(id[n-8:], "202") {
		for _, r := range id[n-8:] {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func sortModelDetails(details []modelDetail) {
	sort.SliceStable(details, func(i, j int) bool {
		a, b := details[i], details[j]
		if a.NonChat != b.NonChat {
			return !a.NonChat
		}
		if sa, sb := modelGenerationScore(a.ID), modelGenerationScore(b.ID); sa != sb {
			return sa > sb
		}
		if da, db := looksDatedSnapshot(a.ID), looksDatedSnapshot(b.ID); da != db {
			return !da
		}
		if a.ReleaseDate != b.ReleaseDate {
			return a.ReleaseDate > b.ReleaseDate
		}
		return a.ID < b.ID
	})
}

func lookupKnownModelSpec(provider, modelID string) (modelDetail, bool) {
	norm := normalizeModelKey(modelID)
	if norm == "" {
		return modelDetail{}, false
	}
	for _, r := range knownModelRules {
		matched := false
		for _, m := range r.matches {
			if strings.HasPrefix(norm, m) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		d := modelDetail{
			ID: modelID, ContextWindow: r.contextWindow, ContextWindowK: tokensToK(r.contextWindow),
			MaxOutputTokens: r.maxOutputTokens, ReasoningLevels: append([]string(nil), r.reasoningLevels...),
			DefaultReasoningEffort: r.defaultReasoningEffort, NonChat: isNonChatModel(modelID), Source: "known",
		}
		if r.defaultThinkingType != "" && (provider == "anthropic" || provider == "anthropic-oauth" || (provider == "claude-cli" && r.defaultThinkingType == "adaptive")) {
			d.ThinkingType = r.defaultThinkingType
		}
		if r.usesMaxCompletion && provider == "openai" {
			d.MaxTokensField = llm.MaxTokensFieldCompletion
		}
		return d, true
	}
	return modelDetail{}, false
}

func fillDefaultReasoningEffort(d *modelDetail) {
	if len(d.ReasoningLevels) == 0 || d.DefaultReasoningEffort != "" {
		return
	}
	for _, pref := range []string{"high", "medium", "low"} {
		if containsStr(d.ReasoningLevels, pref) {
			d.DefaultReasoningEffort = pref
			return
		}
	}
}

func mergeModelDetailFallback(dst *modelDetail, src modelDetail) {
	if dst.Label == "" && src.Label != "" && src.Label != dst.ID {
		dst.Label = src.Label
	}
	if dst.ContextWindow == 0 && src.ContextWindow > 0 {
		dst.ContextWindow, dst.ContextWindowK = src.ContextWindow, src.ContextWindowK
		if dst.Source == "" {
			dst.Source = src.Source
		}
	}
	if dst.MaxOutputTokens == 0 && src.MaxOutputTokens > 0 {
		dst.MaxOutputTokens = src.MaxOutputTokens
		if dst.Source == "" {
			dst.Source = src.Source
		}
	}
	if len(dst.ReasoningLevels) == 0 && len(src.ReasoningLevels) > 0 {
		dst.ReasoningLevels = append([]string(nil), src.ReasoningLevels...)
	}
	if dst.DefaultReasoningEffort == "" && src.DefaultReasoningEffort != "" &&
		len(dst.ReasoningLevels) > 0 && containsStr(dst.ReasoningLevels, src.DefaultReasoningEffort) {
		dst.DefaultReasoningEffort = src.DefaultReasoningEffort
	}
	if src.ThinkingType != "" && (dst.ThinkingType == "" || (dst.ThinkingType == "enabled" && src.ThinkingType == "adaptive")) {
		dst.ThinkingType = src.ThinkingType
	}
	if dst.MaxTokensField == "" {
		dst.MaxTokensField = src.MaxTokensField
	}
	if dst.PriceInputPerM == 0 && src.PriceInputPerM > 0 {
		dst.PriceInputPerM = src.PriceInputPerM
	}
	if dst.PriceOutputPerM == 0 && src.PriceOutputPerM > 0 {
		dst.PriceOutputPerM = src.PriceOutputPerM
	}
	if dst.PriceCacheReadPerM == 0 && src.PriceCacheReadPerM > 0 {
		dst.PriceCacheReadPerM = src.PriceCacheReadPerM
	}
	if dst.PriceCacheWritePerM == 0 && src.PriceCacheWritePerM > 0 {
		dst.PriceCacheWritePerM = src.PriceCacheWritePerM
	}
	if dst.ReleaseDate == "" {
		dst.ReleaseDate = src.ReleaseDate
	}
	if dst.SupportsTools == nil {
		dst.SupportsTools = src.SupportsTools
	}
	if dst.SupportsVision == nil {
		dst.SupportsVision = src.SupportsVision
	}
}

func mergeModelDetailMetadataOnly(dst *modelDetail, src modelDetail) {
	src.ReasoningLevels, src.DefaultReasoningEffort, src.ThinkingType = nil, "", ""
	mergeModelDetailFallback(dst, src)
}

type rawModelEntry struct {
	ID                  string `json:"id"`
	DisplayName         string `json:"display_name"`
	Name                string `json:"name"`
	ContextLength       int    `json:"context_length"`
	MaxContextLength    int    `json:"max_context_length"`
	ContextWindow       int    `json:"context_window"`
	MaxInputTokens      int    `json:"max_input_tokens"`
	MaxModelLen         int    `json:"max_model_len"`
	MaxOutputTokens     int    `json:"max_output_tokens"`
	MaxCompletionTokens int    `json:"max_completion_tokens"`
	MaxTokens           int    `json:"max_tokens"`
	Created             int64  `json:"created"`
	CreatedAt           string `json:"created_at"`
	ReleaseDate         string `json:"release_date"`
	Attachment          *bool  `json:"attachment"`
	ToolCall            *bool  `json:"tool_call"`
	Reasoning           bool   `json:"reasoning"`
	ReasoningOptions    []struct {
		Type   string   `json:"type"`
		Values []string `json:"values"`
	} `json:"reasoning_options"`
	Limit *struct {
		Context int `json:"context"`
		Output  int `json:"output"`
	} `json:"limit"`
	Cost *struct {
		Input      float64 `json:"input"`
		Output     float64 `json:"output"`
		CacheRead  float64 `json:"cache_read"`
		CacheWrite float64 `json:"cache_write"`
	} `json:"cost"`
	TopProvider *struct {
		ContextLength       int `json:"context_length"`
		MaxCompletionTokens int `json:"max_completion_tokens"`
	} `json:"top_provider"`
}

func firstPositive(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func buildModelDetailFromAPI(provider string, raw rawModelEntry, reg *modelRegistry) modelDetail {
	d := modelDetail{ID: raw.ID, NonChat: isNonChatModel(raw.ID), SupportsVision: raw.Attachment, SupportsTools: raw.ToolCall}
	for _, lbl := range []string{raw.DisplayName, raw.Name} {
		if lbl = strings.TrimSpace(lbl); lbl != "" && lbl != raw.ID {
			d.Label = lbl
			break
		}
	}
	switch {
	case raw.ReleaseDate != "":
		d.ReleaseDate = strings.TrimSpace(raw.ReleaseDate)
	case len(raw.CreatedAt) >= 10:
		d.ReleaseDate = raw.CreatedAt[:10]
	case raw.Created > 1_500_000_000:
		d.ReleaseDate = time.Unix(raw.Created, 0).UTC().Format("2006-01-02")
	}
	var tpCtx, tpOut, limCtx, limOut int
	if raw.TopProvider != nil {
		tpCtx, tpOut = raw.TopProvider.ContextLength, raw.TopProvider.MaxCompletionTokens
	}
	if raw.Limit != nil {
		limCtx, limOut = raw.Limit.Context, raw.Limit.Output
	}
	if apiCtx := firstPositive(raw.ContextLength, raw.ContextWindow, raw.MaxContextLength, raw.MaxInputTokens, raw.MaxModelLen, limCtx, tpCtx); apiCtx > 0 {
		d.ContextWindow, d.ContextWindowK, d.Source = apiCtx, tokensToK(apiCtx), "api"
	}
	if apiOut := firstPositive(raw.MaxOutputTokens, raw.MaxCompletionTokens, limOut, tpOut, raw.MaxTokens); apiOut > 0 {
		d.MaxOutputTokens = apiOut
		if d.Source == "" {
			d.Source = "api"
		}
	}
	if raw.Cost != nil {
		d.PriceInputPerM, d.PriceOutputPerM = raw.Cost.Input, raw.Cost.Output
		d.PriceCacheReadPerM, d.PriceCacheWritePerM = raw.Cost.CacheRead, raw.Cost.CacheWrite
	}
	for _, ro := range raw.ReasoningOptions {
		switch strings.ToLower(strings.TrimSpace(ro.Type)) {
		case "toggle":
			if provider == "anthropic" || provider == "anthropic-oauth" || provider == "claude-cli" {
				d.ThinkingType = "enabled"
			}
		case "effort":
			for _, v := range ro.Values {
				if v = strings.ToLower(strings.TrimSpace(v)); v != "" && !containsStr(d.ReasoningLevels, v) {
					d.ReasoningLevels = append(d.ReasoningLevels, v)
				}
			}
		}
	}
	fillDefaultReasoningEffort(&d)
	if reg != nil {
		if md, ok := reg.Lookup(provider, raw.ID); ok {
			mergeModelDetailFallback(&d, md)
		}
	}
	if known, ok := lookupKnownModelSpec(provider, raw.ID); ok {
		mergeModelDetailFallback(&d, known)
	}
	return d
}

func parseOpenCodeCatalogBody(provider string, body []byte, reg *modelRegistry) ([]modelDetail, bool) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		return nil, false
	}
	buildSlice := func(entries []rawModelEntry) ([]modelDetail, bool) {
		out := make([]modelDetail, 0, len(entries))
		for _, m := range entries {
			if strings.TrimSpace(m.ID) != "" {
				out = append(out, buildModelDetailFromAPI(provider, m, reg))
			}
		}
		return out, len(out) > 0
	}
	if dataRaw, ok := root["data"]; ok {
		var entries []rawModelEntry
		if err := json.Unmarshal(dataRaw, &entries); err == nil && len(entries) > 0 {
			if out, ok := buildSlice(entries); ok {
				return out, true
			}
		}
	}
	provKey := "opencode-go"
	if provider == "opencode-zen" {
		provKey = "opencode"
	}
	var provDoc struct {
		Models json.RawMessage `json:"models"`
	}
	if provRaw, ok := root[provKey]; !ok || json.Unmarshal(provRaw, &provDoc) != nil || len(provDoc.Models) == 0 {
		return nil, false
	}
	var modelMap map[string]rawModelEntry
	if err := json.Unmarshal(provDoc.Models, &modelMap); err == nil && len(modelMap) > 0 {
		entries := make([]rawModelEntry, 0, len(modelMap))
		for k, entry := range modelMap {
			if strings.TrimSpace(entry.ID) == "" {
				entry.ID = k
			}
			entries = append(entries, entry)
		}
		return buildSlice(entries)
	}
	var modelArr []rawModelEntry
	if err := json.Unmarshal(provDoc.Models, &modelArr); err == nil && len(modelArr) > 0 {
		return buildSlice(modelArr)
	}
	return nil, false
}

func probeOllamaModelContext(ctx context.Context, client *http.Client, ollamaRootURL, modelName string, hdr http.Header) (int, bool) {
	payload, err := json.Marshal(map[string]string{"name": modelName})
	if err != nil {
		return 0, false
	}
	pCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(pCtx, http.MethodPost, strings.TrimRight(ollamaRootURL, "/")+"/api/show", bytes.NewReader(payload))
	if err != nil {
		return 0, false
	}
	req.Header = hdr.Clone()
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return 0, false
	}
	var parsed struct {
		Parameters string         `json:"parameters"`
		ModelInfo  map[string]any `json:"model_info"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0, false
	}
	if numCtx := parseOllamaNumCtx(parsed.Parameters); numCtx > 0 {
		return numCtx, true
	}
	for k, v := range parsed.ModelInfo {
		if strings.HasSuffix(strings.ToLower(k), ".context_length") || strings.EqualFold(k, "context_length") {
			if n, ok := jsonNumberToInt(v); ok && n > 0 {
				return n, true
			}
		}
	}
	return 0, false
}

func parseOllamaNumCtx(parameters string) int {
	for _, line := range strings.Split(parameters, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && strings.EqualFold(f[0], "num_ctx") {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func jsonNumberToInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), n > 0
	case int:
		return n, n > 0
	case int64:
		return int(n), n > 0
	}
	return 0, false
}

func enrichOllamaDetails(ctx context.Context, client *http.Client, ollamaRootURL string, hdr http.Header, details []modelDetail) {
	limit := min(len(details), 24)
	if limit == 0 {
		return
	}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i := 0; i < limit; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctxLen, ok := probeOllamaModelContext(ctx, client, ollamaRootURL, details[idx].ID, hdr); ok && ctxLen > 0 {
				details[idx].ContextWindow, details[idx].ContextWindowK, details[idx].Source = ctxLen, tokensToK(ctxLen), "ollama"
			}
		}(i)
	}
	wg.Wait()
}

func findModelDetail(details []modelDetail, modelID string) (modelDetail, bool) {
	for _, d := range details {
		if strings.EqualFold(d.ID, modelID) {
			return d, true
		}
	}
	return modelDetail{}, false
}

func (s *Server) lookupBestModelDetail(provider, modelID string) (modelDetail, bool) {
	modelID = strings.TrimSpace(modelID)
	if modelID == "" {
		return modelDetail{}, false
	}
	reg := s.ensureModelRegistry()
	if reg != nil {
		reg.TriggerBackgroundRefresh(s.ctx)
	}
	var result modelDetail
	found := false
	if provider == "devin" || provider == "antigravity-cli" || provider == "claude-cli" || provider == "qoder-cli" {
		if _, details, ok := s.getCachedModelCatalog(provider); ok {
			result, found = findModelDetail(details, modelID)
		}
		if !found {
			if _, details, _, ok := s.readDiskProviderCatalog(provider); ok {
				result, found = findModelDetail(details, modelID)
			}
		}
		if !found {
			result, found = lookupFallbackProviderDetail(provider, modelID)
		}
	}
	reasoningAuthoritative := (provider == "claude-cli" || provider == "qoder-cli") && found
	lookupID, has1MSuffix := stripModel1MSuffix(modelID)
	apply := func(src modelDetail) {
		src.ID = modelID
		if !found {
			result, found = src, true
		} else if reasoningAuthoritative {
			mergeModelDetailMetadataOnly(&result, src)
		} else {
			mergeModelDetailFallback(&result, src)
		}
	}
	if reg != nil {
		if md, ok := reg.Lookup(provider, lookupID); ok {
			apply(md)
		} else if found && strings.TrimSpace(result.Label) != "" && !strings.EqualFold(result.Label, lookupID) {
			if md, ok := reg.Lookup(provider, result.Label); ok {
				apply(md)
			}
		}
	}
	if known, ok := lookupKnownModelSpec(provider, lookupID); ok {
		apply(known)
	} else if found && strings.TrimSpace(result.Label) != "" && !strings.EqualFold(result.Label, lookupID) {
		if known, ok := lookupKnownModelSpec(provider, result.Label); ok {
			apply(known)
		}
	}
	if has1MSuffix && found && result.ContextWindow < 1_000_000 {
		result.ContextWindow, result.ContextWindowK = 1_000_000, tokensToK(1_000_000)
	}
	return result, found
}

func lookupFallbackProviderDetail(provider, modelID string) (modelDetail, bool) {
	mk := func(id, label string, ctx, out int, lvls []string, think string) modelDetail {
		return modelDetail{
			ID: id, Label: label, ContextWindow: ctx, ContextWindowK: tokensToK(ctx),
			MaxOutputTokens: out, ReasoningLevels: append([]string(nil), lvls...), ThinkingType: think, Source: "known",
		}
	}
	switch provider {
	case "devin":
		for _, e := range llm.DevinFallbackCatalog() {
			if strings.EqualFold(e.ID, modelID) {
				return mk(e.ID, e.Name, e.ContextWindow, e.MaxOutputTokens, e.ReasoningLevels, ""), true
			}
		}
	case "antigravity-cli":
		for _, e := range llm.AntigravityFallbackCatalog() {
			if strings.EqualFold(e.ID, modelID) {
				return mk(e.ID, e.DisplayName, e.ContextWindow, e.MaxOutputTokens, e.ReasoningLevels, ""), true
			}
		}
	case "claude-cli":
		for _, e := range llm.ClaudeCLIFallbackCatalog() {
			if strings.EqualFold(e.ID, modelID) {
				tt := ""
				if e.SupportsAdaptiveThinking {
					tt = "adaptive"
				}
				return mk(e.ID, e.DisplayName, e.ContextWindow, e.MaxOutputTokens, e.ReasoningLevels, tt), true
			}
		}
	case "qoder-cli":
		for _, e := range llm.QoderCLIFallbackCatalog() {
			if strings.EqualFold(e.ID, modelID) {
				d := mk(e.ID, e.DisplayName, e.ContextWindow, e.MaxOutputTokens, e.ReasoningLevels, "")
				if e.SupportsVision {
					v := true
					d.SupportsVision = &v
				}
				return d, true
			}
		}
	}
	return modelDetail{}, false
}

func allowDefaultOllamaDial(guard *modelURLGuard) {
	if du, err := url.Parse(agent.DefaultOllamaBaseURL); err == nil {
		if addr, err := netip.ParseAddr(du.Hostname()); err == nil {
			if port, ok := urlEffectivePort(du); ok {
				guard.allowDialAddr(addr, port)
			}
		}
	}
}

func (s *Server) newGuardedModelHTTPClient(guard *modelURLGuard, proxyURL *url.URL, dialTimeout, reqTimeout time.Duration, checkRedirect bool) (*http.Client, func()) {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	if s.modelRootCAs != nil {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		} else {
			tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		}
		tr.TLSClientConfig.RootCAs = s.modelRootCAs
	}
	dialCtx := (&net.Dialer{Timeout: dialTimeout, Control: guard.blockDial}).DialContext
	if s.modelDialContext != nil {
		dialCtx = s.modelDialContext
	}
	tr.DialContext = dialCtx
	client := &http.Client{Transport: tr, Timeout: reqTimeout}
	if checkRedirect {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxModelRedirects {
				return &modelURLRefusalError{msg: "too many redirects"}
			}
			if len(via) > 0 {
				prev := via[len(via)-1].URL
				ps, ns := strings.ToLower(prev.Scheme), strings.ToLower(req.URL.Scheme)
				if ns != ps && !(ps == "http" && ns == "https" && sameRedirectHost(prev, req.URL)) {
					return &modelURLRefusalError{msg: "redirect scheme change is not allowed"}
				}
			}
			if _, err := guard.validateURL(req.Context(), req.URL.String(), "redirect"); err != nil {
				return err
			}
			stripCrossOriginRedirectAuth(req, via)
			return nil
		}
	}
	return client, tr.CloseIdleConnections
}

func (s *Server) pgLookupModelSpec(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		Provider  string `json:"provider"`
		Model     string `json:"model"`
		BaseURL   string `json:"base_url"`
		Proxy     string `json:"proxy"`
		APIKey    string `json:"api_key"`
		ProfileID *int64 `json:"profile_id"`
	}](w, r, 0)
	if !ok {
		return
	}
	provider, modelID := strings.TrimSpace(req.Provider), strings.TrimSpace(req.Model)
	if modelID == "" {
		writeJSON(w, 200, map[string]any{"ok": true, "found": false})
		return
	}
	detail, found := s.lookupBestModelDetail(provider, modelID)
	if provider == "ollama" {
		if ctxLen, ok := s.probeSingleOllamaSpec(r.Context(), req.BaseURL, req.Proxy, req.APIKey, req.ProfileID, modelID); ok && ctxLen > 0 {
			if !found {
				detail, found = modelDetail{ID: modelID}, true
			}
			detail.ContextWindow, detail.ContextWindowK, detail.Source = ctxLen, tokensToK(ctxLen), "ollama"
		}
	}
	if found {
		writeJSON(w, 200, map[string]any{"ok": true, "found": true, "detail": detail})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "found": false})
}

func (s *Server) probeSingleOllamaSpec(ctx context.Context, rawBaseURL, rawProxy, rawAPIKey string, profileID *int64, modelID string) (int, bool) {
	needProxy, needKey := isMaskedSecret(rawProxy), strings.TrimSpace(rawAPIKey) == ""
	if needProxy {
		rawProxy = ""
	}
	if (needProxy || needKey) && profileID != nil && s.m != nil && s.m.pg != nil {
		if p, err := s.m.pg.ProfileByID(*profileID); err == nil && p != nil {
			if needProxy {
				rawProxy = p.Proxy
			}
			if needKey && sameLLMEndpoint("ollama", rawBaseURL, p.Format, p.BaseURL) && sameLLMProxy(rawProxy, p.Proxy) {
				rawAPIKey = p.APIKey
			}
		}
	}
	baseURL := strings.TrimRight(strings.TrimSpace(rawBaseURL), "/")
	defaultOllama := baseURL == ""
	if defaultOllama {
		baseURL = agent.DefaultOllamaBaseURL
	}
	ollamaRoot := strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(baseURL, "/chat/completions"), "/v1"), "/")
	guard := newModelURLGuard(s)
	var proxyURL *url.URL
	if p := strings.TrimSpace(rawProxy); p != "" {
		var err error
		if proxyURL, err = guard.validateURL(ctx, p, "proxy"); err != nil {
			return 0, false
		}
	}
	if defaultOllama {
		allowDefaultOllamaDial(guard)
	} else if _, err := guard.validateURL(ctx, ollamaRoot+"/api/show", "endpoint"); err != nil {
		return 0, false
	}
	client, cleanup := s.newGuardedModelHTTPClient(guard, proxyURL, 1500*time.Millisecond, 2500*time.Millisecond, true)
	defer cleanup()
	hdr := http.Header{}
	if k := strings.TrimSpace(rawAPIKey); k != "" {
		hdr.Set("Authorization", "Bearer "+k)
	}
	return probeOllamaModelContext(ctx, client, ollamaRoot, modelID, hdr)
}
