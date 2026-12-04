// Package agent wires real LLM-driven planner and work agents (on top of the
// agent-core SDK) to the dual PostgreSQL graph. See the ARTEX architecture design doc
// §4.3 (planner) and §4.4 (work agent).
//
// Provider configuration is read from the environment so the system runs with
// any Anthropic-, OpenAI- or Ollama-format endpoint (the last being keyless).
// If no usable configuration is found — a key for the cloud formats, a base
// URL for keyless Ollama — FromEnv returns ok=false and the exploration engine
// stays idle (an LLM is required).
package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/oauth"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Config describes the LLM backend resolved from the environment.
type Config struct {
	Format  llm.Format
	BaseURL string
	APIKey  string
	Model   string
	// Proxy routes all LLM requests through the given proxy URL (http/https/socks5,
	// optionally with user:pass@ credentials). Empty means direct — it does NOT
	// fall back to the standard *_PROXY environment variables.
	Proxy string
	// RatePerSecond / RatePerMinute cap the shared request rate across ALL agents
	// using the provider (0 = that window unlimited).
	RatePerSecond float64
	RatePerMinute float64
	// ContextWindowK is the model's context window in K tokens (user-configured).
	// CompactionWindow applies a 32K floor for compaction math; ContextWindowTokens
	// does not, so routing and side-question budgets see the real window. 0 = default.
	ContextWindowK int
	// ThinkingType independently controls the thinking "on/off" field (thinking.type):
	//   "" = don't send (default, compatible with models that don't support the field);
	//   "disabled" = explicitly off; "enabled" = on; "adaptive" = adaptive thinking.
	//   Fully decoupled from ReasoningEffort.
	ThinkingType string
	// ThinkingBudget sets thinking.budget_tokens on Anthropic when ThinkingType is "enabled".
	ThinkingBudget int
	// ThinkingDisplay controls whether thinking summaries are streamed ("", "summarized", "omitted").
	ThinkingDisplay string
	// ReasoningEffort independently controls the thinking "effort" field:
	//   "" = don't send (default); "low"/"medium"/"high"/"xhigh"/"max" = the effort level.
	//   Mapped to top-level reasoning_effort for OpenAI, and to output_config.effort
	//   for Anthropic.
	ReasoningEffort string
	// Stream controls whether this profile uses the streaming (SSE) API. true (default)
	// = streaming; false = true non-streaming (send stream:false, get the full JSON in
	// one shot, via Provider.Complete). Non-streaming bypasses some gateways' broken
	// SSE implementations (empty frames, dropped thinking frames), at the cost of
	// losing live progress / live token counts during the run. Mapped to
	// agentcore.Options.NonStreaming = !Stream.
	Stream bool
	// MaxTokens is the per-reply output cap (tokens). 0 = don't send the field and let
	// the server default decide (historical behavior). Unlike ContextWindowK, which is
	// the model's total capacity used only locally to size compaction thresholds and
	// never sent in a request, this value is sent with every request. Mapped to
	// agentcore.Options.MaxTokens.
	MaxTokens int
	// MaxTokensField selects which request field carries MaxTokens, only effective for
	// format=openai:
	//   "" = max_tokens (default); "max_completion_tokens" = the newer field.
	// OpenAI reasoning models (o-series/GPT-5) accept only the latter and reject
	// max_tokens outright with unsupported_parameter, while most compatible gateways
	// accept only the former — so no auto-detection; the user picks per endpoint.
	MaxTokensField string
	// SessionHeaderKey, when non-empty, makes every LLM request carry a custom HTTP
	// header named by this value, with the [current session's session id] as its value
	// (chat session = conv-<id>, worker = exp<x>-worker-i<intent>, etc.; see
	// WorkerSessionID). Used by gateways that do prompt caching / sticky routing keyed
	// on a session-id header. Empty = don't send. The value is attached to the request
	// context via transcript.WithSessionID and read by the RoundTripper, so even a
	// shared provider emits different header values per session.
	SessionHeaderKey string
	// UserAgent, when non-empty, overrides the User-Agent header on every outbound
	// LLM request built from this config. Empty = don't set it, leaving the Go/Norma
	// default UA untouched (the historical behavior). Validated by ValidateUserAgent.
	UserAgent string
	// Retry holds the retry parameters resolved for this config (profile override →
	// global policy → built-in default, resolved server-side). See RetryConfig for
	// the per-layer semantics; zero values = fully inherit the built-in defaults.
	Retry RetryConfig
	// OAuthSource, when set, supplies live Bearer tokens for FormatChatGPT and
	// FormatAnthropicOAuth. Kept as a comparable interface (not a func) so Config
	// remains comparable with ==.
	OAuthSource interface {
		AccessToken(ctx context.Context, provider string, forceRefresh bool) (string, error)
	}
}

// RetryConfig holds the retry parameters that travel with one LLM config. The
// "attempts" of each layer share one semantics: 0 = use the built-in default count;
// negative = disable this layer's retries; >0 = use this value. The "interval" of
// each layer: 0 = keep the layer's original exponential backoff; >0 = use this
// fixed interval instead.
type RetryConfig struct {
	// ConnectAttempts/ConnectInterval: SDK connection retries (connection reset/
	// timeout/429/5xx, before the stream starts), mapped directly to
	// llm.Config.MaxRetries / RetryInterval. Default 3 attempts, exponential from
	// 0.5s (capped at 8s).
	ConnectAttempts int
	ConnectInterval time.Duration
	// EmptyAttempts/EmptyInterval: SDK empty-response retries (completed but no
	// content block, openai format only), mapped to llm.Config.EmptyResponseRetries /
	// EmptyResponseInterval. Default 2 attempts, same exponential ladder.
	EmptyAttempts int
	EmptyInterval time.Duration
	// StreamAttempts/StreamInterval: same-provider safe-window retries — a layer this
	// project adds on top of the SDK, replaying a broken/overloaded/in-stream 429 only
	// when no output has been delivered to the caller yet. Invisible to the SDK;
	// consumed by server/task_llm.go. Default 2 attempts, exponential from 0.5s
	// (capped at 4s).
	StreamAttempts int
	StreamInterval time.Duration
}

// compaction window resolution bounds (in K tokens). Below the floor the
// threshold math (window − summary reserve − buffer) would go non-positive and
// compaction would fire every turn; above the cap it would never fire.
const (
	defaultWindowK = 200  // unset → assume a 200K window (Claude default)
	minWindowK     = 32   // floor so effectiveWindow stays comfortably positive
	maxWindowK     = 2000 // cap at 2M tokens (Gemini 1.5 Pro, Grok 4 Fast, etc.)
)

// FormatOllama marks a LOCAL Ollama server profile. Ollama exposes an
// OpenAI-compatible Chat Completions endpoint (/v1), so on the wire it speaks
// llm.FormatOpenAI; the distinct sentinel matters everywhere a profile must be
// treated as usable WITHOUT an API key — Ollama runs keyless on localhost/LAN.
// See NeedsAPIKey and NewProvider (which maps it onto FormatOpenAI while
// forcing our base-URL/key defaults so an empty key never falls back to
// OpenAI's public endpoint).
const FormatOllama llm.Format = "ollama"

// Subscription OAuth and OpenCode gateway formats (reference: Orb Providers.swift).
const (
	FormatChatGPT        llm.Format = "chatgpt"
	FormatAnthropicOAuth llm.Format = "anthropic-oauth"
	FormatOpenCodeZen    llm.Format = "opencode-zen"
	FormatOpenCodeGo     llm.Format = "opencode-go"
	FormatDevin          llm.Format = llm.FormatDevin
	FormatAntigravity    llm.Format = llm.FormatAntigravity
	FormatClaudeCLI      llm.Format = llm.FormatClaudeCLI

	DefaultOpenCodeZenBaseURL    = "https://opencode.ai/zen/v1"
	DefaultOpenCodeGoBaseURL     = "https://opencode.ai/zen/go/v1"
	DefaultOpenCodeSessionHeader = "x-opencode-session"
)

func isOpenCodeEndpoint(format llm.Format, baseURL string) bool {
	return format == FormatOpenCodeZen || format == FormatOpenCodeGo ||
		strings.Contains(strings.ToLower(baseURL), "opencode.ai")
}

// DefaultOllamaBaseURL is the base of Ollama's OpenAI-compatible endpoint the
// provider appends /chat/completions to. Must never end up empty: with an
// empty BaseURL, the SDK would fall back to OpenAI's public endpoint.
const DefaultOllamaBaseURL = "http://127.0.0.1:11434/v1"

// ollamaPlaceholderKey is sent as the Bearer token when no key is configured.
// Ollama ignores authorization, but a concrete value keeps the SDK from
// falling back to OPENAI_API_KEY (which would silently ship a real cloud key
// to the local server) and keeps the header stable.
const ollamaPlaceholderKey = "ollama"

// normalizeOllamaBaseURL maps whatever the operator typed onto the /v1 root the
// OpenAI-compatible provider expects: it strips a pasted "/chat/completions"
// suffix, an empty value becomes the local default, and a missing "/v1" is
// appended so the natural "http://host:11434" also works. Shared by the saved
// profile path (ConfigFrom) and the environment path (FromEnv): both used to
// differ, and only the profile path normalized.
func normalizeOllamaBaseURL(raw string) string {
	b := strings.TrimRight(strings.TrimSuffix(strings.TrimSpace(raw), "/chat/completions"), "/")
	if b == "" {
		return DefaultOllamaBaseURL
	}
	if !strings.HasSuffix(b, "/v1") {
		b += "/v1"
	}
	return b
}

// NeedsAPIKey reports whether this provider format requires a static API key.
// Local Ollama and OAuth/CLI-backed formats (chatgpt, anthropic-oauth, devin, antigravity-cli, claude-cli) do not.
func (c Config) NeedsAPIKey() bool {
	return c.Format != FormatOllama &&
		c.Format != FormatChatGPT &&
		c.Format != FormatAnthropicOAuth &&
		c.Format != FormatDevin &&
		c.Format != FormatAntigravity &&
		c.Format != FormatClaudeCLI
}

// OAuthProvider returns the oauth.Manager provider key when this config uses
// OAuth/CLI authentication, or "" for API-key/local formats.
func (c Config) OAuthProvider() string {
	switch c.Format {
	case FormatChatGPT:
		return "chatgpt"
	case FormatAnthropicOAuth:
		return "anthropic"
	case FormatDevin:
		return oauth.ProviderDevin
	case FormatAntigravity:
		return oauth.ProviderAntigravity
	case FormatClaudeCLI:
		return oauth.ProviderClaudeCLI
	default:
		return ""
	}
}

// CompactionWindow returns the model context window in TOKENS for compaction
// thresholds, resolved from the user-configured size (ContextWindowK). 0/unset →
// a 200K default; otherwise clamped to [32K, 1M] so compaction stays effective.
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// ContextWindowTokens returns the model's actual configured context window in
// tokens (0/unset → 200K, capped at 1M) without the 32K compaction-math floor.
// llmpool pre-filtering and sidequestion budgets use this so an 8K/16K profile
// is not treated as 32K — that leak lets an oversize request hit the small
// model, 400, and never fail over (shouldFailover ignores 400s).
func (c Config) ContextWindowTokens() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

const (
	defaultMaxToolOutputChars = 8000
	// MicroCompact mutates earlier tool_result blocks in place, breaking the
	// prompt-cache prefix from the first mutated message onward. Sweep in
	// bounded batches (6) once either 55% of the window OR 24K chars of stale
	// compactable results outside MicroKeepRecent accumulate, preserving full
	// payloads on disk via MicroSpillDir so nothing is lost.
	defaultMicroCompactRatio      = 0.55
	defaultMicroCompactBatch      = 6
	defaultMicroStaleMaxChars     = 24000
	defaultMicroKeepRecent        = 4
	defaultSummaryMaxTokens       = 4096
	defaultCompactWindowCapK      = 160
)

func promptCacheEnabled() bool {
	return !isFalsy(os.Getenv("ARTEX_PROMPT_CACHE"))
}

func promptCacheTTL() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_PROMPT_CACHE_TTL"))) {
	case "1h":
		return "1h"
	case "5m":
		return "5m"
	default:
		return ""
	}
}

func openAICacheRetention() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_OPENAI_CACHE_RETENTION"))) {
	case "24h":
		return "24h"
	case "in_memory":
		return "in_memory"
	default:
		return ""
	}
}

func openAICacheControlEnabled() bool {
	return isTruthy(os.Getenv("ARTEX_OPENAI_CACHE_CONTROL"))
}

func stripOldReasoningEnabled() bool {
	return !isFalsy(os.Getenv("ARTEX_STRIP_OLD_REASONING"))
}

func maxToolOutputChars() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_MAX_TOOL_OUTPUT_CHARS"))
	if raw == "" {
		return defaultMaxToolOutputChars
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return defaultMaxToolOutputChars
	}
	if n <= 0 {
		return 0 // explicit 0/negative -> Norma's 30000 default
	}
	return n
}

func compactWindowCapTokens() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_COMPACT_WINDOW_CAP_K"))
	if raw == "" {
		return defaultCompactWindowCapK * 1000
	}
	k, err := strconv.Atoi(raw)
	if err != nil {
		return defaultCompactWindowCapK * 1000
	}
	if k <= 0 {
		return 0
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

func microCompactRatio() float64 {
	raw := strings.TrimSpace(os.Getenv("ARTEX_MICRO_COMPACT_RATIO"))
	if raw == "" {
		return defaultMicroCompactRatio
	}
	r, err := strconv.ParseFloat(raw, 64)
	if err != nil || r <= 0 || r >= 0.95 {
		return defaultMicroCompactRatio
	}
	return r
}

func microCompactBatch() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_MICRO_COMPACT_BATCH"))
	if raw == "" {
		return defaultMicroCompactBatch
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return defaultMicroCompactBatch
	}
	return n
}

func microStaleMaxChars() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_MICRO_COMPACT_STALE_CHARS"))
	if raw == "" {
		return defaultMicroStaleMaxChars
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return defaultMicroStaleMaxChars
	}
	if n <= 0 {
		return 0
	}
	return n
}

func workerCompactOverviewEnabled() bool {
	return !isFalsy(os.Getenv("ARTEX_WORKER_COMPACT_OVERVIEW"))
}

func workerGraphSliceEnabled() bool {
	return !isFalsy(os.Getenv("ARTEX_WORKER_GRAPH_SLICE"))
}

func cleanSlateCheckpointEnabled() bool {
	return !isFalsy(os.Getenv("ARTEX_CLEAN_SLATE_CHECKPOINT"))
}

func isTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// compactionConfig builds the agent-core compaction config for a context window
// in tokens. agentcore.NewSession wires the summarizer when this is set on
// Options.Compaction.
func compactionConfig(windowTokens int) *compaction.Config {
	return compactionConfigWithSpill(windowTokens, "")
}

func compactionConfigWithSpill(windowTokens int, spillDir string) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	if capTok := compactWindowCapTokens(); capTok > 0 && capTok < windowTokens {
		windowTokens = capTok
	}
	return &compaction.Config{
		ContextWindow:         windowTokens,
		MicroThresholdRatio:   microCompactRatio(),
		MicroKeepRecent:       defaultMicroKeepRecent,
		MicroBatchInterval:    microCompactBatch(),
		MicroStaleMaxChars:    microStaleMaxChars(),
		MicroSpillDir:         spillDir,
		OnMicroSpill:          ShareSpillDir,
		ExtraCompactableTools: artexCompactableTools,
		CustomSummaryPrompt:   pentestCompactPrompt,
		SummaryMaxTokens:      defaultSummaryMaxTokens,
		SpeculativePreCompact: strings.TrimSpace(os.Getenv("ARTEX_SPECULATIVE_COMPACT")) != "0",
	}
}

// FromEnv resolves the LLM provider config:
//
//	ARTEX_LLM_PROVIDER = anthropic|openai|openai-responses|ollama (default: inferred from keys)
//	ARTEX_LLM_MODEL    = model id        (default: per provider)
//	ARTEX_LLM_BASE_URL = endpoint        (optional; ollama defaults to localhost:11434/v1)
//	ARTEX_LLM_PROXY    = proxy URL        (optional; http/https/socks5)
//	ANTHROPIC_API_KEY / OPENAI_API_KEY         = credentials (unused for ollama)
func FromEnv() (Config, bool) {
	// Case- and space-insensitive: "Ollama" used to miss every case below and
	// fall through to anthropic, sending ANTHROPIC_API_KEY to the Ollama base URL.
	prov := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_LLM_PROVIDER")))
	anthKey := os.Getenv("ANTHROPIC_API_KEY")
	oaiKey := os.Getenv("OPENAI_API_KEY")

	if prov == "" {
		switch {
		case anthKey != "":
			prov = "anthropic"
		case oaiKey != "":
			prov = "openai"
		default:
			return Config{}, false
		}
	}

	c := Config{
		BaseURL: os.Getenv("ARTEX_LLM_BASE_URL"),
		Model:   os.Getenv("ARTEX_LLM_MODEL"),
		Proxy:   strings.TrimSpace(os.Getenv("ARTEX_LLM_PROXY")),
		// Streaming by default; ARTEX_LLM_STREAM=false/0/off explicitly switches to
		// non-streaming.
		Stream: !isFalsy(os.Getenv("ARTEX_LLM_STREAM")),
	}
	switch prov {
	case "openai":
		c.Format = llm.FormatOpenAI
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	case "ollama":
		c.Format = FormatOllama
		// Deliberately NOT inheriting OPENAI_API_KEY: a local Ollama ignores the
		// bearer token, so the only thing the inheritance could do is ship a real
		// cloud key to the endpoint. A gateway that does require a key can still
		// be configured as a saved profile with an explicit one.
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = "llama3.2"
		}
	default:
		c.Format = llm.FormatAnthropic
		c.APIKey = anthKey
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	// Ollama runs without a key: only the cloud formats gate on one.
	if c.APIKey == "" && c.NeedsAPIKey() {
		return Config{}, false
	}
	return c, true
}

// ConfigFrom builds a Config from UI-provided strings (provider defaults to
// anthropic; model defaults per provider). Inputs are trimmed and the base URL
// is normalized to the API base the provider expects (the provider appends the
// endpoint path itself), so a full endpoint URL is tolerated.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	c := Config{
		Model:   strings.TrimSpace(model),
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true, // streaming by default; the caller overrides per profile
	}
	switch strings.TrimSpace(provider) {
	case "openai":
		c.Format = llm.FormatOpenAI
		// provider appends "/chat/completions"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/chat/completions"), "/")
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		// provider appends "/responses"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/responses"), "/")
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	case "ollama":
		c.Format = FormatOllama
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = "llama3.2"
		}
	case "chatgpt":
		c.Format = FormatChatGPT
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/responses"), "/")
		if c.BaseURL == "" {
			c.BaseURL = "https://api.openai.com/v1"
		}
		if c.Model == "" {
			c.Model = "gpt-5.4"
		}
	case "anthropic-oauth":
		c.Format = FormatAnthropicOAuth
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/v1/messages"), "/")
		if c.BaseURL == "" {
			c.BaseURL = "https://api.anthropic.com"
		}
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	case "opencode-zen":
		c.Format = FormatOpenCodeZen
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/chat/completions"), "/")
		if c.BaseURL == "" {
			c.BaseURL = DefaultOpenCodeZenBaseURL
		}
		if c.Model == "" {
			c.Model = "claude-sonnet-4-6"
		}
	case "opencode-go":
		c.Format = FormatOpenCodeGo
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/chat/completions"), "/")
		if c.BaseURL == "" {
			c.BaseURL = DefaultOpenCodeGoBaseURL
		}
		if c.Model == "" {
			c.Model = "deepseek-v3.2"
		}
	case "devin":
		c.Format = FormatDevin
		if c.BaseURL == "" {
			c.BaseURL = llm.DevinDefaultBaseURL
		}
		if c.Model == "" {
			c.Model = llm.DevinDefaultModel
		}
	case "antigravity-cli":
		c.Format = FormatAntigravity
		if c.BaseURL == "" {
			c.BaseURL = llm.AgyDefaultBaseURL
		}
		if c.Model == "" {
			c.Model = llm.AgyDefaultModel
		}
	case "claude-cli":
		c.Format = FormatClaudeCLI
		if c.BaseURL == "" {
			c.BaseURL = llm.ClaudeCLIDefaultBaseURL
		}
		if c.Model == "" {
			c.Model = llm.ClaudeCLIDefaultModel
		}
	default:
		c.Format = llm.FormatAnthropic
		// provider appends "/v1/messages".
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/v1/messages"), "/")
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	return c
}

// isFalsy reports whether an env-var string explicitly requests "off". Empty or
// unrecognized → false (so an unset var keeps the streaming default).
func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// Provider returns the short provider name
// ("anthropic"/"openai"/"openai-responses"/"ollama").
func (c Config) Provider() string {
	switch c.Format {
	case llm.FormatOpenAI:
		return "openai"
	case llm.FormatOpenAIResponses:
		return "openai-responses"
	case FormatOllama:
		return "ollama"
	case FormatChatGPT:
		return "chatgpt"
	case FormatAnthropicOAuth:
		return "anthropic-oauth"
	case FormatOpenCodeZen:
		return "opencode-zen"
	case FormatOpenCodeGo:
		return "opencode-go"
	case FormatDevin:
		return "devin"
	case FormatAntigravity:
		return "antigravity-cli"
	case FormatClaudeCLI:
		return "claude-cli"
	}
	return "anthropic"
}

const defaultMidStreamRetries = 2

// resolveMidStreamRetry maps a Stream retry resolver (attempts: 0=default 2,
// <0=off, >0=custom; interval: 0=exponential backoff, >0=fixed wait) onto the
// harness MidStreamRetries fields.
func resolveMidStreamRetry(fn func() (int, time.Duration)) (retries int, backoff time.Duration, fixed bool) {
	if fn == nil {
		return defaultMidStreamRetries, 0, false
	}
	attempts, interval := fn()
	switch {
	case attempts < 0:
		return 0, 0, false
	case attempts == 0:
		retries = defaultMidStreamRetries
	default:
		retries = attempts
	}
	if interval > 0 {
		return retries, interval, true
	}
	return retries, 0, false
}

// NewProvider builds an llm.Provider from the config. When a rate is set, the
// limiter lives on the single provider instance — so planner + all workers +
// main agent (which share this provider) are bounded by one shared rate limit.
func (c Config) NewProvider() (llm.Provider, error) {
	wireFormat := c.Format
	baseURL := c.BaseURL
	apiKey := c.APIKey
	// Ollama speaks OpenAI's Chat Completions on the wire. Bundle the keyless
	// defaults here so an Ollama config can never leak toward the SDK's env-
	// driven fallbacks: BaseURL to OpenAI's public endpoint, APIKey to
	// OPENAI_API_KEY. A local Ollama ignores the placeholder token; a gateway
	// that requires one carries a real key in the profile.
	var useBearerAuth bool
	var toolsAsInputItem bool
	var extraHeaders map[string]string
	switch wireFormat {
	case FormatOllama:
		wireFormat = llm.FormatOpenAI
		if strings.TrimSpace(baseURL) == "" {
			baseURL = DefaultOllamaBaseURL
		}
		if strings.TrimSpace(apiKey) == "" {
			apiKey = ollamaPlaceholderKey
		}
	case FormatChatGPT:
		wireFormat = llm.FormatOpenAIResponses
		if strings.TrimSpace(baseURL) == "" {
			baseURL = "https://api.openai.com/v1"
		}
		toolsAsInputItem = true
	case FormatAnthropicOAuth:
		wireFormat = llm.FormatAnthropic
		if strings.TrimSpace(baseURL) == "" {
			baseURL = "https://api.anthropic.com"
		}
		useBearerAuth = true
		extraHeaders = map[string]string{"anthropic-beta": "oauth-2025-04-20"}
	case FormatOpenCodeZen:
		wireFormat = llm.FormatOpenAI
		if strings.TrimSpace(baseURL) == "" {
			baseURL = DefaultOpenCodeZenBaseURL
		}
	case FormatOpenCodeGo:
		wireFormat = llm.FormatOpenAI
		if strings.TrimSpace(baseURL) == "" {
			baseURL = DefaultOpenCodeGoBaseURL
		}
	case FormatDevin:
		wireFormat = llm.FormatDevin
		if strings.TrimSpace(baseURL) == "" {
			baseURL = llm.DevinDefaultBaseURL
		}
	case FormatAntigravity:
		wireFormat = llm.FormatAntigravity
		if strings.TrimSpace(baseURL) == "" {
			baseURL = llm.AgyDefaultBaseURL
		}
	case FormatClaudeCLI:
		wireFormat = llm.FormatClaudeCLI
		if strings.TrimSpace(baseURL) == "" {
			baseURL = llm.ClaudeCLIDefaultBaseURL
		}
	}
	sessionHeaderKey := strings.TrimSpace(c.SessionHeaderKey)
	fallbackSessionID := ""
	if isOpenCodeEndpoint(c.Format, baseURL) {
		if sessionHeaderKey == "" {
			sessionHeaderKey = DefaultOpenCodeSessionHeader
		}
		fallbackSessionID = "artex-" + transcript.NewSessionID()
	}
	client, err := quotaAwareHTTPClientMode(c.Proxy, sessionHeaderKey, fallbackSessionID, c.UserAgent, !c.Stream)
	if err != nil {
		return nil, err
	}
	// OpenCode gateways authenticate Anthropic Messages routes with Bearer (Orb: takesBearerOnMessages).
	if wireFormat == llm.FormatAnthropic && strings.Contains(strings.ToLower(baseURL), "opencode.ai") {
		useBearerAuth = true
	}
	var tokenFunc func(ctx context.Context, forceRefresh bool) (string, error)
	var agyCredFunc func(ctx context.Context, forceRefresh bool) (llm.AgyCredential, error)
	if prov := c.OAuthProvider(); prov != "" && c.OAuthSource != nil {
		src := c.OAuthSource
		tokenFunc = func(ctx context.Context, forceRefresh bool) (string, error) {
			return src.AccessToken(ctx, prov, forceRefresh)
		}
		if wireFormat == llm.FormatAntigravity {
			type credentialSource interface {
				Credential(ctx context.Context, provider string, forceRefresh bool) (*oauth.Credential, error)
			}
			if csrc, ok := src.(credentialSource); ok {
				agyCredFunc = func(ctx context.Context, forceRefresh bool) (llm.AgyCredential, error) {
					cred, cerr := csrc.Credential(ctx, prov, forceRefresh)
					if cerr != nil {
						return llm.AgyCredential{}, cerr
					}
					return llm.AgyCredential{
						Access:    cred.AccessToken,
						Refresh:   cred.RefreshToken,
						ExpiresMS: cred.ExpiresAt * 1000,
						Email:     cred.AccountHint,
						AccountID: cred.IDToken,
					}, nil
				}
			}
		}
	}
	lc := llm.Config{
		Format:           wireFormat,
		BaseURL:          baseURL,
		APIKey:           apiKey,
		Model:            c.Model,
		Proxy:            c.Proxy,
		HTTPClient:       client,
		TokenFunc:        tokenFunc,
		AgyCredFunc:      agyCredFunc,
		UseBearerAuth:    useBearerAuth,
		ExtraHeaders:     extraHeaders,
		ToolsAsInputItem: toolsAsInputItem,
	}
	// The thinking on/off and effort fields are each passed through as-is (empty =
	// the field is not sent). The two are decoupled: send only thinking.type, only
	// effort, both, or neither.
	lc.ThinkingType = c.ThinkingType
	lc.ThinkingBudget = c.ThinkingBudget
	lc.ThinkingDisplay = c.ThinkingDisplay
	lc.ReasoningEffort = c.ReasoningEffort
	// Field-name selection for the output cap (empty = use max_tokens). The cap's
	// VALUE is not here: it travels per round with agentcore.Options.MaxTokens; the
	// provider only decides which key to put it under.
	lc.MaxTokensField = c.MaxTokensField
	// Retry params share the SDK's semantics (attempts: 0=default/negative=off;
	// interval: 0=exponential backoff/>0=fixed), passed through verbatim.
	lc.MaxRetries = c.Retry.ConnectAttempts
	lc.RetryInterval = c.Retry.ConnectInterval
	lc.EmptyResponseRetries = c.Retry.EmptyAttempts
	lc.EmptyResponseInterval = c.Retry.EmptyInterval
	if c.RatePerSecond > 0 || c.RatePerMinute > 0 {
		lc.RateLimit = &llm.RateLimit{PerSecond: c.RatePerSecond, PerMinute: c.RatePerMinute}
	}
	if c.Format == FormatOllama {
		off := false
		lc.PromptCacheEnabled = &off
	} else {
		on := promptCacheEnabled()
		lc.PromptCacheEnabled = &on
		lc.PromptCacheTTL = promptCacheTTL()
		lc.PromptCacheRetention = openAICacheRetention()
		lc.OpenAICacheControl = openAICacheControlEnabled() ||
			// OpenRouter / OpenCode → Claude gateways understand Anthropic-style
			// cache_control on the OpenAI wire format; enable it unless the
			// env explicitly opted out.
			(!isFalsy(os.Getenv("ARTEX_OPENAI_CACHE_CONTROL")) &&
				lc.Format == llm.FormatOpenAI &&
				(strings.Contains(strings.ToLower(lc.BaseURL), "openrouter.ai") ||
					strings.Contains(strings.ToLower(lc.BaseURL), "opencode.ai")) &&
				strings.Contains(strings.ToLower(lc.Model), "claude"))
		lc.StripOldReasoning = stripOldReasoningEnabled()
	}
	return llm.NewProvider(lc)
}

// IsQuotaExhaustedMessage delegates to the canonical classifier in norma/llm.
func IsQuotaExhaustedMessage(message string) bool {
	return llm.IsQuotaExhaustedMessage(message)
}

// quotaAwareTransport preserves Norma's normal retry behavior except for a 429
// whose body explicitly says the account quota/balance is exhausted. Norma's
// retry loop treats every 429 as transient; normalizing only that response to
// 402 lets a task router fail over immediately while retaining the original
// response body for provider-specific classification and audit logs.
type quotaAwareTransport struct {
	base http.RoundTripper
	// sessionHeaderKey, when non-empty, is the HTTP header name each request
	// carries; its value is the session id read from the request context. Empty
	// disables it. See Config.SessionHeaderKey.
	sessionHeaderKey  string
	fallbackSessionID string
	// userAgent, when non-empty, is set as the User-Agent header on every request.
	// Empty leaves the default UA untouched. See Config.UserAgent.
	userAgent string
}

func (t quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Custom session-id header: name is user-configured, value is THIS run's
	// session id (norma stashes it on the context via transcript.WithSessionID).
	// Stable across a session's turns and distinct across sessions — exactly what
	// a session-keyed prompt cache wants. Skipped when no session id is present
	// unless the endpoint requires a fallback session id (e.g. OpenCode).
	if t.sessionHeaderKey != "" {
		sid := transcript.SessionHeaderIDFrom(req.Context())
		if sid == "" {
			sid = t.fallbackSessionID
		}
		if sid != "" {
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	// Custom User-Agent: override only when configured, so an empty value keeps the
	// underlying transport's default UA exactly as before.
	if t.userAgent != "" {
		req.Header.Set("User-Agent", t.userAgent)
	}
	// When LLM recording is on, the Recorder puts a Capture on the context so the
	// raw wire bodies can be persisted. This is the only layer that still sees
	// them: norma builds the request body internally and decodes the SSE response
	// before either reaches the recorder.
	capt := llmrec.CaptureFrom(req.Context())
	if capt != nil {
		capt.SetRequest(requestBodySnapshot(req))
	}

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	// Tee rather than read: a 200 is an SSE stream that must keep streaming. The
	// 429 branch below reads through this wrapper, so its body lands in the
	// capture before being replaced.
	resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)

	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr != nil {
		return resp, nil
	}
	if IsQuotaExhaustedMessage(string(body)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
	}
	return resp, nil
}

// requestBodySnapshot copies an outgoing request body without consuming it.
// norma builds every model request from a *bytes.Reader, so net/http populates
// GetBody and the copy has no effect on what gets sent.
func requestBodySnapshot(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	return string(b)
}

var sharedLLMTransports sync.Map // transport cache key -> *http.Transport

const (
	streamingResponseHeaderTimeout    = 120 * time.Second
	nonStreamingResponseHeaderTimeout = 5 * time.Minute
)

func sharedLLMTransport(proxy string) (*http.Transport, error) {
	return sharedLLMTransportMode(proxy, false)
}

func sharedLLMTransportMode(proxy string, nonStreaming bool) (*http.Transport, error) {
	proxy = strings.TrimSpace(proxy)
	cacheKey := proxy
	if nonStreaming {
		cacheKey += "\x00nonstream"
	}
	if v, ok := sharedLLMTransports.Load(cacheKey); ok {
		return v.(*http.Transport), nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = 256
	transport.MaxIdleConnsPerHost = 64
	transport.IdleConnTimeout = 5 * time.Minute
	transport.TLSHandshakeTimeout = 5 * time.Second
	transport.ReadBufferSize = 64 << 10
	transport.WriteBufferSize = 64 << 10
	if nonStreaming {
		transport.ResponseHeaderTimeout = nonStreamingResponseHeaderTimeout
	} else {
		transport.ResponseHeaderTimeout = streamingResponseHeaderTimeout
	}
	transport.ForceAttemptHTTP2 = true
	transport.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: 15 * time.Second,
		PingTimeout:     5 * time.Second,
	}
	if proxy == "" {
		transport.Proxy = nil // empty = direct; no fallback to the HTTP_PROXY/HTTPS_PROXY env vars
	} else {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("llm: invalid proxy %q: %w", proxy, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
		case "":
			return nil, fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", proxy)
		default:
			return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	actual, _ := sharedLLMTransports.LoadOrStore(cacheKey, transport)
	return actual.(*http.Transport), nil
}

func quotaAwareHTTPClient(proxy, sessionHeaderKey, userAgent string) (*http.Client, error) {
	return quotaAwareHTTPClientMode(proxy, sessionHeaderKey, "", userAgent, false)
}

func quotaAwareHTTPClientMode(proxy, sessionHeaderKey, fallbackSessionID, userAgent string, nonStreaming bool) (*http.Client, error) {
	transport, err := sharedLLMTransportMode(proxy, nonStreaming)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: quotaAwareTransport{
		base:              transport,
		sessionHeaderKey:  strings.TrimSpace(sessionHeaderKey),
		fallbackSessionID: strings.TrimSpace(fallbackSessionID),
		userAgent:         strings.TrimSpace(userAgent),
	}}, nil
}

// MaxUserAgentLen bounds a custom User-Agent value. Generous for real UA strings
// while keeping a pathological value out of every outbound request.
const MaxUserAgentLen = 256

// ValidateUserAgent trims a custom User-Agent and returns the cleaned value. An
// empty/blank input is valid and means "no override" (keep the default UA). A
// non-empty value is rejected when it exceeds MaxUserAgentLen or contains any
// control character (including CR/LF, which would allow header injection).
func ValidateUserAgent(raw string) (string, error) {
	ua := strings.TrimSpace(raw)
	if ua == "" {
		return "", nil
	}
	if len(ua) > MaxUserAgentLen {
		return "", fmt.Errorf("user agent too long: %d bytes (max %d)", len(ua), MaxUserAgentLen)
	}
	for _, r := range ua {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("user agent contains a control character")
		}
	}
	return ua, nil
}

// logTestConnection prints the raw HTTP status code(s) and response body of a
// connection test to the server log, so "click test" leaves a diagnosable trail of
// exactly what the gateway returned — 401 bodies, quota text, empty frames — not
// just the collapsed ok/err the UI shows. Bodies are clipped to keep a chatty
// SSE stream from flooding the log.
func logTestConnection(c Config, capt *llmrec.Capture) {
	attempts := capt.Attempts()
	if len(attempts) == 0 {
		log.Printf("[llm-test] %s / %s @ %s — no HTTP request was ever sent (config resolution or connection setup failed)",
			c.Provider(), c.Model, c.BaseURL)
		return
	}
	for i, a := range attempts {
		log.Printf("[llm-test] %s / %s @ %s — attempt %d/%d HTTP %d\nresponse body: %s",
			c.Provider(), c.Model, c.BaseURL, i+1, len(attempts), a.Status, clipBody(a.Body))
	}
}

// clipBody trims a wire body for logging. 4K is plenty to show an error JSON or
// the head of an SSE stream while bounding a runaway response.
func clipBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(empty)"
	}
	const max = 4096
	if len(s) > max {
		return s[:max] + fmt.Sprintf("…(truncated, %d bytes total)", len(s))
	}
	return s
}

// TestConnection makes a minimal real completion to verify the provider/model/
// endpoint/key actually work. Returns the round-trip latency and the model's
// reply text.
func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	prov, err := c.NewProvider()
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Capture the raw wire messages: what a connection test most needs to see is
	// exactly what the gateway returned (status code + response body), which is gone
	// once norma decodes the response into StreamEvents. quotaAwareTransport finds
	// this Capture on the context and fills in each HTTP attempt's status and body.
	ctx, capt := llmrec.NewCapture(ctx)
	defer logTestConnection(c, capt)
	// A connection test is a one-shot path that bypasses agentcore's session loop, so
	// nobody attaches a session id to the context. For endpoints configured with a
	// SessionHeaderKey (e.g. opencode zen mandates the x-opencode-session header and
	// rejects with 400 MissingSessionID without it), this caused the "conversations
	// work, but clicking test gives a 400" discrepancy. Here we attach a one-time
	// random session id so the test uses the exact same header logic as a real
	// conversation; endpoints without a SessionHeaderKey don't read it, no side
	// effects.
	testSessionID := "conntest-" + transcript.NewSessionID()
	ctx = transcript.WithSessionID(ctx, testSessionID)
	defer llm.ShutdownAntigravitySession(testSessionID)
	defer llm.ShutdownClaudeCLISession(testSessionID)
	start := time.Now()
	// MaxTokens must be generous: reasoning models (e.g. deepseek-v4-pro) emit a long
	// stretch of thinking before answering (measured ~2900 tokens even for a one-word
	// "ping"). Given only 32, the model stays stuck "thinking" until it hits the
	// output cap (finish=length) and gets truncated — the connection test still passes
	// (err=nil) but shows as a messy "interrupted/length/resume". Give it enough
	// budget to emit OK cleanly (finish=stop).
	// EscalateMaxTokens stays false: don't raise the cap and retry on truncation, to
	// avoid burning tokens in a resume loop.
	reply, err := agentcore.Run(ctx, agentcore.Options{
		Provider:       prov,
		SessionID:      testSessionID,
		SystemPrompt:   []string{"You are a connection test. Just output the two characters OK — no thinking, no explanation, nothing else."},
		Tools:          []actool.CoreTool{}, // not nil: nil means the SDK's unconfined file and shell tools
		PermissionMode: acperm.ModeBypass,
		MaxTurns:       1,
		MaxTokens:      8192,
		NonStreaming:   !c.Stream, // use this profile's real send/receive mode for the connection test
	}, "ping")
	lat := time.Since(start)
	if err != nil {
		return lat, "", err
	}
	// err==nil is not enough: requests that go through while the model emits nothing
	// at all really happen (thinking burned the whole budget, the body got swallowed
	// by a safety policy, a compatibility layer dropped the content). Such a config
	// means "no replies" in conversations, yet the test would report success — exactly
	// the discrepancy this check eliminates. No visible body = fail.
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return lat, "", fmt.Errorf("the model returned no content (the request went through, but no text was returned)")
	}
	return lat, reply, nil
}
