// Package agent wires LLM-driven planner, worker, main, and chat agents to PostgreSQL.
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

// Config describes the resolved LLM backend configuration.
type Config struct {
	Format           llm.Format
	BaseURL          string
	APIKey           string
	Model            string
	Proxy            string
	RatePerSecond    float64
	RatePerMinute    float64
	ContextWindowK   int
	ThinkingType     string
	ThinkingBudget   int
	ThinkingDisplay  string
	ReasoningEffort  string
	Stream           bool
	MaxTokens        int
	MaxTokensField   string
	SessionHeaderKey string
	UserAgent        string
	HTTPClient       *http.Client
	Retry            RetryConfig
	OAuthSource      interface {
		AccessToken(ctx context.Context, provider string, forceRefresh bool) (string, error)
	}
}

// RetryConfig holds retry parameters per layer (attempts: 0=default, <0=off, >0=custom; interval: 0=exp, >0=fixed).
type RetryConfig struct {
	ConnectAttempts int
	ConnectInterval time.Duration
	EmptyAttempts   int
	EmptyInterval   time.Duration
	StreamAttempts  int
	StreamInterval  time.Duration
}

const (
	defaultWindowK = 200
	minWindowK     = 32
	maxWindowK     = 2000

	FormatOllama         llm.Format = "ollama"
	FormatChatGPT        llm.Format = "chatgpt"
	FormatAnthropicOAuth llm.Format = "anthropic-oauth"
	FormatOpenCodeZen    llm.Format = "opencode-zen"
	FormatOpenCodeGo     llm.Format = "opencode-go"
	FormatOpenDesign     llm.Format = "opendesign"
	FormatDevin          llm.Format = llm.FormatDevin
	FormatAntigravity    llm.Format = llm.FormatAntigravity
	FormatClaudeCLI      llm.Format = llm.FormatClaudeCLI
	FormatQoderCLI       llm.Format = llm.FormatQoderCLI

	DefaultOpenCodeZenBaseURL    = "https://opencode.ai/zen/v1"
	DefaultOpenCodeGoBaseURL     = "https://opencode.ai/zen/go/v1"
	DefaultOpenDesignBaseURL     = "https://amr-link.open-design.ai/v1"
	DefaultOpenCodeSessionHeader = "x-opencode-session"
	DefaultOllamaBaseURL         = "http://127.0.0.1:11434/v1"
	ollamaPlaceholderKey         = "ollama"
)

type providerSpec struct {
	name             string
	format           llm.Format
	wireFormat       llm.Format
	defaultBaseURL   string
	defaultModel     string
	stripSuffix      string
	oauthProvider    string
	keyless          bool
	useBearerAuth    bool
	toolsAsInputItem bool
	extraHeaders     map[string]string
}

var providerSpecs = []providerSpec{
	{name: "anthropic", format: llm.FormatAnthropic, wireFormat: llm.FormatAnthropic, defaultModel: "claude-opus-4-8", stripSuffix: "/v1/messages"},
	{name: "openai", format: llm.FormatOpenAI, wireFormat: llm.FormatOpenAI, defaultModel: "gpt-4o", stripSuffix: "/chat/completions"},
	{name: "openai-responses", format: llm.FormatOpenAIResponses, wireFormat: llm.FormatOpenAIResponses, defaultModel: "gpt-5", stripSuffix: "/responses"},
	{name: "ollama", format: FormatOllama, wireFormat: llm.FormatOpenAI, defaultBaseURL: DefaultOllamaBaseURL, defaultModel: "llama3.2", keyless: true},
	{name: "chatgpt", format: FormatChatGPT, wireFormat: llm.FormatOpenAIResponses, defaultBaseURL: "https://api.openai.com/v1", defaultModel: "gpt-5.4", stripSuffix: "/responses", oauthProvider: "chatgpt", keyless: true, toolsAsInputItem: true},
	{name: "anthropic-oauth", format: FormatAnthropicOAuth, wireFormat: llm.FormatAnthropic, defaultBaseURL: "https://api.anthropic.com", defaultModel: "claude-opus-4-8", stripSuffix: "/v1/messages", oauthProvider: "anthropic", keyless: true, useBearerAuth: true, extraHeaders: map[string]string{"anthropic-beta": "oauth-2025-04-20"}},
	{name: "opencode-zen", format: FormatOpenCodeZen, wireFormat: llm.FormatOpenAI, defaultBaseURL: DefaultOpenCodeZenBaseURL, defaultModel: "claude-sonnet-4-6", stripSuffix: "/chat/completions"},
	{name: "opencode-go", format: FormatOpenCodeGo, wireFormat: llm.FormatOpenAI, defaultBaseURL: DefaultOpenCodeGoBaseURL, defaultModel: "deepseek-v3.2", stripSuffix: "/chat/completions"},
	{name: "opendesign", format: FormatOpenDesign, wireFormat: llm.FormatOpenAI, defaultBaseURL: DefaultOpenDesignBaseURL, defaultModel: "claude-sonnet-4-6", stripSuffix: "/chat/completions"},
	{name: "devin", format: FormatDevin, wireFormat: llm.FormatDevin, defaultBaseURL: llm.DevinDefaultBaseURL, defaultModel: llm.DevinDefaultModel, oauthProvider: oauth.ProviderDevin, keyless: true},
	{name: "antigravity-cli", format: FormatAntigravity, wireFormat: llm.FormatAntigravity, defaultBaseURL: llm.AgyDefaultBaseURL, defaultModel: llm.AgyDefaultModel, oauthProvider: oauth.ProviderAntigravity, keyless: true},
	{name: "claude-cli", format: FormatClaudeCLI, wireFormat: llm.FormatClaudeCLI, defaultBaseURL: llm.ClaudeCLIDefaultBaseURL, defaultModel: llm.ClaudeCLIDefaultModel, oauthProvider: oauth.ProviderClaudeCLI, keyless: true},
	{name: "qoder-cli", format: FormatQoderCLI, wireFormat: llm.FormatQoderCLI, defaultBaseURL: llm.QoderCLIDefaultBaseURL, defaultModel: llm.QoderCLIDefaultModel, oauthProvider: oauth.ProviderQoderCLI, keyless: true},
}

func specByName(name string) providerSpec {
	for _, s := range providerSpecs {
		if s.name == name {
			return s
		}
	}
	return providerSpecs[0]
}

func specByFormat(f llm.Format) providerSpec {
	for _, s := range providerSpecs {
		if s.format == f {
			return s
		}
	}
	return providerSpecs[0]
}

func isOpenCodeEndpoint(format llm.Format, baseURL string) bool {
	return format == FormatOpenCodeZen || format == FormatOpenCodeGo || strings.Contains(strings.ToLower(baseURL), "opencode.ai")
}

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

func (c Config) NeedsAPIKey() bool     { return !specByFormat(c.Format).keyless }
func (c Config) OAuthProvider() string { return specByFormat(c.Format).oauthProvider }
func (c Config) Provider() string      { return specByFormat(c.Format).name }

func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	return min(max(k, minWindowK), maxWindowK) * 1000
}

func (c Config) ContextWindowTokens() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	return min(k, maxWindowK) * 1000
}

const (
	defaultMaxToolOutputChars = 4500
	defaultMicroCompactRatio  = 0.35
	defaultMicroCompactBatch  = 3
	defaultMicroStaleMaxChars = 10000
	defaultMicroKeepRecent    = 2
	defaultSummaryMaxTokens   = 4096
	defaultCompactWindowCapK  = 96
	maxDynamicCompactWindowK  = 180
)

var defaultToolOutputCaps = map[string]int{
	"Read":                         12000,
	"traffic_get":                  12000,
	"mcp__secrag__kb_read_section": 12000,
	"node_detail":                  10000,
	"get_worker_output":            10000,
}

func toolOutputCaps() map[string]int {
	if _, ok := parseEnvInt("ARTEX_MAX_TOOL_OUTPUT_CHARS", defaultMaxToolOutputChars); ok {
		return nil
	}
	return defaultToolOutputCaps
}

func promptCacheEnabled() bool           { return !isFalsy(os.Getenv("ARTEX_PROMPT_CACHE")) }
func openAICacheControlEnabled() bool    { return isTruthy(os.Getenv("ARTEX_OPENAI_CACHE_CONTROL")) }
func stripOldReasoningEnabled() bool     { return !isFalsy(os.Getenv("ARTEX_STRIP_OLD_REASONING")) }
func stripOldReasoningForced() bool      { return isTruthy(os.Getenv("ARTEX_STRIP_OLD_REASONING")) }
func compactToolInputsEnabled() bool     { return !isFalsy(os.Getenv("ARTEX_COMPACT_TOOL_INPUTS")) }
func workerCompactOverviewEnabled() bool { return !isFalsy(os.Getenv("ARTEX_WORKER_COMPACT_OVERVIEW")) }
func workerGraphSliceEnabled() bool      { return !isFalsy(os.Getenv("ARTEX_WORKER_GRAPH_SLICE")) }
func cleanSlateCheckpointEnabled() bool  { return !isFalsy(os.Getenv("ARTEX_CLEAN_SLATE_CHECKPOINT")) }

func promptCacheTTL() string {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_PROMPT_CACHE_TTL"))); v {
	case "1h", "5m":
		return v
	}
	return ""
}

func openAICacheRetention() string {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_OPENAI_CACHE_RETENTION"))); v {
	case "24h", "in_memory":
		return v
	}
	return ""
}

func parseEnvInt(key string, def int) (int, bool) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def, false
	}
	return n, true
}

func maxToolOutputChars() int {
	n, ok := parseEnvInt("ARTEX_MAX_TOOL_OUTPUT_CHARS", defaultMaxToolOutputChars)
	if ok && n <= 0 {
		return 0
	}
	return n
}

func microCompactRatio() float64 {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_MICRO_COMPACT_RATIO")); raw != "" {
		if r, err := strconv.ParseFloat(raw, 64); err == nil && r > 0 && r < 0.95 {
			return r
		}
	}
	return defaultMicroCompactRatio
}

func microCompactBatch() int {
	if n, ok := parseEnvInt("ARTEX_MICRO_COMPACT_BATCH", defaultMicroCompactBatch); ok && n >= 0 {
		return n
	}
	return defaultMicroCompactBatch
}

func microStaleMaxChars() int {
	n, ok := parseEnvInt("ARTEX_MICRO_COMPACT_STALE_CHARS", defaultMicroStaleMaxChars)
	if ok && n <= 0 {
		return 0
	}
	return n
}

func microKeepRecent() int {
	if n, ok := parseEnvInt("ARTEX_MICRO_KEEP_RECENT", defaultMicroKeepRecent); ok && n >= 1 {
		return n
	}
	return defaultMicroKeepRecent
}

func isTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

func microCacheTTLFor(tailTTL string) time.Duration {
	if !promptCacheEnabled() {
		return 0
	}
	if n, ok := parseEnvInt("ARTEX_MICRO_CACHE_TTL_SEC", 0); ok {
		if n <= 0 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
	if strings.EqualFold(strings.TrimSpace(tailTTL), "1h") {
		return time.Hour
	}
	return 5 * time.Minute
}

func compactionConfig(windowTokens int) *compaction.Config {
	return compactionConfigWithSpill(windowTokens, "")
}

func effectiveCompactWindow(windowTokens int) int {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	if k, ok := parseEnvInt("ARTEX_COMPACT_WINDOW_CAP_K", defaultCompactWindowCapK); ok {
		if k <= 0 {
			return windowTokens
		}
		capTok := min(max(k, minWindowK), maxWindowK) * 1000
		if capTok < windowTokens {
			return capTok
		}
		return windowTokens
	}
	dynCap := min(max(int(float64(windowTokens)*0.75), defaultCompactWindowCapK*1000), maxDynamicCompactWindowK*1000)
	if dynCap < windowTokens {
		return dynCap
	}
	return windowTokens
}

func compactionConfigWithSpill(windowTokens int, spillDir string) *compaction.Config {
	windowTokens = effectiveCompactWindow(windowTokens)
	return &compaction.Config{
		ContextWindow: windowTokens, MicroThresholdRatio: microCompactRatio(),
		MicroKeepRecent: microKeepRecent(), MicroBatchInterval: microCompactBatch(),
		MicroStaleMaxChars: microStaleMaxChars(), MicroSpillDir: spillDir, OnMicroSpill: ShareSpillDir,
		ExtraCompactableTools: artexCompactableTools, CustomSummaryPrompt: pentestCompactPrompt,
		SummaryMaxTokens:      defaultSummaryMaxTokens,
		CompactToolInputs:     compactToolInputsEnabled(),
		SpeculativePreCompact: strings.TrimSpace(os.Getenv("ARTEX_SPECULATIVE_COMPACT")) != "0",
	}
}

// FromEnv resolves the LLM provider config from environment variables.
func FromEnv() (Config, bool) {
	prov := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_LLM_PROVIDER")))
	anthKey, oaiKey := os.Getenv("ANTHROPIC_API_KEY"), os.Getenv("OPENAI_API_KEY")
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
		Stream:  !isFalsy(os.Getenv("ARTEX_LLM_STREAM")),
	}
	switch prov {
	case "openai":
		c.Format, c.APIKey = llm.FormatOpenAI, oaiKey
	case "openai-responses":
		c.Format, c.APIKey = llm.FormatOpenAIResponses, oaiKey
	case "ollama":
		c.Format, c.BaseURL = FormatOllama, normalizeOllamaBaseURL(c.BaseURL)
	case "opendesign":
		c.Format = FormatOpenDesign
		c.APIKey = os.Getenv("OPENDESIGN_API_KEY")
		if c.APIKey == "" {
			c.APIKey = oaiKey
		}
		if c.BaseURL == "" {
			c.BaseURL = DefaultOpenDesignBaseURL
		}
	case "qoder-cli":
		c.Format, c.BaseURL = FormatQoderCLI, llm.QoderCLIDefaultBaseURL
	default:
		c.Format, c.APIKey = llm.FormatAnthropic, anthKey
	}
	if c.Model == "" {
		c.Model = specByFormat(c.Format).defaultModel
	}
	if c.APIKey == "" && c.NeedsAPIKey() {
		return Config{}, false
	}
	return c, true
}

// ConfigFrom builds a Config from UI-provided strings.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	spec := specByName(strings.TrimSpace(provider))
	c := Config{
		Format:  spec.format,
		Model:   strings.TrimSpace(model),
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true,
	}
	if spec.format == FormatOllama {
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
	} else {
		if spec.stripSuffix != "" {
			c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, spec.stripSuffix), "/")
		}
		if c.BaseURL == "" {
			c.BaseURL = spec.defaultBaseURL
		}
	}
	if c.Model == "" {
		c.Model = spec.defaultModel
	}
	return c
}

const defaultMidStreamRetries = 2

func resolveMidStreamRetry(fn func() (int, time.Duration)) (retries int, backoff time.Duration, fixed bool) {
	if fn == nil {
		return defaultMidStreamRetries, 0, false
	}
	attempts, interval := fn()
	if attempts < 0 {
		return 0, 0, false
	}
	if attempts == 0 {
		retries = defaultMidStreamRetries
	} else {
		retries = attempts
	}
	if interval > 0 {
		return retries, interval, true
	}
	return retries, 0, false
}

// NewProvider builds an llm.Provider from the config.
func (c Config) NewProvider() (llm.Provider, error) {
	spec := specByFormat(c.Format)
	wireFormat := c.Format
	if spec.format == c.Format {
		wireFormat = spec.wireFormat
	}
	baseURL, apiKey := c.BaseURL, c.APIKey
	if strings.TrimSpace(baseURL) == "" && spec.defaultBaseURL != "" {
		baseURL = spec.defaultBaseURL
	}
	if c.Format == FormatOllama && strings.TrimSpace(apiKey) == "" {
		apiKey = ollamaPlaceholderKey
	}
	useBearerAuth, toolsAsInputItem, extraHeaders := spec.useBearerAuth, spec.toolsAsInputItem, spec.extraHeaders

	sessionHeaderKey, fallbackSessionID := strings.TrimSpace(c.SessionHeaderKey), ""
	if isOpenCodeEndpoint(c.Format, baseURL) {
		if sessionHeaderKey == "" {
			sessionHeaderKey = DefaultOpenCodeSessionHeader
		}
		fallbackSessionID = "artex-" + transcript.NewSessionID()
	}
	var client *http.Client
	if c.HTTPClient != nil {
		base := c.HTTPClient.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		cloned := *c.HTTPClient
		cloned.Transport = quotaAwareTransport{
			base:              base,
			sessionHeaderKey:  strings.TrimSpace(sessionHeaderKey),
			fallbackSessionID: strings.TrimSpace(fallbackSessionID),
			userAgent:         strings.TrimSpace(c.UserAgent),
		}
		cloned.CheckRedirect = safeProviderCheckRedirect(c.HTTPClient.CheckRedirect)
		client = &cloned
	} else {
		var err error
		client, err = quotaAwareHTTPClientMode(c.Proxy, sessionHeaderKey, fallbackSessionID, c.UserAgent, !c.Stream)
		if err != nil {
			return nil, err
		}
	}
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
						Access: cred.AccessToken, Refresh: cred.RefreshToken,
						ExpiresMS: cred.ExpiresAt * 1000, Email: cred.AccountHint, AccountID: cred.IDToken,
					}, nil
				}
			}
		}
	}
	lc := llm.Config{
		Format: wireFormat, BaseURL: baseURL, APIKey: apiKey, Model: c.Model, Proxy: c.Proxy,
		HTTPClient: client, TokenFunc: tokenFunc, AgyCredFunc: agyCredFunc,
		UseBearerAuth: useBearerAuth, ExtraHeaders: extraHeaders, ToolsAsInputItem: toolsAsInputItem,
		ThinkingType: c.ThinkingType, ThinkingBudget: c.ThinkingBudget, ThinkingDisplay: c.ThinkingDisplay,
		ReasoningEffort: c.ReasoningEffort, MaxTokensField: c.MaxTokensField,
		MaxRetries: c.Retry.ConnectAttempts, RetryInterval: c.Retry.ConnectInterval,
		EmptyResponseRetries: c.Retry.EmptyAttempts, EmptyResponseInterval: c.Retry.EmptyInterval,
	}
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
		lowURL := strings.ToLower(lc.BaseURL)
		lc.OpenAICacheControl = openAICacheControlEnabled() ||
			(!isFalsy(os.Getenv("ARTEX_OPENAI_CACHE_CONTROL")) && lc.Format == llm.FormatOpenAI &&
				(strings.Contains(lowURL, "openrouter.ai") || strings.Contains(lowURL, "opencode.ai") || strings.Contains(lowURL, "open-design.ai")) &&
				strings.Contains(strings.ToLower(lc.Model), "claude"))
		lc.StripOldReasoning = stripOldReasoningEnabled()
		lc.PreserveCachedReasoning = on && !stripOldReasoningForced()
	}
	return llm.NewProvider(lc)
}

func IsQuotaExhaustedMessage(message string) bool { return llm.IsQuotaExhaustedMessage(message) }

type quotaAwareTransport struct {
	base              http.RoundTripper
	sessionHeaderKey  string
	fallbackSessionID string
	userAgent         string
}

func (t quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.sessionHeaderKey != "" {
		sid := transcript.SessionHeaderIDFrom(req.Context())
		if sid == "" {
			sid = t.fallbackSessionID
		}
		if sid != "" {
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	if t.userAgent != "" {
		req.Header.Set("User-Agent", t.userAgent)
	}
	capt := llmrec.CaptureFrom(req.Context())
	if capt != nil {
		capt.SetRequest(requestBodySnapshot(req))
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)
	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr == nil && IsQuotaExhaustedMessage(string(body)) {
		resp.StatusCode, resp.Status = http.StatusPaymentRequired, "402 Payment Required"
	}
	return resp, nil
}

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

var sharedLLMTransports sync.Map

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
	transport.MaxIdleConns, transport.MaxIdleConnsPerHost = 256, 64
	transport.IdleConnTimeout, transport.TLSHandshakeTimeout = 5*time.Minute, 5*time.Second
	transport.ReadBufferSize, transport.WriteBufferSize = 64<<10, 64<<10
	transport.ResponseHeaderTimeout = streamingResponseHeaderTimeout
	if nonStreaming {
		transport.ResponseHeaderTimeout = nonStreamingResponseHeaderTimeout
	}
	transport.ForceAttemptHTTP2 = true
	transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 5 * time.Second}
	if proxy == "" {
		transport.Proxy = nil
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
	return &http.Client{
		Transport: quotaAwareTransport{
			base: transport, sessionHeaderKey: strings.TrimSpace(sessionHeaderKey),
			fallbackSessionID: strings.TrimSpace(fallbackSessionID), userAgent: strings.TrimSpace(userAgent),
		},
		CheckRedirect: safeProviderCheckRedirect(nil),
	}, nil
}

func redirectEffectivePort(u *url.URL) (int, bool) {
	if u == nil {
		return 0, false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return n, err == nil && n >= 1 && n <= 65535
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80, true
	case "https":
		return 443, true
	default:
		return 0, false
	}
}

func sameRedirectOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	ha := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Hostname())), ".")
	hb := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(b.Hostname())), ".")
	if ha == "" || ha != hb {
		return false
	}
	pa, okA := redirectEffectivePort(a)
	pb, okB := redirectEffectivePort(b)
	return okA && okB && pa == pb
}

func safeProviderCheckRedirect(nextCheck func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if nextCheck != nil {
			if err := nextCheck(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if len(via) > 0 {
			for _, prev := range via {
				if strings.EqualFold(prev.URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
					return fmt.Errorf("refusing redirect downgrade from https to http")
				}
			}
			orig := via[0].URL
			crossOrigin := !sameRedirectOrigin(orig, req.URL)
			for i := 1; !crossOrigin && i < len(via); i++ {
				crossOrigin = !sameRedirectOrigin(orig, via[i].URL)
			}
			if crossOrigin {
				for _, h := range []string{"Authorization", "x-api-key", "Proxy-Authorization", "Cookie"} {
					req.Header.Del(h)
				}
			}
		}
		return nil
	}
}

const MaxUserAgentLen = 256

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

func clipBody(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return "(empty)"
	}
	const maxLen = 4096
	if len(s) > maxLen {
		return s[:maxLen] + fmt.Sprintf("…(truncated, %d bytes total)", len(s))
	}
	return s
}

// ShutdownProviderSessions terminates any stateful CLI provider subprocesses
// pooled under sessionID (both antigravity-cli and claude-cli).
func ShutdownProviderSessions(sessionID string) {
	llm.ShutdownAntigravitySession(sessionID)
	llm.ShutdownClaudeCLISession(sessionID)
}

func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	prov, err := c.NewProvider()
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctx, capt := llmrec.NewCapture(ctx)
	defer logTestConnection(c, capt)
	testSessionID := "conntest-" + transcript.NewSessionID()
	ctx = transcript.WithSessionID(ctx, testSessionID)
	defer ShutdownProviderSessions(testSessionID)
	start := time.Now()
	reply, err := agentcore.Run(ctx, agentcore.Options{
		Provider: prov, SessionID: testSessionID,
		SystemPrompt:   []string{"You are a connection test. Just output the two characters OK — no thinking, no explanation, nothing else."},
		Tools:          []actool.CoreTool{},
		PermissionMode: acperm.ModeBypass, MaxTurns: 1, MaxTokens: 64, Thinking: "disabled", ReasoningEffort: "low", NonStreaming: !c.Stream,
	}, "ping")
	lat := time.Since(start)
	if err != nil {
		return lat, "", err
	}
	if reply = strings.TrimSpace(reply); reply == "" {
		return lat, "", fmt.Errorf("the model returned no content (the request went through, but no text was returned)")
	}
	return lat, reply, nil
}
