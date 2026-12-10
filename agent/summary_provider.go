package agent

import (
	"context"
	"log"
	"os"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// OAuthSource supplies OAuth access tokens for providers that authenticate via OAuth.
type OAuthSource interface {
	AccessToken(ctx context.Context, provider string, forceRefresh bool) (string, error)
}

var (
	summaryEnvFallbackMu sync.RWMutex
	summaryEnvFallback   func(string) string
)

// SetSummaryEnvFallback registers a fallback lookup function used when os.Getenv
// returns empty for a summary LLM env var (e.g., after startup secret env scrubbing).
func SetSummaryEnvFallback(fn func(string) string) {
	summaryEnvFallbackMu.Lock()
	summaryEnvFallback = fn
	summaryEnvFallbackMu.Unlock()

	summaryProvMu.Lock()
	summaryProv = struct {
		key   string
		p     llm.Provider
		model string
		ok    bool
	}{}
	summaryProvMu.Unlock()
}

func summaryGetenv(k string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	summaryEnvFallbackMu.RLock()
	fn := summaryEnvFallback
	summaryEnvFallbackMu.RUnlock()
	if fn != nil {
		return strings.TrimSpace(fn(k))
	}
	return ""
}

var summaryProvMu sync.Mutex
var summaryProv struct {
	key   string
	p     llm.Provider
	model string
	ok    bool
}

func summaryEnvKey() string {
	var parts [12]string
	for i, k := range [...]string{
		"ARTEX_SUMMARY_LLM_MODEL", "ARTEX_SUMMARY_LLM_PROVIDER", "ARTEX_LLM_PROVIDER",
		"ARTEX_SUMMARY_LLM_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
		"OPENCODE_API_KEY", "OPENCODE_ZEN_API_KEY", "OPENCODE_GO_API_KEY",
		"ARTEX_SUMMARY_LLM_BASE_URL", "ARTEX_SUMMARY_LLM_PROXY", "ARTEX_LLM_PROXY",
	} {
		parts[i] = summaryGetenv(k)
	}
	return strings.Join(parts[:], "\x00")
}

// SummaryProviderFromEnv resolves and memoizes the optional dedicated summary LLM provider.
func SummaryProviderFromEnv() (llm.Provider, string, bool) {
	return SummaryProviderFromEnvWithOAuth(nil)
}

// SummaryProviderFromEnvWithOAuth resolves the optional dedicated summary LLM provider,
// wiring oauthSource when the selected provider authenticates via OAuth.
func SummaryProviderFromEnvWithOAuth(oauthSource OAuthSource) (llm.Provider, string, bool) {
	envKey := summaryEnvKey()
	oauthTag := "noauth"
	if oauthSource != nil {
		if checker, ok := oauthSource.(interface{ IsConnected(string) bool }); ok {
			prov := strings.ToLower(summaryGetenv("ARTEX_SUMMARY_LLM_PROVIDER"))
			if prov == "" {
				prov = strings.ToLower(summaryGetenv("ARTEX_LLM_PROVIDER"))
			}
			spec := specByName(prov)
			if spec.oauthProvider != "" {
				if checker.IsConnected(spec.oauthProvider) {
					oauthTag = "oauth:" + spec.oauthProvider + ":on"
				} else {
					oauthTag = "oauth:" + spec.oauthProvider + ":off"
				}
			}
		} else {
			oauthTag = "oauth:present"
		}
	}
	key := envKey + "\x00" + oauthTag
	summaryProvMu.Lock()
	defer summaryProvMu.Unlock()
	if summaryProv.key == key && (summaryProv.ok || oauthSource == nil) {
		return summaryProv.p, summaryProv.model, summaryProv.ok
	}
	p, model, ok := resolveSummaryProvider(oauthSource)
	if ok || oauthSource == nil {
		summaryProv = struct {
			key   string
			p     llm.Provider
			model string
			ok    bool
		}{key, p, model, ok}
	}
	return p, model, ok
}

func resolveSummaryProvider(oauthSource OAuthSource) (llm.Provider, string, bool) {
	env := summaryGetenv
	model := env("ARTEX_SUMMARY_LLM_MODEL")
	if model == "" {
		return nil, "", false
	}
	prov := strings.ToLower(env("ARTEX_SUMMARY_LLM_PROVIDER"))
	if prov == "" {
		prov = strings.ToLower(env("ARTEX_LLM_PROVIDER"))
	}
	if prov == "anthropic-oauth" {
		log.Printf("[summary-llm] provider %q has been removed; use %q or %q instead; falling back to task provider", prov, "claude-cli", "anthropic")
		return nil, "", false
	}
	apiKey := env("ARTEX_SUMMARY_LLM_API_KEY")
	if prov == "" {
		if env("ANTHROPIC_API_KEY") == "" && env("OPENAI_API_KEY") != "" {
			prov = "openai"
		} else {
			prov = "anthropic"
		}
	}
	if apiKey == "" {
		switch prov {
		case "openai", "openai-responses":
			apiKey = env("OPENAI_API_KEY")
		case "opencode-zen":
			apiKey = firstNonEmptyEnv("OPENCODE_ZEN_API_KEY", "OPENCODE_API_KEY")
		case "opencode-go":
			apiKey = firstNonEmptyEnv("OPENCODE_GO_API_KEY", "OPENCODE_API_KEY")
		case "opendesign":
			apiKey = firstNonEmptyEnv("OPENDESIGN_API_KEY", "OPENAI_API_KEY")
		case "ollama", "chatgpt", "devin", "antigravity-cli", "claude-cli", "qoder-cli":
		default:
			apiKey = env("ANTHROPIC_API_KEY")
		}
	}
	proxy := env("ARTEX_SUMMARY_LLM_PROXY")
	if proxy == "" {
		proxy = env("ARTEX_LLM_PROXY")
	}
	cfg := ConfigFrom(prov, model, env("ARTEX_SUMMARY_LLM_BASE_URL"), apiKey, proxy)
	cfg.ThinkingType, cfg.Stream = "disabled", false
	if oauthProv := cfg.OAuthProvider(); oauthProv != "" {
		if oauthSource == nil {
			log.Printf("[summary-llm] ARTEX_SUMMARY_LLM_MODEL=%q uses OAuth provider %q without OAuth source; falling back to task provider", model, cfg.Provider())
			return nil, "", false
		}
		if checker, ok := oauthSource.(interface{ IsConnected(string) bool }); ok && !checker.IsConnected(oauthProv) {
			return nil, "", false
		}
		cfg.OAuthSource = oauthSource
	}
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		log.Printf("[summary-llm] ARTEX_SUMMARY_LLM_MODEL=%q configured without API key for provider %q; falling back to task provider", model, cfg.Provider())
		return nil, "", false
	}
	p, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[summary-llm] failed to build summary provider (%s/%s): %v; falling back to task provider", cfg.Provider(), cfg.Model, err)
		return nil, "", false
	}
	return p, cfg.Model, true
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := summaryGetenv(k); v != "" {
			return v
		}
	}
	return ""
}
