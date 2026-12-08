package agent

import (
	"context"
	"testing"
)

type stubSummaryOAuth struct {
	connected bool
}

func (s stubSummaryOAuth) IsConnected(string) bool { return s.connected }
func (s stubSummaryOAuth) AccessToken(context.Context, string, bool) (string, error) {
	return "stub-token", nil
}

func TestSummaryProviderFromEnvSupportsOpenCodeAndOAuth(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ARTEX_SUMMARY_LLM_API_KEY", "")
	t.Setenv("ARTEX_SUMMARY_LLM_MODEL", "claude-sonnet-4-6")
	t.Setenv("ARTEX_SUMMARY_LLM_PROVIDER", "opencode-zen")
	t.Setenv("OPENCODE_ZEN_API_KEY", "zen-secret")

	p, model, ok := SummaryProviderFromEnvWithOAuth(nil)
	if !ok || p == nil || model != "claude-sonnet-4-6" {
		t.Fatalf("expected opencode-zen summary provider via OPENCODE_ZEN_API_KEY, got ok=%v model=%q p=%v", ok, model, p)
	}

	// OAuth provider (chatgpt) should fail while disconnected and succeed once connected without stale cache poisoning.
	t.Setenv("ARTEX_SUMMARY_LLM_PROVIDER", "chatgpt")
	t.Setenv("ARTEX_SUMMARY_LLM_MODEL", "gpt-5.4")
	if p, _, ok := SummaryProviderFromEnvWithOAuth(stubSummaryOAuth{connected: false}); ok || p != nil {
		t.Fatalf("expected disconnected OAuth summary provider to return false, got ok=%v", ok)
	}
	if p, model, ok := SummaryProviderFromEnvWithOAuth(stubSummaryOAuth{connected: true}); !ok || p == nil || model != "gpt-5.4" {
		t.Fatalf("expected connected OAuth summary provider to succeed after login, got ok=%v model=%q", ok, model)
	}
}
