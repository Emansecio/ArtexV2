package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestConfigUsesThinkingAdaptive(t *testing.T) {
	if !configUsesThinking(agent.Config{ThinkingType: "adaptive"}) {
		t.Fatal("expected configUsesThinking to return true for adaptive thinking")
	}
	if configUsesThinking(agent.Config{ThinkingType: "disabled", ReasoningEffort: "high"}) {
		t.Fatal("expected configUsesThinking to return false when explicitly disabled")
	}
}

func TestValidateProfileThinkingCoversClaudeCLI(t *testing.T) {
	err := validateProfileThinking(&db.LLMProfile{
		Format:         "claude-cli",
		Model:          "claude-opus-4-6",
		ThinkingType:   "enabled",
		ThinkingBudget: 512,
	})
	if err == nil || !strings.Contains(err.Error(), "1024") {
		t.Fatalf("expected claude-cli invalid thinking budget error, got %v", err)
	}
}

func TestIsOriginAllowedWithSchemeExtensionAllowlist(t *testing.T) {
	t.Setenv("ARTEX_ALLOWED_ORIGINS", "chrome-extension://abcdefghijklmnop,file:///etc/passwd,javascript://evil")
	if !isOriginAllowedWithScheme("chrome-extension://abcdefghijklmnop", "127.0.0.1:8787", "http") {
		t.Fatal("expected listed chrome-extension origin to be allowed")
	}
	if isOriginAllowedWithScheme("chrome-extension://otherextensionid", "127.0.0.1:8787", "http") {
		t.Fatal("expected unlisted chrome-extension origin to be rejected")
	}
	if isOriginAllowedWithScheme("file:///etc/passwd", "127.0.0.1:8787", "http") {
		t.Fatal("expected file:// scheme to remain rejected even if present in ARTEX_ALLOWED_ORIGINS")
	}
	if isOriginAllowedWithScheme("javascript://evil", "127.0.0.1:8787", "http") {
		t.Fatal("expected javascript:// scheme to remain rejected even if present in ARTEX_ALLOWED_ORIGINS")
	}
}

func TestPgSaveProfileRejectsAnthropicOAuth(t *testing.T) {
	s := &Server{m: &Manager{pg: &db.DB{}}}
	req := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", strings.NewReader(`{"name":"legacy","format":"anthropic-oauth","model":"claude-sonnet-4-6"}`))
	w := httptest.NewRecorder()
	s.pgSaveProfile(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting anthropic-oauth profile save, got %d body=%s", w.Code, w.Body.String())
	}
}
