package oauth

import (
	"context"
	"net/url"
	"strings"
	"time"
)

// Anthropic OAuth flow for Claude Pro / Max / Claude Code subscriptions.
const (
	ProviderAnthropic = "anthropic"

	anthropicClientID     = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
	anthropicAuthorizeURL = "https://claude.ai/oauth/authorize"
	anthropicTokenURL     = "https://platform.claude.com/v1/oauth/token"
	anthropicCallbackPath = "/callback"
	anthropicScopes       = "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload"
)

// AnthropicOAuthBetaHeader is the beta header required when authenticating
// Anthropic Messages/Models requests with an OAuth Bearer access token.
const AnthropicOAuthBetaHeader = "oauth-2025-04-20"

func (m *Manager) buildAnthropicAuthURL(redirectURI, verifier string) string {
	return buildPKCEAuthURL(anthropicAuthorizeURL, url.Values{
		"code": {"true"}, "client_id": {anthropicClientID},
		"redirect_uri": {redirectURI}, "scope": {anthropicScopes}, "state": {verifier},
	}, verifier)
}

func (m *Manager) exchangeAnthropic(ctx context.Context, payload map[string]any, prev *Credential) (*Credential, error) {
	body, err := m.exchangeOAuth(ctx, m.anthropicTokenURL, anthropicTokenURL, "anthropic oauth", payload)
	if err != nil {
		return nil, err
	}
	hint := ""
	if body.Account != nil {
		hint = strings.TrimSpace(body.Account.EmailAddress)
	}
	now := time.Now().Unix()
	return &Credential{
		Provider:     ProviderAnthropic,
		ClientID:     anthropicClientID,
		AccessToken:  body.AccessToken,
		RefreshToken: fallbackStr(body.RefreshToken, prev, func(c *Credential) string { return c.RefreshToken }),
		AccountHint:  fallbackStr(hint, prev, func(c *Credential) string { return c.AccountHint }),
		Scopes:       anthropicScopes,
		ExpiresAt:    now + defaultExpiresIn(body.ExpiresIn),
		UpdatedAt:    now,
	}, nil
}

// ParseManualInput extracts code and optional state from a pasted redirect URL,
// `code#state` token, query string, or bare code.
func ParseManualInput(input string) (code, state string) {
	v := strings.TrimSpace(input)
	if v == "" {
		return "", ""
	}
	if u, err := url.Parse(v); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Query().Get("code"), u.Query().Get("state")
	}
	if c, s, ok := strings.Cut(v, "#"); ok {
		return strings.TrimSpace(c), strings.TrimSpace(s)
	}
	if strings.Contains(v, "code=") {
		if q, err := url.ParseQuery(strings.TrimPrefix(v, "?")); err == nil {
			return q.Get("code"), q.Get("state")
		}
	}
	return v, ""
}
