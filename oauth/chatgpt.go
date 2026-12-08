package oauth

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"
)

// OpenAI "Sign in with ChatGPT" token-sharing flow.
const (
	ProviderChatGPT = "chatgpt"

	chatGPTAuthorizeURL = "https://auth.openai.com/api/accounts/authorize"
	chatGPTTokenURL     = "https://auth.openai.com/api/accounts/oauth/token"
	chatGPTResource     = "https://api.openai.com/v1"
	chatGPTDirectScope  = "chatgpt.tokens.use.direct"
	chatGPTScope        = "openid profile email offline_access resource.invoke " + chatGPTDirectScope
	chatGPTCallbackPath = "/auth/callback"
	chatGPTHostIDKey    = "oauth.chatgpt.host_id"
)

func (m *Manager) chatGPTHostID() string {
	if m.store != nil {
		if id, ok, err := m.store.GetSetting(chatGPTHostIDKey); err == nil && ok && strings.TrimSpace(id) != "" {
			return strings.TrimSpace(id)
		}
	}
	id := RandomToken()
	if m.store != nil {
		_ = m.store.SetSetting(chatGPTHostIDKey, id)
	}
	return id
}

func (m *Manager) buildChatGPTAuthURL(redirectURI, verifier, state, reuseClientID string) string {
	q := url.Values{
		"client_id":         {firstNonEmpty(reuseClientID, "dynamic_agent_client")},
		"ext_agent_host_id": {m.chatGPTHostID()},
		"redirect_uri":      {redirectURI},
		"scope":             {chatGPTScope},
		"resource":          {chatGPTResource},
		"state":             {state},
		"nonce":             {RandomToken()},
	}
	if reuseClientID == "" {
		q.Set("agent_name_hint", "Artex")
	}
	return buildPKCEAuthURL(chatGPTAuthorizeURL, q, verifier)
}

func (m *Manager) exchangeChatGPT(ctx context.Context, form url.Values, clientID string, prev *Credential) (*Credential, error) {
	body, err := m.exchangeOAuth(ctx, m.chatGPTTokenURL, chatGPTTokenURL, "chatgpt oauth", form)
	if err != nil {
		return nil, err
	}
	scopes := fallbackStr(body.Scope, prev, func(c *Credential) string { return c.Scopes })
	if !slices.Contains(strings.Fields(scopes), chatGPTDirectScope) {
		return nil, errors.New("account did not grant direct ChatGPT token access (Plus or Pro plan required)")
	}
	idToken := fallbackStr(body.IDToken, prev, func(c *Credential) string { return c.IDToken })
	email, _, _, _ := decodeJWTClaims(idToken)
	now := time.Now().Unix()
	return &Credential{
		Provider:     ProviderChatGPT,
		ClientID:     clientID,
		AccessToken:  body.AccessToken,
		RefreshToken: fallbackStr(body.RefreshToken, prev, func(c *Credential) string { return c.RefreshToken }),
		IDToken:      idToken,
		AccountHint:  email,
		Scopes:       scopes,
		ExpiresAt:    now + defaultExpiresIn(body.ExpiresIn),
		UpdatedAt:    now,
	}, nil
}
