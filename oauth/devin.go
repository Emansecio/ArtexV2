package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	ProviderDevin = "devin"

	devinAuthorizeURL = "https://app.devin.ai/auth/cli/continue"
	devinTokenURL     = "https://api.devin.ai/auth/cli/token"
	devinCallbackPath = "/callback"
	devinCallbackPort = 59653

	devinFallbackLifetimeSec = 365 * 24 * 3600
	devinExpirySkewSec       = 5 * 60
)

func (m *Manager) buildDevinAuthURL(redirectURI, verifier, state string) string {
	return buildPKCEAuthURL(devinAuthorizeURL, url.Values{
		"redirect_uri": {redirectURI},
		"state":        {state},
		"prompt":       {"select_account"},
	}, verifier)
}

func (m *Manager) exchangeDevin(ctx context.Context, code, verifier string) (*Credential, error) {
	payload, err := json.Marshal(map[string]string{"code": code, "code_verifier": verifier})
	if err != nil {
		return nil, err
	}
	resp, body, err := m.postToken(ctx, m.devinTokenURL, devinTokenURL, "application/json", payload, 64*1024, "devin token")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if isTransientHTTPStatus(resp.StatusCode) {
			return nil, transientHTTPError("devin oauth", resp, "", "")
		}
		return nil, fmt.Errorf("devin oauth failed (%d)", resp.StatusCode)
	}
	var res struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, errors.New("devin token response is invalid")
	}
	tok := strings.TrimSpace(res.Token)
	if tok == "" {
		return nil, errors.New("devin token response is incomplete")
	}
	now := time.Now().Unix()
	email, sub, exp, ok := decodeJWTClaims(tok)
	expiresAt := now + devinFallbackLifetimeSec
	if ok && exp > 0 {
		if exp > devinExpirySkewSec {
			expiresAt = exp - devinExpirySkewSec
		} else {
			expiresAt = exp
		}
	}
	return &Credential{
		Provider:    ProviderDevin,
		AccessToken: tok,
		AccountHint: firstNonEmpty(email, sub, "Devin"),
		ExpiresAt:   expiresAt,
		UpdatedAt:   now,
	}, nil
}
