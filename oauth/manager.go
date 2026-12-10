package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type authStatusError struct {
	msg        string
	statusCode int
}

func (e *authStatusError) Error() string { return e.msg }
func (e *authStatusError) Unwrap() error {
	return &llm.HTTPStatusError{Prefix: "oauth", StatusCode: e.statusCode, Body: e.msg}
}

var (
	// ErrNotConnected indicates no OAuth credential is stored for the provider.
	ErrNotConnected error = &authStatusError{msg: "oauth account not connected", statusCode: http.StatusUnauthorized}
	// ErrSessionRevoked indicates the refresh token was revoked (`invalid_grant` / `invalid_client`).
	ErrSessionRevoked error = &authStatusError{msg: "oauth session expired; sign in again in Models & Fallbacks", statusCode: http.StatusUnauthorized}
)

// TransientError wraps retryable network or 5xx/429 errors from the token endpoint.
type TransientError struct{ Err error }

func (e *TransientError) Error() string { return e.Err.Error() }
func (e *TransientError) Unwrap() error { return e.Err }

func isTransientHTTPStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500
}

func isRevokedOAuthError(code string) bool {
	return code == "invalid_grant" || code == "invalid_client" || code == "unauthorized_client"
}

func transientHTTPError(prefix string, resp *http.Response, desc, errCode string) error {
	msg := firstNonEmpty(strings.TrimSpace(desc), strings.TrimSpace(errCode), http.StatusText(resp.StatusCode), fmt.Sprintf("HTTP %d", resp.StatusCode))
	return &TransientError{Err: &llm.HTTPStatusError{
		Prefix: prefix, StatusCode: resp.StatusCode, Body: msg, RetryAfter: llm.ParseRetryAfter(resp.Header),
	}}
}

type oauthTokenResp struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	IDToken          string `json:"id_token"`
	Scope            string `json:"scope"`
	ExpiresIn        int64  `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	Account          *struct {
		EmailAddress string `json:"email_address"`
	} `json:"account"`
}

func (m *Manager) postToken(ctx context.Context, urlOverride, defaultURL, contentType string, body []byte, maxBytes int64, errPrefix string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, firstNonEmpty(urlOverride, defaultURL), bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	wrap := func(suffix string, e error) error {
		if errPrefix != "" {
			e = fmt.Errorf("%s%s: %w", errPrefix, suffix, e)
		}
		return &TransientError{Err: e}
	}
	resp, err := m.httpClient().Do(req)
	if err != nil {
		return nil, nil, wrap(" failed", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return nil, nil, wrap(" body failed", err)
	}
	return resp, raw, nil
}

func (m *Manager) exchangeOAuth(ctx context.Context, urlOverride, defaultURL, prefix string, payload any) (*oauthTokenResp, error) {
	ct, raw, err := "application/json", []byte(nil), error(nil)
	if form, ok := payload.(url.Values); ok {
		ct, raw = "application/x-www-form-urlencoded", []byte(form.Encode())
	} else if raw, err = json.Marshal(payload); err != nil {
		return nil, err
	}
	resp, data, err := m.postToken(ctx, urlOverride, defaultURL, ct, raw, 1<<20, "")
	if err != nil {
		return nil, err
	}
	var body oauthTokenResp
	_ = json.Unmarshal(data, &body)
	if resp.StatusCode != http.StatusOK || body.AccessToken == "" {
		if isTransientHTTPStatus(resp.StatusCode) {
			return nil, transientHTTPError(prefix, resp, body.ErrorDescription, body.Error)
		}
		if body.Error == "invalid_grant" || body.Error == "invalid_client" {
			return nil, ErrSessionRevoked
		}
		return nil, fmt.Errorf("%s rejected: %s", prefix, firstNonEmpty(body.ErrorDescription, body.Error, fmt.Sprintf("HTTP %d", resp.StatusCode)))
	}
	return &body, nil
}

func fallbackStr(val string, prev *Credential, get func(*Credential) string) string {
	if val != "" || prev == nil {
		return val
	}
	return get(prev)
}

func defaultExpiresIn(sec int64) int64 {
	if sec <= 0 {
		return 3600
	}
	return sec
}

func statusState(lastErr string, connected bool) string {
	if lastErr != "" {
		return "error"
	}
	if connected {
		return "connected"
	}
	return "disconnected"
}

func isExpiredNonRefreshable(c *Credential) bool {
	return c.RefreshToken == "" && c.ExpiresAt > 0 && time.Now().Unix() >= c.ExpiresAt
}

// Credential is the persisted OAuth token bundle for one provider account.
type Credential struct {
	Provider     string
	ClientID     string
	AccessToken  string
	RefreshToken string
	IDToken      string
	AccountHint  string
	Scopes       string
	ExpiresAt    int64
	UpdatedAt    int64
}

// Status is the UI-safe view of a provider's OAuth connection state.
type Status struct {
	Provider    string `json:"provider"`
	State       string `json:"state"` // "connected" | "disconnected" | "error"
	Connected   bool   `json:"connected"`
	Pending     bool   `json:"pending"`
	AccountHint string `json:"account_hint,omitempty"`
	ExpiresAt   int64  `json:"expires_at,omitempty"`
	VerifiedAt  int64  `json:"verified_at,omitempty"`
	LastError   string `json:"last_error,omitempty"`
}

// StartResult is returned when a browser OAuth login flow begins.
type StartResult struct {
	Provider           string `json:"provider"`
	AuthURL            string `json:"auth_url"`
	RedirectURI        string `json:"redirect_uri,omitempty"`
	State              string `json:"state,omitempty"`
	ManualRequired     bool   `json:"manual_required,omitempty"`
	BrowserOpenedByCLI bool   `json:"browser_opened_by_cli,omitempty"`
}

// Store is the persistence contract implemented by db.DB.
type Store interface {
	GetOAuthCredential(provider string) (*Credential, error)
	UpsertOAuthCredential(c *Credential) error
	DeleteOAuthCredential(provider string) error
	GetSetting(key string) (string, bool, error)
	SetSetting(key, val string) error
}

type pendingLogin struct {
	provider      string
	verifier      string
	state         string
	redirectURI   string
	reuseClientID string
	cb            *LoopbackCallback
	cancel        context.CancelFunc
	agy           *agyPendingLogin
	claudeCLI     *claudeCLIPendingLogin
	qoderCLI      *qoderCLIPendingLogin
}

func (pl *pendingLogin) closeResources() {
	if pl == nil {
		return
	}
	if pl.cancel != nil {
		pl.cancel()
	}
	pl.cb.Close()
	pl.agy.cleanup()
	pl.claudeCLI.cleanup()
	pl.qoderCLI.cleanup()
}

type refreshFlight struct {
	done      chan struct{}
	cred      *Credential
	fallback  *Credential
	rawErr    error
	refreshed bool
}

func (f *refreshFlight) resolve(forceRefresh bool) (*Credential, error) {
	if f.refreshed && f.cred != nil {
		cp := *f.cred
		return &cp, nil
	}
	var te *TransientError
	if !forceRefresh && f.fallback != nil && f.fallback.ExpiresAt > time.Now().Unix() && errors.As(f.rawErr, &te) && !errors.Is(f.rawErr, ErrSessionRevoked) {
		cp := *f.fallback
		return &cp, nil
	}
	if f.rawErr != nil {
		return nil, f.rawErr
	}
	return nil, ErrNotConnected
}

func waitRefreshFlight(ctx context.Context, flight *refreshFlight, forceRefresh bool) (*Credential, error) {
	select {
	case <-flight.done:
		return flight.resolve(forceRefresh)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Manager coordinates OAuth login, loopback callbacks, and single-flight token
// refresh across all concurrent agents/workers.
type Manager struct {
	store Store
	http  *http.Client

	chatGPTTokenURL   string
	anthropicTokenURL string
	devinTokenURL     string
	agyTokenURL       string

	mu                sync.Mutex
	cached            map[string]*Credential
	loaded            map[string]bool
	lastRefresh       map[string]time.Time
	verifiedAt        map[string]time.Time
	generation        map[string]int
	flights           map[string]*refreshFlight
	pending           map[string]*pendingLogin
	lastErr           map[string]string
	claudeStatus      *llm.ClaudeCLIAuthStatus
	claudeStatusAt    time.Time
	claudeProbeFlight *claudeProbeFlight
	claudeProbeSeq    uint64
	qoderStatus       *llm.QoderCLIAuthStatus
	qoderStatusAt     time.Time
	qoderProbeFlight  *qoderProbeFlight
	qoderProbeSeq     uint64
	refreshOnce       sync.Once
	onLogin           func(provider string)
}

// SetLoginObserver installs a callback invoked after asynchronous OAuth logins
// (loopback callback or CLI login) finish successfully.
func (m *Manager) SetLoginObserver(fn func(provider string)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onLogin = fn
	m.mu.Unlock()
}

func (m *Manager) notifyAsyncLogin(provider string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	fn := m.onLogin
	m.mu.Unlock()
	if fn != nil {
		go fn(provider)
	}
}

// NewManager creates an OAuth manager backed by store.
func NewManager(store Store) *Manager {
	return &Manager{
		store: store, http: &http.Client{Timeout: 30 * time.Second},
		cached: map[string]*Credential{}, loaded: map[string]bool{},
		lastRefresh: map[string]time.Time{}, verifiedAt: map[string]time.Time{},
		generation: map[string]int{}, flights: map[string]*refreshFlight{},
		pending: map[string]*pendingLogin{}, lastErr: map[string]string{},
	}
}

func (m *Manager) httpClient() *http.Client {
	if m.http != nil {
		return m.http
	}
	return http.DefaultClient
}

func (m *Manager) installPending(pl *pendingLogin) {
	m.mu.Lock()
	old := m.pending[pl.provider]
	m.pending[pl.provider] = pl
	delete(m.lastErr, pl.provider)
	m.mu.Unlock()
	old.closeResources()
}

// ValidProvider reports whether provider is a supported OAuth provider key.
func ValidProvider(provider string) bool {
	switch provider {
	case ProviderChatGPT, ProviderAnthropic, ProviderDevin, ProviderAntigravity, ProviderClaudeCLI, ProviderQoderCLI:
		return true
	}
	return false
}

var activeProviders = []string{ProviderChatGPT, ProviderDevin, ProviderAntigravity, ProviderClaudeCLI, ProviderQoderCLI}

// Statuses returns the UI-safe status of all active subscription OAuth/CLI providers.
func (m *Manager) Statuses() []Status {
	out := make([]Status, len(activeProviders))
	for i, p := range activeProviders {
		out[i] = m.StatusOf(p)
	}
	return out
}

// StatusOf returns the UI-safe status for one provider.
func (m *Manager) StatusOf(provider string) Status {
	if provider == ProviderClaudeCLI {
		return m.claudeCLIStatus(context.Background(), false)
	}
	if provider == ProviderQoderCLI {
		return m.qoderCLIStatus(context.Background(), false)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cred := m.loadLocked(provider)
	st := Status{
		Provider:  provider,
		Connected: cred != nil && cred.AccessToken != "",
		Pending:   m.pending[provider] != nil,
		LastError: m.lastErr[provider],
	}
	if vAt := m.verifiedAt[provider]; !vAt.IsZero() {
		st.VerifiedAt = vAt.Unix()
	}
	if cred != nil {
		st.AccountHint, st.ExpiresAt = cred.AccountHint, cred.ExpiresAt
		if isExpiredNonRefreshable(cred) {
			st.Connected = false
			st.LastError = firstNonEmpty(st.LastError, ErrSessionRevoked.Error())
		}
	}
	st.State = statusState(st.LastError, st.Connected)
	return st
}

const verifyCacheTTL = 60 * time.Second

// Verify checks a single provider's persisted credential (refreshing if near
// expiry or expired) with a 60s cache unless force is true.
func (m *Manager) Verify(ctx context.Context, provider string, force bool) Status {
	if !ValidProvider(provider) {
		return Status{Provider: provider, State: "disconnected"}
	}
	if provider == ProviderClaudeCLI {
		return m.claudeCLIStatus(ctx, force)
	}
	if provider == ProviderQoderCLI {
		return m.qoderCLIStatus(ctx, force)
	}
	m.mu.Lock()
	cred, vAt, gen := m.loadLocked(provider), m.verifiedAt[provider], m.generation[provider]
	m.mu.Unlock()

	if cred == nil || cred.AccessToken == "" || (!force && !vAt.IsZero() && time.Since(vAt) < verifyCacheTTL) {
		return m.StatusOf(provider)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	forceRefresh := force && isRefreshableProvider(provider) && cred.RefreshToken != ""
	_, err := m.Credential(vctx, provider, forceRefresh)
	if ctx.Err() != nil {
		return m.StatusOf(provider)
	}
	m.mu.Lock()
	if m.generation[provider] == gen {
		m.lastErr[provider] = ""
		if err != nil {
			m.lastErr[provider] = err.Error()
		}
		m.verifiedAt[provider] = time.Now()
	}
	m.mu.Unlock()
	return m.StatusOf(provider)
}

// VerifyAll verifies all active subscription OAuth/CLI providers concurrently.
func (m *Manager) VerifyAll(ctx context.Context, force bool) []Status {
	out := make([]Status, len(activeProviders))
	var wg sync.WaitGroup
	for i, p := range activeProviders {
		wg.Add(1)
		go func(idx int, prov string) {
			defer wg.Done()
			out[idx] = m.Verify(ctx, prov, force)
		}(i, p)
	}
	wg.Wait()
	return out
}

// IsConnected reports whether provider has a stored OAuth token (or active CLI session).
func (m *Manager) IsConnected(provider string) bool {
	if provider == ProviderClaudeCLI {
		return m.claudeCLIStatus(context.Background(), false).Connected
	}
	if provider == ProviderQoderCLI {
		return m.qoderCLIStatus(context.Background(), false).Connected
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.loadLocked(provider)
	return c != nil && c.AccessToken != "" && !isExpiredNonRefreshable(c)
}

func (m *Manager) loadLocked(provider string) *Credential {
	if m.cached[provider] != nil {
		return m.cached[provider]
	}
	if m.loaded[provider] || m.store == nil {
		return nil
	}
	c, err := m.store.GetOAuthCredential(provider)
	if err != nil {
		return nil // do not pin loaded=true on transient store errors
	}
	m.loaded[provider] = true
	if c != nil && c.AccessToken != "" {
		m.cached[provider] = c
	}
	return m.cached[provider]
}

// StartLogin opens a temporary 127.0.0.1 loopback listener (or spawns the CLI
// login process), builds the authorize URL, and waits asynchronously for completion.
func (m *Manager) StartLogin(provider string) (*StartResult, error) {
	if !ValidProvider(provider) {
		return nil, fmt.Errorf("unsupported oauth provider %q", provider)
	}
	switch provider {
	case ProviderAntigravity:
		return m.startAntigravityLogin()
	case ProviderClaudeCLI:
		return m.startClaudeCLILogin()
	case ProviderQoderCLI:
		return m.startQoderCLILogin()
	}

	verifier, state := RandomToken(), RandomToken()
	host, path, ports := "localhost", anthropicCallbackPath, []int{53692}
	switch provider {
	case ProviderChatGPT:
		host, path, ports = "127.0.0.1", chatGPTCallbackPath, []int{1455}
	case ProviderDevin:
		host, path, ports = "127.0.0.1", devinCallbackPath, []int{devinCallbackPort}
	default:
		state = verifier
	}

	m.mu.Lock()
	old := m.pending[provider]
	delete(m.pending, provider)
	var reuseClientID string
	if existing := m.loadLocked(provider); existing != nil {
		reuseClientID = existing.ClientID
	}
	m.mu.Unlock()
	old.closeResources()

	cb, err := OpenLoopback(path, state, ports)
	if err != nil {
		return nil, err
	}
	redirectURI := fmt.Sprintf("http://%s:%d%s", host, cb.Port, path)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	pl := &pendingLogin{
		provider: provider, verifier: verifier, state: state,
		redirectURI: redirectURI, reuseClientID: reuseClientID, cb: cb, cancel: cancel,
	}
	m.installPending(pl)

	authURL := m.buildAnthropicAuthURL(redirectURI, verifier)
	if provider == ProviderChatGPT {
		authURL = m.buildChatGPTAuthURL(redirectURI, verifier, state, reuseClientID)
	} else if provider == ProviderDevin {
		authURL = m.buildDevinAuthURL(redirectURI, verifier, state)
	}

	go func() {
		defer cb.Close()
		defer cancel()
		q, werr := cb.Wait(ctx)
		if werr == nil {
			if errParam := q.Get("error"); errParam != "" {
				werr = fmt.Errorf("oauth denied: %s", firstNonEmpty(q.Get("error_description"), errParam))
			}
		}
		if werr != nil {
			m.finishPending(pl, nil, werr)
			return
		}
		cred, cerr := m.completeWithCode(ctx, pl, q.Get("code"), q.Get("state"), q.Get("client_id"))
		m.finishPending(pl, cred, cerr)
		if cerr == nil && cred != nil {
			m.notifyAsyncLogin(provider)
		}
	}()

	return &StartResult{Provider: provider, AuthURL: authURL, RedirectURI: redirectURI, State: state}, nil
}

// CompleteManual completes an active login using a manually pasted redirect URL or code.
func (m *Manager) CompleteManual(ctx context.Context, provider, input string) (*Status, error) {
	if provider == ProviderClaudeCLI {
		return nil, errors.New("Claude Code CLI finishes sign-in automatically in your browser; no manual code is needed")
	}
	if provider == ProviderQoderCLI {
		return nil, errors.New("Qoder CLI finishes sign-in automatically in your browser; no manual code is needed")
	}
	m.mu.Lock()
	pl := m.pending[provider]
	m.mu.Unlock()
	if pl == nil {
		return nil, errors.New("no pending login for this provider; click Sign in first")
	}

	var cred *Credential
	var err error
	if provider == ProviderAntigravity {
		code, perr := llm.AgyAuthorizationCode(input)
		if perr != nil {
			return nil, perr
		}
		if cred, err = m.completeAntigravityManual(ctx, pl, code); errors.Is(err, errAgyCompleteInProgress) {
			return nil, err
		}
	} else {
		code, state := ParseManualInput(input)
		if code == "" {
			return nil, errors.New("could not find an authorization code in the pasted value")
		}
		if state != "" && state != pl.state {
			return nil, errors.New("oauth state mismatch")
		}
		var clientID string
		if u, uerr := url.Parse(strings.TrimSpace(input)); uerr == nil && u.Scheme != "" {
			clientID = u.Query().Get("client_id")
		}
		cred, err = m.completeWithCode(ctx, pl, code, pl.state, clientID)
	}
	m.finishPending(pl, cred, err)
	if err != nil {
		return nil, err
	}
	st := m.StatusOf(provider)
	return &st, nil
}

func (m *Manager) completeWithCode(ctx context.Context, pl *pendingLogin, code, state, callbackClientID string) (*Credential, error) {
	if code == "" {
		return nil, errors.New("missing authorization code")
	}
	switch pl.provider {
	case ProviderChatGPT:
		clientID := firstNonEmpty(callbackClientID, pl.reuseClientID)
		if clientID == "" || clientID == "dynamic_agent_client" {
			return nil, errors.New("chatgpt dynamic client registration did not return a client_id")
		}
		return m.exchangeChatGPT(ctx, url.Values{
			"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
			"code_verifier": {pl.verifier}, "redirect_uri": {pl.redirectURI}, "resource": {chatGPTResource},
		}, clientID, nil)
	case ProviderDevin:
		return m.exchangeDevin(ctx, code, pl.verifier)
	default:
		return m.exchangeAnthropic(ctx, map[string]any{
			"grant_type": "authorization_code", "client_id": anthropicClientID, "code": code,
			"state": state, "redirect_uri": pl.redirectURI, "code_verifier": pl.verifier,
		}, nil)
	}
}

func (m *Manager) finishPending(pl *pendingLogin, cred *Credential, err error) {
	m.mu.Lock()
	if m.pending[pl.provider] != pl {
		m.mu.Unlock()
		return
	}
	delete(m.pending, pl.provider)
	if err != nil {
		m.lastErr[pl.provider] = err.Error()
	} else if cred != nil {
		m.generation[pl.provider]++
		delete(m.flights, pl.provider)
		m.cached[pl.provider] = cred
		m.loaded[pl.provider] = true
		m.lastRefresh[pl.provider] = time.Now()
		delete(m.lastErr, pl.provider)
		if m.store != nil {
			if serr := m.store.UpsertOAuthCredential(cred); serr != nil {
				m.lastErr[pl.provider] = fmt.Sprintf("saved in memory only: %v", serr)
			}
		}
	}
	m.mu.Unlock()
	pl.closeResources()
}

// SignOut clears the stored credential and cancels any in-flight login.
func (m *Manager) SignOut(provider string) error {
	if !ValidProvider(provider) {
		return fmt.Errorf("unsupported oauth provider %q", provider)
	}
	if provider == ProviderClaudeCLI {
		return m.signOutClaudeCLI()
	}
	if provider == ProviderQoderCLI {
		return m.signOutQoderCLI()
	}
	m.mu.Lock()
	m.generation[provider]++
	delete(m.flights, provider)
	old := m.pending[provider]
	delete(m.pending, provider)
	delete(m.cached, provider)
	m.loaded[provider] = true
	delete(m.lastErr, provider)
	m.mu.Unlock()
	old.closeResources()
	if m.store != nil {
		return m.store.DeleteOAuthCredential(provider)
	}
	return nil
}

// AccessToken returns a valid access token for provider, refreshing single-flight
// when within 180s of expiry or when forceRefresh is requested after a 401.
func (m *Manager) AccessToken(ctx context.Context, provider string, forceRefresh bool) (string, error) {
	cred, err := m.Credential(ctx, provider, forceRefresh)
	if err != nil {
		return "", err
	}
	return cred.AccessToken, nil
}

// Credential returns a valid Credential copy for provider, refreshing
// single-flight when within 180s of expiry or when forceRefresh is requested.
func (m *Manager) Credential(ctx context.Context, provider string, forceRefresh bool) (*Credential, error) {
	m.mu.Lock()
	current := m.loadLocked(provider)
	if current == nil || current.AccessToken == "" {
		m.mu.Unlock()
		return nil, ErrNotConnected
	}
	now := time.Now()
	expiring := current.ExpiresAt > 0 && current.ExpiresAt-now.Unix() < 180
	expired := current.ExpiresAt > 0 && current.ExpiresAt <= now.Unix()
	justRefreshed := !m.lastRefresh[provider].IsZero() && now.Sub(m.lastRefresh[provider]) < 10*time.Second
	flight := m.flights[provider]
	if !(expiring || (forceRefresh && !justRefreshed)) && flight == nil {
		cp := *current
		m.mu.Unlock()
		return &cp, nil
	}
	if flight != nil {
		m.mu.Unlock()
		return waitRefreshFlight(ctx, flight, forceRefresh)
	}
	if current.RefreshToken == "" {
		if forceRefresh || expired {
			delete(m.cached, provider)
			m.lastErr[provider] = ErrSessionRevoked.Error()
			store := m.store
			m.mu.Unlock()
			if store != nil {
				_ = store.DeleteOAuthCredential(provider)
			}
			return nil, ErrSessionRevoked
		}
		cp := *current
		m.mu.Unlock()
		return &cp, nil
	}
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	curCopy, gen := *current, m.generation[provider]
	flight = &refreshFlight{done: make(chan struct{})}
	m.flights[provider] = flight
	m.mu.Unlock()

	go func() {
		refreshCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		fresh, err := m.doRefresh(refreshCtx, &curCopy)
		m.finishRefreshFlight(provider, gen, flight, curCopy, fresh, err, true)
	}()

	return waitRefreshFlight(ctx, flight, forceRefresh)
}

func (m *Manager) finishRefreshFlight(provider string, gen int, flight *refreshFlight, curCopy Credential, fresh *Credential, err error, deleteOnRevoke bool) (bool, error) {
	m.mu.Lock()
	if m.flights[provider] == flight {
		delete(m.flights, provider)
	}
	var refreshed bool
	if m.generation[provider] != gen {
		flight.rawErr = ErrNotConnected
	} else if err == nil && fresh != nil {
		m.cached[provider] = fresh
		m.lastRefresh[provider] = time.Now()
		delete(m.lastErr, provider)
		if m.store != nil {
			_ = m.store.UpsertOAuthCredential(fresh)
		}
		flight.cred, flight.refreshed, refreshed = fresh, true, true
	} else {
		if err == nil {
			err = ErrNotConnected
		}
		if deleteOnRevoke && errors.Is(err, ErrSessionRevoked) {
			delete(m.cached, provider)
			m.lastErr[provider] = err.Error()
			if m.store != nil {
				_ = m.store.DeleteOAuthCredential(provider)
			}
		}
		flight.rawErr = err
		var te *TransientError
		if !errors.Is(err, ErrSessionRevoked) && errors.As(err, &te) && curCopy.ExpiresAt > time.Now().Unix() {
			fb := curCopy
			flight.fallback = &fb
		}
	}
	finalErr := flight.rawErr
	close(flight.done)
	m.mu.Unlock()
	return refreshed, finalErr
}

func isRefreshableProvider(provider string) bool {
	return provider == ProviderChatGPT || provider == ProviderAntigravity
}

func (m *Manager) doRefresh(ctx context.Context, current *Credential) (*Credential, error) {
	switch current.Provider {
	case ProviderChatGPT:
		return m.exchangeChatGPT(ctx, url.Values{
			"grant_type": {"refresh_token"}, "client_id": {current.ClientID},
			"refresh_token": {current.RefreshToken}, "resource": {chatGPTResource},
		}, current.ClientID, current)
	case ProviderAntigravity:
		return m.refreshAntigravity(ctx, current)
	default:
		return nil, fmt.Errorf("oauth provider %q is not refreshable", current.Provider)
	}
}

const (
	proactiveRefreshInterval = 5 * time.Minute
	proactiveRefreshMargin   = 20 * time.Minute
)

var proactiveRefreshProviders = []string{ProviderChatGPT, ProviderAntigravity}

// StartProactiveRefresh launches a single background loop tied to ctx that
// refreshes refreshable OAuth credentials ~20 minutes before expiry.
func (m *Manager) StartProactiveRefresh(ctx context.Context) {
	if m == nil || m.store == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.refreshOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(proactiveRefreshInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					m.refreshExpiringProviders(ctx, proactiveRefreshMargin)
				}
			}
		}()
	})
}

func (m *Manager) refreshExpiringProviders(ctx context.Context, margin time.Duration) {
	for _, provider := range proactiveRefreshProviders {
		if ctx.Err() != nil {
			return
		}
		m.refreshIfExpiring(ctx, provider, margin)
	}
}

func (m *Manager) refreshIfExpiring(ctx context.Context, provider string, margin time.Duration) {
	m.mu.Lock()
	current := m.loadLocked(provider)
	if current == nil || current.AccessToken == "" || current.RefreshToken == "" || current.ExpiresAt <= 0 ||
		time.Until(time.Unix(current.ExpiresAt, 0)) > margin || m.flights[provider] != nil {
		m.mu.Unlock()
		return
	}
	gen, curCopy := m.generation[provider], *current
	flight := &refreshFlight{done: make(chan struct{})}
	m.flights[provider] = flight
	m.mu.Unlock()

	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	fresh, err := m.doRefresh(rctx, &curCopy)
	cancel()

	refreshed, finalErr := m.finishRefreshFlight(provider, gen, flight, curCopy, fresh, err, false)
	if refreshed {
		log.Printf("[oauth] proactively refreshed %s token (expires in %s)", provider, time.Until(time.Unix(fresh.ExpiresAt, 0)).Round(time.Second))
	} else if !errors.Is(finalErr, ErrNotConnected) && ctx.Err() == nil {
		log.Printf("[oauth] proactive refresh for %s deferred (will retry): %v", provider, finalErr)
	}
}
