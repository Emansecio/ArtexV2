package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/analyzer"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	defaultRefreshCooldown = 15 * time.Second
	maxSessionReplayBody   = 2 << 20
)

// ValidityOracle defines a lightweight check to verify whether an auth profile is still active.
type ValidityOracle struct {
	CheckURL       string `json:"check_url,omitempty"`
	Method         string `json:"method,omitempty"`
	ExpectStatus   []int  `json:"expect_status,omitempty"`
	LoggedInRegex  string `json:"logged_in_regex,omitempty"`
	LoggedOutRegex string `json:"logged_out_regex,omitempty"`
}

// BrowserStep defines a single scripted browser action for SPA/PKCE session refresh.
type BrowserStep struct {
	Action   string `json:"action"`             // navigate | fill | click | wait | eval
	Selector string `json:"selector,omitempty"` // element/ref selector
	Value    string `json:"value,omitempty"`    // text/url/ms/script
}

// RefreshRecipe describes how SessionManager can automatically renew a stale session profile.
type RefreshRecipe struct {
	LoginFromID          string            `json:"login_from_id,omitempty"`
	CredentialDomain     string            `json:"credential_domain,omitempty"`
	CredentialUsername   string            `json:"credential_username,omitempty"`
	OverrideJSON         map[string]any    `json:"override_json,omitempty"`
	OverrideHeaders      map[string]string `json:"override_headers,omitempty"`
	ExtractTokenJSONPath string            `json:"extract_token_json_path,omitempty"`
	ExtractHeader        string            `json:"extract_header,omitempty"`
	InjectHeaderName     string            `json:"inject_header_name,omitempty"` // default "Authorization"
	InjectPrefix         string            `json:"inject_prefix,omitempty"`      // default "Bearer "
	Pinned               bool              `json:"pinned,omitempty"`
	BrowserRefreshURL    string            `json:"browser_refresh_url,omitempty"`
	BrowserRefreshSteps  []BrowserStep     `json:"browser_refresh_steps,omitempty"`
}

type refreshCall struct {
	done      chan struct{}
	refreshed bool
	err       error
}

// SessionManager manages task-scoped authentication profiles with singleflight refresh
// and an anti-loop cooldown. It satisfies traffic.SessionInjector.
type SessionManager struct {
	pg               *db.DB
	tr               *traffic.Traffic
	interceptor      *intercept.Interceptor
	cooldown         time.Duration
	replayFn         func(context.Context, traffic.ReplayRequest) (traffic.ReplayResult, error)
	browserRefreshFn func(context.Context, int64, RefreshRecipe) error

	mu          sync.Mutex
	inFlight    map[string]*refreshCall
	lastRefresh map[string]time.Time
	refreshGen  map[string]uint64
}

func (m *SessionManager) setBrowserRefreshFn(fn func(context.Context, int64, RefreshRecipe) error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.browserRefreshFn = fn
	m.mu.Unlock()
}

func newSessionManager(pg *db.DB, tr *traffic.Traffic, ic *intercept.Interceptor) *SessionManager {
	return &SessionManager{
		pg:          pg,
		tr:          tr,
		interceptor: ic,
		cooldown:    defaultRefreshCooldown,
		inFlight:    make(map[string]*refreshCall),
		lastRefresh: make(map[string]time.Time),
		refreshGen:  make(map[string]uint64),
	}
}

func (m *SessionManager) doReplay(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
	if req.DialContext == nil {
		req.DialContext = intercept.PinnedDialer("traffic_session", false)
	}
	if req.CheckURL == nil {
		req.CheckURL = targetGateURLChecker("traffic_session")
	}
	if m.replayFn != nil {
		return m.replayFn(ctx, req)
	}
	if m.tr == nil {
		return traffic.ReplayResult{}, errors.New("traffic engine unavailable")
	}
	return m.tr.Replay(ctx, req)
}

func isSessionManagedHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie",
		"x-api-key", "api-key", "x-auth-token", "x-session-token", "x-session-id", "x-access-token",
		"x-csrf-token", "x-xsrf-token":
		return true
	}
	return false
}

func (m *SessionManager) ClearCooldown(taskID int64, profileName string) {
	if m == nil || taskID <= 0 {
		return
	}
	profileName = strings.TrimSpace(profileName)
	if profileName == "" {
		return
	}
	key := fmt.Sprintf("%d:%s", taskID, profileName)
	m.mu.Lock()
	delete(m.lastRefresh, key)
	m.mu.Unlock()
}

func (m *SessionManager) ClearTask(taskID int64) {
	if m == nil || taskID <= 0 {
		return
	}
	prefix := fmt.Sprintf("%d:", taskID)
	m.mu.Lock()
	for k := range m.lastRefresh {
		if strings.HasPrefix(k, prefix) {
			delete(m.lastRefresh, k)
		}
	}
	for k := range m.refreshGen {
		if strings.HasPrefix(k, prefix) {
			delete(m.refreshGen, k)
		}
	}
	m.mu.Unlock()
}

// ProfileGeneration returns a monotonic counter bumped on every successful
// refresh of (taskID, profileName).
func (m *SessionManager) ProfileGeneration(taskID int64, profileName string) uint64 {
	if m == nil || taskID <= 0 {
		return 0
	}
	profileName = strings.TrimSpace(profileName)
	if profileName == "" {
		return 0
	}
	key := fmt.Sprintf("%d:%s", taskID, profileName)
	m.mu.Lock()
	gen := m.refreshGen[key]
	m.mu.Unlock()
	return gen
}

func authProfileMatchesHost(profDomain, rawURL string) (string, string, bool) {
	dom := strings.ToLower(strings.TrimSpace(profDomain))
	if dom == "" || strings.TrimSpace(rawURL) == "" {
		return "", "", true
	}
	rawDom := strings.TrimPrefix(dom, ".")
	if !strings.Contains(rawDom, "://") {
		rawDom = "https://" + rawDom
	}
	if du, derr := url.Parse(rawDom); derr == nil && du.Hostname() != "" {
		dom = strings.ToLower(du.Hostname())
	}
	if ru, uerr := url.Parse(rawURL); uerr == nil && ru.Hostname() != "" {
		reqHost := strings.ToLower(ru.Hostname())
		if reqHost != dom && !strings.HasSuffix(reqHost, "."+dom) {
			return dom, reqHost, false
		}
		return dom, reqHost, true
	}
	return dom, "", true
}

// MatchProfileForRequest locates the task auth profile matching req's domain and
// credentials (exact fingerprint, credential overlap, or optional single-domain fallback
// when tokens rotated since capture).
func (m *SessionManager) MatchProfileForRequest(taskID int64, req traffic.ReplayRequest, allowSingleDomainFallback bool) (db.TaskAuthProfile, bool) {
	if m == nil || m.pg == nil || taskID <= 0 || !requestHasAuthHeaders(req.Headers) {
		return db.TaskAuthProfile{}, false
	}
	profiles, err := m.pg.ListTaskAuthProfiles(taskID)
	if err != nil || len(profiles) == 0 {
		return db.TaskAuthProfile{}, false
	}
	reqFP := authHeaderFingerprint(req.Headers)
	type synthesizedProfile struct {
		prof    db.TaskAuthProfile
		headers []traffic.ReplayHeader
	}
	domainEligible := make([]synthesizedProfile, 0, len(profiles))
	for _, p := range profiles {
		if strings.EqualFold(p.Role, "unauth") {
			continue
		}
		if _, _, ok := authProfileMatchesHost(p.Domain, req.URL); !ok {
			continue
		}
		probe := req
		probe.Headers = append([]traffic.ReplayHeader(nil), req.Headers...)
		applyAuthProfileToRequest(p, &probe)
		domainEligible = append(domainEligible, synthesizedProfile{prof: p, headers: probe.Headers})
		if reqFP != "" && authHeaderFingerprint(probe.Headers) == reqFP {
			return p, true
		}
	}
	for _, cand := range domainEligible {
		if authCredentialsOverlap(req.Headers, cand.headers) {
			return cand.prof, true
		}
	}
	if allowSingleDomainFallback {
		var fallback []db.TaskAuthProfile
		for _, cand := range domainEligible {
			p := cand.prof
			if strings.EqualFold(p.Status, "failed") {
				continue
			}
			trimmedRecipe := strings.TrimSpace(string(p.RefreshRecipe))
			hasRecipe := trimmedRecipe != "" && trimmedRecipe != "{}" && trimmedRecipe != "null"
			if hasRecipe || strings.EqualFold(p.Status, "valid") {
				fallback = append(fallback, p)
			}
		}
		if len(fallback) == 1 {
			return fallback[0], true
		}
	}
	return db.TaskAuthProfile{}, false
}

// ApplyProfile injects a task auth profile's headers and cookies into req,
// replacing any baseline authentication headers.
func (m *SessionManager) ApplyProfile(_ context.Context, taskID int64, profileName string, req *traffic.ReplayRequest) error {
	if m == nil || m.pg == nil {
		return errors.New("session manager unavailable")
	}
	if req == nil {
		return errors.New("replay request is nil")
	}
	profileName = strings.TrimSpace(profileName)
	if taskID <= 0 || profileName == "" {
		return errors.New("task_id and profile name are required")
	}
	prof, err := m.pg.GetTaskAuthProfile(taskID, profileName)
	if err != nil {
		// Built-in virtual "unauth" profile strips auth headers even if not persisted yet.
		if errors.Is(err, sql.ErrNoRows) && strings.EqualFold(profileName, "unauth") {
			req.Headers = filterReplayHeaders(req.Headers, isSessionManagedHeader)
			return nil
		}
		return fmt.Errorf("load auth profile %q: %w", profileName, err)
	}
	if !strings.EqualFold(prof.Role, "unauth") {
		if dom, reqHost, ok := authProfileMatchesHost(prof.Domain, req.URL); !ok {
			return fmt.Errorf("profile %q is bound to domain %q, refusing target host %q", prof.Name, dom, reqHost)
		}
	}
	applyAuthProfileToRequest(prof, req)
	return nil
}

func applyAuthProfileToRequest(prof db.TaskAuthProfile, req *traffic.ReplayRequest) {
	filtered := filterReplayHeaders(req.Headers, isSessionManagedHeader)
	if strings.EqualFold(prof.Role, "unauth") && len(prof.Headers) == 0 && len(prof.Cookies) == 0 {
		req.Headers = filtered
		return
	}
	mergedCookies := cloneStringMap(prof.Cookies)
	if len(prof.Headers) > 0 {
		keys := make([]string, 0, len(prof.Headers))
		dropNames := make(map[string]bool, len(prof.Headers))
		for k := range prof.Headers {
			keys = append(keys, k)
			dropNames[strings.ToLower(strings.TrimSpace(k))] = true
		}
		sort.Strings(keys)
		filtered = filterReplayHeaders(filtered, func(low string) bool { return dropNames[low] })
		for _, k := range keys {
			name := strings.TrimSpace(k)
			if name == "" {
				continue
			}
			if strings.EqualFold(name, "cookie") {
				for _, part := range strings.Split(prof.Headers[k], ";") {
					ck, cv, ok := strings.Cut(strings.TrimSpace(part), "=")
					if ok && strings.TrimSpace(ck) != "" {
						if mergedCookies == nil {
							mergedCookies = map[string]string{}
						}
						mergedCookies[strings.TrimSpace(ck)] = strings.TrimSpace(cv)
					}
				}
				continue
			}
			filtered = append(filtered, traffic.ReplayHeader{Name: name, Value: prof.Headers[k]})
		}
	}
	if len(mergedCookies) > 0 {
		keys := make([]string, 0, len(mergedCookies))
		for k := range mergedCookies {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			name := strings.TrimSpace(k)
			if name == "" {
				continue
			}
			parts = append(parts, name+"="+mergedCookies[k])
		}
		if len(parts) > 0 {
			filtered = append(filtered, traffic.ReplayHeader{Name: "Cookie", Value: strings.Join(parts, "; ")})
		}
	}
	req.Headers = filtered
}

func responseMatchesOracleStale(oracle ValidityOracle, status int, body []byte) bool {
	if len(oracle.ExpectStatus) > 0 {
		matched := false
		for _, code := range oracle.ExpectStatus {
			if code == status {
				matched = true
				break
			}
		}
		if !matched {
			return true
		}
	}
	if pat := strings.TrimSpace(oracle.LoggedOutRegex); pat != "" {
		if re, err := regexp.Compile(pat); err == nil && re.Match(body) {
			return true
		}
	}
	if pat := strings.TrimSpace(oracle.LoggedInRegex); pat != "" {
		if re, err := regexp.Compile(pat); err == nil && !re.Match(body) {
			return true
		}
	}
	return false
}

// RefreshIfStaleSince behaves like RefreshIfStale, except when another worker
// has already refreshed (taskID, profileName) since appliedGen it returns true
// so the caller can re-apply the new credentials without tripping cooldown.
func (m *SessionManager) RefreshIfStaleSince(
	ctx context.Context,
	taskID int64,
	profileName string,
	appliedGen uint64,
	respStatus int,
	respHeaders []traffic.ReplayHeader,
	respBody []byte,
) (bool, error) {
	if m == nil || m.pg == nil || taskID <= 0 || strings.TrimSpace(profileName) == "" {
		return false, nil
	}
	if m.ProfileGeneration(taskID, profileName) != appliedGen {
		return true, nil
	}
	return m.RefreshIfStale(ctx, taskID, profileName, respStatus, respHeaders, respBody)
}

// RefreshIfStale detects expired/stale session responses and performs at most one
// concurrent refresh per (taskID, profileName) with an anti-loop cooldown.
func (m *SessionManager) RefreshIfStale(
	ctx context.Context,
	taskID int64,
	profileName string,
	respStatus int,
	respHeaders []traffic.ReplayHeader,
	respBody []byte,
) (bool, error) {
	if m == nil || m.pg == nil || taskID <= 0 || strings.TrimSpace(profileName) == "" {
		return false, nil
	}
	if traffic.IsAuthStale(respStatus, respHeaders, respBody) {
		return m.RefreshProfile(ctx, taskID, profileName)
	}
	prof, err := m.pg.GetTaskAuthProfile(taskID, profileName)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if len(prof.ValidityOracle) > 0 {
		var oracle ValidityOracle
		if json.Unmarshal(prof.ValidityOracle, &oracle) == nil && strings.TrimSpace(oracle.LoggedOutRegex) != "" {
			if re, rerr := regexp.Compile(strings.TrimSpace(oracle.LoggedOutRegex)); rerr == nil && re.Match(respBody) {
				return m.RefreshProfile(ctx, taskID, prof.Name)
			}
		}
	}
	return false, nil
}

// RefreshProfile runs a profile's refresh recipe with singleflight deduplication and cooldown.
func (m *SessionManager) RefreshProfile(ctx context.Context, taskID int64, profileName string) (bool, error) {
	if m == nil || m.pg == nil {
		return false, errors.New("session manager unavailable")
	}
	profileName = strings.TrimSpace(profileName)
	if taskID <= 0 || profileName == "" {
		return false, errors.New("task_id and profile name are required")
	}
	key := fmt.Sprintf("%d:%s", taskID, profileName)

	m.mu.Lock()
	if call, active := m.inFlight[key]; active {
		m.mu.Unlock()
		select {
		case <-call.done:
			return call.refreshed, call.err
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	if last, ok := m.lastRefresh[key]; ok && m.cooldown > 0 && time.Since(last) < m.cooldown {
		m.mu.Unlock()
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, profileName, "failed", nil, nil)
		return false, nil
	}
	call := &refreshCall{done: make(chan struct{})}
	m.inFlight[key] = call
	m.lastRefresh[key] = time.Now()
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.inFlight, key)
		m.mu.Unlock()
		close(call.done)
	}()

	execCtx, execCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer execCancel()
	refreshed, err := m.executeRefresh(execCtx, taskID, profileName)
	if refreshed && err == nil {
		m.mu.Lock()
		if m.refreshGen == nil {
			m.refreshGen = make(map[string]uint64)
		}
		m.refreshGen[key]++
		m.mu.Unlock()
	}
	call.refreshed, call.err = refreshed, err
	return refreshed, err
}

func (m *SessionManager) executeRefresh(ctx context.Context, taskID int64, profileName string) (bool, error) {
	prof, err := m.pg.GetTaskAuthProfile(taskID, profileName)
	if err != nil {
		return false, err
	}
	if len(bytes.TrimSpace(prof.RefreshRecipe)) == 0 {
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "stale", nil, nil)
		return false, nil
	}
	var recipe RefreshRecipe
	if err := json.Unmarshal(prof.RefreshRecipe, &recipe); err != nil {
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "failed", nil, nil)
		return false, fmt.Errorf("decode refresh_recipe: %w", err)
	}
	if strings.TrimSpace(recipe.LoginFromID) == "" {
		if strings.TrimSpace(recipe.BrowserRefreshURL) != "" {
			return m.executeBrowserRefresh(ctx, taskID, prof, recipe)
		}
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "stale", nil, nil)
		return false, nil
	}
	_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "refreshing", nil, nil)

	baseReq, _, err := loadTrafficExchange(m.tr, recipe.LoginFromID)
	if err != nil {
		if strings.TrimSpace(recipe.BrowserRefreshURL) != "" {
			return m.executeBrowserRefresh(ctx, taskID, prof, recipe)
		}
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "failed", nil, nil)
		return false, fmt.Errorf("load login_from_id %q: %w", recipe.LoginFromID, err)
	}

	overrideJSON := make(map[string]any, len(recipe.OverrideJSON))
	for k, v := range recipe.OverrideJSON {
		overrideJSON[k] = v
	}
	if recipe.CredentialDomain != "" || recipe.CredentialUsername != "" {
		if creds, cerr := m.pg.TaskCredentials(taskID); cerr == nil {
			for _, c := range creds {
				if recipe.CredentialDomain != "" && !strings.EqualFold(c.Domain, recipe.CredentialDomain) {
					continue
				}
				if recipe.CredentialUsername != "" && c.Username != recipe.CredentialUsername {
					continue
				}
				for k, v := range overrideJSON {
					if s, ok := v.(string); ok {
						s = strings.ReplaceAll(s, "{{username}}", c.Username)
						s = strings.ReplaceAll(s, "{{password}}", c.Password)
						overrideJSON[k] = s
					}
				}
				break
			}
		}
	}

	replayReq, err := traffic.ApplyStructuredReplayMutations(baseReq, traffic.StructuredReplayInput{
		FromID:      recipe.LoginFromID,
		SetHeaders:  recipe.OverrideHeaders,
		JSONPatch:   overrideJSON,
		RefreshCSRF: true,
	})
	if err != nil {
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "failed", nil, nil)
		return false, fmt.Errorf("prepare refresh request: %w", err)
	}
	replayReq.TaskID = strconv.FormatInt(taskID, 10)
	replayReq.SourceTool = "traffic_session"

	hostKey := prof.Domain
	authKey := "login:" + recipe.LoginFromID
	if u, uerr := url.Parse(replayReq.URL); uerr == nil && u.Host != "" {
		hostKey = egress.HostKey(u)
		authKey = "login:" + u.Path
	}
	rel, aerr := egress.Current().Admit(ctx, egress.AdmitReq{
		Host:          hostKey,
		TaskID:        taskID,
		Lane:          egress.LaneSession,
		AuthKey:       authKey,
		IsAuthAttempt: true,
	})
	if aerr != nil {
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "failed", nil, nil)
		return false, aerr
	}
	usesInnerTraffic := m.replayFn == nil && m.tr != nil
	if usesInnerTraffic {
		rel()
	} else {
		defer rel()
	}

	reqStart := time.Now()
	res, err := m.doReplay(ctx, replayReq)
	reqDur := time.Since(reqStart)
	if !usesInnerTraffic || err != nil {
		egress.Current().ObserveResponse(hostKey, res.Status, replayHeadersToHTTP(res.Headers), reqDur, isAuthMatrixTimeoutErr(err))
	}
	// Release the HTTP replay egress slot before any fallback browser refresh or DB update
	// so executeBrowserRefresh can acquire its own slot without self-deadlocking.
	rel()
	if err != nil || res.Status >= 400 || res.AuthStale {
		if strings.TrimSpace(recipe.BrowserRefreshURL) != "" {
			return m.executeBrowserRefresh(ctx, taskID, prof, recipe)
		}
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "failed", nil, nil)
		if err != nil {
			return false, err
		}
		return false, fmt.Errorf("refresh login returned HTTP %d", res.Status)
	}

	cookies := cloneStringMap(prof.Cookies)
	headers := cloneStringMap(prof.Headers)
	updatedAny := false
	for _, h := range res.Headers {
		if strings.EqualFold(h.Name, "Set-Cookie") {
			if name, val, ok := parseSetCookiePair(h.Value); ok {
				if cookies == nil {
					cookies = map[string]string{}
				}
				cookies[name] = val
				updatedAny = true
			}
		}
	}
	if path := strings.TrimSpace(recipe.ExtractTokenJSONPath); path != "" {
		if tok, ok := extractJSONDotPathString(res.Body, path); ok && tok != "" {
			if headers == nil {
				headers = map[string]string{}
			}
			hdrName := strings.TrimSpace(recipe.InjectHeaderName)
			if hdrName == "" {
				hdrName = "Authorization"
			}
			prefix := recipe.InjectPrefix
			if prefix == "" && strings.EqualFold(hdrName, "Authorization") {
				prefix = "Bearer "
			}
			setHeaderCaseInsensitive(headers, hdrName, prefix+tok)
			updatedAny = true
		}
	}
	if hdrSrc := strings.TrimSpace(recipe.ExtractHeader); hdrSrc != "" {
		if val := headerValue(res.Headers, hdrSrc); val != "" {
			if headers == nil {
				headers = map[string]string{}
			}
			hdrName := strings.TrimSpace(recipe.InjectHeaderName)
			if hdrName == "" {
				hdrName = hdrSrc
			}
			setHeaderCaseInsensitive(headers, hdrName, recipe.InjectPrefix+val)
			updatedAny = true
		}
	}
	if !updatedAny {
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "failed", nil, nil)
		return false, errors.New("refresh login succeeded but no Set-Cookie or extracted token was found")
	}

	now := time.Now().UTC()
	if _, err := m.pg.UpdateTaskAuthProfileCredentials(taskID, prof.Name, cookies, headers, "valid", &now, prof.ExpiresAt); err != nil {
		return false, err
	}
	egress.Current().RecordAuthSuccess(taskID, hostKey, authKey)
	return true, nil
}

func (m *SessionManager) executeBrowserRefresh(ctx context.Context, taskID int64, prof db.TaskAuthProfile, recipe RefreshRecipe) (bool, error) {
	m.mu.Lock()
	browserFn := m.browserRefreshFn
	m.mu.Unlock()
	if browserFn == nil {
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "failed", nil, nil)
		return false, errors.New("browser refresh handler unavailable")
	}
	hostKey := prof.Domain
	authKey := "browser:" + recipe.BrowserRefreshURL
	if u, uerr := url.Parse(recipe.BrowserRefreshURL); uerr == nil && u.Host != "" {
		hostKey = egress.HostKey(u)
		authKey = "browser:" + u.Path
	}
	rel, aerr := egress.Current().Admit(ctx, egress.AdmitReq{
		Host:          hostKey,
		TaskID:        taskID,
		Lane:          egress.LaneSession,
		AuthKey:       authKey,
		IsAuthAttempt: true,
	})
	if aerr != nil {
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "failed", nil, nil)
		return false, aerr
	}
	defer rel()

	_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "refreshing", nil, nil)
	if (recipe.CredentialDomain != "" || recipe.CredentialUsername != "") && len(recipe.BrowserRefreshSteps) > 0 {
		if creds, cerr := m.pg.TaskCredentials(taskID); cerr == nil {
			for _, c := range creds {
				if recipe.CredentialDomain != "" && !strings.EqualFold(c.Domain, recipe.CredentialDomain) {
					continue
				}
				if recipe.CredentialUsername != "" && c.Username != recipe.CredentialUsername {
					continue
				}
				steps := make([]BrowserStep, len(recipe.BrowserRefreshSteps))
				for i, st := range recipe.BrowserRefreshSteps {
					st.Value = strings.ReplaceAll(st.Value, "{{username}}", c.Username)
					st.Value = strings.ReplaceAll(st.Value, "{{password}}", c.Password)
					steps[i] = st
				}
				recipe.BrowserRefreshSteps = steps
				break
			}
		}
	}
	if err := browserFn(ctx, taskID, recipe); err != nil {
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "failed", nil, nil)
		return false, err
	}
	now := time.Now().UTC()
	_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "valid", &now, prof.ExpiresAt)
	egress.Current().RecordAuthSuccess(taskID, hostKey, authKey)
	return true, nil
}

func findBrowserMCPTool(tools []actool.CoreTool, suffixes ...string) actool.CoreTool {
	for _, suf := range suffixes {
		for _, t := range tools {
			name := strings.ToLower(t.Name())
			if name == suf || strings.HasSuffix(name, "__"+suf) || strings.HasSuffix(name, "_"+suf) {
				return t
			}
		}
	}
	return nil
}

func runBrowserRefreshSteps(ctx context.Context, tools []actool.CoreTool, recipe RefreshRecipe) error {
	navTool := findBrowserMCPTool(tools, "browser_navigate", "navigate")
	if navTool == nil {
		return errors.New("browser MCP missing navigate tool")
	}
	navArgs, _ := json.Marshal(map[string]any{"url": recipe.BrowserRefreshURL})
	if res, err := navTool.Call(ctx, navArgs, &actool.ToolContext{}); err != nil || res.IsError {
		if err != nil {
			return fmt.Errorf("browser navigate: %w", err)
		}
		return fmt.Errorf("browser navigate failed: %s", mcpResultText(res))
	}
	for _, step := range recipe.BrowserRefreshSteps {
		var tool actool.CoreTool
		var payload map[string]any
		switch strings.ToLower(strings.TrimSpace(step.Action)) {
		case "navigate":
			tool = navTool
			payload = map[string]any{"url": step.Value}
		case "fill", "type":
			tool = findBrowserMCPTool(tools, "browser_fill", "browser_type", "fill", "type")
			payload = map[string]any{"selector": step.Selector, "ref": step.Selector, "value": step.Value, "text": step.Value}
		case "click":
			tool = findBrowserMCPTool(tools, "browser_click", "click")
			payload = map[string]any{"selector": step.Selector, "ref": step.Selector}
		case "wait":
			tool = findBrowserMCPTool(tools, "browser_wait_for", "wait_for", "wait")
			ms, _ := strconv.Atoi(strings.TrimSpace(step.Value))
			if ms <= 0 {
				ms = 1000
			}
			payload = map[string]any{"time": float64(ms) / 1000.0}
		case "eval", "evaluate":
			tool = findBrowserMCPTool(tools, "browser_evaluate", "evaluate")
			payload = map[string]any{"function": step.Value, "expression": step.Value}
		default:
			continue
		}
		if tool == nil {
			return fmt.Errorf("browser MCP missing tool for step %q", step.Action)
		}
		raw, _ := json.Marshal(payload)
		if res, err := tool.Call(ctx, raw, &actool.ToolContext{}); err != nil || res.IsError {
			if err != nil {
				return fmt.Errorf("browser step %s: %w", step.Action, err)
			}
			return fmt.Errorf("browser step %s failed: %s", step.Action, mcpResultText(res))
		}
	}
	return nil
}

// ObservePassiveAuth updates matching task-scoped auth profiles when passive MITM traffic
// observes rotated cookies/tokens. Strict invariants:
//   - Requires non-empty obs.TaskID matching taskID (never cross-task via hostScopeCache).
//   - Verifies authProfileMatchesHost.
//   - Skips profiles currently in m.inFlight[key].
//   - Skips operator-pinned profiles and multi-role hosts (>1 non-unauth profile for that host).
//   - Bumps m.refreshGen[key]++ when credentials rotate.
func (m *SessionManager) ObservePassiveAuth(taskID int64, obsList []analyzer.AuthObservation) {
	if m == nil || m.pg == nil || taskID <= 0 || len(obsList) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	profiles, err := m.pg.ListTaskAuthProfiles(taskID)
	if err != nil || len(profiles) == 0 {
		return
	}
	for _, obs := range obsList {
		obsTID, terr := strconv.ParseInt(strings.TrimSpace(obs.TaskID), 10, 64)
		if terr != nil || obsTID != taskID {
			continue
		}
		if len(obs.Cookies) == 0 && len(obs.Headers) == 0 {
			continue
		}
		obsURL := strings.TrimSpace(obs.URL)
		if obsURL == "" && strings.TrimSpace(obs.Host) != "" {
			obsURL = "https://" + strings.TrimSpace(obs.Host)
		}
		if obsURL == "" {
			continue
		}

		var candidates []db.TaskAuthProfile
		for _, p := range profiles {
			if strings.EqualFold(p.Role, "unauth") {
				continue
			}
			if _, _, ok := authProfileMatchesHost(p.Domain, obsURL); ok {
				candidates = append(candidates, p)
			}
		}
		// Never guess or clobber when multiple non-unauth profiles share the host.
		if len(candidates) != 1 {
			continue
		}
		prof := candidates[0]
		if isPinnedProfile(prof) {
			continue
		}
		key := fmt.Sprintf("%d:%s", taskID, prof.Name)
		if _, active := m.inFlight[key]; active {
			continue
		}

		mergedCookies := cloneStringMap(prof.Cookies)
		mergedHeaders := cloneStringMap(prof.Headers)
		changed := false

		for ck, cv := range obs.Cookies {
			ck = strings.TrimSpace(ck)
			if ck == "" || cv == "" {
				continue
			}
			if mergedCookies == nil {
				mergedCookies = map[string]string{}
			}
			if mergedCookies[ck] != cv {
				mergedCookies[ck] = cv
				changed = true
			}
		}
		for hk, hv := range obs.Headers {
			hk = strings.TrimSpace(hk)
			if hk == "" || hv == "" || !isSessionManagedHeader(hk) || strings.EqualFold(hk, "cookie") {
				continue
			}
			if mergedHeaders == nil {
				mergedHeaders = map[string]string{}
			}
			canon := http.CanonicalHeaderKey(hk)
			if mergedHeaders[canon] != hv {
				setHeaderCaseInsensitive(mergedHeaders, hk, hv)
				changed = true
			}
		}
		if !changed {
			continue
		}

		expAt := prof.ExpiresAt
		if obs.JWTExp > 0 {
			t := time.Unix(obs.JWTExp, 0).UTC()
			expAt = &t
		}
		now := time.Now().UTC()
		updated, uerr := m.pg.UpdateTaskAuthProfileCredentials(taskID, prof.Name, mergedCookies, mergedHeaders, "valid", &now, expAt)
		if uerr != nil {
			continue
		}
		for i := range profiles {
			if profiles[i].ID == updated.ID {
				profiles[i] = updated
				break
			}
		}
		if m.refreshGen == nil {
			m.refreshGen = make(map[string]uint64)
		}
		m.refreshGen[key]++
	}
}

func isPinnedProfile(prof db.TaskAuthProfile) bool {
	if len(bytes.TrimSpace(prof.RefreshRecipe)) > 0 {
		var recipe RefreshRecipe
		if json.Unmarshal(prof.RefreshRecipe, &recipe) == nil && recipe.Pinned {
			return true
		}
	}
	return false
}

// VerifyProfile executes a profile's ValidityOracle and updates its DB status.
func (m *SessionManager) VerifyProfile(ctx context.Context, taskID int64, profileName string) (valid bool, status int, detail string, err error) {
	if m == nil || m.pg == nil {
		return false, 0, "", errors.New("session manager unavailable")
	}
	prof, err := m.pg.GetTaskAuthProfile(taskID, profileName)
	if err != nil {
		return false, 0, "", err
	}
	var oracle ValidityOracle
	if len(prof.ValidityOracle) > 0 {
		if err := json.Unmarshal(prof.ValidityOracle, &oracle); err != nil {
			return false, 0, "", fmt.Errorf("invalid validity_oracle: %w", err)
		}
	}
	if strings.TrimSpace(oracle.CheckURL) == "" {
		return false, 0, "", errors.New("profile has no validity_oracle.check_url configured")
	}
	method := strings.ToUpper(strings.TrimSpace(oracle.Method))
	if method == "" {
		method = http.MethodGet
	}
	req := traffic.ReplayRequest{
		Method:     method,
		URL:        strings.TrimSpace(oracle.CheckURL),
		TaskID:     strconv.FormatInt(taskID, 10),
		SourceTool: "traffic_session",
	}
	applyAuthProfileToRequest(prof, &req)

	res, err := m.doReplay(ctx, req)
	if err != nil {
		return false, 0, "", err
	}
	stale := traffic.IsAuthStale(res.Status, res.Headers, res.Body) || responseMatchesOracleStale(oracle, res.Status, res.Body)
	now := time.Now().UTC()
	if stale {
		_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "stale", &now, nil)
		return false, res.Status, fmt.Sprintf("HTTP %d failed validity oracle (marked stale)", res.Status), nil
	}
	_ = m.pg.UpdateTaskAuthProfileStatus(taskID, prof.Name, "valid", &now, nil)
	return true, res.Status, fmt.Sprintf("HTTP %d passed validity oracle (marked valid)", res.Status), nil
}

// CaptureFromTraffic extracts Cookie/Authorization/CSRF/API-Key credentials from a captured exchange.
func (m *SessionManager) CaptureFromTraffic(
	taskID int64,
	name, role, domain, fromID string,
	oracle json.RawMessage,
	recipe json.RawMessage,
) (db.TaskAuthProfile, error) {
	if m == nil || m.pg == nil {
		return db.TaskAuthProfile{}, errors.New("session manager unavailable")
	}
	baseReq, baseResp, err := loadTrafficExchange(m.tr, fromID)
	if err != nil {
		return db.TaskAuthProfile{}, err
	}
	cookies := map[string]string{}
	headers := map[string]string{}
	for _, h := range baseReq.Headers {
		low := strings.ToLower(strings.TrimSpace(h.Name))
		switch low {
		case "cookie":
			for _, part := range strings.Split(h.Value, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
				if ok && strings.TrimSpace(k) != "" {
					cookies[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
		case "authorization", "proxy-authorization", "x-api-key", "api-key", "x-auth-token", "x-session-token", "x-session-id", "x-access-token", "x-csrf-token", "x-xsrf-token":
			setHeaderCaseInsensitive(headers, h.Name, h.Value)
		}
	}
	for _, h := range baseResp.Headers {
		if strings.EqualFold(h.Name, "Set-Cookie") {
			if k, v, ok := parseSetCookiePair(h.Value); ok {
				cookies[k] = v
			}
		}
	}
	if strings.TrimSpace(domain) == "" && baseReq.URL != "" {
		if u, uerr := url.Parse(baseReq.URL); uerr == nil {
			domain = u.Hostname()
		}
	}
	return m.pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
		TaskID:         taskID,
		Name:           name,
		Role:           role,
		Domain:         domain,
		Cookies:        cookies,
		Headers:        headers,
		ValidityOracle: oracle,
		RefreshRecipe:  recipe,
		Status:         "unverified",
	})
}

func setHeaderCaseInsensitive(headers map[string]string, name, value string) {
	canon := http.CanonicalHeaderKey(strings.TrimSpace(name))
	if canon == "" {
		return
	}
	for k := range headers {
		if strings.EqualFold(strings.TrimSpace(k), canon) && k != canon {
			delete(headers, k)
		}
	}
	headers[canon] = value
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func parseSetCookiePair(raw string) (string, string, bool) {
	first, _, _ := strings.Cut(raw, ";")
	k, v, ok := strings.Cut(strings.TrimSpace(first), "=")
	k = strings.TrimSpace(k)
	if !ok || k == "" {
		return "", "", false
	}
	return k, strings.TrimSpace(v), true
}

func extractJSONDotPathString(raw []byte, dotPath string) (string, bool) {
	var cur any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&cur); err != nil {
		return "", false
	}
	for _, part := range strings.Split(dotPath, ".") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = m[part]
		if !ok {
			return "", false
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	default:
		return "", false
	}
}

var blobTrailerRE = regexp.MustCompile(`\n…\[truncated\] @blob sha256:([0-9a-f]{64}) \(len=\d+\)$`)

// loadTrafficExchange loads a captured exchange from Traffic into ExchangeSnapshots,
// resolving any spilled request/response blobs up to maxSessionReplayBody.
func loadTrafficExchange(tr *traffic.Traffic, id string) (reqSnap, respSnap traffic.ExchangeSnapshot, err error) {
	id = strings.TrimSpace(id)
	if tr == nil {
		return reqSnap, respSnap, errors.New("traffic store unavailable")
	}
	if id == "" {
		return reqSnap, respSnap, errors.New("exchange id is required")
	}
	reqRaw, respRaw, err := tr.Get(id)
	if err != nil {
		return reqSnap, respSnap, err
	}
	var method, rawURL string
	var status int
	if tdb := tr.DB(); tdb != nil {
		_ = tdb.QueryRow(`SELECT method, url, status FROM exchanges WHERE id = ?`, id).Scan(&method, &rawURL, &status)
	}
	reqHead, reqBody := splitRawExchangeParts(tr, reqRaw)
	respHead, respBody := splitRawExchangeParts(tr, respRaw)

	if method == "" {
		if firstLine, _, _ := strings.Cut(reqHead, "\n"); firstLine != "" {
			if parts := strings.Fields(firstLine); len(parts) >= 2 {
				method = parts[0]
			}
		}
	}
	if status == 0 {
		if firstLine, _, _ := strings.Cut(respHead, "\n"); firstLine != "" {
			if parts := strings.Fields(firstLine); len(parts) >= 2 {
				status, _ = strconv.Atoi(parts[1])
			}
		}
	}
	reqHeaders := parseRawHTTPHeaders(reqHead)
	if rawURL == "" {
		if firstLine, _, _ := strings.Cut(reqHead, "\n"); firstLine != "" {
			if parts := strings.Fields(firstLine); len(parts) >= 2 {
				target := parts[1]
				if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
					rawURL = target
				} else if host := headerValue(reqHeaders, "Host"); host != "" {
					rawURL = "https://" + host + target
				}
			}
		}
	}
	reqSnap = traffic.ExchangeSnapshot{
		Method:  method,
		URL:     rawURL,
		Headers: reqHeaders,
		Body:    reqBody,
	}
	respSnap = traffic.ExchangeSnapshot{
		Status:  status,
		Headers: parseRawHTTPHeaders(respHead),
		Body:    respBody,
	}
	return reqSnap, respSnap, nil
}

func splitRawExchangeParts(tr *traffic.Traffic, raw string) (string, []byte) {
	sep := "\r\n\r\n"
	idx := strings.Index(raw, sep)
	if idx < 0 {
		sep = "\n\n"
		idx = strings.Index(raw, sep)
	}
	if idx < 0 {
		return raw, nil
	}
	head := raw[:idx]
	bodyStr := raw[idx+len(sep):]
	if m := blobTrailerRE.FindStringSubmatch(bodyStr); m != nil && tr != nil {
		if full, _, err := tr.BlobRange(m[1], 0, maxSessionReplayBody); err == nil {
			return head, full
		}
	}
	return head, []byte(bodyStr)
}
