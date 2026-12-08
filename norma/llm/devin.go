package llm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type cachedDevinJWT struct {
	userJWT   string
	baseURL   string
	expiresAt time.Time
}

var (
	devinJWTMu    sync.Mutex
	devinJWTCache = map[[32]byte]cachedDevinJWT{}
)

func devinJWTKey(endpoint, apiKey string) [32]byte {
	h := sha256.New()
	h.Write([]byte(strings.TrimRight(endpoint, "/")))
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(apiKey)))
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

func devinJWTExpTTL(jwt string) (time.Duration, bool) {
	parts := strings.Split(jwt, ".")
	if len(parts) < 2 {
		return 0, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp <= 0 {
		return 0, false
	}
	remaining := time.Until(time.Unix(claims.Exp, 0))
	const safetyMargin = 60 * time.Second
	if remaining <= safetyMargin {
		return 0, true
	}
	ttl := remaining - safetyMargin
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	return ttl, true
}

func devinJWTCacheTTL(jwt string) time.Duration {
	if ttl, ok := devinJWTExpTTL(jwt); ok {
		return ttl
	}
	return 5 * time.Minute
}

func getValidCachedDevinJWT(endpoint, apiKey string) (string, string, bool) {
	devinJWTMu.Lock()
	defer devinJWTMu.Unlock()
	c, ok := devinJWTCache[devinJWTKey(endpoint, apiKey)]
	if !ok || time.Now().After(c.expiresAt) {
		return "", "", false
	}
	return c.userJWT, c.baseURL, true
}

func invalidateCachedDevinJWT(endpoint, apiKey string) {
	devinJWTMu.Lock()
	delete(devinJWTCache, devinJWTKey(endpoint, apiKey))
	devinJWTMu.Unlock()
}

type cachedDevinAssignment struct {
	modelUID      string
	assignmentJWT string
	expiresAt     time.Time
}

type devinProvider struct {
	cfg        Config
	endpoint   string
	assignMu   sync.Mutex
	assignMemo map[[32]byte]cachedDevinAssignment
}

func newDevinProvider(cfg Config) *devinProvider {
	ep := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if ep == "" {
		ep = DevinDefaultBaseURL
	}
	return &devinProvider{
		cfg:        cfg,
		endpoint:   ep,
		assignMemo: map[[32]byte]cachedDevinAssignment{},
	}
}

func (p *devinProvider) httpClient() *http.Client {
	if p.cfg.HTTPClient != nil {
		return p.cfg.HTTPClient
	}
	return http.DefaultClient
}

func (p *devinProvider) resolveAPIKey(ctx context.Context, forceRefresh bool) (string, error) {
	if p.cfg.TokenFunc != nil {
		return p.cfg.TokenFunc(ctx, forceRefresh)
	}
	key := strings.TrimSpace(p.cfg.APIKey)
	if key == "" {
		return "", &HTTPStatusError{
			Prefix:     "devin",
			StatusCode: http.StatusUnauthorized,
			Body:       "missing Devin OAuth credential; sign in again in Models",
		}
	}
	return key, nil
}

func classifyDevinHTTPFailure(resp *http.Response, bodyLimit int64, skip429 bool) (retryable bool, retryAfter time.Duration, errBody []byte, bodyRead bool) {
	if !IsRetryableStatus(resp.StatusCode) {
		return false, 0, nil, false
	}
	retryAfter = parseRetryAfter(resp.Header)
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("x-should-retry")), "false") {
		return false, retryAfter, nil, false
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		if retryAfter > connectRetryAfterCap {
			return false, retryAfter, nil, false
		}
		return true, retryAfter, nil, false
	}
	if skip429 {
		return false, retryAfter, nil, false
	}
	errBody, _ = io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
	bodyRead = true
	detail := devinHTTPErrorDetail(errBody)
	resetAfter := parseDevinResetAfter(detail)
	if retryAfter == 0 && resetAfter > 0 {
		retryAfter = resetAfter
	}
	if IsQuotaExhaustedMessage(detail) || retryAfter > connectRetryAfterCap || resetAfter > connectRetryAfterCap {
		return false, retryAfter, errBody, bodyRead
	}
	return true, retryAfter, errBody, bodyRead
}

func (p *devinProvider) unaryRPC(ctx context.Context, baseURL, path string, body []byte, op string) ([]byte, error) {
	const bodyLimit = 4 * 1024 * 1024
	url := strings.TrimRight(baseURL, "/") + path
	retries, maxWait, skip429 := resolveConnectRetryBudget(ctx, p.cfg)
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("content-type", "application/proto")
		req.Header.Set("connect-protocol-version", "1")
		req.Header.Set("accept", "*/*")

		resp, err := p.httpClient().Do(req)
		if err == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			payload, rerr := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
			_ = resp.Body.Close()
			if rerr == nil {
				return payload, nil
			}
			if attempt >= retries || ctx.Err() != nil {
				return nil, wrapConnectError(ctx, fmt.Errorf("devin %s body: %w", op, rerr))
			}
			wait := p.cfg.retryDelay(attempt)
			if p.cfg.RetryInterval == 0 {
				wait = jitterDuration(wait)
			}
			if maxWait > 0 && wait > maxWait {
				wait = maxWait
			}
			if !backoffSleep(ctx, wait) {
				return nil, ctx.Err()
			}
			continue
		}

		retryable := false
		var retryAfter time.Duration
		var errBody []byte
		bodyRead := false
		if err != nil {
			retryable = ctx.Err() == nil
		} else {
			retryable, retryAfter, errBody, bodyRead = classifyDevinHTTPFailure(resp, bodyLimit, skip429)
		}
		if attempt >= retries || !retryable {
			if err != nil {
				return nil, wrapConnectError(ctx, fmt.Errorf("devin %s connection: %w", op, err))
			}
			if !bodyRead {
				errBody, _ = io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
			}
			_ = resp.Body.Close()
			detail := devinHTTPErrorDetail(errBody)
			if retryAfter == 0 {
				retryAfter = parseRetryAfter(resp.Header)
			}
			if retryAfter == 0 {
				retryAfter = parseDevinResetAfter(detail)
			}
			return nil, wrapConnectError(ctx, &HTTPStatusError{
				Prefix:     "devin " + op,
				StatusCode: resp.StatusCode,
				Body:       detail,
				RetryAfter: retryAfter,
			})
		}
		if resp != nil {
			if !bodyRead {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			}
			_ = resp.Body.Close()
		}
		wait := p.cfg.retryDelay(attempt)
		if p.cfg.RetryInterval == 0 {
			wait = jitterDuration(wait)
		}
		wait = ClampRetryAfter(wait, retryAfter, connectRetryAfterCap)
		if maxWait > 0 && wait > maxWait {
			wait = maxWait
		}
		if !backoffSleep(ctx, wait) {
			return nil, ctx.Err()
		}
	}
}

func (p *devinProvider) resolveUserJWT(ctx context.Context, apiKey string, forceRefresh bool) (string, string, error) {
	if !forceRefresh {
		if jwt, base, ok := getValidCachedDevinJWT(p.endpoint, apiKey); ok {
			return jwt, base, nil
		}
	}
	meta := encodeDevinCLIMetadata(apiKey, "")
	payload, err := p.unaryRPC(ctx, p.endpoint, devinAuthPath, encodeDevinUnaryRequest(meta), "auth")
	if err != nil {
		return "", "", err
	}
	res, ok := decodeDevinUnary(payload, decodeDevinGetUserJWT)
	if !ok {
		return "", "", fmt.Errorf("devin auth error: GetUserJwt returned empty user JWT")
	}
	baseURL := p.endpoint
	if custom := strings.TrimRight(strings.TrimSpace(res.customAPIServerURL), "/"); custom != "" {
		baseURL = custom
	}
	if ttl := devinJWTCacheTTL(res.userJWT); ttl > 0 {
		devinJWTMu.Lock()
		if len(devinJWTCache) >= 32 {
			now := time.Now()
			for k, v := range devinJWTCache {
				if now.After(v.expiresAt) {
					delete(devinJWTCache, k)
				}
			}
			if len(devinJWTCache) >= 32 {
				clear(devinJWTCache)
			}
		}
		devinJWTCache[devinJWTKey(p.endpoint, apiKey)] = cachedDevinJWT{
			userJWT:   res.userJWT,
			baseURL:   baseURL,
			expiresAt: time.Now().Add(ttl),
		}
		devinJWTMu.Unlock()
	}
	return res.userJWT, baseURL, nil
}

// refreshUserJWT invalidates any cached userJWT and mints a fresh one from
// apiKey. It only calls resolveAPIKey(ctx, true) if GetUserJwt itself fails
// with HTTP 401 (never on 403), avoiding premature revocation of long-lived
// Devin OAuth session tokens that have no refresh_token.
func (p *devinProvider) refreshUserJWT(ctx context.Context, apiKey string) (newAPIKey, userJWT, baseURL string, err error) {
	invalidateCachedDevinJWT(p.endpoint, apiKey)
	userJWT, baseURL, err = p.resolveUserJWT(ctx, apiKey, true)
	if err == nil {
		return apiKey, userJWT, baseURL, nil
	}
	var hse *HTTPStatusError
	if p.cfg.TokenFunc != nil && errors.As(err, &hse) && hse.StatusCode == http.StatusUnauthorized {
		freshKey, ferr := p.resolveAPIKey(ctx, true)
		if ferr != nil {
			return apiKey, "", "", ferr
		}
		apiKey = freshKey
		userJWT, baseURL, err = p.resolveUserJWT(ctx, apiKey, true)
		if err != nil {
			return apiKey, "", "", err
		}
		return apiKey, userJWT, baseURL, nil
	}
	return apiKey, "", "", err
}

func devinAssignMemoKey(userJWT, cascadeID, routerUID string, routerPrompt []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("artex-devin-assign-v1\x00"))
	h.Write([]byte(userJWT))
	h.Write([]byte{0})
	h.Write([]byte(cascadeID))
	h.Write([]byte{0})
	h.Write([]byte(routerUID))
	h.Write([]byte{0})
	h.Write(routerPrompt)
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

func (p *devinProvider) getMemoAssignment(k [32]byte) (string, string, bool) {
	p.assignMu.Lock()
	defer p.assignMu.Unlock()
	a, ok := p.assignMemo[k]
	if !ok {
		return "", "", false
	}
	if time.Now().After(a.expiresAt) {
		delete(p.assignMemo, k)
		return "", "", false
	}
	return a.modelUID, a.assignmentJWT, true
}

func (p *devinProvider) putMemoAssignment(k [32]byte, modelUID, assignmentJWT string) {
	ttl, ok := devinJWTExpTTL(assignmentJWT)
	if !ok || ttl <= 0 {
		return
	}
	p.assignMu.Lock()
	defer p.assignMu.Unlock()
	if len(p.assignMemo) >= 16 {
		now := time.Now()
		for mk, v := range p.assignMemo {
			if now.After(v.expiresAt) {
				delete(p.assignMemo, mk)
			}
		}
		if len(p.assignMemo) >= 16 {
			clear(p.assignMemo)
		}
	}
	p.assignMemo[k] = cachedDevinAssignment{
		modelUID:      modelUID,
		assignmentJWT: assignmentJWT,
		expiresAt:     time.Now().Add(ttl),
	}
}

func (p *devinProvider) clearAssignments() {
	p.assignMu.Lock()
	clear(p.assignMemo)
	p.assignMu.Unlock()
}

func (p *devinProvider) assignModel(ctx context.Context, baseURL, apiKey, userJWT, routerUID, cascadeID string, routerPrompt []byte) (string, string, error) {
	body := make([]byte, 0, 512)
	body = protoAppendLenField(body, 1, encodeDevinCLIMetadata(apiKey, userJWT))
	body = protoAppendStringField(body, 2, routerUID)
	body = protoAppendStringField(body, 3, cascadeID)
	body = protoAppendLenField(body, 5, routerPrompt)

	payload, err := p.unaryRPC(ctx, baseURL, devinAssignModelPath, body, "AssignModel")
	if err != nil {
		return "", "", err
	}
	a, ok := decodeDevinUnary(payload, decodeDevinAssignModel)
	if !ok {
		return "", "", fmt.Errorf("devin AssignModel returned no assignment JWT and model uid")
	}
	return a.modelUID, a.assignmentJWT, nil
}

func accumulateStream(seq iter.Seq2[StreamEvent, error]) (Message, string, Usage, error) {
	acc := NewAccumulator()
	for ev, err := range seq {
		if err != nil {
			return Message{}, "", Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (p *devinProvider) Complete(ctx context.Context, req CompletionRequest) (Message, string, Usage, error) {
	return accumulateStream(p.Stream(ctx, req))
}

func (p *devinProvider) Stream(ctx context.Context, req CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		if err := p.cfg.limiter.Wait(ctx); err != nil {
			yield(StreamEvent{}, err)
			return
		}
		apiKey, err := p.resolveAPIKey(ctx, false)
		if err != nil {
			yield(StreamEvent{}, err)
			return
		}
		userJWT, baseURL, err := p.resolveUserJWT(ctx, apiKey, false)
		if err != nil {
			var hse *HTTPStatusError
			if errors.As(err, &hse) && hse.StatusCode == http.StatusUnauthorized {
				invalidateCachedDevinJWT(p.endpoint, apiKey)
				if p.cfg.TokenFunc != nil {
					if freshKey, ferr := p.resolveAPIKey(ctx, true); ferr == nil {
						apiKey = freshKey
					} else {
						yield(StreamEvent{}, ferr)
						return
					}
				}
				userJWT, baseURL, err = p.resolveUserJWT(ctx, apiKey, true)
			} else if errors.As(err, &hse) && hse.StatusCode == http.StatusForbidden {
				invalidateCachedDevinJWT(p.endpoint, apiKey)
			}
			if err != nil {
				yield(StreamEvent{}, err)
				return
			}
		}

		// Resolve model, effort route, router flag, and parallel tool support.
		modelID := strings.TrimSpace(p.cfg.Model)
		if modelID == "" {
			modelID = DevinDefaultModel
		}
		effort := req.ReasoningEffort
		if effort == "" {
			effort = p.cfg.ReasoningEffort
		}
		thinking := req.Thinking
		if thinking == "" {
			thinking = p.cfg.ThinkingType
		}
		if thinking == "disabled" {
			effort = "off"
		}

		chatModelUID := modelID
		modelRouter := IsDevinRouterModel(modelID)
		parallelTools := false
		maxOutput := req.MaxTokens
		if entry, ok := ensureDevinCatalogEntry(ctx, p.httpClient(), p.endpoint, apiKey, modelID); ok {
			chatModelUID = entry.ChatModelUID(effort)
			modelRouter = entry.ModelRouter
			parallelTools = entry.ParallelToolCalls
			if maxOutput <= 0 && entry.MaxOutputTokens > 0 {
				maxOutput = entry.MaxOutputTokens
			}
		}
		if maxOutput <= 0 {
			maxOutput = 64_000
		}

		// Stable cascade_id keyed by PromptCacheKey when present.
		cascadeID := devinRandomUUID()
		if strings.TrimSpace(req.PromptCacheKey) != "" {
			cascadeID = devinDeterministicUUID("cascade\x00" + strings.TrimSpace(req.PromptCacheKey))
		}

		replayThinking := !modelRouter && thinking != "disabled"
		encodedPrompts, historyBytes, routerPrompt := buildDevinChatPrompts(cascadeID, req.Messages, replayThinking)

		// Router assignment + chat stream establishment with one automatic
		// auth-refresh retry when a cached JWT or assignment is rejected with 401/403
		// (either at HTTP status time or in a pre-output Connect EndStream trailer).
		baseChatModelUID := chatModelUID
		for authAttempt := 0; ; authAttempt++ {
			chatModelUID = baseChatModelUID
			var assignmentJWT string
			if modelRouter {
				memoKey := devinAssignMemoKey(userJWT, cascadeID, chatModelUID, routerPrompt)
				if uid, jwt, ok := p.getMemoAssignment(memoKey); ok {
					chatModelUID, assignmentJWT = uid, jwt
				} else {
					uid, jwt, aerr := p.assignModel(ctx, baseURL, apiKey, userJWT, chatModelUID, cascadeID, routerPrompt)
					if aerr != nil {
						var hse *HTTPStatusError
						if errors.As(aerr, &hse) && (hse.StatusCode == http.StatusUnauthorized || hse.StatusCode == http.StatusForbidden) {
							p.clearAssignments()
							apiKey, userJWT, baseURL, aerr = p.refreshUserJWT(ctx, apiKey)
							if aerr == nil {
								uid, jwt, aerr = p.assignModel(ctx, baseURL, apiKey, userJWT, chatModelUID, cascadeID, routerPrompt)
							}
						}
						if aerr != nil {
							yield(StreamEvent{}, aerr)
							return
						}
					}
					memoKey = devinAssignMemoKey(userJWT, cascadeID, chatModelUID, routerPrompt)
					p.putMemoAssignment(memoKey, uid, jwt)
					chatModelUID, assignmentJWT = uid, jwt
				}
			}

			// Encode GetChatMessageRequest body wrapped in Connect envelope.
			payload := make([]byte, 0, 4096)
			payload = protoAppendLenField(payload, 1, encodeDevinCLIMetadata(apiKey, userJWT))
			payload = protoAppendStringField(payload, 21, chatModelUID)
			if assignmentJWT != "" {
				payload = protoAppendStringField(payload, 26, assignmentJWT)
			}
			systemPrompt := joinSystem(req.System)
			payload = protoAppendStringField(payload, 2, systemPrompt)
			for _, enc := range encodedPrompts {
				payload = protoAppendLenField(payload, 3, enc)
			}
			payload = protoAppendVarintField(payload, 7, devinRequestTypeCascade)
			payload = protoAppendLenField(payload, 8, encodeDevinCompletionConfiguration(uint64(maxOutput)))
			payload = protoAppendBoolField(payload, 11, !parallelTools)
			payload = protoAppendLenField(payload, 12, encodeDevinToolChoiceAuto())
			if p.cfg.promptCacheEnabled() {
				payload = protoAppendLenField(payload, 13, encodeDevinPromptCacheOptions())
			}
			payload = protoAppendStringField(payload, 16, cascadeID)
			payload = protoAppendVarintField(payload, 20, devinPlannerModeDefault)
			payload = protoAppendStringField(payload, 22, devinRandomUUID())
			payload = append(payload, encodeDevinTools(req.Tools, modelID, chatModelUID)...)

			framed := frameConnectMessage(payload)

			// Establish streaming request with retries on transient pre-stream errors.
			streamURL := strings.TrimRight(baseURL, "/") + devinChatMessagePath
			resp, err := p.doChatStream(ctx, streamURL, framed, apiKey)
			if err == nil {
				allowAuthRetry := authAttempt == 0 && ctx.Err() == nil
				retryAuthErr := p.consumeConnectStreamAttempt(ctx, resp.Body, apiKey, historyBytes, allowAuthRetry, yield)
				_ = resp.Body.Close()
				if retryAuthErr == nil {
					return
				}
				err = retryAuthErr
			}
			var hse *HTTPStatusError
			if errors.As(err, &hse) {
				p.clearAssignments()
				if hse.StatusCode == http.StatusUnauthorized || hse.StatusCode == http.StatusForbidden {
					invalidateCachedDevinJWT(p.endpoint, apiKey)
					if authAttempt == 0 && ctx.Err() == nil {
						freshKey, freshJWT, freshBase, jerr := p.refreshUserJWT(ctx, apiKey)
						if jerr != nil {
							yield(StreamEvent{}, jerr)
							return
						}
						apiKey, userJWT, baseURL = freshKey, freshJWT, freshBase
						continue
					}
				}
			}
			yield(StreamEvent{}, err)
			return
		}
	}
}

func (p *devinProvider) doChatStream(ctx context.Context, url string, body []byte, apiKey string) (*http.Response, error) {
	const bodyLimit = 1 << 20
	retries, maxWait, skip429 := resolveConnectRetryBudget(ctx, p.cfg)
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("content-type", "application/connect+proto")
		req.Header.Set("connect-protocol-version", "1")
		req.Header.Set("accept-encoding", "identity")
		req.Header.Set("user-agent", "connect-go/1.18.1 (go1.26.3)")
		for k, v := range p.cfg.ExtraHeaders {
			if k != "" && v != "" {
				req.Header.Set(k, v)
			}
		}

		resp, err := p.httpClient().Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			return resp, nil
		}
		retryable := false
		var retryAfter time.Duration
		var errBody []byte
		bodyRead := false
		if err != nil {
			retryable = ctx.Err() == nil
		} else {
			retryable, retryAfter, errBody, bodyRead = classifyDevinHTTPFailure(resp, bodyLimit, skip429)
		}
		if attempt >= retries || !retryable {
			if err != nil {
				return nil, wrapConnectError(ctx, err)
			}
			if !bodyRead {
				errBody, _ = io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
			}
			_ = resp.Body.Close()
			detail := devinHTTPErrorDetail(errBody)
			if retryAfter == 0 {
				retryAfter = parseRetryAfter(resp.Header)
			}
			if retryAfter == 0 {
				retryAfter = parseDevinResetAfter(detail)
			}
			return nil, wrapConnectError(ctx, &HTTPStatusError{
				Prefix:     "devin",
				StatusCode: resp.StatusCode,
				Body:       detail,
				RetryAfter: retryAfter,
			})
		}
		if resp != nil {
			if !bodyRead {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, bodyLimit))
			}
			_ = resp.Body.Close()
		}
		wait := p.cfg.retryDelay(attempt)
		if p.cfg.RetryInterval == 0 {
			wait = jitterDuration(wait)
		}
		wait = ClampRetryAfter(wait, retryAfter, connectRetryAfterCap)
		if maxWait > 0 && wait > maxWait {
			wait = maxWait
		}
		if !backoffSleep(ctx, wait) {
			return nil, ctx.Err()
		}
	}
}

func (p *devinProvider) consumeConnectStream(
	ctx context.Context,
	body io.ReadCloser,
	apiKey string,
	historyBytes int,
	yield func(StreamEvent, error) bool,
) {
	if err := p.consumeConnectStreamAttempt(ctx, body, apiKey, historyBytes, false, yield); err != nil {
		yield(StreamEvent{}, err)
	}
}

func (p *devinProvider) consumeConnectStreamAttempt(
	ctx context.Context,
	body io.ReadCloser,
	apiKey string,
	historyBytes int,
	deferAuthRetry bool,
	yield func(StreamEvent, error) bool,
) error {
	idle := p.cfg.streamIdleTimeout()
	var (
		timer        *time.Timer
		timerMu      sync.Mutex
		timerClosed  bool
		lastActivity atomic.Int64
		timedOut     atomic.Bool
	)
	if idle > 0 && body != nil {
		lastActivity.Store(time.Now().UnixNano())
		var check func()
		check = func() {
			timerMu.Lock()
			if timerClosed {
				timerMu.Unlock()
				return
			}
			elapsed := time.Duration(time.Now().UnixNano() - lastActivity.Load())
			if elapsed >= idle {
				timedOut.Store(true)
				timerMu.Unlock()
				_ = body.Close()
				return
			}
			if timer != nil {
				timer.Reset(idle - elapsed)
			}
			timerMu.Unlock()
		}
		timerMu.Lock()
		timer = time.AfterFunc(idle, check)
		timerMu.Unlock()
		defer func() {
			timerMu.Lock()
			timerClosed = true
			t := timer
			timer = nil
			timerMu.Unlock()
			if t != nil {
				t.Stop()
			}
		}()
	}

	var (
		started     bool
		sawOutput   bool
		stopReason  uint64
		signature   string
		toolOrder   []string
		toolIndices = map[string]int{}
		toolNames   = map[string]string{}
		toolArgs    = map[string]*strings.Builder{}
		lastToolID  string
		usage       Usage
	)

	emit := func(ev StreamEvent) bool {
		if !started {
			started = true
			if !yield(StreamEvent{Type: SEMessageStart}, nil) {
				return false
			}
		}
		return yield(ev, nil)
	}

	for {
		flags, payload, err := readConnectFrame(body)
		if idle > 0 {
			lastActivity.Store(time.Now().UnixNano())
		}
		if err != nil {
			if timedOut.Load() {
				p.clearAssignments()
				yield(StreamEvent{}, &HTTPStatusError{
					Prefix:     "devin",
					StatusCode: http.StatusGatewayTimeout,
					Body:       fmt.Sprintf("stream idle timeout after %s", idle),
				})
				return nil
			}
			if errors.Is(err, io.EOF) {
				p.clearAssignments()
				yield(StreamEvent{}, fmt.Errorf("devin: stream ended unexpectedly before trailer: %w", io.ErrUnexpectedEOF))
				return nil
			}
			if ctx.Err() != nil {
				yield(StreamEvent{}, ctx.Err())
				return nil
			}
			p.clearAssignments()
			yield(StreamEvent{}, err)
			return nil
		}

		// Trailer / EndStream frame.
		if flags&connectFlagEndStream != 0 {
			if terr := parseDevinTrailerError(payload, sawOutput, historyBytes); terr != nil {
				p.clearAssignments()
				var hse *HTTPStatusError
				if errors.As(terr, &hse) && (hse.StatusCode == http.StatusUnauthorized || hse.StatusCode == http.StatusForbidden) {
					invalidateCachedDevinJWT(p.endpoint, apiKey)
					if deferAuthRetry && !started {
						return terr
					}
				}
				yield(StreamEvent{}, terr)
				return nil
			}
			break
		}

		delta := decodeDevinChatDelta(payload)
		if delta.deltaThinking != "" {
			sawOutput = true
			if !emit(StreamEvent{Type: SEThinkingDelta, Text: delta.deltaThinking}) {
				return nil
			}
		}
		if delta.deltaSignature != "" {
			var sigDelta string
			if strings.HasPrefix(delta.deltaSignature, signature) {
				sigDelta = delta.deltaSignature[len(signature):]
				signature = delta.deltaSignature
			} else {
				sigDelta = delta.deltaSignature
				signature += delta.deltaSignature
			}
			if sigDelta != "" {
				if !emit(StreamEvent{Type: SEThinkingSignature, Text: sigDelta}) {
					return nil
				}
			}
		}
		if delta.deltaText != "" {
			sawOutput = true
			if !emit(StreamEvent{Type: SETextDelta, Text: delta.deltaText}) {
				return nil
			}
		}
		for _, tc := range delta.toolCalls {
			callID := tc.id
			if callID != "" {
				lastToolID = callID
			} else if lastToolID != "" {
				callID = lastToolID
			} else {
				continue
			}
			sawOutput = true
			first := false
			toolIdx, exists := toolIndices[callID]
			if !exists {
				first = true
				toolIdx = len(toolOrder)
				toolOrder = append(toolOrder, callID)
				toolIndices[callID] = toolIdx
				toolNames[callID] = tc.name
			} else if tc.name != "" {
				toolNames[callID] = tc.name
			}
			if first {
				if !emit(StreamEvent{Type: SEToolUseStart, ToolID: callID, ToolName: toolNames[callID], ToolIndex: toolIdx}) {
					return nil
				}
			}
			sb := toolArgs[callID]
			if sb == nil {
				sb = &strings.Builder{}
				toolArgs[callID] = sb
			}
			prev := sb.String()
			var argDelta string
			canDedupePrefix := len(prev) >= 2 || strings.TrimSpace(prev) == "{"
			if canDedupePrefix && len(tc.args) > len(prev) && strings.HasPrefix(tc.args, prev) {
				argDelta = tc.args[len(prev):]
				sb.WriteString(argDelta)
			} else if canDedupePrefix && tc.args == prev {
				argDelta = ""
			} else {
				sb.WriteString(tc.args)
				argDelta = tc.args
			}
			if argDelta != "" {
				if !emit(StreamEvent{Type: SEToolInputJSON, Text: argDelta, ToolIndex: toolIdx}) {
					return nil
				}
			}
		}
		if delta.stopReason != 0 {
			stopReason = delta.stopReason
		}
		if delta.hasUsage {
			usage = Usage{
				InputTokens:      int(delta.inputTokens),
				OutputTokens:     int(delta.outputTokens),
				CacheWriteTokens: int(delta.cacheWriteTokens),
				CacheReadTokens:  int(delta.cacheReadTokens),
			}
		}
	}

	for _, callID := range toolOrder {
		toolIdx := toolIndices[callID]
		if sb := toolArgs[callID]; sb == nil || sb.Len() == 0 {
			if !emit(StreamEvent{Type: SEToolInputJSON, Text: "{}", ToolIndex: toolIdx}) {
				return nil
			}
		}
		if !emit(StreamEvent{Type: SEToolUseStop, ToolIndex: toolIdx}) {
			return nil
		}
	}

	reason := "end_turn"
	if len(toolOrder) > 0 {
		reason = "tool_use"
	} else if stopReason == devinStopReasonMaxTokens {
		reason = "max_tokens"
	}
	if !emit(StreamEvent{Type: SEMessageDelta, StopReason: reason, Usage: usage}) {
		return nil
	}
	yield(StreamEvent{Type: SEMessageStop}, nil)
	return nil
}

func buildDevinChatPrompts(cascadeID string, messages []Message, replayThinking bool) ([][]byte, int, []byte) {
	prompts := make([]devinChatPromptParts, 0, len(messages))
	var routerPrompt []byte
	for idx, msg := range messages {
		switch msg.Role {
		case RoleUser:
			var textParts []string
			var toolResults []ContentBlock
			for _, b := range msg.Content {
				switch b.Type {
				case BlockText:
					if b.Text != "" {
						textParts = append(textParts, b.Text)
					}
				case BlockToolResult:
					toolResults = append(toolResults, b)
				}
			}
			for _, tr := range toolResults {
				tid := devinWireToolCallID(tr.ToolUseID)
				var trText strings.Builder
				for _, tb := range tr.Content {
					if tb.Type == BlockText {
						trText.WriteString(tb.Text)
					}
				}
				prompts = append(prompts, devinChatPromptParts{
					messageID:         devinDeterministicUUID(fmt.Sprintf("%s\x00%d\x00tool\x00%s", cascadeID, idx, tid)),
					source:            devinChatSourceTool,
					prompt:            trText.String(),
					toolCallID:        tid,
					toolResultIsError: tr.IsError,
				})
			}
			if len(textParts) > 0 || len(toolResults) == 0 {
				text := strings.Join(textParts, "\n")
				part := devinChatPromptParts{
					messageID: devinDeterministicUUID(fmt.Sprintf("%s\x00%d\x00user", cascadeID, idx)),
					source:    devinChatSourceUser,
					prompt:    text,
				}
				prompts = append(prompts, part)
				routerPrompt = encodeDevinChatMessagePrompt(devinChatPromptParts{
					source: devinChatSourceUser,
					prompt: text,
				})
			}
		case RoleAssistant:
			var text strings.Builder
			var thinking strings.Builder
			var sig string
			var toolCalls [][]byte
			for _, b := range msg.Content {
				switch b.Type {
				case BlockText:
					text.WriteString(b.Text)
				case BlockThinking:
					if replayThinking {
						thinking.WriteString(b.Thinking)
						if b.Signature != "" {
							sig = b.Signature
						}
					}
				case BlockToolUse:
					args := strings.TrimSpace(string(b.Input))
					if args == "" {
						args = "{}"
					}
					toolCalls = append(toolCalls, encodeDevinToolCall(devinWireToolCallID(b.ID), b.Name, args))
				}
			}
			if text.Len() == 0 && thinking.Len() == 0 && sig == "" && len(toolCalls) == 0 {
				continue
			}
			prompts = append(prompts, devinChatPromptParts{
				messageID: devinDeterministicUUID(fmt.Sprintf("%s\x00%d\x00assistant", cascadeID, idx)),
				source:    devinChatSourceSystem,
				prompt:    text.String(),
				thinking:  thinking.String(),
				signature: sig,
				toolCalls: toolCalls,
			})
		}
	}

	// Encode every prompt once and sum compactable history bytes (everything
	// before the trailing user prompt).
	encoded := make([][]byte, len(prompts))
	limit := len(prompts)
	if limit > 0 && prompts[limit-1].source == devinChatSourceUser {
		limit--
	}
	historyBytes := 0
	for i := range prompts {
		enc := encodeDevinChatMessagePrompt(prompts[i])
		encoded[i] = enc
		if i < limit {
			historyBytes += len(enc)
		}
	}
	return encoded, historyBytes, routerPrompt
}

func encodeDevinTools(tools []ToolSchema, modelID, chatModelUID string) []byte {
	if len(tools) == 0 {
		return nil
	}
	gemini := isDevinGeminiUID(modelID) || isDevinGeminiUID(chatModelUID)
	claude := isDevinClaudeUID(modelID) || isDevinClaudeUID(chatModelUID)
	out := make([]byte, 0, len(tools)*256)
	for _, t := range tools {
		if t.Name == "" {
			continue
		}
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object"}
		}
		if gemini {
			if m, ok := scalarizeSchemaTypes(schema).(map[string]any); ok {
				schema = m
			}
		}
		if claude {
			schema = stripTopLevelCombinators(schema)
		}
		out = protoAppendLenField(out, 10, encodeDevinToolDefinition(t.Name, t.Description, schema, false))
	}
	return out
}

func devinHTTPErrorDetail(payload []byte) string {
	const maxChars = 512
	s := strings.TrimSpace(string(payload))
	if s == "" {
		return "empty error body"
	}
	if strings.HasPrefix(s, "<") {
		return "proxy returned an HTML error page"
	}
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err == nil {
		if errObj, ok := doc["error"].(map[string]any); ok {
			if msg, ok := errObj["message"].(string); ok && msg != "" {
				return truncateRunes(msg, maxChars)
			}
		}
		if msg, ok := doc["message"].(string); ok && msg != "" {
			return truncateRunes(msg, maxChars)
		}
	}
	return truncateRunes(s, maxChars)
}

func truncateRunes(s string, maxChars int) string {
	r := []rune(s)
	if len(r) <= maxChars {
		return s
	}
	return string(r[:maxChars])
}

var devinResetAfterRe = regexp.MustCompile(`(?i)\breset(?:s)?\s+in\s+(?:(\d+)\s*hours?\s*)?(?:(\d+)\s*minutes?\s*)?(?:(\d+)\s*seconds?)?`)

// parseDevinResetAfter extracts Devin's human-readable cooldown hints such as
// "Your limit will reset in 1 hour 28 minutes" or "reset in 1 minute" so the
// circuit breaker immediately opens for that window instead of retrying 3x.
func parseDevinResetAfter(msg string) time.Duration {
	m := devinResetAfterRe.FindStringSubmatch(msg)
	if m == nil {
		return 0
	}
	var d time.Duration
	if m[1] != "" {
		if h, err := strconv.Atoi(m[1]); err == nil && h > 0 {
			d += time.Duration(h) * time.Hour
		}
	}
	if m[2] != "" {
		if mins, err := strconv.Atoi(m[2]); err == nil && mins > 0 {
			d += time.Duration(mins) * time.Minute
		}
	}
	if m[3] != "" {
		if secs, err := strconv.Atoi(m[3]); err == nil && secs > 0 {
			d += time.Duration(secs) * time.Second
		}
	}
	return d
}

func parseDevinTrailerError(payload []byte, sawOutput bool, historyBytes int) error {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil
	}
	var doc struct {
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil || doc.Error == nil {
		return nil
	}
	code := strings.ToLower(strings.TrimSpace(doc.Error.Code))
	msg := strings.TrimSpace(doc.Error.Message)
	if msg == "" {
		msg = "provider rejected the stream"
	}
	if code == "invalid_argument" && strings.Contains(strings.ToLower(msg), "internal error") && !sawOutput && historyBytes >= devinLargeHistoryRecoveryBytes {
		return &HTTPStatusError{
			Prefix:     "devin",
			StatusCode: http.StatusBadRequest,
			Body:       fmt.Sprintf("context_length_exceeded (%s): %s", code, msg),
		}
	}
	status := http.StatusBadGateway
	var retryAfter time.Duration
	body := fmt.Sprintf("%s: %s", code, msg)
	switch code {
	case "unauthenticated":
		status = http.StatusUnauthorized
	case "permission_denied":
		status = http.StatusForbidden
	case "invalid_argument", "failed_precondition", "out_of_range":
		status = http.StatusBadRequest
	case "not_found":
		status = http.StatusNotFound
	case "resource_exhausted":
		status = http.StatusTooManyRequests
		retryAfter = parseDevinResetAfter(msg)
		if retryAfter > 0 && !IsQuotaExhaustedMessage(msg) {
			// A timed reset hint without explicit billing/quota markers is a
			// transient rate limit. Avoid prefixing "resource_exhausted: " so
			// IsQuotaExhaustedMessage does not misclassify it as hard quota
			// exhaustion and ignore RetryAfter.
			body = msg
		}
	case "deadline_exceeded":
		status = http.StatusGatewayTimeout
	case "unavailable":
		status = http.StatusServiceUnavailable
	case "internal", "unknown":
		status = http.StatusInternalServerError
	}
	return &HTTPStatusError{
		Prefix:     "devin",
		StatusCode: status,
		Body:       body,
		RetryAfter: retryAfter,
	}
}
