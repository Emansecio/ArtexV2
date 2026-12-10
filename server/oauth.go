package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/oauth"
	"github.com/Autumn-27/norma/llm"
)

type ollamaHealthCache struct {
	mu            sync.Mutex
	key           string
	at            time.Time
	state, detail string
}

var ollamaProbe ollamaHealthCache

func probeOllamaStatus(ctx context.Context, baseURL, proxyRaw string, force bool) map[string]any {
	base := firstNonEmpty(strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(baseURL), "/"), "/v1"), "http://127.0.0.1:11434")
	proxyRaw = strings.TrimSpace(proxyRaw)
	cacheKey := base + "\x00" + proxyRaw
	ollamaProbe.mu.Lock()
	if !force && ollamaProbe.key == cacheKey && !ollamaProbe.at.IsZero() && time.Since(ollamaProbe.at) < 30*time.Second {
		st, det := ollamaProbe.state, ollamaProbe.detail
		ollamaProbe.mu.Unlock()
		return map[string]any{"state": st, "detail": det}
	}
	ollamaProbe.mu.Unlock()
	pctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	if proxyRaw != "" {
		if pu, perr := url.Parse(proxyRaw); perr == nil && pu.Host != "" {
			tr := http.DefaultTransport.(*http.Transport).Clone()
			tr.Proxy = http.ProxyURL(pu)
			defer tr.CloseIdleConnections()
			client.Transport = tr
		}
	}
	state, detail := "disconnected", "Ollama offline"
	if req, err := http.NewRequestWithContext(pctx, http.MethodGet, base+"/api/tags", nil); err == nil {
		if resp, derr := client.Do(req); derr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				state, detail = "connected", "Ollama online"
			} else {
				state, detail = "error", fmt.Sprintf("HTTP %d", resp.StatusCode)
			}
		}
	}
	ollamaProbe.mu.Lock()
	ollamaProbe.key, ollamaProbe.at, ollamaProbe.state, ollamaProbe.detail = cacheKey, time.Now(), state, detail
	ollamaProbe.mu.Unlock()
	return map[string]any{"state": state, "detail": detail}
}

func (s *Server) ensureOAuth() *oauth.Manager {
	if s.oauth == nil {
		var st oauth.Store
		if s.m != nil && s.m.pg != nil {
			st = s.m.pg
		}
		mgr := oauth.NewManager(st)
		mgr.SetLoginObserver(s.onOAuthAsyncLogin)
		s.oauth = mgr
	}
	return s.oauth
}

func (s *Server) onOAuthAsyncLogin(provider string) {
	if s == nil {
		return
	}
	s.invalidateModelCatalogCache(provider)
	s.invalidateProfileAgents()
	if !s.reapplyActiveProfile() {
		s.wakeRunnableTasks()
	}
}

// attachOAuth binds OAuth when required; rejects unsigned accounts or non-canonical base_url.
func (s *Server) attachOAuth(cfg *agent.Config) bool {
	prov := cfg.OAuthProvider()
	if prov == "" {
		return true
	}
	if strings.TrimSpace(cfg.BaseURL) != "" && !sameLLMEndpoint(cfg.Provider(), cfg.BaseURL, cfg.Provider(), "") {
		return false
	}
	mgr := s.ensureOAuth()
	if !mgr.IsConnected(prov) {
		return false
	}
	cfg.OAuthSource = mgr
	return true
}

func (s *Server) oauthStatus(w http.ResponseWriter, r *http.Request) {
	mgr, q := s.ensureOAuth(), r.URL.Query()
	verify := q.Get("verify") == "1" || q.Get("verify") == "true"
	force := q.Get("force") == "1" || q.Get("force") == "true"
	if verify || force {
		ollamaBase, ollamaProxy := s.resolveOllamaEndpoint()
		writeJSON(w, 200, map[string]any{"providers": mgr.VerifyAll(r.Context(), force), "ollama": probeOllamaStatus(r.Context(), ollamaBase, ollamaProxy, force)})
	} else {
		writeJSON(w, 200, map[string]any{"providers": mgr.Statuses()})
	}
}

func (s *Server) resolveOllamaEndpoint() (baseURL, proxy string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", ""
	}
	ps, err := s.m.pg.ListProfiles()
	if err != nil {
		return "", ""
	}
	for _, p := range ps {
		if p != nil && p.Format == "ollama" && p.IsDefault {
			return p.BaseURL, p.Proxy
		}
	}
	for _, p := range ps {
		if p != nil && p.Format == "ollama" {
			return p.BaseURL, p.Proxy
		}
	}
	return "", ""
}

func rejectDirectAnthropicOAuth(w http.ResponseWriter, prov string) bool {
	return checkCond(w, 400, prov == oauth.ProviderAnthropic, `direct Anthropic OAuth has been consolidated into Claude Code CLI ("claude-cli")`)
}

func (s *Server) oauthStart(w http.ResponseWriter, r *http.Request) {
	if req, ok := decodeJSON[struct {
		Provider string `json:"provider"`
	}](w, r, 0); ok {
		if prov := strings.TrimSpace(req.Provider); !rejectDirectAnthropicOAuth(w, prov) {
			if res, err := s.ensureOAuth().StartLogin(prov); !checkStatusErr(w, 400, err) {
				s.invalidateModelCatalogCache(prov)
				writeJSON(w, 200, res)
			}
		}
	}
}

func (s *Server) oauthComplete(w http.ResponseWriter, r *http.Request) {
	if req, ok := decodeJSON[struct {
		Provider string `json:"provider"`
		Input    string `json:"input"`
	}](w, r, 0); ok {
		if prov := strings.TrimSpace(req.Provider); !rejectDirectAnthropicOAuth(w, prov) {
			if st, err := s.ensureOAuth().CompleteManual(r.Context(), prov, req.Input); !checkStatusErr(w, 400, err) {
				s.invalidateModelCatalogCache(prov)
				s.invalidateProfileAgents()
				if !s.reapplyActiveProfile() {
					s.wakeRunnableTasks()
				}
				writeJSON(w, 200, st)
			}
		}
	}
}

func (s *Server) oauthLogout(w http.ResponseWriter, r *http.Request) {
	if req, ok := decodeJSON[struct {
		Provider string `json:"provider"`
	}](w, r, 0); ok {
		prov := strings.TrimSpace(req.Provider)
		if !checkStatusErr(w, 400, s.ensureOAuth().SignOut(prov)) {
			if prov == oauth.ProviderAntigravity {
				llm.ShutdownAntigravityAccount("")
			}
			if prov == oauth.ProviderClaudeCLI {
				llm.ShutdownClaudeCLIPool()
			}
			if prov == oauth.ProviderQoderCLI {
				llm.ShutdownQoderCLIPool()
			}
			s.invalidateModelCatalogCache(prov)
			s.invalidateProfileAgents()
			s.reapplyActiveProfile()
			writeOK(w)
		}
	}
}
