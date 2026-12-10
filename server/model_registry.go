package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const (
	defaultModelsDevURL        = "https://models.dev/api.json"
	modelsDevCacheTTL          = 24 * time.Hour
	modelsDevRetryBackoff      = 5 * time.Minute
	modelsDevMaxBytes          = 16 << 20
	providerCatalogMaxBytes    = 4 << 20
	diskCatalogStaleAfter      = 10 * time.Minute
	diskProviderCatalogVersion = 3
)

var (
	catalogTmpNonce        atomic.Uint64
	modelsDevVendorAliases = map[string][]string{"x-ai": {"xai"}, "moonshotai": {"moonshotai", "moonshot"}, "z-ai": {"zai", "zhipuai"}}
	modelsDevProviderOrder = map[string][]string{
		"anthropic": {"anthropic"}, "anthropic-oauth": {"anthropic"}, "claude-cli": {"anthropic"},
		"openai": {"openai"}, "openai-responses": {"openai"}, "chatgpt": {"openai"},
		"opencode-zen":    {"opencode", "anthropic", "openai", "google", "deepseek", "xai"},
		"opencode-go":     {"opencode-go", "opencode", "deepseek", "moonshotai", "zai", "minimax"},
		"opendesign":      {"openai", "anthropic", "google", "deepseek", "alibaba", "qwen", "moonshotai", "zai", "minimax", "xai"},
		"antigravity-cli": {"google", "anthropic", "openai"}, "devin": {"anthropic", "openai", "google"},
		"qoder-cli": {"qwen", "alibaba", "deepseek", "moonshotai", "zai", "minimax", "anthropic", "openai", "google"},
	}
	modelsDevDefaultOrder       = []string{"openai", "anthropic", "google", "deepseek", "xai"}
	canonicalModelsDevProviders = map[string]int{
		"anthropic": 100, "openai": 100, "google": 100, "deepseek": 95, "xai": 95,
		"opencode": 90, "opencode-go": 90, "mistral": 85, "moonshotai": 85,
		"alibaba": 80, "qwen": 80, "minimax": 80, "zai": 80, "zhipuai": 75, "groq": 70, "openrouter": 60,
	}
)

type modelsDevEntry struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name,omitempty"`
	ContextWindow          int      `json:"context_window,omitempty"`
	MaxOutputTokens        int      `json:"max_output_tokens,omitempty"`
	Reasoning              bool     `json:"reasoning,omitempty"`
	ReasoningLevels        []string `json:"reasoning_levels,omitempty"`
	SupportsThinkingToggle bool     `json:"supports_thinking_toggle,omitempty"`
	SupportsTools          *bool    `json:"supports_tools,omitempty"`
	SupportsVision         *bool    `json:"supports_vision,omitempty"`
	ReleaseDate            string   `json:"release_date,omitempty"`
	PriceInputPerM         float64  `json:"price_input_per_m,omitempty"`
	PriceOutputPerM        float64  `json:"price_output_per_m,omitempty"`
	PriceCacheReadPerM     float64  `json:"price_cache_read_per_m,omitempty"`
	PriceCacheWritePerM    float64  `json:"price_cache_write_per_m,omitempty"`
}
type modelsDevSnapshot struct {
	Version    int                                  `json:"version"`
	FetchedAt  int64                                `json:"fetched_at"`
	ByProvider map[string]map[string]modelsDevEntry `json:"by_provider"`
	Global     map[string]modelsDevEntry            `json:"global"`
}
type diskProviderCatalog struct {
	Version   int           `json:"version"`
	UpdatedAt int64         `json:"updated_at"`
	Models    []string      `json:"models"`
	Details   []modelDetail `json:"details"`
}
type modelRegistry struct {
	cacheDir, url          string
	httpClient             *http.Client
	mu                     sync.RWMutex
	snap                   *modelsDevSnapshot
	diskLoaded, refreshing bool
	lastAttempt            time.Time
	doneCh                 chan struct{}
}

func newModelRegistry(cacheDir, overrideURL string) *modelRegistry {
	return &modelRegistry{cacheDir: cacheDir, url: cmp.Or(strings.TrimSpace(overrideURL), defaultModelsDevURL), httpClient: &http.Client{Timeout: 12 * time.Second}}
}
func (r *modelRegistry) disabled() bool {
	return r == nil || (r.url == defaultModelsDevURL && strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_DISABLE_MODELS_DEV")), "1"))
}
func (r *modelRegistry) cachePath() string {
	if strings.TrimSpace(r.cacheDir) == "" {
		return ""
	}
	return filepath.Join(r.cacheDir, "models-dev.json")
}
func (r *modelRegistry) isStaleLocked() bool {
	return r.snap == nil || time.Since(time.Unix(r.snap.FetchedAt, 0)) > modelsDevCacheTTL
}
func (r *modelRegistry) ensureDiskLoadedLocked() {
	if r.diskLoaded {
		return
	}
	r.diskLoaded = true
	p := r.cachePath()
	if p == "" {
		return
	}
	if info, err := os.Stat(p); err != nil || info.IsDir() || info.Size() > modelsDevMaxBytes {
		return
	}
	if raw, err := os.ReadFile(p); err == nil {
		var snap modelsDevSnapshot
		if json.Unmarshal(raw, &snap) == nil && snap.Version == 1 && len(snap.Global) > 0 {
			r.snap = &snap
		}
	}
}

func (r *modelRegistry) Refresh(ctx context.Context, force bool) bool {
	if r.disabled() {
		return false
	}
	r.mu.Lock()
	r.ensureDiskLoadedLocked()
	if !force && !r.isStaleLocked() {
		r.mu.Unlock()
		return true
	}
	if r.refreshing {
		ch := r.doneCh
		r.mu.Unlock()
		select {
		case <-ch:
			r.mu.RLock()
			ok := r.snap != nil
			r.mu.RUnlock()
			return ok
		case <-ctx.Done():
			return false
		}
	}
	if !force && !r.lastAttempt.IsZero() && time.Since(r.lastAttempt) < modelsDevRetryBackoff {
		ok := r.snap != nil
		r.mu.Unlock()
		return ok
	}
	ch := make(chan struct{})
	r.refreshing, r.lastAttempt, r.doneCh = true, time.Now(), ch
	endpoint, client := r.url, r.httpClient
	r.mu.Unlock()

	snap, err := fetchModelsDevSnapshot(ctx, client, endpoint)

	r.mu.Lock()
	if err == nil && snap != nil && len(snap.Global) > 0 {
		r.snap = snap
		_ = writeJSONAtomic(r.cachePath(), snap)
	}
	r.refreshing = false
	close(ch)
	ok := r.snap != nil
	r.mu.Unlock()
	return ok
}

func (r *modelRegistry) TriggerBackgroundRefresh(parent context.Context) {
	if r.disabled() {
		return
	}
	r.mu.Lock()
	r.ensureDiskLoadedLocked()
	needs := r.isStaleLocked() && (r.lastAttempt.IsZero() || time.Since(r.lastAttempt) >= modelsDevRetryBackoff) && !r.refreshing
	r.mu.Unlock()
	if !needs {
		return
	}
	go func() {
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithTimeout(parent, 12*time.Second)
		defer cancel()
		r.Refresh(ctx, false)
	}()
}

func (r *modelRegistry) Lookup(provider, modelID string) (modelDetail, bool) {
	if r == nil {
		return modelDetail{}, false
	}
	r.mu.RLock()
	loaded, snap := r.diskLoaded, r.snap
	r.mu.RUnlock()
	if !loaded {
		r.mu.Lock()
		r.ensureDiskLoadedLocked()
		snap = r.snap
		r.mu.Unlock()
	}
	rawLower, norm := strings.ToLower(strings.TrimSpace(modelID)), normalizeModelKey(modelID)
	if snap == nil || norm == "" {
		return modelDetail{}, false
	}
	var hit modelsDevEntry
	lookupMap := func(m map[string]modelsDevEntry) bool {
		if e, ok := m[rawLower]; ok {
			hit = e
			return true
		}
		if e, ok := m[norm]; ok {
			hit = e
			return true
		}
		return false
	}
	if !slices.ContainsFunc(modelsDevProviderKeys(provider, rawLower), func(pk string) bool { return lookupMap(snap.ByProvider[pk]) }) && !lookupMap(snap.Global) {
		return modelDetail{}, false
	}
	d := modelDetail{
		ID: modelID, Label: hit.Name, ContextWindow: hit.ContextWindow, ContextWindowK: tokensToK(hit.ContextWindow),
		MaxOutputTokens: hit.MaxOutputTokens, ReasoningLevels: append([]string(nil), hit.ReasoningLevels...),
		ReleaseDate: hit.ReleaseDate, SupportsTools: hit.SupportsTools, SupportsVision: hit.SupportsVision, Source: "models.dev",
	}
	if provider != "ollama" {
		d.PriceInputPerM, d.PriceOutputPerM, d.PriceCacheReadPerM, d.PriceCacheWritePerM =
			hit.PriceInputPerM, hit.PriceOutputPerM, hit.PriceCacheReadPerM, hit.PriceCacheWritePerM
	}
	for _, pref := range []string{"high", "medium", "low"} {
		if containsStr(d.ReasoningLevels, pref) {
			d.DefaultReasoningEffort = pref
			break
		}
	}
	if hit.SupportsThinkingToggle && (provider == "anthropic" || provider == "anthropic-oauth") {
		d.ThinkingType = "enabled"
	}
	if provider == "openai" && openAIUsesMaxCompletionTokens(norm) {
		d.MaxTokensField = llm.MaxTokensFieldCompletion
	}
	return d, true
}

func modelsDevProviderKeys(provider, rawLower string) (out []string) {
	if prefix, _, ok := strings.Cut(rawLower, "/"); ok && prefix != "" {
		if aliases, ok := modelsDevVendorAliases[prefix]; ok {
			out = append(out, aliases...)
		} else {
			out = append(out, prefix)
		}
	}
	if order, ok := modelsDevProviderOrder[provider]; ok {
		return append(out, order...)
	}
	return append(out, modelsDevDefaultOrder...)
}
func openAIUsesMaxCompletionTokens(norm string) bool {
	return slices.ContainsFunc([]string{"gpt-5", "gpt-6", "o1", "o3", "o4", "codex-mini"}, func(p string) bool { return strings.HasPrefix(norm, p) })
}
func containsStr(list []string, target string) bool { return slices.Contains(list, target) }

func fetchModelsDevSnapshot(ctx context.Context, client *http.Client, endpoint string) (*modelsDevSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ArtexV2/model-catalog")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("models.dev HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, modelsDevMaxBytes))
	if err != nil {
		return nil, err
	}
	return parseModelsDevDocument(body)
}

func modelsDevVariantScore(lowID, normID string, e modelsDevEntry) (score int) {
	if lowID == normID {
		score += 100
	}
	if !strings.Contains(lowID, ":") {
		score += 40
	}
	if !strings.HasSuffix(lowID, ":free") && !strings.Contains(strings.ToLower(e.Name), "(free)") {
		score += 20
	}
	if e.PriceInputPerM > 0 || e.PriceOutputPerM > 0 {
		score += 10
	}
	return score
}

func parseModelsDevDocument(body []byte) (*modelsDevSnapshot, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, err
	}
	type providerDoc struct {
		Models map[string]struct {
			ID, Name         string
			Attachment       *bool
			Reasoning        bool
			ReasoningOptions []struct {
				Type   string
				Values []string
			} `json:"reasoning_options"`
			ToolCall    *bool  `json:"tool_call"`
			ReleaseDate string `json:"release_date"`
			Limit       *struct{ Context, Output int }
			Cost        *struct {
				Input, Output float64
				CacheRead     float64 `json:"cache_read"`
				CacheWrite    float64 `json:"cache_write"`
			}
		}
	}
	type bestKey struct {
		rank, score int
		id          string
	}
	better := func(prev bestKey, exists bool, rank, score int, lowID string) bool {
		return !exists || rank > prev.rank || (rank == prev.rank && (score > prev.score || (score == prev.score && lowID < prev.id)))
	}
	snap := &modelsDevSnapshot{
		Version: 1, FetchedAt: time.Now().Unix(),
		ByProvider: make(map[string]map[string]modelsDevEntry, len(canonicalModelsDevProviders)),
		Global:     make(map[string]modelsDevEntry, 512),
	}
	globalBest := make(map[string]bestKey, 512)
	for provKey, rawProv := range top {
		pk := strings.ToLower(strings.TrimSpace(provKey))
		rank, keep := canonicalModelsDevProviders[pk]
		var prov providerDoc
		if !keep || len(rawProv) == 0 || json.Unmarshal(rawProv, &prov) != nil || len(prov.Models) == 0 {
			continue
		}
		pm, pmBest := make(map[string]modelsDevEntry, len(prov.Models)), make(map[string]bestKey, len(prov.Models))
		for mapID, m := range prov.Models {
			id := cmp.Or(strings.TrimSpace(m.ID), strings.TrimSpace(mapID))
			var ctxWin, outCap int
			if m.Limit != nil {
				ctxWin, outCap = m.Limit.Context, m.Limit.Output
			}
			if id == "" || (ctxWin <= 0 && outCap <= 0) {
				continue
			}
			var levels []string
			toggle := false
			for _, ro := range m.ReasoningOptions {
				switch strings.ToLower(strings.TrimSpace(ro.Type)) {
				case "toggle":
					toggle = true
				case "effort":
					for _, v := range ro.Values {
						if v = strings.ToLower(strings.TrimSpace(v)); v != "" && !containsStr(levels, v) {
							levels = append(levels, v)
						}
					}
				}
			}
			entry := modelsDevEntry{
				ID: id, Name: strings.TrimSpace(m.Name), ContextWindow: ctxWin, MaxOutputTokens: outCap,
				Reasoning: m.Reasoning, ReasoningLevels: levels, SupportsThinkingToggle: toggle,
				SupportsTools: m.ToolCall, SupportsVision: m.Attachment, ReleaseDate: strings.TrimSpace(m.ReleaseDate),
			}
			if m.Cost != nil {
				entry.PriceInputPerM, entry.PriceOutputPerM, entry.PriceCacheReadPerM, entry.PriceCacheWritePerM =
					m.Cost.Input, m.Cost.Output, m.Cost.CacheRead, m.Cost.CacheWrite
			}
			lowID, normID := strings.ToLower(id), normalizeModelKey(id)
			vScore := modelsDevVariantScore(lowID, normID, entry)
			pm[lowID] = entry
			if normID != "" {
				if prev, exists := pmBest[normID]; lowID == normID || better(prev, exists, 0, vScore, lowID) {
					if lowID != normID {
						pm[normID] = entry
					}
					pmBest[normID] = bestKey{0, vScore, lowID}
				}
			}
			for _, key := range []string{lowID, normID} {
				if key != "" {
					if prev, exists := globalBest[key]; better(prev, exists, rank, vScore, lowID) {
						globalBest[key], snap.Global[key] = bestKey{rank, vScore, lowID}, entry
					}
				}
			}
		}
		if len(pm) > 0 {
			snap.ByProvider[pk] = pm
		}
	}
	return snap, nil
}

func (s *Server) modelCatalogCacheDir() string {
	if s != nil && strings.TrimSpace(s.dataDir) != "" {
		return filepath.Join(s.dataDir, "model-catalogs")
	}
	return ""
}
func (s *Server) ensureModelRegistry() *modelRegistry {
	if s == nil {
		return nil
	}
	return withLockVal(&s.modelCatalogMu, func() *modelRegistry {
		if s.modelReg == nil && (s.modelsDevURL != "" || strings.TrimSpace(s.dataDir) != "") {
			s.modelReg = newModelRegistry(s.modelCatalogCacheDir(), s.modelsDevURL)
		}
		return s.modelReg
	})
}
func safeCatalogFileKey(provider string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(provider)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}
func (s *Server) diskCatalogPath(provider string) string {
	if dir, key := s.modelCatalogCacheDir(), safeCatalogFileKey(provider); dir != "" && key != "" {
		return filepath.Join(dir, key+".json")
	}
	return ""
}
func (s *Server) readDiskProviderCatalog(provider string) ([]string, []modelDetail, time.Time, bool) {
	p := s.diskCatalogPath(provider)
	if p == "" {
		return nil, nil, time.Time{}, false
	}
	if info, err := os.Stat(p); err != nil || info.IsDir() || info.Size() > providerCatalogMaxBytes {
		return nil, nil, time.Time{}, false
	}
	raw, err := os.ReadFile(p)
	var doc diskProviderCatalog
	if err != nil || json.Unmarshal(raw, &doc) != nil || doc.Version != diskProviderCatalogVersion || len(doc.Models) == 0 {
		return nil, nil, time.Time{}, false
	}
	return doc.Models, doc.Details, time.Unix(doc.UpdatedAt, 0), true
}
func (s *Server) writeDiskProviderCatalog(provider string, models []string, details []modelDetail) {
	if p := s.diskCatalogPath(provider); p != "" && len(models) > 0 {
		_ = writeJSONAtomic(p, diskProviderCatalog{diskProviderCatalogVersion, time.Now().Unix(), models, details})
	}
}
func (s *Server) deleteDiskProviderCatalog(provider string) {
	if p := s.diskCatalogPath(provider); p != "" {
		_ = os.Remove(p)
	}
}
func writeJSONAtomic(dest string, v any) error {
	if strings.TrimSpace(dest) == "" {
		return nil
	}
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s-%d-%d.tmp", filepath.Base(dest), os.Getpid(), catalogTmpNonce.Add(1)))
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
