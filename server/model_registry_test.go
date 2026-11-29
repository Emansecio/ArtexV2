package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestModelRegistryRefreshDiskCacheAndLookup(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"anthropic": {
				"models": {
					"claude-opus-4-8": {
						"id": "claude-opus-4-8",
						"name": "Claude Opus 4.8",
						"attachment": true,
						"reasoning": true,
						"reasoning_options": [
							{"type": "toggle"},
							{"type": "effort", "values": ["low", "medium", "high", "xhigh", "max"]}
						],
						"tool_call": true,
						"release_date": "2026-05-28",
						"limit": {"context": 1000000, "output": 128000},
						"cost": {"input": 5, "output": 25, "cache_read": 0.5, "cache_write": 6.25}
					}
				}
			},
			"openai": {
				"models": {
					"gpt-6.2-astra": {
						"id": "gpt-6.2-astra",
						"name": "GPT-6.2 Astra",
						"reasoning": true,
						"reasoning_options": [{"type": "effort", "values": ["low", "medium", "high", "xhigh"]}],
						"release_date": "2026-09-01",
						"limit": {"context": 1000000, "output": 128000},
						"cost": {"input": 4, "output": 16}
					}
				}
			}
		}`))
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	reg := newModelRegistry(cacheDir, srv.URL)
	if !reg.Refresh(context.Background(), false) {
		t.Fatalf("expected initial refresh to succeed")
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 fetch, got %d", hits.Load())
	}
	// Second non-forced refresh must reuse fresh RAM cache.
	if !reg.Refresh(context.Background(), false) || hits.Load() != 1 {
		t.Fatalf("expected cached refresh without network hit, hits=%d", hits.Load())
	}

	d, ok := reg.Lookup("anthropic", "claude-opus-4-8")
	if !ok {
		t.Fatalf("expected claude-opus-4-8 in registry")
	}
	if d.ContextWindow != 1_000_000 || d.MaxOutputTokens != 128_000 || d.ThinkingType != "enabled" ||
		d.PriceInputPerM != 5 || d.PriceOutputPerM != 25 || d.PriceCacheReadPerM != 0.5 || d.PriceCacheWritePerM != 6.25 ||
		d.Source != "models.dev" || len(d.ReasoningLevels) != 5 {
		t.Fatalf("unexpected claude-opus-4-8 detail: %+v", d)
	}

	gpt, ok := reg.Lookup("openai", "gpt-6.2-astra")
	if !ok || gpt.MaxTokensField != llm.MaxTokensFieldCompletion || gpt.ContextWindow != 1_000_000 {
		t.Fatalf("unexpected gpt-6.2-astra detail: %+v (ok=%v)", gpt, ok)
	}

	// Brand-new registry pointed at an unreachable URL must load cleanly from disk cache!
	reg2 := newModelRegistry(cacheDir, "http://127.0.0.1:1/unreachable")
	d2, ok := reg2.Lookup("anthropic", "claude-opus-4-8")
	if !ok || d2.ContextWindow != 1_000_000 || d2.PriceInputPerM != 5 {
		t.Fatalf("expected disk cache hit in new registry instance, got ok=%v detail=%+v", ok, d2)
	}
}

func TestProviderDiskCatalogRoundTrip(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}
	wantModels := []string{"gemini-4-carbon", "gemini-4-neon"}
	wantDetails := []modelDetail{
		{ID: "gemini-4-carbon", Label: "Gemini 4 Carbon", ContextWindow: 1_000_000, ContextWindowK: 1000, MaxOutputTokens: 65536},
		{ID: "gemini-4-neon", Label: "Gemini 4 Neon", ContextWindow: 1_000_000, ContextWindowK: 1000, MaxOutputTokens: 65536},
	}
	s.writeDiskProviderCatalog("antigravity-cli", wantModels, wantDetails)

	models, details, updatedAt, ok := s.readDiskProviderCatalog("antigravity-cli")
	if !ok || len(models) != 2 || len(details) != 2 || updatedAt.IsZero() {
		t.Fatalf("unexpected disk catalog read: ok=%v models=%v details=%v updated=%v", ok, models, details, updatedAt)
	}
	if models[0] != "gemini-4-carbon" || details[1].MaxOutputTokens != 65536 {
		t.Fatalf("disk catalog data mismatch: %+v", details)
	}

	// Legacy version=1 and version=2 disk catalogs must be ignored so they refresh live.
	legacyPath := filepath.Join(s.modelCatalogCacheDir(), "claude-cli.json")
	for _, legacyVer := range []string{"1", "2"} {
		if err := os.WriteFile(legacyPath, []byte(`{"version":`+legacyVer+`,"updated_at":1795856349,"models":["opus"],"details":[{"id":"opus"}]}`), 0o644); err != nil {
			t.Fatalf("write legacy v%s cache: %v", legacyVer, err)
		}
		if _, _, _, ok := s.readDiskProviderCatalog("claude-cli"); ok {
			t.Fatalf("expected legacy version=%s disk catalog to be ignored so it refreshes live", legacyVer)
		}
	}
}

func TestClaudeCLILiveCatalogEnrichesFullModelsAndMaxOutput(t *testing.T) {
	fakeDir := t.TempDir()
	fakeBin := filepath.Join(fakeDir, "claude")
	script := `#!/usr/bin/env python3
import json, os, sys

if len(sys.argv) >= 3 and sys.argv[1] == "auth" and sys.argv[2] == "status":
    print(json.dumps({"loggedIn": True, "email": "dev@example.com", "subscriptionType": "max"}))
    sys.exit(0)

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

current = "default"
for raw in sys.stdin:
    msg = json.loads(raw.strip())
    if msg.get("type") != "control_request":
        continue
    rid = msg["request_id"]
    sub = msg["request"]["subtype"]
    if sub == "initialize":
        assert os.environ.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") != "1"
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {
            "models": [
                {"value": "opus", "resolvedModel": "claude-opus-5-5", "displayName": "Opus 5.5", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-haiku-4-5-20251001", "resolvedModel": "claude-haiku-4-5-20251001", "displayName": "Haiku 4.5", "supportsThinkingOff": True},
                {"value": "claude-fable-5-2[1m]", "resolvedModel": "claude-fable-5-2[1m]", "displayName": "Fable 5.2", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-opus-4-8", "resolvedModel": "claude-opus-4-8", "displayName": "Opus 4.8", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-opus-4-7", "resolvedModel": "claude-opus-4-7", "displayName": "Opus 4.7", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-opus-4-6", "resolvedModel": "claude-opus-4-6", "displayName": "Opus 4.6", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "max"], "supportsAdaptiveThinking": True},
                {"value": "claude-sonnet-4-6", "resolvedModel": "claude-sonnet-4-6", "displayName": "Sonnet 4.6", "supportsEffort": True, "supportedEffortLevels": ["low", "medium", "high", "max"], "supportsAdaptiveThinking": True},
            ]
        }}})
    elif sub == "set_model":
        current = msg["request"].get("model", "")
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"model": current}}})
    elif sub == "get_context_usage":
        win = 200000 if current in ("claude-opus-4-6", "claude-sonnet-4-6", "claude-haiku-4-5-20251001") else 1000000
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"rawMaxTokens": win, "maxTokens": win}}})
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake claude: %v", err)
	}
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", fakeBin)

	snap, err := parseModelsDevDocument([]byte(`{
		"anthropic": {
			"models": {
				"claude-opus-5-5": {"id": "claude-opus-5-5", "name": "Claude Opus 5.5", "limit": {"context": 1000000, "output": 128000}},
				"claude-fable-5-2": {"id": "claude-fable-5-2", "name": "Claude Fable 5.2", "limit": {"context": 1000000, "output": 128000}, "cost": {"input": 8, "output": 40}},
				"claude-opus-4-8": {"id": "claude-opus-4-8", "name": "Claude Opus 4.8", "limit": {"context": 1000000, "output": 128000}},
				"claude-opus-4-7": {"id": "claude-opus-4-7", "name": "Claude Opus 4.7", "limit": {"context": 1000000, "output": 128000}},
				"claude-opus-4-6": {"id": "claude-opus-4-6", "name": "Claude Opus 4.6", "limit": {"context": 1000000, "output": 128000}},
				"claude-sonnet-4-6": {"id": "claude-sonnet-4-6", "name": "Claude Sonnet 4.6", "limit": {"context": 1000000, "output": 128000}},
				"claude-haiku-4-5-20251001": {"id": "claude-haiku-4-5-20251001", "name": "Claude Haiku 4.5", "limit": {"context": 200000, "output": 64000}, "reasoning_options": [{"type": "toggle"}]}
			}
		}
	}`))
	if err != nil {
		t.Fatalf("parseModelsDevDocument: %v", err)
	}
	reg := &modelRegistry{snap: snap, diskLoaded: true}
	s := &Server{dataDir: t.TempDir(), modelReg: reg}

	models, details, liveOK, errMsg := s.fetchDevinOrAgyLive(context.Background(), "claude-cli", "", reg, s.modelCatalogGeneration("claude-cli"))
	if !liveOK || errMsg != "" {
		t.Fatalf("fetchDevinOrAgyLive failed: liveOK=%v err=%q", liveOK, errMsg)
	}
	wantOrder := []string{
		"opus",
		"claude-fable-5-2[1m]",
		"claude-opus-4-8",
		"claude-opus-4-7",
		"claude-opus-4-6",
		"claude-sonnet-4-6",
		"claude-haiku-4-5-20251001",
	}
	if len(models) != len(wantOrder) {
		t.Fatalf("expected %d models, got %v", len(wantOrder), models)
	}
	for i, want := range wantOrder {
		if models[i] != want {
			t.Fatalf("model order mismatch at %d: got %v, want %v", i, models, wantOrder)
		}
	}
	byID := map[string]modelDetail{}
	for _, d := range details {
		byID[d.ID] = d
	}
	if d := byID["claude-opus-4-8"]; d.ContextWindow != 1_000_000 || d.MaxOutputTokens != 128_000 || d.ThinkingType != "adaptive" {
		t.Fatalf("unexpected claude-opus-4-8 detail: %+v", d)
	}
	// Live CLI context window (200K) must win over models.dev (1M), while models.dev enriches 128K output.
	if d := byID["claude-opus-4-6"]; d.ContextWindow != 200_000 || d.MaxOutputTokens != 128_000 || d.ThinkingType != "adaptive" {
		t.Fatalf("unexpected claude-opus-4-6 detail: %+v", d)
	}
	if d := byID["claude-sonnet-4-6"]; d.ContextWindow != 200_000 || d.MaxOutputTokens != 128_000 {
		t.Fatalf("unexpected claude-sonnet-4-6 detail: %+v", d)
	}
	// [1m] entry must strip [1m] for models.dev enrichment while preserving 1M context.
	if d := byID["claude-fable-5-2[1m]"]; d.ContextWindow != 1_000_000 || d.MaxOutputTokens != 128_000 || d.PriceInputPerM != 8 {
		t.Fatalf("unexpected claude-fable-5-2[1m] detail: %+v", d)
	}
	// Live CLI reports Haiku 4.5 without effort support; models.dev/known rules must NOT invent effort levels or enabled thinking.
	if d := byID["claude-haiku-4-5-20251001"]; len(d.ReasoningLevels) != 0 || d.DefaultReasoningEffort != "" || d.ThinkingType != "" || d.ContextWindow != 200_000 || d.MaxOutputTokens != 64_000 {
		t.Fatalf("unexpected claude-haiku-4-5-20251001 detail: %+v", d)
	}
	if dh, ok := s.lookupBestModelDetail("claude-cli", "claude-haiku-4-5-20251001"); !ok || len(dh.ReasoningLevels) != 0 || dh.DefaultReasoningEffort != "" || dh.ThinkingType != "" {
		t.Fatalf("lookupBestModelDetail corrupted claude-haiku-4-5-20251001: ok=%v detail=%+v", ok, dh)
	}

	// Custom [1m] suffix lookup must strip suffix for metadata and set 1M context.
	d1m, ok := s.lookupBestModelDetail("claude-cli", "claude-opus-4-6[1m]")
	if !ok || d1m.ContextWindow != 1_000_000 || d1m.MaxOutputTokens != 128_000 {
		t.Fatalf("unexpected claude-opus-4-6[1m] lookup: ok=%v detail=%+v", ok, d1m)
	}
}

func TestOAuthStartAndCompleteRejectDeprecatedDirectAnthropic(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}

	startReq := httptest.NewRequest(http.MethodPost, "/api/llm/oauth/start", strings.NewReader(`{"provider":"anthropic"}`))
	startReq.Header.Set("Content-Type", "application/json")
	startRec := httptest.NewRecorder()
	s.oauthStart(startRec, startReq)
	if startRec.Code != http.StatusBadRequest {
		t.Fatalf("oauthStart(anthropic) status = %d body=%s, want 400", startRec.Code, startRec.Body.String())
	}

	compReq := httptest.NewRequest(http.MethodPost, "/api/llm/oauth/complete", strings.NewReader(`{"provider":"anthropic","input":"code#state"}`))
	compReq.Header.Set("Content-Type", "application/json")
	compRec := httptest.NewRecorder()
	s.oauthComplete(compRec, compReq)
	if compRec.Code != http.StatusBadRequest {
		t.Fatalf("oauthComplete(anthropic) status = %d body=%s, want 400", compRec.Code, compRec.Body.String())
	}
}

func TestNonChatFilteringAndFlagshipSorting(t *testing.T) {
	for _, nonChat := range []string{"whisper-1", "tts-1-hd", "dall-e-3", "text-embedding-3-large", "omni-moderation-latest", "gpt-4o-realtime-preview", "babbage-002", "sora-2"} {
		if !isNonChatModel(nonChat) {
			t.Errorf("expected %q to be flagged non-chat", nonChat)
		}
	}
	for _, chat := range []string{"gpt-5.4", "o3", "claude-opus-4-8", "claude-sonnet-4-6", "gemini-4-carbon", "deepseek-v3.2"} {
		if isNonChatModel(chat) {
			t.Errorf("expected %q to be kept as chat model", chat)
		}
	}

	items := []modelDetail{
		{ID: "gpt-3.5-turbo"},
		{ID: "gpt-4o-2024-08-06"},
		{ID: "gpt-4o"},
		{ID: "o3"},
		{ID: "gpt-5.4"},
		{ID: "whisper-1", NonChat: true},
	}
	sortModelDetails(items)
	if items[0].ID != "gpt-5.4" || items[1].ID != "o3" || items[2].ID != "gpt-4o" || items[3].ID != "gpt-4o-2024-08-06" || items[len(items)-1].ID != "whisper-1" {
		t.Fatalf("unexpected sort order: %+v", items)
	}
}

func TestParseOpenCodeRichConsoleCatalog(t *testing.T) {
	body := []byte(`{
		"opencode-go": {
			"models": {
				"deepseek-v4.1-flash": {
					"id": "deepseek-v4.1-flash",
					"name": "DeepSeek V4.1 Flash",
					"limit": {"context": 256000, "output": 65536},
					"cost": {"input": 0.25, "output": 1.0}
				}
			}
		}
	}`)
	details, ok := parseOpenCodeCatalogBody("opencode-go", body, nil)
	if !ok || len(details) != 1 {
		t.Fatalf("expected 1 opencode-go model, got ok=%v details=%+v", ok, details)
	}
	if details[0].ID != "deepseek-v4.1-flash" || details[0].ContextWindow != 256000 || details[0].MaxOutputTokens != 65536 || details[0].PriceInputPerM != 0.25 {
		t.Fatalf("unexpected opencode-go detail: %+v", details[0])
	}
}

func TestAnthropicPaginationAndOpenAIFilteringInPGListModels(t *testing.T) {
	// 1. Anthropic multi-page cursor pagination (?limit=100 -> ?after_id=m2)
	var pages atomic.Int32
	anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("after_id") == "" {
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-3-5-sonnet-20241022"}],"has_more":true,"last_id":"claude-3-5-sonnet-20241022"}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"claude-opus-4-8","display_name":"Claude Opus 4.8"}],"has_more":false,"last_id":"claude-opus-4-8"}`))
	}))
	defer anthSrv.Close()

	s := &Server{allowLoopbackModels: true}
	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "anthropic",
		"base_url": anthSrv.URL,
		"api_key":  "sk-ant-test",
	})
	if resp["ok"] != true || pages.Load() != 2 {
		t.Fatalf("expected 2 paginated anthropic calls, pages=%d resp=%v", pages.Load(), resp)
	}
	models, _ := resp["models"].([]any)
	if len(models) != 2 || models[0] != "claude-opus-4-8" {
		t.Fatalf("expected claude-opus-4-8 ranked first across 2 pages, got %v", models)
	}

	// 2. OpenAI non-chat filtering + include_all toggle
	oaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"whisper-1"},{"id":"tts-1"},{"id":"gpt-4o"},{"id":"gpt-5.4"}]}`))
	}))
	defer oaiSrv.Close()

	filtered := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "openai",
		"base_url": oaiSrv.URL,
		"api_key":  "sk-test",
	})
	fModels, _ := filtered["models"].([]any)
	if len(fModels) != 2 || fModels[0] != "gpt-5.4" || filtered["filtered_count"] != float64(2) {
		t.Fatalf("expected 2 chat models (gpt-5.4 first) and filtered_count=2, got %v", filtered)
	}

	all := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider":    "openai",
		"base_url":    oaiSrv.URL,
		"api_key":     "sk-test",
		"include_all": true,
	})
	allModels, _ := all["models"].([]any)
	if len(allModels) != 4 {
		t.Fatalf("expected 4 models with include_all=true, got %v", allModels)
	}
}

func TestDetectTestLLMSuggestedFix(t *testing.T) {
	fix := detectTestLLMSuggestedFix("openai", "", `openai: status 400: {"error":{"code":"unsupported_parameter","message":"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead."}}`)
	if fix == nil || fix["max_tokens_field"] != llm.MaxTokensFieldCompletion {
		t.Fatalf("expected max_completion_tokens suggestion, got %v", fix)
	}
	if nilFix := detectTestLLMSuggestedFix("anthropic", "", "unsupported_parameter max_completion_tokens"); nilFix != nil {
		t.Fatalf("expected no suggestion for non-openai provider, got %v", nilFix)
	}
}

func TestInvalidateModelCatalogDeletesDiskCacheAndRequiresOAuth(t *testing.T) {
	dir := t.TempDir()
	s := &Server{dataDir: dir}
	s.putCachedModelCatalog("antigravity-cli", []string{"gemini-4-carbon"}, []modelDetail{{ID: "gemini-4-carbon"}})
	s.writeDiskProviderCatalog("antigravity-cli", []string{"gemini-4-carbon"}, []modelDetail{{ID: "gemini-4-carbon"}})

	if _, _, _, ok := s.readDiskProviderCatalog("antigravity-cli"); !ok {
		t.Fatal("expected disk catalog before invalidation")
	}

	s.invalidateModelCatalogCache("antigravity-cli")

	if _, _, ok := s.getCachedModelCatalog("antigravity-cli"); ok {
		t.Fatal("expected RAM catalog cleared after invalidation")
	}
	if _, _, _, ok := s.readDiskProviderCatalog("antigravity-cli"); ok {
		t.Fatal("expected disk catalog deleted after invalidation")
	}

	// Re-seed disk cache and verify signed-out pgListDevinOrAgyModels refuses stale cache.
	s.writeDiskProviderCatalog("antigravity-cli", []string{"gemini-4-carbon"}, []modelDetail{{ID: "gemini-4-carbon"}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/llm/models", nil)
	s.pgListDevinOrAgyModels(rec, req, "antigravity-cli", "", "", false)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["ok"] != false {
		t.Fatalf("expected signed-out antigravity-cli models request to fail, got %v", body)
	}
}

func TestClaudeCLICatalogCacheInvalidationAndSignedOutRefusal(t *testing.T) {
	fakeDir := t.TempDir()
	fakeBin := filepath.Join(fakeDir, "claude")
	if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env sh\necho '{\"loggedIn\":false}'\n"), 0o755); err != nil {
		t.Fatalf("write fake claude: %v", err)
	}
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", fakeBin)

	dir := t.TempDir()
	s := &Server{dataDir: dir}
	s.putCachedModelCatalog("claude-cli", []string{"opus"}, []modelDetail{{ID: "opus", ContextWindow: 1_000_000}})
	s.writeDiskProviderCatalog("claude-cli", []string{"opus"}, []modelDetail{{ID: "opus", ContextWindow: 1_000_000}})

	s.invalidateModelCatalogCache("claude-cli")
	if _, _, ok := s.getCachedModelCatalog("claude-cli"); ok {
		t.Fatal("expected claude-cli RAM catalog cleared after invalidation")
	}
	if _, _, _, ok := s.readDiskProviderCatalog("claude-cli"); ok {
		t.Fatal("expected claude-cli disk catalog deleted after invalidation")
	}

	s.writeDiskProviderCatalog("claude-cli", []string{"opus"}, []modelDetail{{ID: "opus"}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/llm/models", nil)
	s.pgListDevinOrAgyModels(rec, req, "claude-cli", "", "", false)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["ok"] != false {
		t.Fatalf("expected signed-out claude-cli models request to fail, got %v", body)
	}
}

func TestModelRegistryOllamaZeroPricingAndCatalogGenGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"deepseek": {
				"models": {
					"deepseek-r1": {
						"id": "deepseek-r1",
						"name": "DeepSeek R1",
						"reasoning": true,
						"limit": {"context": 128000, "output": 8192},
						"cost": {"input": 0.55, "output": 2.19, "cache_read": 0.14, "cache_write": 0.55}
					}
				}
			}
		}`))
	}))
	defer srv.Close()

	reg := newModelRegistry(t.TempDir(), srv.URL)
	if !reg.Refresh(context.Background(), false) {
		t.Fatal("expected refresh to succeed")
	}
	d, ok := reg.Lookup("ollama", "deepseek-r1:14b")
	if !ok {
		t.Fatal("expected ollama lookup match for deepseek-r1:14b")
	}
	if d.PriceInputPerM != 0 || d.PriceOutputPerM != 0 || d.PriceCacheReadPerM != 0 || d.PriceCacheWritePerM != 0 {
		t.Fatalf("ollama models must have zero pricing, got %+v", d)
	}

	// Generation guard prevents an in-flight refresh from resurrecting a catalog after invalidation.
	s := &Server{dataDir: t.TempDir()}
	gen0 := s.modelCatalogGeneration("antigravity-cli")
	s.invalidateModelCatalogCache("antigravity-cli")
	if s.commitModelCatalogIfCurrent("antigravity-cli", gen0, "", []string{"stale-model"}, []modelDetail{{ID: "stale-model"}}, true) {
		t.Fatal("stale generation commit must be rejected")
	}
	if _, _, ok := s.getCachedModelCatalog("antigravity-cli"); ok {
		t.Fatal("stale generation must not populate RAM cache")
	}
	if _, _, _, ok := s.readDiskProviderCatalog("antigravity-cli"); ok {
		t.Fatal("stale generation must not populate disk cache")
	}
}

func TestModelRegistryConcurrentRefreshSingleflightAndFailureStatus(t *testing.T) {
	// 1. Concurrent non-forced Refresh calls during an in-flight fetch must join
	// singleflight (no backoff bypass, no data race on r.snap) and see the loaded snapshot.
	started := make(chan struct{})
	release := make(chan struct{})
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			close(started)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"openai": {
				"models": {
					"gpt-6.2-astra": {
						"id": "gpt-6.2-astra",
						"name": "GPT-6.2 Astra",
						"limit": {"context": 1000000, "output": 128000}
					}
				}
			}
		}`))
	}))
	defer srv.Close()

	reg := newModelRegistry(t.TempDir(), srv.URL)
	var wg sync.WaitGroup
	results := make([]bool, 4)

	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0] = reg.Refresh(context.Background(), false)
	}()

	<-started
	for i := 1; i < len(results); i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[idx] = reg.Refresh(context.Background(), false)
		}()
	}

	// Give concurrent waiters time to enter Refresh while the HTTP call is still blocked.
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()

	if hits.Load() != 1 {
		t.Fatalf("expected singleflight to coalesce into 1 HTTP request, got %d", hits.Load())
	}
	for i, ok := range results {
		if !ok {
			t.Fatalf("expected caller %d to observe refreshed snapshot (true), got false", i)
		}
	}
	if _, ok := reg.Lookup("openai", "gpt-6.2-astra"); !ok {
		t.Fatal("expected gpt-6.2-astra to be present after singleflight refresh")
	}

	// 2. When an in-flight refresh fails and r.snap remains nil, singleflight waiters
	// and subsequent backoff callers must all return false (not true).
	failStarted := make(chan struct{})
	failRelease := make(chan struct{})
	var failHits atomic.Int32
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failHits.Add(1) == 1 {
			close(failStarted)
			<-failRelease
		}
		http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	failReg := newModelRegistry(t.TempDir(), failSrv.URL)
	var failWG sync.WaitGroup
	failResults := make([]bool, 3)

	failWG.Add(1)
	go func() {
		defer failWG.Done()
		failResults[0] = failReg.Refresh(context.Background(), false)
	}()

	<-failStarted
	for i := 1; i < len(failResults); i++ {
		idx := i
		failWG.Add(1)
		go func() {
			defer failWG.Done()
			failResults[idx] = failReg.Refresh(context.Background(), false)
		}()
	}

	time.Sleep(25 * time.Millisecond)
	close(failRelease)
	failWG.Wait()

	if failHits.Load() != 1 {
		t.Fatalf("expected 1 failed HTTP attempt, got %d", failHits.Load())
	}
	for i, ok := range failResults {
		if ok {
			t.Fatalf("expected failed singleflight caller %d to return false, got true", i)
		}
	}
	// Backoff branch after failed attempt must also return false without hitting network.
	if failReg.Refresh(context.Background(), false) {
		t.Fatal("expected backoff refresh with nil snap to return false")
	}
	if failHits.Load() != 1 {
		t.Fatalf("expected backoff to suppress retry, got %d hits", failHits.Load())
	}
}

func TestModelsDevCanonicalVendorBeatsOpenRouterAndFreeVariant(t *testing.T) {
	// Include both a canonical vendor ("deepseek") and "openrouter" with both paid
	// and :free variants colliding on normID, plus an OpenRouter-only model with
	// paid + :free variants. Run 20 parses to verify determinism against Go's random
	// map iteration order.
	doc := []byte(`{
		"deepseek": {
			"models": {
				"deepseek-r1": {
					"id": "deepseek-r1",
					"name": "DeepSeek R1",
					"limit": {"context": 128000, "output": 16384},
					"cost": {"input": 0.55, "output": 2.19}
				}
			}
		},
		"openrouter": {
			"models": {
				"deepseek/deepseek-r1:free": {
					"id": "deepseek/deepseek-r1:free",
					"name": "DeepSeek: R1 (free)",
					"limit": {"context": 64000, "output": 8192},
					"cost": {"input": 0, "output": 0}
				},
				"deepseek/deepseek-r1": {
					"id": "deepseek/deepseek-r1",
					"name": "DeepSeek: R1",
					"limit": {"context": 128000, "output": 16384},
					"cost": {"input": 0.55, "output": 2.19}
				},
				"acme/or-only-model:free": {
					"id": "acme/or-only-model:free",
					"name": "Acme Model (free)",
					"limit": {"context": 32000, "output": 4096},
					"cost": {"input": 0, "output": 0}
				},
				"acme/or-only-model:beta": {
					"id": "acme/or-only-model:beta",
					"name": "Acme Model Beta",
					"limit": {"context": 64000, "output": 8192},
					"cost": {"input": 0.5, "output": 1.5}
				},
				"acme/or-only-model": {
					"id": "acme/or-only-model",
					"name": "Acme Model",
					"limit": {"context": 200000, "output": 32768},
					"cost": {"input": 1.0, "output": 3.0}
				}
			}
		}
	}`)

	for iter := 0; iter < 20; iter++ {
		snap, err := parseModelsDevDocument(doc)
		if err != nil {
			t.Fatalf("parseModelsDevDocument: %v", err)
		}
		reg := &modelRegistry{snap: snap, diskLoaded: true}

		// Bare ID on openai-compatible provider must resolve canonical deepseek (not openrouter :free).
		d, ok := reg.Lookup("openai", "deepseek-r1")
		if !ok {
			t.Fatal("expected deepseek-r1 lookup to succeed")
		}
		if d.Label != "DeepSeek R1" || d.PriceInputPerM != 0.55 || d.ContextWindow != 128000 {
			t.Fatalf("iter %d: expected canonical deepseek entry, got %+v", iter, d)
		}

		// OpenRouter-only model must deterministically pick unsuffixed paid entry over :free/:beta.
		orOnly, ok := reg.Lookup("openai", "or-only-model")
		if !ok {
			t.Fatal("expected or-only-model lookup to succeed via snap.Global")
		}
		if orOnly.Label != "Acme Model" || orOnly.PriceInputPerM != 1.0 || orOnly.ContextWindow != 200000 {
			t.Fatalf("iter %d: expected unsuffixed paid openrouter entry, got %+v", iter, orOnly)
		}

		// Explicit openrouter/ByProvider normalized key must also pick paid entry over :free.
		if got := snap.ByProvider["openrouter"]["or-only-model"]; got.PriceInputPerM != 1.0 || got.Name != "Acme Model" {
			t.Fatalf("iter %d: expected paid entry in ByProvider[openrouter], got %+v", iter, got)
		}
	}
}
