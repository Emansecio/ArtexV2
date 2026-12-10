package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/oauth"
	"github.com/Autumn-27/norma/llm"
)

func TestOpenDesignAndQoderCLIConfigAndDB(t *testing.T) {
	od := agent.ConfigFrom("opendesign", "", "", "sk-amr-test", "")
	if od.Format != agent.FormatOpenDesign || od.BaseURL != agent.DefaultOpenDesignBaseURL || !od.NeedsAPIKey() || od.OAuthProvider() != "" {
		t.Fatalf("unexpected opendesign config: %+v", od)
	}
	odStrip := agent.ConfigFrom("opendesign", "gpt-6.2-astra", "https://amr-link.open-design.ai/v1/chat/completions", "sk-amr-test", "")
	if odStrip.BaseURL != agent.DefaultOpenDesignBaseURL {
		t.Fatalf("expected stripped BaseURL=%q, got %q", agent.DefaultOpenDesignBaseURL, odStrip.BaseURL)
	}

	qc := agent.ConfigFrom("qoder-cli", "", "", "", "")
	if qc.Format != agent.FormatQoderCLI || qc.BaseURL != llm.QoderCLIDefaultBaseURL || qc.NeedsAPIKey() || qc.OAuthProvider() != oauth.ProviderQoderCLI {
		t.Fatalf("unexpected qoder-cli config: %+v", qc)
	}

	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE name IN ('t-opendesign-unit', 't-qoder-cli-unit')`)

	suffix := time.Now().UnixNano()
	odID, err := pg.SaveProfile(&db.LLMProfile{
		Name: "t-opendesign-unit-" + strings.TrimSpace(time.Unix(0, suffix).Format("150405.000000000")), Format: "opendesign", Model: "claude-sonnet-4-6",
		BaseURL: agent.DefaultOpenDesignBaseURL, APIKey: "sk-amr-12345678",
	})
	if err != nil {
		t.Fatalf("SaveProfile(opendesign): %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteProfile(odID) })

	qcID, err := pg.SaveProfile(&db.LLMProfile{
		Name: "t-qoder-cli-unit-" + strings.TrimSpace(time.Unix(0, suffix).Format("150405.000000000")), Format: "qoder-cli", Model: "auto",
	})
	if err != nil {
		t.Fatalf("SaveProfile(qoder-cli): %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteProfile(qcID) })

	pool, err := pg.PoolProfiles()
	if err != nil {
		t.Fatalf("PoolProfiles: %v", err)
	}
	var sawOD, sawQC bool
	for _, p := range pool {
		if p.ID == odID {
			sawOD = true
		}
		if p.ID == qcID {
			sawQC = true
		}
	}
	if !sawOD || !sawQC {
		t.Fatalf("expected both opendesign and keyless qoder-cli in PoolProfiles: sawOD=%v sawQC=%v", sawOD, sawQC)
	}
}

func TestOpenDesignListModelsAndMetadataEnrichment(t *testing.T) {
	t.Setenv("ARTEX_DISABLE_MODELS_DEV", "1")
	var gotAuth string
	var gotPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"object": "list",
			"data": [
				{"id": "gpt-6.2-astra", "context_window": 1050000, "max_output_tokens": 128000},
				{"id": "claude-sonnet-4-6"}
			]
		}`))
	}))
	defer ts.Close()

	s := &Server{dataDir: t.TempDir(), allowLoopbackModels: true}
	body, _ := json.Marshal(map[string]any{
		"provider": "opendesign",
		"base_url": ts.URL + "/v1",
		"api_key":  "sk-amr-testkey123",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.pgListModels(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK           bool          `json:"ok"`
		Error        string        `json:"error"`
		Models       []string      `json:"models"`
		ModelDetails []modelDetail `json:"model_details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("unexpected response: err=%v resp=%+v raw=%s", err, resp, rec.Body.String())
	}
	if gotAuth != "Bearer sk-amr-testkey123" || gotPath != "/v1/models" {
		t.Fatalf("request got auth=%q path=%q", gotAuth, gotPath)
	}
	byID := map[string]modelDetail{}
	for _, d := range resp.ModelDetails {
		byID[d.ID] = d
	}
	if byID["gpt-6.2-astra"].ContextWindow != 1_050_000 || byID["gpt-6.2-astra"].MaxOutputTokens != 128_000 {
		t.Fatalf("expected API limits for gpt-6.2-astra, got %+v", byID["gpt-6.2-astra"])
	}
	if byID["claude-sonnet-4-6"].ContextWindow != 200_000 || byID["claude-sonnet-4-6"].MaxOutputTokens != 128_000 {
		t.Fatalf("expected knownModelRules enrichment for claude-sonnet-4-6, got %+v", byID["claude-sonnet-4-6"])
	}
}

func TestQoderCLIListModelsAndLookupBestModelDetail(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix script test")
	}
	t.Setenv("ARTEX_DISABLE_MODELS_DEV", "1")
	dir := t.TempDir()
	bin := filepath.Join(dir, "qodercli")
	script := `#!/usr/bin/env python3
import json, sys
if len(sys.argv) > 1 and sys.argv[1] == "status":
    print(json.dumps({"logged_in": True, "version": "1.1.108", "email": "u@example.com", "user_type": "personal_ultra"}))
    sys.exit(0)
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method", "")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1}}), flush=True)
    elif m == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {
            "sessionId": "s1",
            "models": {"availableModels": [
                {"modelId": "qmodel_latest", "name": "Qwen4-Max", "description": "Reasoning · Vision · New · 0.40x Credit"},
                {"modelId": "efficient", "name": "Efficient", "description": "Vision · 0.00x Credit"},
            ]},
            "configOptions": [
                {"id": "reasoning_effort", "currentValue": "high", "options": [{"value": "xhigh"}, {"value": "high"}, {"value": "low"}, {"value": "max"}, {"value": "medium"}]},
            ],
        }}), flush=True)
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_QODER_CLI_PATH", bin)

	s := &Server{dataDir: t.TempDir()}
	reqBody := []byte(`{"provider":"qoder-cli","force":true}`)
	rec := httptest.NewRecorder()
	s.pgListModels(rec, httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader(reqBody)))
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK           bool          `json:"ok"`
		CacheSource  string        `json:"cache_source"`
		Models       []string      `json:"models"`
		ModelDetails []modelDetail `json:"model_details"`
		Error        string        `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("pgListModels(qoder-cli) failed: err=%v resp=%+v", err, resp)
	}
	if resp.CacheSource != "live" || len(resp.ModelDetails) != 2 {
		t.Fatalf("unexpected live response: %+v", resp)
	}
	byID := map[string]modelDetail{}
	for _, d := range resp.ModelDetails {
		byID[d.ID] = d
	}
	qm := byID["qmodel_latest"]
	wantLvls := []string{"low", "medium", "high", "xhigh", "max"}
	if qm.Label != "Qwen4-Max" || qm.ContextWindow != 256_000 || !slices.Equal(qm.ReasoningLevels, wantLvls) || qm.SupportsVision == nil || !*qm.SupportsVision {
		t.Fatalf("unexpected qmodel_latest detail: %+v", qm)
	}
	ef := byID["efficient"]
	if ef.Label != "Efficient" || len(ef.ReasoningLevels) != 0 || ef.ContextWindow != 200_000 {
		t.Fatalf("unexpected efficient detail: %+v", ef)
	}

	// Second call hits memory cache without re-spawning CLI.
	rec2 := httptest.NewRecorder()
	s.pgListModels(rec2, httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader([]byte(`{"provider":"qoder-cli"}`))))
	var resp2 struct {
		OK          bool   `json:"ok"`
		CacheSource string `json:"cache_source"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp2)
	if !resp2.OK || resp2.CacheSource != "memory" {
		t.Fatalf("expected memory cache hit, got %+v", resp2)
	}

	// lookupBestModelDetail preserves authoritative reasoning levels and enriches context by DisplayName.
	det, ok := s.lookupBestModelDetail("qoder-cli", "qmodel_latest")
	if !ok || det.ContextWindow != 256_000 || !slices.Equal(det.ReasoningLevels, wantLvls) {
		t.Fatalf("unexpected lookupBestModelDetail(qmodel_latest): ok=%v det=%+v", ok, det)
	}
	detEf, ok := s.lookupBestModelDetail("qoder-cli", "efficient")
	if !ok || len(detEf.ReasoningLevels) != 0 || !strings.EqualFold(detEf.Label, "Efficient") {
		t.Fatalf("unexpected lookupBestModelDetail(efficient): ok=%v det=%+v", ok, detEf)
	}
}
