package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestMgmtAPI exercises the PostgreSQL-backed management API through the real mux.
func TestMgmtAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	// New starts the notifier and task-archive workers on context.Background();
	// closing the pool stops them from claiming later tests' digest batches
	// and archive jobs.
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	do := func(method, path string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// agents list — must include at least the seeded builtins
	code, out := do("GET", "/api/agents", nil)
	if code != 200 {
		t.Fatalf("GET agents: %d", code)
	}
	if ags, _ := out["agents"].([]any); len(ags) < 5 {
		t.Fatalf("want >=5 agents (seeded builtins), got %d", len(ags))
	}

	// invalid template var → 400 (catalog whitelist)
	code, out = do("PUT", "/api/agents/planner/prompt", map[string]string{"template": "hi {{.Nope}}"})
	if code != 400 {
		t.Fatalf("bad var should be 400, got %d (%v)", code, out)
	}

	// valid template using seeded catalog vars → 200
	code, _ = do("PUT", "/api/agents/planner/prompt", map[string]string{"template": "You are the planner. Goal: {{.Goal}}, summary {{.AssetSummary}}"})
	if code != 200 {
		t.Fatalf("valid prompt save: %d", code)
	}

	// preview renders with catalog examples
	code, out = do("POST", "/api/agents/planner/prompt/preview", map[string]any{})
	if code != 200 {
		t.Fatalf("preview: %d", code)
	}
	if rendered, _ := out["rendered"].(string); rendered == "" || rendered == "You are the planner. Goal: {{.Goal}}, summary {{.AssetSummary}}" {
		t.Fatalf("preview did not substitute: %q", out["rendered"])
	}

	// mcp create → visible to planner → resource-side sees planner → delete clears it
	// Remove any leftover from prior run to keep the test idempotent.
	m.pg.Exec(`DELETE FROM mcp_servers WHERE name = 't-itest'`)
	code, out = do("POST", "/api/mcp", map[string]any{"name": "t-itest", "transport": "stdio", "command": "x", "enabled": true})
	if code != 200 {
		t.Fatalf("create mcp: %d", code)
	}
	mid := int64(out["id"].(float64))

	ag, _ := m.pg.GetAgentByKey("planner")
	code, _ = do("PUT", "/api/agents/planner/visibility", map[string]any{"mcp": []int64{mid}, "skill": []int64{}})
	if code != 200 {
		t.Fatalf("set visibility: %d", code)
	}
	code, out = do("GET", "/api/visibility/mcp/"+itoaTest(mid), nil)
	if code != 200 {
		t.Fatalf("resource visibility: %d", code)
	}
	if agents, _ := out["agents"].([]any); len(agents) != 1 || agents[0].(string) != itoaTest(ag.ID) {
		t.Fatalf("resource-side should list planner, got %v", out["agents"])
	}

	// cleanup
	do("DELETE", "/api/mcp/"+itoaTest(mid), nil)
	m.pg.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
	m.pg.Exec(`UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)
}

func TestRollbackPromptVersionMovesPointerAndInvalidatesCache(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	defer m.Close()

	skillDir := t.TempDir()
	demoDir := filepath.Join(skillDir, "demo")
	if err := os.MkdirAll(demoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(demoDir, "SKILL.md"), []byte("---\nname: demo\ndescription: v1\n---\nbody v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, skillDir, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	ag, err := m.pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("GetAgentByKey(planner): %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
		_, _ = m.pg.Exec(`UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)
	})

	// Save v1 and v2 prompts.
	code, out := do(http.MethodPut, "/api/agents/planner/prompt", map[string]string{"template": "Prompt V1 {{.Goal}}"})
	if code != 200 {
		t.Fatalf("PUT v1: code=%d out=%v", code, out)
	}
	v1 := int(out["version"].(float64))
	code, out = do(http.MethodPut, "/api/agents/planner/prompt", map[string]string{"template": "Prompt V2 {{.Goal}}"})
	if code != 200 {
		t.Fatalf("PUT v2: code=%d out=%v", code, out)
	}
	v2 := int(out["version"].(float64))
	if v2 <= v1 {
		t.Fatalf("expected v2 > v1 (%d vs %d)", v2, v1)
	}

	// Warm s.agentCache and db prompt cache.
	if cached, cerr := s.cachedAgentByKey("planner"); cerr != nil || cached == nil {
		t.Fatalf("cachedAgentByKey: %v", cerr)
	}
	if cur, cerr := m.pg.CurrentPrompt(ag.ID); cerr != nil || cur != "Prompt V2 {{.Goal}}" {
		t.Fatalf("CurrentPrompt before rollback = %q (%v)", cur, cerr)
	}

	// Rollback via POST /api/agents/planner/prompt/rollback -> must move pointer to v1 without inserting v3.
	code, out = do(http.MethodPost, "/api/agents/planner/prompt/rollback", map[string]int{"version": v1})
	if code != 200 || int(out["version"].(float64)) != v1 {
		t.Fatalf("rollback response: code=%d out=%v want version=%d", code, out, v1)
	}
	if cur, cerr := m.pg.CurrentPrompt(ag.ID); cerr != nil || cur != "Prompt V1 {{.Goal}}" {
		t.Fatalf("CurrentPrompt after rollback = %q (%v), want Prompt V1", cur, cerr)
	}
	vers, err := m.pg.ListPromptVersions(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(vers) == 0 || vers[0].Version != v2 {
		t.Fatalf("rollback should not insert a new version; latest version=%+v", vers)
	}

	// Verify missing version returns 404 and bad version returns 400.
	if c, _ := do(http.MethodPost, "/api/agents/planner/prompt/rollback", map[string]int{"version": 99999}); c != 404 {
		t.Fatalf("missing version status = %d, want 404", c)
	}
	if c, _ := do(http.MethodPost, "/api/agents/planner/prompt/rollback", map[string]int{"version": 0}); c != 400 {
		t.Fatalf("zero version status = %d, want 400", c)
	}

	// Verify PUT /api/skills/demo/files/SKILL.md immediately invalidates loadSkillsCached (within <5s TTL).
	reg1, err := loadSkillsCached(skillDir)
	if err != nil || reg1 == nil {
		t.Fatalf("loadSkillsCached 1: %v", err)
	}
	sk1, ok := reg1.Get("demo")
	if !ok || !strings.Contains(sk1.Instructions, "body v1") {
		t.Fatalf("unexpected initial skill instructions: %+v", sk1)
	}
	code, out = do(http.MethodPut, "/api/skills/demo/files/SKILL.md", map[string]string{"content": "---\nname: demo\ndescription: v2\n---\nbody v2\n"})
	if code != 200 {
		t.Fatalf("PUT skill file: code=%d out=%v", code, out)
	}
	reg2, err := loadSkillsCached(skillDir)
	if err != nil || reg2 == nil {
		t.Fatalf("loadSkillsCached 2: %v", err)
	}
	sk2, ok := reg2.Get("demo")
	if !ok || !strings.Contains(sk2.Instructions, "body v2") {
		t.Fatalf("expected immediate cache invalidation after PUT skill file, got %q", sk2.Instructions)
	}
}

func itoaTest(n int64) string {
	b := []byte{}
	if n == 0 {
		return "0"
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
