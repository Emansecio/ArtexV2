package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// hasSkillTool reports whether the packed tool set contains the Skill meta-tool.
func hasSkillTool(tools []actool.CoreTool) bool {
	for _, t := range tools {
		if t.Name() == "Skill" {
			return true
		}
	}
	return false
}

// TestAssembleVisibleSkill verifies a filesystem skill made visible to an agent is
// packed into that agent's tool set (as the single Skill meta-tool) via the wired
// ToolAugment hook. Skills live on disk under skillDir; visibility is a per-agent
// (agent × skill_name) row keyed by the skill's directory name.
func TestAssembleVisibleSkill(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	// Filesystem skill fixture: <skillDir>/t-assemble/SKILL.md. The directory name
	// (t-assemble) is the visibility key matched against AgentSkillNames.
	skillDir := t.TempDir()
	const skillName = "t-assemble"
	if err := os.MkdirAll(filepath.Join(skillDir, skillName), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: t-assemble\ndescription: do the thing\n---\ndo the thing"
	if err := os.WriteFile(filepath.Join(skillDir, skillName, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	wireAgentAugment(pg, skillDir, nil, ExecPrivilege{})
	t.Cleanup(func() { agent.SetToolAugment(nil) })

	ag, _ := pg.GetAgentByKey("planner")
	if ag == nil {
		t.Fatal("planner agent missing")
	}

	// Isolate this test from whatever skill visibility the planner already has in the
	// shared DB: clear it now, restore it on cleanup.
	orig, _ := pg.AgentSkillNames(ag.ID)
	if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })

	// before: skill not visible → no Skill meta-tool
	extra, _, cleanup := agent.ToolAugment()(context.Background(), "planner")
	cleanup()
	if hasSkillTool(extra) {
		t.Fatalf("expected no Skill meta-tool before the skill is made visible")
	}

	// make the skill visible to planner
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.ToggleSkillVisibility(ag.ID, skillName, false) })

	// after: the Skill meta-tool is packed in
	extra, _, cleanup = agent.ToolAugment()(context.Background(), "planner")
	defer cleanup()
	if !hasSkillTool(extra) {
		t.Fatalf("expected the Skill meta-tool after making the skill visible")
	}

	// AugmentTools appends extra to base without filtering base
	combined, _, c2 := agent.AugmentTools(context.Background(), "planner", nil)
	defer c2()
	if !hasSkillTool(combined) {
		t.Fatalf("AugmentTools should surface the Skill meta-tool")
	}
}

type fakeInstructMCPClient struct {
	fakeMCPClient
	instructions string
}

func (f *fakeInstructMCPClient) Instructions() string { return f.instructions }

func TestDirectVisibleOverridesSkillGatedAndPropagatesInstructions(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	ag, _ := pg.GetAgentByKey("planner")
	if ag == nil {
		t.Fatal("planner agent missing")
	}

	stamp := time.Now().UnixNano()
	directName := fmt.Sprintf("t-direct-%d", stamp)
	gatedName := fmt.Sprintf("t-gated-%d", stamp)
	directID, err := pg.SaveMCP(&db.MCPServer{Name: directName, Transport: "stdio", Command: "true", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(directID) })
	gatedID, err := pg.SaveMCP(&db.MCPServer{Name: gatedName, Transport: "stdio", Command: "true", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(gatedID) })

	origMCPVis, _ := pg.AgentVisible(ag.ID, "mcp")
	if err := pg.SetAgentVisibilityKind(ag.ID, "mcp", append(origMCPVis, directID)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentVisibilityKind(ag.ID, "mcp", origMCPVis) })

	skillDir := t.TempDir()
	skillName := fmt.Sprintf("t-both-%d", stamp)
	if err := os.MkdirAll(filepath.Join(skillDir, skillName), 0o755); err != nil {
		t.Fatal(err)
	}
	md := fmt.Sprintf("---\nname: %s\ndescription: test mcps\nmcps: %s, %s\n---\nbody", skillName, directName, gatedName)
	if err := os.WriteFile(filepath.Join(skillDir, skillName, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	origSkills, _ := pg.AgentSkillNames(ag.ID)
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, origSkills) })

	poolCtx, poolCancel := context.WithCancel(context.Background())
	defer poolCancel()
	pool := newMCPPool(poolCtx)
	pool.connectFn = func(_ context.Context, m *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		return &fakeInstructMCPClient{
			instructions: "Instructions for " + m.Name,
			fakeMCPClient: fakeMCPClient{
				onTools: func(_ context.Context) ([]actool.CoreTool, error) {
					return []actool.CoreTool{actool.Build(actool.Spec{
						Name:        fmt.Sprintf("mcp__%s__ping", m.Name),
						Description: "ping",
					})}, nil
				},
			},
		}, nil
	}

	wireAgentAugmentWithPool(pool, pg, skillDir, nil, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })

	_, def, cleanup := agent.ToolAugment()(context.Background(), "planner")
	defer cleanup()

	directTool := fmt.Sprintf("mcp__%s__ping", directName)
	gatedTool := fmt.Sprintf("mcp__%s__ping", gatedName)
	if !slices.Contains(def.GlobalNames, directTool) || !def.Unlock.Has(directTool) {
		t.Fatalf("expected directVisible tool %s to stay global & unlocked despite skill gating, got GlobalNames=%v", directTool, def.GlobalNames)
	}
	if slices.Contains(def.GlobalNames, gatedTool) || def.Unlock.Has(gatedTool) {
		t.Fatalf("expected skill-only tool %s to remain gated until Skill loads", gatedTool)
	}
	if def.ServerInstructions[directName] != "Instructions for "+directName {
		t.Fatalf("missing propagated instructions for %s: %+v", directName, def.ServerInstructions)
	}
	if def.SkillHints[gatedTool] != skillName {
		t.Fatalf("expected SkillHints[%s]=%q, got %+v", gatedTool, skillName, def.SkillHints)
	}
}

func TestSecragInstructionsSuppressedWhenEagerAndKeptWhenDeferred(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	plannerAg, _ := pg.GetAgentByKey("planner")
	autoAg, _ := pg.GetAgentByKey("auto")
	if plannerAg == nil || autoAg == nil {
		t.Fatal("planner or auto agent missing")
	}

	mcps, err := pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	var secrag *db.MCPServer
	for _, m := range mcps {
		if m.Name == "secrag" {
			secrag = m
			break
		}
	}
	var secragID int64
	if secrag == nil {
		secragID, err = pg.SaveMCP(&db.MCPServer{Name: "secrag", Transport: "stdio", Command: "true", Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteMCP(secragID) })
	} else {
		orig := *secrag
		secragID = secrag.ID
		secrag.Enabled = true
		if _, err := pg.SaveMCP(secrag); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.SaveMCP(&orig) })
	}

	for _, ag := range []*db.Agent{plannerAg, autoAg} {
		origVis, _ := pg.AgentVisible(ag.ID, "mcp")
		if err := pg.SetAgentVisibilityKind(ag.ID, "mcp", []int64{secragID}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.SetAgentVisibilityKind(ag.ID, "mcp", origVis) })
	}

	const secragInst = "Local offline security reference library instructions."
	poolCtx, poolCancel := context.WithCancel(context.Background())
	defer poolCancel()
	pool := newMCPPool(poolCtx)
	pool.connectFn = func(_ context.Context, m *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		return &fakeInstructMCPClient{
			instructions: secragInst,
			fakeMCPClient: fakeMCPClient{
				onTools: func(_ context.Context) ([]actool.CoreTool, error) {
					names := []string{
						"mcp__secrag__kb_search",
						"mcp__secrag__kb_read_section",
						"mcp__secrag__kb_lookup_cve",
						"mcp__secrag__kb_check_package",
						"mcp__secrag__kb_stats",
					}
					out := make([]actool.CoreTool, 0, len(names))
					for _, n := range names {
						out = append(out, actool.Build(actool.Spec{Name: n, Description: n}))
					}
					return out, nil
				},
			},
		}, nil
	}

	wireAgentAugmentWithPool(pool, pg, t.TempDir(), nil, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })

	// Eager role (planner): only kb_stats is deferred, so # secrag: instructions must be suppressed.
	_, plannerDef, plannerCleanup := agent.ToolAugment()(context.Background(), "planner")
	defer plannerCleanup()
	if plannerDef.ServerInstructions["secrag"] != "" {
		t.Fatalf("expected secrag ServerInstructions suppressed for eager planner, got %q", plannerDef.ServerInstructions["secrag"])
	}
	if !slices.Contains(plannerDef.GlobalNames, "mcp__secrag__kb_stats") {
		t.Fatalf("expected mcp__secrag__kb_stats in planner GlobalNames, got %v", plannerDef.GlobalNames)
	}
	plannerBlock := actool.RenderDeferredToolsBlockWithMeta(plannerDef.GlobalNames, plannerDef.ServerInstructions)
	if strings.Contains(plannerBlock, "# secrag:") {
		t.Fatalf("unexpected duplicated # secrag: note in planner deferred block:\n%s", plannerBlock)
	}

	// Deferred-only role (auto): all secrag tools are deferred, so # secrag: instructions must remain.
	_, autoDef, autoCleanup := agent.ToolAugment()(context.Background(), "auto")
	defer autoCleanup()
	if autoDef.ServerInstructions["secrag"] != secragInst {
		t.Fatalf("expected secrag ServerInstructions kept for auto, got %q", autoDef.ServerInstructions["secrag"])
	}
	autoBlock := actool.RenderDeferredToolsBlockWithMeta(autoDef.GlobalNames, autoDef.ServerInstructions)
	if !strings.Contains(autoBlock, "# secrag: "+secragInst) {
		t.Fatalf("expected # secrag: instructions in auto deferred block:\n%s", autoBlock)
	}
}
