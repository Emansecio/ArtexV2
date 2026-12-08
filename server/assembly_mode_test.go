package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestAgentUsesToolboxNoteByIntentMode(t *testing.T) {
	if !agentUsesToolboxNote("worker", agent.IntentModeActiveVerification) {
		t.Fatal("worker active_verification must allow toolbox note")
	}
	if !agentUsesToolboxNote("worker", agent.IntentModePassiveDiscovery) {
		t.Fatal("worker passive_discovery must allow toolbox note")
	}
	if agentUsesToolboxNote("worker", agent.IntentModeStaticAnalysis) {
		t.Fatal("worker static_analysis must suppress active toolbox note")
	}
	if agentUsesToolboxNote("worker", agent.IntentModeReporting) {
		t.Fatal("worker reporting must suppress active toolbox note")
	}
}

func TestToolResolveSuppressesToolboxAndShellForStaticWorker(t *testing.T) {
	pg := openScratchPGForServerTest(t, "assembly_mode")
	wireTools(pg, nil, nil)
	t.Cleanup(func() { agent.SetToolResolve(nil) })

	if err := pg.SetAgentInteractiveShell("worker", true); err != nil {
		t.Fatalf("SetAgentInteractiveShell: %v", err)
	}

	ts := agent.NewToolSet(nil, "")
	base := append(ts.WorkerTools(), actool.DefaultTools()...)

	staticCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{
		TaskID:     1,
		IntentID:   10,
		IntentMode: agent.IntentModeStaticAnalysis,
	})
	staticTools := names(agent.ToolResolve()(staticCtx, "worker", base))
	if _, ok := staticTools["Bash"]; !ok {
		t.Fatal("static worker must still retain Bash tool")
	}
	if _, ok := staticTools["shell_open"]; ok {
		t.Fatal("static worker must not receive interactive shell_open tool")
	}
	if strings.Contains(staticTools["Bash"].Description(), "shell_open") {
		t.Fatal("static worker Bash description must not reference shell_open")
	}

	activeCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{
		TaskID:     1,
		IntentID:   11,
		IntentMode: agent.IntentModeActiveVerification,
	})
	activeTools := names(agent.ToolResolve()(activeCtx, "worker", base))
	if _, ok := activeTools["shell_open"]; !ok {
		t.Fatal("active worker with interactive_shell=true must receive shell_open")
	}
	if !strings.Contains(activeTools["Bash"].Description(), "shell_open") {
		t.Fatal("active worker Bash description must include interactive shell note")
	}
}

func TestStaticAnalysisZeroEgressStripsOOBAndNonLocalMCPsWhileKeepingSecragAndBash(t *testing.T) {
	if !isActiveTrafficSuiteTool("traffic_oob") {
		t.Fatal("isActiveTrafficSuiteTool(traffic_oob) must be true")
	}
	pg := openScratchPGForServerTest(t, "assembly_static_mcp")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.SetToolAugment(nil); agent.SetToolResolve(nil) })

	// Clean up test MCP rows if left over.
	_, _ = pg.Exec(`DELETE FROM mcp_servers WHERE name IN ('secrag', 'browser', 'remote-http')`)
	secragID, err := pg.SaveMCP(&db.MCPServer{Name: "secrag", Transport: "stdio", Command: "echo", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	browserID, err := pg.SaveMCP(&db.MCPServer{Name: "browser", Transport: "stdio", Command: "echo", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	remoteID, err := pg.SaveMCP(&db.MCPServer{Name: "remote-http", Transport: "http", URL: "http://127.0.0.1:9999/mcp", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteMCP(secragID)
		_ = pg.DeleteMCP(browserID)
		_ = pg.DeleteMCP(remoteID)
	})

	workerAgent, err := pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Fatalf("GetAgentByKey(worker): %v", err)
	}
	if err := pg.SetAgentVisibilityKind(workerAgent.ID, "mcp", []int64{secragID, browserID, remoteID}); err != nil {
		t.Fatal(err)
	}

	pool := newMCPPool(context.Background())
	defer pool.CloseAll()
	pool.connectFn = func(_ context.Context, m *db.MCPServer, _ ExecPrivilege) (mcpClient, error) {
		cl := &fakeMCPClient{}
		cl.onTools = func(context.Context) ([]actool.CoreTool, error) {
			return []actool.CoreTool{
				actool.Build(actool.Spec{
					Name:        "mcp__" + m.Name + "__ping",
					Description: "ping",
					Schema:      map[string]any{"type": "object"},
					Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
						return actool.Text("ok"), nil
					},
				}),
			}, nil
		}
		return cl, nil
	}

	wireAgentAugmentWithPool(pool, pg, t.TempDir(), nil, ExecPrivilege{}, nil)
	wireTools(pg, nil, nil)

	ts := agent.NewToolSet(nil, "")
	base := append(ts.WorkerTools(), actool.DefaultTools()...)
	base = append(base, actool.Build(actool.Spec{
		Name:   "traffic_oob",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("oob"), nil
		},
	}))

	staticCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{
		TaskID: 1, IntentID: 2, IntentMode: agent.IntentModeStaticAnalysis,
	})
	augmented, _, cleanup := agent.ToolAugment()(staticCtx, "worker")
	if cleanup != nil {
		defer cleanup()
	}
	resolved := names(agent.ToolResolve()(staticCtx, "worker", append(base, augmented...)))
	if _, ok := resolved["Bash"]; !ok {
		t.Fatal("static_analysis worker must keep Bash")
	}
	if _, ok := resolved["mcp__secrag__ping"]; !ok {
		t.Fatal("static_analysis worker must keep secrag MCP")
	}
	if _, ok := resolved["mcp__browser__ping"]; ok {
		t.Fatal("static_analysis worker must strip browser MCP")
	}
	if _, ok := resolved["mcp__remote-http__ping"]; ok {
		t.Fatal("static_analysis worker must strip non-local HTTP MCP")
	}
	if _, ok := resolved["traffic_oob"]; ok {
		t.Fatal("static_analysis worker must strip traffic_oob")
	}
}
