package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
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
