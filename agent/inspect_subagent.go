package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/subagent"
	actool "github.com/Autumn-27/norma/tool"
)

const inspectSubagentToolName = "inspect_subagent"

// inspectSubagentAllowedTools is the strict read-only subset of parent tools
// exposed to the isolated inspection subagent (never Bash, Write, Edit, or
// active network-sending tools).
var inspectSubagentAllowedTools = map[string]bool{
	"Read":                         true,
	"Grep":                         true,
	"Glob":                         true,
	"LS":                           true,
	"traffic_search":               true,
	"traffic_get":                  true,
	"traffic_sitemap":              true,
	"list_assets":                  true,
	"list_facts":                   true,
	"node_detail":                  true,
	"mcp__secrag__kb_search":       true,
	"mcp__secrag__kb_read_section": true,
}

func filterReadOnlyToolsForInspect(parentTools []actool.CoreTool) ([]actool.CoreTool, []string) {
	var allowed []actool.CoreTool
	var names []string
	seen := map[string]bool{}
	for _, t := range parentTools {
		if t == nil {
			continue
		}
		name := t.Name()
		if !inspectSubagentAllowedTools[name] || seen[name] {
			continue
		}
		seen[name] = true
		allowed = append(allowed, t)
		names = append(names, name)
	}
	return allowed, names
}

// buildInspectSubagentTool builds a read-only isolated subagent tool backed by
// norma/subagent so workers can offload heavy source/JS/OpenAPI/traffic
// inspection without polluting their main context window.
func buildInspectSubagentTool(prov llm.Provider, parentTools []actool.CoreTool, toolOutDir string) actool.CoreTool {
	if prov == nil {
		return nil
	}
	roTools, roNames := filterReadOnlyToolsForInspect(parentTools)
	if len(roTools) == 0 {
		return nil
	}
	inner := subagent.NewTool(subagent.Config{
		Provider:                prov,
		ParentTools:             actool.NewRegistry(roTools...),
		MaxDepth:                1,
		ToolOutputDir:           toolOutDir,
		MaxToolOutputChars:      8000,
		UntrustedOutputBoundary: untrustedBoundaryEnabled(),
		Agents: map[string]subagent.Definition{
			"inspector": {
				Description: "Read-only code, JS bundle, OpenAPI spec, and recorded traffic inspector.",
				Prompt: []string{
					"You are a focused read-only security inspection subagent.",
					"Inspect only the requested files, specs, or recorded HTTP traffic using your read-only tools and return a concise, factual summary with exact file paths, line numbers, endpoints, parameters, and traffic_id references.",
					"Do not speculate beyond observed evidence.",
				},
				Tools:          roNames,
				PermissionMode: permission.ModeBypass,
				MaxTurns:       8,
			},
		},
	})
	return actool.Build(actool.Spec{
		Name:        inspectSubagentToolName,
		Description: "Delegates heavy read-only inspection (large JS bundles, source directories, OpenAPI specs, or recorded HTTP traffic) to an isolated 8-turn subagent that returns only concise structured findings without bloating your main context.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"prompt": map[string]any{
					"type":        "string",
					"description": "Concrete read-only inspection task (which files, endpoints, or traffic_ids to examine and what facts to extract).",
				},
			},
			"required": []any{"prompt"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Prompt string `json:"prompt"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid inspect_subagent input: " + err.Error()), nil
			}
			if strings.TrimSpace(in.Prompt) == "" {
				return actool.Errorf("inspect_subagent requires a non-empty prompt"), nil
			}
			wrapped, _ := json.Marshal(map[string]string{
				"agent_type": "inspector",
				"prompt":     in.Prompt,
			})
			return inner.Call(ctx, wrapped, tc)
		},
	})
}
