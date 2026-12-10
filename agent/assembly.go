package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"
	"sync"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// DeferredInfo carries deferred-tools wiring and guidance for building session Options.
type DeferredInfo struct {
	FindingGuidance       string
	KnowledgeBaseGuidance string
	TrafficSuiteGuidance  string
	Deferred              []string
	GlobalNames           []string
	ServerInstructions    map[string]string
	DegradedMCPs          map[string]string
	SkillHints            map[string]string
	AutoSkills            []llm.Message
	Unlock                *actool.UnlockSet
	UnlockSkill           func(skillName string)
}

// ToolAugmentFunc returns extra skill/MCP tools, deferred metadata, and a cleanup callback.
type ToolAugmentFunc func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())

var (
	toolAugmentMu sync.RWMutex
	toolAugment   ToolAugmentFunc
)

func SetToolAugment(f ToolAugmentFunc) {
	toolAugmentMu.Lock()
	toolAugment = f
	toolAugmentMu.Unlock()
}

func ToolAugment() ToolAugmentFunc {
	toolAugmentMu.RLock()
	defer toolAugmentMu.RUnlock()
	return toolAugment
}

// AugmentTools merges visible skill/MCP tools, applies DB overrides, optional Tool RAG, and panic guards.
func AugmentTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo, func()) {
	var def DeferredInfo
	cleanup, out := func() {}, base
	if augment := ToolAugment(); augment != nil {
		extra, d, cl := augment(ctx, agentKey)
		def = d
		if cl != nil {
			cleanup = cl
		}
		if len(extra) > 0 {
			out = append(append([]actool.CoreTool{}, base...), extra...)
		}
	}
	if resolve := ToolResolve(); resolve != nil {
		out = resolve(ctx, agentKey, out)
	}
	out = applyToolRAG(ctx, agentKey, out, def.Deferred, bm25Score)
	out, def.FindingGuidance = findingWorkflowTools(agentKey, out)
	def.KnowledgeBaseGuidance = knowledgeBaseGuidance(out, def.Deferred, def.GlobalNames)
	def.TrafficSuiteGuidance = trafficSuiteGuidance(out, def.Deferred, def.GlobalNames)
	for i, t := range out {
		out[i] = guardPanic(t)
	}
	return out, def, cleanup
}

func guardPanic(t actool.CoreTool) actool.CoreTool { return &guardedTool{CoreTool: t} }

type guardedTool struct{ actool.CoreTool }

func (g *guardedTool) AcceptsRawInput() bool {
	r, ok := g.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			res, err = actool.Errorf(fmt.Sprintf("internal error in tool %s: %v (this call has failed; try different arguments or another tool)", g.Name(), r)), nil
		}
	}()
	return g.CoreTool.Call(ctx, in, tc)
}
