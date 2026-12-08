package agent

import (
	"context"
	"encoding/json"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
)

// ToolSeed is a seedable snapshot of a built-in domain tool for DB-overridable desc/schema/bindings.
type ToolSeed struct {
	Key    string
	Desc   string
	Schema map[string]any
	Agents []string
}

func builtinToolsByAgent() map[string][]actool.CoreTool {
	ts := NewToolSet(nil, "")
	return map[string][]actool.CoreTool{
		"mainagent": ts.MainAgentTools(),
		"planner":   ts.PlannerTools(),
		"worker":    ts.WorkerTools(),
		"goals":     {ts.setGoals(), ts.setConstraints()},
		"auto":      {ts.insertAssets(), ts.addCompanyScope(), ts.listAssets(), ts.listCompanies()},
		"pentest":   {ts.listAssets(), ts.insertAssets(), ts.listCompanies()},
	}
}

// defaultUnbound tools enter the catalog for manual UI opt-in but bind to no agent by default.
var defaultUnbound = map[string]bool{"goal_met": true}

// BuiltinToolSeeds dedupes and merges each agent's built-in tool set into seed records.
func BuiltinToolSeeds() []ToolSeed {
	byAgent := builtinToolsByAgent()
	order := []string{"mainagent", "goals", "planner", "worker", "auto", "pentest"}
	type acc struct {
		tool   actool.CoreTool
		agents []string
	}
	m := map[string]*acc{}
	var keys []string
	for _, ak := range order {
		for _, t := range byAgent[ak] {
			a, ok := m[t.Name()]
			if !ok {
				a = &acc{tool: t}
				m[t.Name()] = a
				keys = append(keys, t.Name())
			}
			a.agents = append(a.agents, ak)
		}
	}
	out := make([]ToolSeed, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		agents := a.agents
		if defaultUnbound[k] {
			agents = []string{}
		}
		out = append(out, ToolSeed{Key: k, Desc: a.tool.Description(), Schema: a.tool.InputSchema(), Agents: agents})
	}
	return out
}

// ToolResolveFunc post-processes an agent's assembled tools against DB overrides and bindings.
type ToolResolveFunc func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool

var (
	toolResolveMu sync.RWMutex
	toolResolve   ToolResolveFunc
)

func SetToolResolve(f ToolResolveFunc) {
	toolResolveMu.Lock()
	toolResolve = f
	toolResolveMu.Unlock()
}

func ToolResolve() ToolResolveFunc {
	toolResolveMu.RLock()
	defer toolResolveMu.RUnlock()
	return toolResolve
}

// DecorateTool wraps t with DB-overridden description/schema and scalar default injection.
func DecorateTool(t actool.CoreTool, desc string, schema map[string]any) actool.CoreTool {
	if desc == "" {
		desc = t.Description()
	}
	if len(schema) == 0 {
		schema = t.InputSchema()
	}
	if t.Name() == "record_fact" {
		schema = RepairRecordFactSchema(schema)
	}
	return &overriddenTool{CoreTool: t, desc: desc, schema: schema, defs: scalarDefaults(schema)}
}

type overriddenTool struct {
	actool.CoreTool
	desc   string
	schema map[string]any
	defs   map[string]json.RawMessage
}

func (o *overriddenTool) Description() string         { return o.desc }
func (o *overriddenTool) InputSchema() map[string]any { return o.schema }

func (o *overriddenTool) AcceptsRawInput() bool {
	r, ok := o.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (o *overriddenTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return o.CoreTool.Call(ctx, injectDefaults(in, o.defs), tc)
}

func injectDefaults(in json.RawMessage, defs map[string]json.RawMessage) json.RawMessage {
	if len(defs) == 0 {
		return in
	}
	m := map[string]json.RawMessage{}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil || m == nil {
			return in
		}
	}
	changed := false
	for k, dv := range defs {
		if cur, ok := m[k]; !ok || isEmptyJSON(cur) {
			m[k], changed = dv, true
		}
	}
	if !changed {
		return in
	}
	if b, err := json.Marshal(m); err == nil {
		return b
	}
	return in
}

func scalarDefaults(schema map[string]any) map[string]json.RawMessage {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	out := map[string]json.RawMessage{}
	for name, raw := range props {
		p, _ := raw.(map[string]any)
		dv := p["default"]
		if dv == nil {
			continue
		}
		switch p["type"] {
		case "string", "integer", "number", "boolean":
			if b, err := json.Marshal(dv); err == nil {
				out[name] = b
			}
		}
	}
	return out
}

func isEmptyJSON(raw json.RawMessage) bool { s := string(raw); return s == "null" || s == `""` }
