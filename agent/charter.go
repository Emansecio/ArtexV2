package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) setEngagementCharter(onSet func(db.EngagementCharter)) actool.CoreTool {
	strList := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	return writeTool("set_engagement_charter",
		"Record the structured Engagement Charter extracted exclusively from the operator's task goal and description (never invent fields that are not stated).",
		obj(map[string]any{
			"program":             str("program or engagement name if explicitly stated"),
			"authorization_basis": str("explicit authorization or safe-harbor basis if stated (e.g. bug bounty program, authorized pentest)"),
			"in_scope":            strList("explicitly in-scope hosts, domains, endpoints, or repositories"),
			"out_of_scope":        strList("explicitly out-of-scope hosts, paths, or systems"),
			"testing_bounds":      strList("explicit operational rules or testing limits"),
			"objectives":          strList("concise list of engagement deliverables/objectives"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var c db.EngagementCharter
			if err := json.Unmarshal(in, &c); err != nil {
				return actool.Errorf("invalid charter payload: " + err.Error()), nil
			}
			c = c.Normalize()
			if c.IsEmpty() {
				return actool.Text("engagement charter empty; skipped"), nil
			}
			if onSet != nil {
				onSet(c)
			}
			return actool.Text("engagement charter recorded"), nil
		})
}

// charterBlock renders a compact, cache-stable system-prompt block carrying the
// operator-declared Engagement Charter (program, authorization basis, scope,
// bounds, objectives). Empty when the charter has no populated fields.
func charterBlock(c db.EngagementCharter) string {
	norm := c.Normalize()
	if norm.IsEmpty() {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Engagement charter (operator-declared scope & authorization bounds)]:")
	if norm.Program != "" {
		b.WriteString("\n- Program: ")
		b.WriteString(norm.Program)
	}
	if norm.AuthorizationBasis != "" {
		b.WriteString("\n- Authorization: ")
		b.WriteString(norm.AuthorizationBasis)
	}
	if len(norm.InScope) > 0 {
		b.WriteString("\n- In scope: ")
		b.WriteString(strings.Join(norm.InScope, "; "))
	}
	if len(norm.OutOfScope) > 0 {
		b.WriteString("\n- Out of scope: ")
		b.WriteString(strings.Join(norm.OutOfScope, "; "))
	}
	if len(norm.TestingBounds) > 0 {
		b.WriteString("\n- Testing bounds: ")
		b.WriteString(strings.Join(norm.TestingBounds, "; "))
	}
	if len(norm.Objectives) > 0 {
		b.WriteString("\n- Objectives: ")
		b.WriteString(strings.Join(norm.Objectives, "; "))
	}
	return b.String()
}

// deriveFallbackCharter constructs a minimal structured charter deterministically
// from persisted round-0 scope, constraints, and goals when the goal decomposer
// did not explicitly call set_engagement_charter.
func deriveFallbackCharter(ts *db.ExplorationStore, as *db.AssetStore, taskID int64) db.EngagementCharter {
	var c db.EngagementCharter
	if as != nil && taskID > 0 {
		if scopes, err := as.ListTaskScope(taskID); err == nil {
			for _, sc := range scopes {
				if v := strings.TrimSpace(sc.Value); v != "" {
					c.InScope = append(c.InScope, v)
				}
			}
		}
	}
	if ts != nil {
		if rows, err := ts.ListConstraints(); err == nil {
			for _, row := range rows {
				txt := strings.TrimSpace(row.Text)
				if txt == "" {
					continue
				}
				if row.Kind == "allow" {
					c.TestingBounds = append(c.TestingBounds, "allow: "+txt)
				} else {
					c.TestingBounds = append(c.TestingBounds, "deny: "+txt)
				}
			}
		}
		if nodes, err := ts.ListByKind(db.KindGoal, 10); err == nil {
			for _, n := range nodes {
				var p struct {
					Text string `json:"text"`
				}
				if json.Unmarshal(n.Payload, &p) == nil && strings.TrimSpace(p.Text) != "" {
					c.Objectives = append(c.Objectives, p.Text)
					if len(c.Objectives) >= 6 {
						break
					}
				}
			}
		}
	}
	return c.Normalize()
}
