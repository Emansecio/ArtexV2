package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) setEngagementCharter(onSet func(db.EngagementCharter)) actool.CoreTool {
	return writeTool("set_engagement_charter",
		"Record the structured Engagement Charter extracted exclusively from the operator's task goal and description (never invent fields that are not stated).",
		obj(map[string]any{
			"program":                 str("program or engagement name if explicitly stated"),
			"authorization_basis":     str("explicit authorization or safe-harbor basis if stated (e.g. bug bounty program, authorized pentest)"),
			"in_scope":                strArr("explicitly in-scope hosts, domains, endpoints, or repositories"),
			"out_of_scope":            strArr("explicitly out-of-scope hosts, paths, or systems"),
			"testing_bounds":          strArr("explicit operational rules or testing limits"),
			"objectives":              strArr("concise list of engagement deliverables/objectives"),
			"allow_internal_pivoting": map[string]any{"type": "boolean", "description": "true only if the engagement authorizes pivoting into internal/private networks discovered from an in-scope foothold"},
			"allowed_subnets":         strArr("explicitly authorized internal/external CIDR subnets"),
			"denied_identities":       strArr("explicitly off-limits accounts, reserved admins, service principals, or security subscriptions"),
			"max_auth_attempts":       intp("explicit password/login attempt cap per 15-minute window when stated (e.g. 5)"),
			"autonomy_ceiling":        str("explicit autonomy ceiling if stated: passive | active_bounded | full_redteam"),
			"cleanup_on_finish":       map[string]any{"type": "boolean", "description": "true if the engagement requests removing planted artifacts before finishing"},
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

// CharterPromptBlock formats an EngagementCharter for prompt injection (empty when unset).
func CharterPromptBlock(c db.EngagementCharter) string { return charterBlock(c) }

func charterBlock(c db.EngagementCharter) string {
	norm := c.Normalize()
	if norm.IsEmpty() {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Engagement charter (operator-declared scope & authorization bounds)]:")
	for _, row := range []struct{ label, val string }{
		{"Program", norm.Program},
		{"Authorization", norm.AuthorizationBasis},
		{"In scope", strings.Join(norm.InScope, "; ")},
		{"Out of scope", strings.Join(norm.OutOfScope, "; ")},
		{"Allowed subnets", strings.Join(norm.AllowedSubnets, "; ")},
		{"Denied identities/resources", strings.Join(norm.DeniedIdentities, "; ")},
		{"Testing bounds", strings.Join(norm.TestingBounds, "; ")},
		{"Objectives", strings.Join(norm.Objectives, "; ")},
		{"Autonomy ceiling", norm.AutonomyCeiling},
	} {
		if row.val != "" {
			b.WriteString("\n- " + row.label + ": " + row.val)
		}
	}
	if norm.AllowInternalPivoting {
		b.WriteString("\n- Internal pivoting: authorized within in-scope private networks")
	}
	if norm.MaxAuthAttempts > 0 {
		b.WriteString("\n- Max auth attempts per 15m window: " + strconv.Itoa(norm.MaxAuthAttempts))
	}
	if norm.CleanupOnFinish {
		b.WriteString("\n- Cleanup on finish: required (remove planted artifacts before closing)")
	}
	return b.String()
}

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
