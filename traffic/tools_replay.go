package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	replayToolTimeout   = 20 * time.Second
	replayPreviewMaxLen = 1024
)

func (t *Traffic) buildReplayTool(opts ToolOptions) actool.CoreTool {
	prop := func(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }
	ro := func(json.RawMessage) bool { return false }
	concurrent := func(json.RawMessage) bool { return true }
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return actool.Build(actool.Spec{
		Name:        "traffic_replay",
		Description: TrafficReplayDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"from_id":              prop("string", "Baseline exchange id from traffic_search or traffic_sitemap"),
				"profile":              prop("string", "Optional session profile name to inject auth headers/cookies"),
				"method":               prop("string", "Optional HTTP method override"),
				"url":                  prop("string", "Optional full URL override"),
				"set_query":            map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Query parameters to set or override"},
				"drop_query":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Query parameter names to remove"},
				"set_headers":          map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Request headers to set or override"},
				"drop_headers":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Request header names to remove"},
				"json_patch":           map[string]any{"type": "object", "description": "Dot-path or top-level JSON key overrides on JSON request body"},
				"form_patch":           map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Form key overrides on application/x-www-form-urlencoded body"},
				"body_replace":         map[string]any{"type": "array", "items": map[string]any{"type": "object", "required": []any{"find", "replace"}, "properties": map[string]any{"find": map[string]any{"type": "string"}, "replace": map[string]any{"type": "string"}}}, "description": "Ordered substring replacements on request body"},
				"raw_body":             prop("string", "Full request body replacement; Content-Length recalculated unless preserve_raw_framing=true"),
				"preserve_raw_framing": prop("boolean", "Keep exact Content-Length / Transfer-Encoding headers over raw TCP/TLS (cannot be combined with apply_rules)"),
				"refresh_csrf":         prop("boolean", "Auto-fetch and patch rotating CSRF token before replay (default false)"),
				"apply_rules":          prop("boolean", "Apply active proxy rewrite rules during replay (default false)"),
				"enforce_safety":       prop("boolean", "Run ClassifyReplaySafety guard before sending (default false)"),
				"probe_tokens":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional canary strings to check reflection/encoding in response"},
				"task_id":              prop("string", "Optional task_id fallback when not running inside an active task context"),
			},
			"required": []any{"from_id"},
		},
		ReadOnly:    ro,
		Concurrent:  concurrent,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			a, err := decodeToolArgs[StructuredReplayInput](in)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if strings.TrimSpace(a.FromID) == "" {
				return actool.Errorf("from_id is a required parameter"), nil
			}
			taskIDNum, taskIDStr := opts.resolveTaskID(ctx, a.TaskID)
			a.TaskID = taskIDStr

			baseReq, baseResp, err := t.loadExchangeSnapshots(a.FromID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			replayReq, err := ApplyStructuredReplayMutations(baseReq, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			replayReq.DialContext = opts.DialContext
			replayReq.CheckURL = opts.CheckURL
			replayReq.TaskID = taskIDStr
			replayReq.SourceTool = "replay"

			var routeWarning *RouteRealityWarning
			if strings.TrimSpace(a.URL) != "" && opts.CheckRouteReality != nil &&
				(opts.IsDiscoveryIntent == nil || !opts.IsDiscoveryIntent(ctx)) {
				if w := opts.CheckRouteReality(ctx, taskIDNum, "traffic_replay", replayReq.Method, replayReq.URL); w != nil && !w.Known {
					routeWarning = w
				}
			}

			runCtx, cancel := context.WithTimeout(ctx, replayToolTimeout)
			defer cancel()

			profile := strings.TrimSpace(a.Profile)
			if profile != "" {
				if opts.Session == nil {
					return actool.Errorf(fmt.Sprintf("session profile %q requested, but session manager is unavailable", profile)), nil
				}
				if err := opts.Session.ApplyProfile(runCtx, taskIDNum, profile, &replayReq); err != nil {
					return actool.Errorf(fmt.Sprintf("apply session profile %q: %v", profile, err)), nil
				}
			}

			res, err := t.Replay(runCtx, replayReq)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			autoRefreshed := false
			if res.AuthStale && profile != "" && opts.Session != nil {
				if refreshed, rerr := opts.Session.RefreshIfStale(runCtx, taskIDNum, profile, res.Status, res.Headers, res.Body); rerr == nil && refreshed {
					if aerr := opts.Session.ApplyProfile(runCtx, taskIDNum, profile, &replayReq); aerr == nil {
						if retryRes, retryErr := t.Replay(runCtx, replayReq); retryErr == nil {
							res = retryRes
							autoRefreshed = true
						}
					}
				}
			}

			mutReqSnap := ExchangeSnapshot{
				Method:  replayReq.Method,
				URL:     replayReq.URL,
				Headers: replayReq.Headers,
				Body:    replayReq.Body,
			}
			newSnap := ExchangeSnapshot{
				Status:  res.Status,
				Headers: res.Headers,
				Body:    res.Body,
			}
			diff := ComputeReplayDiff(mutReqSnap, baseResp, newSnap, a.ProbeTokens)

			preview := truncateUTF8(res.Body, replayPreviewMaxLen)
			if len(res.Body) > replayPreviewMaxLen {
				ct := replayHeaderValue(res.Headers, "Content-Type")
				reflectTok := ""
				for _, pt := range a.ProbeTokens {
					if pt = strings.TrimSpace(pt); pt != "" {
						reflectTok = pt
						break
					}
				}
				if distilled := DistillBody(ct, res.Body, reflectTok, replayPreviewMaxLen); distilled != "" {
					preview = distilled
				}
			}

			out := struct {
				TrafficID           string               `json:"traffic_id"`
				BaselineID          string               `json:"baseline_id"`
				Recorded            bool                 `json:"recorded"`
				AuthStale           bool                 `json:"auth_stale"`
				AutoRefreshed       bool                 `json:"auto_refreshed"`
				Status              int                  `json:"status"`
				BaselineStatus      int                  `json:"baseline_status"`
				Len                 int                  `json:"len"`
				LenDelta            int                  `json:"len_delta"`
				DurationMS          int64                `json:"duration_ms"`
				Truncated           bool                 `json:"truncated,omitempty"`
				Diff                ReplayDiff           `json:"diff"`
				ResponsePreview     string               `json:"response_preview,omitempty"`
				RouteRealityWarning *RouteRealityWarning `json:"route_reality_warning,omitempty"`
			}{
				TrafficID:           res.ExchangeID,
				BaselineID:          a.FromID,
				Recorded:            res.Recorded,
				AuthStale:           res.AuthStale,
				AutoRefreshed:       autoRefreshed,
				Status:              res.Status,
				BaselineStatus:      baseResp.Status,
				Len:                 len(res.Body),
				LenDelta:            len(res.Body) - len(baseResp.Body),
				DurationMS:          res.DurationMS,
				Truncated:           res.Truncated,
				Diff:                diff,
				ResponsePreview:     preview,
				RouteRealityWarning: routeWarning,
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		},
	})
}

func replayHeaderValue(hdrs []ReplayHeader, name string) string {
	for _, h := range hdrs {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return h.Value
		}
	}
	return ""
}
