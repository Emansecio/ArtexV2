package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

const trafficSignalsDescription = `Query passive and replay-anomaly signals captured for this task, including low-severity findings (such as graphql_field_suggestions, stream_idor_surface) and full metadata (such as OpenAPI call_templates) that are omitted from graph_overview.`

func (s *Server) toolTrafficSignals() actool.CoreTool {
	return roTool("traffic_signals", trafficSignalsDescription, objSchema(map[string]any{
		"host":         strParam("Optional host filter (case-insensitive substring or exact host)."),
		"category":     strParam("Optional signal category filter (e.g. openapi, graphql, stream, client_side, error_leak, injection_signal)."),
		"min_severity": map[string]any{"type": "string", "enum": []any{"info", "low", "medium", "high"}, "description": "Minimum severity to include (default: low)."},
		"limit":        map[string]any{"type": "integer", "description": "Maximum number of signals to return (default 30, max 100)."},
		"task_id":      strParam("Optional task ID fallback when run outside task context."),
	}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in struct {
			Host        string          `json:"host"`
			Category    string          `json:"category"`
			MinSeverity string          `json:"min_severity"`
			Limit       int             `json:"limit"`
			TaskID      json.RawMessage `json:"task_id"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
		}
		taskID := resolveToolTaskID(ctx, in.TaskID)
		if taskID <= 0 {
			return actool.Errorf("task_id is required"), nil
		}
		if s == nil || s.m == nil || s.m.pg == nil {
			return actool.Errorf("database unavailable"), nil
		}
		minSev := strings.TrimSpace(in.MinSeverity)
		if minSev == "" {
			minSev = "low"
		}
		limit := in.Limit
		if limit <= 0 {
			limit = 30
		}
		if limit > 100 {
			limit = 100
		}
		sigs, err := s.m.pg.ListTaskPassiveSignalsFiltered(taskID, in.Host, in.Category, minSev, limit)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("list passive signals: %v", err)), nil
		}
		out := make([]map[string]any, 0, len(sigs))
		for _, sig := range sigs {
			item := map[string]any{
				"rule_id":      sig.RuleID,
				"category":     sig.Category,
				"severity":     sig.Severity,
				"host":         sig.Host,
				"method":       sig.Method,
				"url_template": sig.URLTemplate,
				"title":        sig.Title,
				"detail":       sig.Detail,
				"hit_count":    sig.HitCount,
			}
			if sig.EvidencePreview != "" {
				item["evidence_preview"] = sig.EvidencePreview
			}
			if sig.ExchangeID != "" {
				item["exchange_id"] = sig.ExchangeID
			}
			if len(sig.Metadata) > 0 {
				item["metadata"] = sig.Metadata
			}
			out = append(out, item)
		}
		return jsonResult(map[string]any{
			"count":   len(out),
			"signals": out,
		})
	})
}
