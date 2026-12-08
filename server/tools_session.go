package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const trafficSessionDescription = "Manage task-scoped authentication/session profiles ('unauth', 'user_a', 'user_b', 'admin') stored encrypted at rest. Supports action='list' (secret-free summaries), 'upsert', 'capture_from_traffic' (extracts Cookie/Authorization/CSRF headers from a captured from_id), 'verify' (runs validity_oracle), 'refresh' (runs refresh_recipe with singleflight anti-loop protection), and 'delete'. Raw tokens/cookies are never printed back in tool output."

func resolveToolTaskID(ctx context.Context, fallback json.RawMessage) int64 {
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		return ri.TaskID
	}
	if len(fallback) > 0 {
		if id := parseProfileID(fallback); id > 0 {
			return id
		}
	}
	return 0
}

func sortedMapKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Server) toolTrafficSession() actool.CoreTool {
	return wrTool("traffic_session", trafficSessionDescription,
		objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []any{"list", "upsert", "capture_from_traffic", "verify", "refresh", "delete"},
				"description": "Operation to perform on task auth profiles",
			},
			"name":            strParam("Profile name (e.g. 'unauth', 'user_a', 'user_b', 'admin')"),
			"role":            map[string]any{"type": "string", "enum": []any{"unauth", "user", "staff", "admin", "service"}, "description": "Privilege role (default 'user')"},
			"domain":          strParam("Target domain for this session profile"),
			"from_id":         strParam("For capture_from_traffic: captured exchange ID to extract cookies/auth headers from"),
			"headers":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Auth headers (e.g. Authorization, X-API-Key)"},
			"cookies":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Session cookies map"},
			"validity_oracle": map[string]any{"type": "object", "description": "Optional {check_url, method, expect_status, logged_in_regex, logged_out_regex}"},
			"refresh_recipe":  map[string]any{"type": "object", "description": "Optional {login_from_id, credential_domain, credential_username, override_json, override_headers, extract_token_json_path, extract_header, inject_header_name, inject_prefix}"},
			"task_id":         strParam("Optional fallback task ID when invoked outside a task worker"),
		}, "action"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("session manager unavailable"), nil
			}
			var in struct {
				Action         string            `json:"action"`
				Name           string            `json:"name"`
				Role           string            `json:"role"`
				Domain         string            `json:"domain"`
				FromID         string            `json:"from_id"`
				Headers        map[string]string `json:"headers"`
				Cookies        map[string]string `json:"cookies"`
				ValidityOracle json.RawMessage   `json:"validity_oracle"`
				RefreshRecipe  json.RawMessage   `json:"refresh_recipe"`
				TaskID         json.RawMessage   `json:"task_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid traffic_session input: %v", err)), nil
			}
			taskID := resolveToolTaskID(ctx, in.TaskID)
			if taskID <= 0 {
				return actool.Errorf("task_id is required for traffic_session"), nil
			}
			sm := s.m.Sessions()
			if sm == nil {
				return actool.Errorf("session manager unavailable"), nil
			}
			switch strings.ToLower(strings.TrimSpace(in.Action)) {
			case "list":
				list, err := s.m.pg.ListTaskAuthProfileSummaries(taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"task_id":  strconv.FormatInt(taskID, 10),
					"profiles": list,
				})
			case "upsert":
				if strings.TrimSpace(in.Name) == "" {
					return actool.Errorf("name is required for action=upsert"), nil
				}
				prof, err := s.m.pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
					TaskID:         taskID,
					Name:           in.Name,
					Role:           in.Role,
					Domain:         in.Domain,
					Cookies:        in.Cookies,
					Headers:        in.Headers,
					ValidityOracle: in.ValidityOracle,
					RefreshRecipe:  in.RefreshRecipe,
					Status:         "unverified",
				})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				sm.ClearCooldown(taskID, prof.Name)
				return jsonResult(map[string]any{
					"saved":              true,
					"name":               prof.Name,
					"role":               prof.Role,
					"domain":             prof.Domain,
					"status":             prof.Status,
					"cookie_names":       sortedMapKeys(prof.Cookies),
					"header_names":       sortedMapKeys(prof.Headers),
					"has_refresh_recipe": len(prof.RefreshRecipe) > 0,
				})
			case "capture_from_traffic":
				if strings.TrimSpace(in.Name) == "" || strings.TrimSpace(in.FromID) == "" {
					return actool.Errorf("name and from_id are required for action=capture_from_traffic"), nil
				}
				prof, err := sm.CaptureFromTraffic(taskID, in.Name, in.Role, in.Domain, in.FromID, in.ValidityOracle, in.RefreshRecipe)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				sm.ClearCooldown(taskID, prof.Name)
				return jsonResult(map[string]any{
					"captured":           true,
					"from_id":            in.FromID,
					"name":               prof.Name,
					"role":               prof.Role,
					"domain":             prof.Domain,
					"status":             prof.Status,
					"cookie_names":       sortedMapKeys(prof.Cookies),
					"header_names":       sortedMapKeys(prof.Headers),
					"has_refresh_recipe": len(prof.RefreshRecipe) > 0,
				})
			case "verify":
				if strings.TrimSpace(in.Name) == "" {
					return actool.Errorf("name is required for action=verify"), nil
				}
				valid, status, detail, err := sm.VerifyProfile(ctx, taskID, in.Name)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"name":   in.Name,
					"valid":  valid,
					"status": status,
					"detail": detail,
				})
			case "refresh":
				if strings.TrimSpace(in.Name) == "" {
					return actool.Errorf("name is required for action=refresh"), nil
				}
				refreshed, err := sm.RefreshProfile(ctx, taskID, in.Name)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"name":      in.Name,
					"refreshed": refreshed,
				})
			case "delete":
				if strings.TrimSpace(in.Name) == "" {
					return actool.Errorf("name is required for action=delete"), nil
				}
				if err := s.m.pg.DeleteTaskAuthProfile(taskID, in.Name); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				sm.ClearCooldown(taskID, in.Name)
				return jsonResult(map[string]any{"deleted": true, "name": in.Name})
			default:
				return actool.Errorf(fmt.Sprintf("unsupported action %q", in.Action)), nil
			}
		})
}
