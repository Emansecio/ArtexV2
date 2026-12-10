package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/rewrite"
	actool "github.com/Autumn-27/norma/tool"
)

const trafficRewriteRuleDescription = "Manage task-scoped proxy Match & Replace rules and constrained Go tampering hooks isolated to the current task (automatically torn down when the task stops). Supports action='list', 'create_rule', 'create_hook', 'toggle', 'delete', and 'dry_run' (validates a rule/hook against a captured sample_traffic_id without saving)."

func (m *Manager) taskScopeHosts(taskID int64) []string {
	if m == nil || m.pg == nil || taskID <= 0 {
		return nil
	}
	scopes, err := m.pg.ListActiveTaskScopesForRouting()
	if err != nil {
		return nil
	}
	seen := map[string]struct{}{}
	var hosts []string
	for _, sc := range scopes {
		if sc.TaskID != taskID {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(sc.Domain))
		if h == "" {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		hosts = append(hosts, h)
	}
	return hosts
}

// syncTaskRewriteOverlay compiles all active task-scoped rewrite rules and tamper hooks
// for taskID and pushes the lock-free overlay into Traffic.
func (m *Manager) syncTaskRewriteOverlay(taskID int64) {
	if m == nil || m.pg == nil || m.traffic == nil || taskID <= 0 {
		return
	}
	taskIDStr := strconv.FormatInt(taskID, 10)
	m.taskRewriteMu.Lock()
	defer m.taskRewriteMu.Unlock()

	if m.closing.Load() {
		return
	}
	if old := m.taskRewriteTimers[taskID]; old != nil {
		old.Stop()
		delete(m.taskRewriteTimers, taskID)
	}
	if pt, err := m.pg.GetTask(taskID); err == nil && (pt == nil || isTerminalStatus(pt.Status)) {
		if m.taskHookSets != nil {
			delete(m.taskHookSets, taskID)
		}
		m.traffic.ClearTaskRewriteOverlay(taskIDStr)
		return
	}

	var earliestExpiry *time.Time
	trackExpiry := func(exp *time.Time) {
		if exp == nil {
			return
		}
		if earliestExpiry == nil || exp.Before(*earliestExpiry) {
			t := *exp
			earliestExpiry = &t
		}
	}

	ruleRows, rerr := m.pg.ListTaskRewriteRules(taskID)
	if rerr != nil {
		log.Printf("[traffic] task %d rewrite rules load failed: %v", taskID, rerr)
		return
	}
	rules := make([]rewrite.Rule, 0, len(ruleRows))
	for _, row := range ruleRows {
		if row.Enabled {
			trackExpiry(row.ExpiresAt)
		}
		if r, err := decodeRewriteRule(row); err == nil {
			rules = append(rules, r)
		}
	}
	var set *rewrite.Set
	if len(rules) > 0 {
		set = rewrite.Compile(rules, rewrite.Options{TraceKey: db.TrafficTraceKey(), Errors: &m.taskRewriteErrors})
	}

	var hs *traffic.HookSet
	if traffic.TaskTamperHooksEnabledFromEnv() {
		if hookRows, herr := m.pg.ListTaskTamperHooks(taskID); herr == nil && len(hookRows) > 0 {
			defs := make([]traffic.HookDef, 0, len(hookRows))
			for _, row := range hookRows {
				if row.Enabled {
					trackExpiry(row.ExpiresAt)
				}
				if d, err := decodeTamperHookRow(row); err == nil {
					defs = append(defs, d)
				}
			}
			if len(defs) > 0 {
				compiled, _ := traffic.CompileHooks(defs, db.TrafficTraceKey())
				if compiled != nil {
					compiled.OnCircuitTrip(func(notice traffic.HookTripNotice) {
						m.handleTaskHookCircuitTrip(taskID, notice)
					})
				}
				hs = compiled
			}
		}
	}

	if m.taskHookSets == nil {
		m.taskHookSets = make(map[int64]*traffic.HookSet)
	}
	if hs != nil {
		m.taskHookSets[taskID] = hs
	} else {
		delete(m.taskHookSets, taskID)
	}
	m.traffic.SetTaskRewriteOverlay(taskIDStr, set, hs, m.taskScopeHosts(taskID))
	if earliestExpiry != nil {
		delay := time.Until(*earliestExpiry) + 50*time.Millisecond
		if delay < 10*time.Millisecond {
			delay = 10 * time.Millisecond
		}
		if m.taskRewriteTimers == nil {
			m.taskRewriteTimers = make(map[int64]*time.Timer)
		}
		m.taskRewriteTimers[taskID] = time.AfterFunc(delay, func() {
			m.syncTaskRewriteOverlay(taskID)
		})
	}
}

func (m *Manager) taskHookSet(taskID int64) *traffic.HookSet {
	if m == nil || taskID <= 0 {
		return nil
	}
	m.taskRewriteMu.Lock()
	defer m.taskRewriteMu.Unlock()
	if m.taskHookSets == nil {
		return nil
	}
	return m.taskHookSets[taskID]
}

func (m *Manager) handleTaskHookCircuitTrip(taskID int64, notice traffic.HookTripNotice) {
	if m == nil || taskID <= 0 {
		return
	}
	log.Printf("[traffic] task %d: %s", taskID, notice.Message)
	t, ok := m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		return
	}
	if t.Store != nil {
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{
			"text":      notice.Message,
			"hook_id":   notice.HookID,
			"hook_name": notice.HookName,
			"phase":     notice.Phase,
		}, 0, "active", "system", nil)
		t.NotifyHint("system", []string{notice.Message})
	}
	m.taskRewriteMu.Lock()
	cb := m.onHookTrip
	m.taskRewriteMu.Unlock()
	if cb != nil {
		cb(t, notice)
	}
}

// teardownTaskTrafficSuite stops task-scoped OOB pollers, clears in-memory proxy
// rewrite overlays, and removes ephemeral agent-created rewrite rules and tamper hooks.
func (m *Manager) teardownTaskTrafficSuite(taskID int64) {
	if m == nil || taskID <= 0 {
		return
	}
	if oob := m.OOB(); oob != nil {
		oob.StopTask(taskID)
	}
	if sess := m.Sessions(); sess != nil {
		sess.ClearTask(taskID)
	}
	if pool := m.MCPPool(); pool != nil {
		pool.InvalidateScope(fmt.Sprintf("task:%d", taskID))
	}
	m.routeRealityMu.Lock()
	delete(m.routeReality, taskID)
	m.routeRealityMu.Unlock()
	m.taskRewriteMu.Lock()
	defer m.taskRewriteMu.Unlock()
	if tm := m.taskRewriteTimers[taskID]; tm != nil {
		tm.Stop()
		delete(m.taskRewriteTimers, taskID)
	}
	if m.taskHookSets != nil {
		delete(m.taskHookSets, taskID)
	}
	if m.pg != nil {
		if _, err := m.pg.DeleteTaskAgentRewriteRules(taskID); err != nil {
			log.Printf("[traffic] task %d cleanup agent rewrite rules: %v", taskID, err)
		}
		if _, err := m.pg.DeleteTaskAgentTamperHooks(taskID); err != nil {
			log.Printf("[traffic] task %d cleanup agent tamper hooks: %v", taskID, err)
		}
	}
	if m.traffic != nil {
		m.traffic.ClearTaskRewriteOverlay(strconv.FormatInt(taskID, 10))
	}
	if m.dir != "" {
		taskDir := filepath.Join(m.dir, "tasks", strconv.FormatInt(taskID, 10))
		_ = os.RemoveAll(filepath.Join(taskDir, "session-env"))
		_ = os.RemoveAll(filepath.Join(taskDir, "browser-out"))
	}
}

func (s *Server) toolTrafficRewriteRule() actool.CoreTool {
	return wrTool("traffic_rewrite_rule", trafficRewriteRuleDescription,
		objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []any{"list", "create_rule", "create_hook", "toggle", "delete", "dry_run"},
				"description": "Operation on task-scoped rewrite rules or tamper hooks",
			},
			"id":                intParam("Rule or hook ID for toggle/delete"),
			"kind":              map[string]any{"type": "string", "enum": []any{"rule", "hook"}, "description": "Target kind for toggle/delete (default 'rule')"},
			"name":              strParam("Rule or hook name"),
			"phase":             map[string]any{"type": "string", "enum": []any{"request", "response"}, "description": "Execution phase"},
			"priority":          intParam("Optional execution priority (ascending)"),
			"matchers":          map[string]any{"type": "object", "description": "rewrite.Matchers ({host, methods, url_regex, body_regex, status})"},
			"actions":           map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "For create_rule/dry_run: rewrite.Action list"},
			"hook_source":       strParam("For create_hook/dry_run: constrained Go snippet for traffic/hookvm"),
			"sample_traffic_id": strParam("For dry_run: captured exchange ID to test against"),
			"enabled":           boolParam("Whether the rule/hook is enabled (default true on create)"),
			"ttl_minutes":       intParam("Optional expiration TTL in minutes"),
			"note":              strParam("Optional note"),
			"task_id":           strParam("Optional fallback task ID when invoked outside a task worker"),
		}, "action"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("rewrite store unavailable"), nil
			}
			var in struct {
				Action          string           `json:"action"`
				ID              int64            `json:"id"`
				Kind            string           `json:"kind"`
				Name            string           `json:"name"`
				Phase           rewrite.Phase    `json:"phase"`
				Priority        int              `json:"priority"`
				Matchers        rewrite.Matchers `json:"matchers"`
				Actions         []rewrite.Action `json:"actions"`
				HookSource      string           `json:"hook_source"`
				SampleTrafficID string           `json:"sample_traffic_id"`
				Enabled         *bool            `json:"enabled"`
				TTLMinutes      int              `json:"ttl_minutes"`
				Note            string           `json:"note"`
				TaskID          json.RawMessage  `json:"task_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid traffic_rewrite_rule input: %v", err)), nil
			}
			taskID := resolveToolTaskID(ctx, in.TaskID)
			if taskID <= 0 {
				return actool.Errorf("task_id is required for traffic_rewrite_rule"), nil
			}
			enabled := true
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			var expiresAt *time.Time
			if in.TTLMinutes > 0 {
				t := time.Now().UTC().Add(time.Duration(in.TTLMinutes) * time.Minute)
				expiresAt = &t
			}
			kind := strings.ToLower(strings.TrimSpace(in.Kind))
			if kind == "" {
				kind = "rule"
			}

			switch strings.ToLower(strings.TrimSpace(in.Action)) {
			case "list":
				rules, err := s.m.pg.ListTaskRewriteRules(taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				hooks, err := s.m.pg.ListTaskTamperHooks(taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				ruleItems := make([]map[string]any, 0, len(rules))
				for _, r := range rules {
					ruleItems = append(ruleItems, map[string]any{
						"id": r.ID, "name": r.Name, "enabled": r.Enabled, "phase": r.Phase,
						"priority": r.Priority, "created_by": r.CreatedBy, "note": r.Note,
					})
				}
				hs := s.m.taskHookSet(taskID)
				hookItems := make([]map[string]any, 0, len(hooks))
				for _, h := range hooks {
					hookItems = append(hookItems, map[string]any{
						"id": h.ID, "name": h.Name, "enabled": h.Enabled, "phase": h.Phase,
						"priority": h.Priority, "created_by": h.CreatedBy, "note": h.Note,
						"tripped": hs != nil && hs.IsTripped(h.ID),
					})
				}
				return jsonResult(map[string]any{
					"task_id": strconv.FormatInt(taskID, 10),
					"rules":   ruleItems,
					"hooks":   hookItems,
				})

			case "create_rule":
				rule := rewrite.Rule{
					Name: strings.TrimSpace(in.Name), Enabled: enabled, Phase: in.Phase,
					Priority: in.Priority, Matchers: in.Matchers, Actions: in.Actions, Note: in.Note,
				}
				if err := rewrite.Validate(rule); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid rewrite rule: %v", err)), nil
				}
				row := encodeRewriteRule(rule)
				row.CreatedBy = "agent"
				row.ExpiresAt = expiresAt
				created, err := s.m.pg.CreateTaskRewriteRule(taskID, row)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				s.m.syncTaskRewriteOverlay(taskID)
				return jsonResult(map[string]any{
					"created": true, "kind": "rule", "id": created.ID, "name": created.Name,
					"phase": created.Phase, "enabled": created.Enabled,
				})

			case "create_hook":
				if strings.TrimSpace(in.Name) == "" || strings.TrimSpace(in.HookSource) == "" {
					return actool.Errorf("name and hook_source are required for action=create_hook"), nil
				}
				def := traffic.HookDef{
					Name: strings.TrimSpace(in.Name), Enabled: enabled, Phase: in.Phase,
					Priority: in.Priority, Matchers: in.Matchers, Source: in.HookSource, Note: in.Note,
				}
				if err := traffic.ValidateHookDef(def); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid tamper hook: %v", err)), nil
				}
				matchersRaw, _ := json.Marshal(in.Matchers)
				created, err := s.m.pg.CreateTaskTamperHook(taskID, db.TrafficTamperHook{
					CreatedBy: "agent",
					ExpiresAt: expiresAt,
					Name:      def.Name,
					Enabled:   enabled,
					Phase:     string(in.Phase),
					Priority:  in.Priority,
					Matchers:  matchersRaw,
					Source:    in.HookSource,
					Note:      in.Note,
				})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				s.m.syncTaskRewriteOverlay(taskID)
				resp := map[string]any{
					"created": true, "kind": "hook", "id": created.ID, "name": created.Name,
					"phase": created.Phase, "enabled": created.Enabled,
					"active_in_proxy": traffic.TaskTamperHooksEnabledFromEnv(),
				}
				if !traffic.TaskTamperHooksEnabledFromEnv() {
					resp["warning"] = "ARTEX_TAMPER_HOOKS_ENABLED is disabled; saved hook will not run in live proxy"
				}
				return jsonResult(resp)

			case "toggle":
				if in.ID <= 0 {
					return actool.Errorf("id is required for action=toggle"), nil
				}
				var err error
				if kind == "hook" {
					err = s.m.pg.ToggleTaskTamperHook(taskID, in.ID, enabled)
				} else {
					err = s.m.pg.ToggleTaskRewriteRule(taskID, in.ID, enabled)
				}
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				s.m.syncTaskRewriteOverlay(taskID)
				return jsonResult(map[string]any{"toggled": true, "kind": kind, "id": in.ID, "enabled": enabled})

			case "delete":
				if in.ID <= 0 {
					return actool.Errorf("id is required for action=delete"), nil
				}
				var err error
				if kind == "hook" {
					err = s.m.pg.DeleteTaskTamperHook(taskID, in.ID)
				} else {
					err = s.m.pg.DeleteTaskRewriteRule(taskID, in.ID)
				}
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				s.m.syncTaskRewriteOverlay(taskID)
				return jsonResult(map[string]any{"deleted": true, "kind": kind, "id": in.ID})

			case "dry_run":
				if strings.TrimSpace(in.SampleTrafficID) == "" {
					return actool.Errorf("sample_traffic_id is required for action=dry_run"), nil
				}
				reqSnap, respSnap, err := loadTrafficExchange(s.m.traffic, in.SampleTrafficID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				parsedURL, err := url.Parse(reqSnap.URL)
				if err != nil || parsedURL.Host == "" {
					return actool.Errorf(fmt.Sprintf("sample exchange %q has invalid URL %q", in.SampleTrafficID, reqSnap.URL)), nil
				}
				reqHdr := http.Header{}
				for _, h := range reqSnap.Headers {
					reqHdr.Add(h.Name, h.Value)
				}
				respHdr := http.Header{}
				for _, h := range respSnap.Headers {
					respHdr.Add(h.Name, h.Value)
				}
				rwReq := rewrite.Request{Method: reqSnap.Method, URL: parsedURL, Header: reqHdr, Body: reqSnap.Body}
				rwResp := rewrite.Response{Status: respSnap.Status, Header: respHdr, Body: respSnap.Body}
				if strings.TrimSpace(in.HookSource) != "" {
					def := traffic.HookDef{
						ID: 1, Name: strings.TrimSpace(in.Name), Enabled: true, Phase: in.Phase,
						Matchers: in.Matchers, Source: in.HookSource,
					}
					if def.Name == "" {
						def.Name = "dry-run"
					}
					if err := traffic.ValidateHookDef(def); err != nil {
						return actool.Errorf(fmt.Sprintf("invalid tamper hook: %v", err)), nil
					}
					out, err := traffic.DryRunHook(def, rewrite.Input{Request: rwReq, Response: rwResp}, db.TrafficTraceKey())
					if err != nil {
						return actool.Errorf(err.Error()), nil
					}
					return jsonResult(out)
				}
				rule := rewrite.Rule{
					ID: 1, Name: strings.TrimSpace(in.Name), Enabled: true, Phase: in.Phase,
					Matchers: in.Matchers, Actions: in.Actions,
				}
				if rule.Name == "" {
					rule.Name = "dry-run"
				}
				if err := rewrite.Validate(rule); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid rewrite rule: %v", err)), nil
				}
				set := rewrite.Compile([]rewrite.Rule{rule}, rewrite.Options{TraceKey: db.TrafficTraceKey()})
				res := set.Apply(in.Phase, rewrite.Input{Request: rwReq, Response: rwResp})
				if in.Phase == rewrite.PhaseResponse {
					return jsonResult(map[string]any{
						"matched": len(res.Lines) > 0, "changed": res.Changed,
						"status": res.Response.Status, "body_len": len(res.Response.Body),
						"body_preview": clipPreview(string(res.Response.Body), 600),
					})
				}
				return jsonResult(map[string]any{
					"matched": len(res.Lines) > 0, "changed": res.Changed,
					"method": res.Request.Method, "url": fmt.Sprint(res.Request.URL),
					"body_len": len(res.Request.Body),
				})

			default:
				return actool.Errorf(fmt.Sprintf("unsupported action %q", in.Action)), nil
			}
		})
}

func clipPreview(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
