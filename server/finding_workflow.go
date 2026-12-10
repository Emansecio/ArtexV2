package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) seedFindingWorkflowTools() {
	for _, m := range []struct{ flag, key, next, legacy string }{
		{"finding_workflow_tools_v3_host_search_description", "traffic_search", traffic.TrafficSearchDescription, "Query the target traffic already captured by the recording proxy (host is required; URL substrings or body keywords can further filter). body_contains runs a full-text search across captured request/response headers and bodies, supporting any substring and Chinese (at least 3 characters) — useful for finding passwords, keys, errors, intranet addresses, etc. in responses. Only an ultra-light index (id/method/url/status/resp_len) is returned, without any response content. By default only 3 entries are returned, at most 10 per page; use page to paginate when there are many results (page starts at 0); use traffic_get(id) to see the raw request/response of an entry. Use it first to review visited resources and find endpoints, avoiding repeated curl of the same URL."},
		{"traffic_get_rewrite_description_v1", "traffic_get", traffic.TrafficGetDescription, "Fetch the raw request/response of one captured traffic record by id (truncated when too large). Use together with traffic_search to avoid re-curling. A WebSocket (status 101) or SSE (text/event-stream) record shows only its handshake here; read its messages with traffic_messages."},
	} {
		if v, _, _ := s.m.pg.GetSetting(m.flag); v != "true" {
			if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now() WHERE key=$2 AND system AND description=$3`, m.next, m.key, m.legacy); err != nil {
				log.Printf("[evidence] upgrade %s description: %v", m.key, err)
			} else {
				_ = s.m.pg.SetSetting(m.flag, "true")
				s.m.pg.InvalidateToolCache()
			}
		}
	}
	const flag = "finding_workflow_tools_v2_reporter"
	if v, _, _ := s.m.pg.GetSetting(flag); v != "true" {
		s.upgradeFindingWorkflowToolsV2Reporter(flag)
	}
	s.upgradeTrafficSuiteToolsV1()
	s.upgradeTrafficSuiteToolsV2()
}

func (s *Server) upgradeFindingWorkflowToolsV2Reporter(flag string) {
	setAbsent := func(m map[string]any, k string, v any) {
		if _, ok := m[k]; !ok {
			m[k] = v
		}
	}
	for _, key := range []string{"report_finding", "add_hint", "add_task_hint"} {
		row, err := s.m.pg.GetTool(key)
		if err != nil {
			log.Printf("[evidence] load %s: %v", key, err)
			return
		}
		if row == nil || !row.System {
			continue
		}
		var schema map[string]any
		if err := json.Unmarshal(row.Schema, &schema); err != nil || schema == nil {
			log.Printf("[evidence] invalid schema for %s: %v", key, err)
			return
		}
		props := objectProperty(schema, "properties")
		if key == "report_finding" {
			setAbsent(props, "evidence_hint_id", map[string]any{"type": "integer", "description": "optional: the hint ID in this task corresponding to this finding; the traffic_refs saved with that hint are bound as well; omit when there is no hint"})
		} else {
			setAbsent(props, "traffic_refs", agent.HintTrafficSchema())
			hints := objectProperty(props, "hints")
			setAbsent(hints, "type", "array")
			items := objectProperty(hints, "items")
			setAbsent(items, "type", "object")
			for name, val := range map[string]any{"text": strParam("hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()} {
				setAbsent(objectProperty(items, "properties"), name, val)
			}
		}
		raw, _ := json.Marshal(schema)
		if res, err := s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb`, key, string(raw), string(row.Schema)); err != nil {
			log.Printf("[evidence] upgrade %s: %v", key, err)
			return
		} else if n, _ := res.RowsAffected(); n != 1 {
			return // preserve concurrent user edits
		}
	}
	// Upgrade default bindings only; customized lists survive.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE tools SET agents=$1::jsonb WHERE key IN ('traffic_search','traffic_get','traffic_blob','traffic_messages') AND system AND (agents='["worker"]'::jsonb OR (agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5))`, []any{`["worker","reporter"]`}},
		{`UPDATE tools SET agents=$1::jsonb WHERE key='get_finding_traffic' AND system AND agents @> '["auto","reporter"]'::jsonb AND jsonb_array_length(agents)=2`, []any{`["auto","reporter","worker","planner","mainagent","pentest"]`}},
		{`UPDATE tools SET agents='["reporter"]'::jsonb WHERE key='bind_finding_traffic' AND system AND agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5`, nil},
	} {
		if _, err := s.m.pg.Exec(q.sql, q.args...); err != nil {
			return
		}
	}
	if s.m.pg.AddAgentToToolBinding("reporter", []string{"bind_finding_traffic"}) != nil {
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	s.m.pg.InvalidateToolCache()
}

func (s *Server) upgradeTrafficSuiteToolsV1() {
	const flag = "traffic_suite_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	legacySearchDescs := []string{
		"Query the target traffic already captured by the recording proxy (host is required; URL substrings or body keywords can further filter). body_contains runs a full-text search across captured request/response headers and bodies, supporting any substring and Chinese (at least 3 characters) — useful for finding passwords, keys, errors, intranet addresses, etc. in responses. Only an ultra-light index (id/method/url/status/resp_len) is returned, without any response content. By default only 3 entries are returned, at most 10 per page; use page to paginate when there are many results (page starts at 0); use traffic_get(id) to see the raw request/response of an entry. Use it first to review visited resources and find endpoints, avoiding repeated curl of the same URL.",
		"Query the target traffic already captured by the recording proxy (host is required; accepts a bare host, host:port, or full URL; URL substrings or body keywords can further filter). body_contains runs a full-text search across captured request/response headers and bodies, supporting any substring and Chinese (at least 3 characters) — useful for finding passwords, keys, errors, intranet addresses, etc. in responses. Only an ultra-light index (id/method/url/status/resp_len) is returned, without any response content. By default only 3 entries are returned, at most 10 per page; use page to paginate when there are many results (page starts at 0); use traffic_get(id) to see the raw request/response of an entry. Use it first to review visited resources and find endpoints, avoiding repeated curl of the same URL.",
		traffic.TrafficSearchDescription,
	}
	legacyGetDescs := []string{
		"Fetch the raw request/response of one captured traffic record by id (truncated when too large). Use together with traffic_search to avoid re-curling. A WebSocket (status 101) or SSE (text/event-stream) record shows only its handshake here; read its messages with traffic_messages.",
		"Fetch the raw request/response of one captured traffic record by id (truncated when too large). Use together with traffic_search to avoid re-curling. A WebSocket (status 101) or SSE (text/event-stream) record shows only its handshake here; read its messages with traffic_messages. When proxy rewrite rules changed the exchange, the result starts with a REWRITTEN line naming the rule ids and shows what the client sent and the target returned; traffic_search searches those original values, never what a rule wrote.",
		traffic.TrafficGetDescription,
	}
	metas := map[string]actool.CoreTool{}
	for _, mt := range traffic.SeedToolMetas() {
		metas[mt.Name()] = mt
	}
	upgradeOne := func(key string, legacyDescs []string) bool {
		mt, ok := metas[key]
		if !ok {
			return true
		}
		schema, _ := json.Marshal(mt.InputSchema())
		row, err := s.m.pg.GetTool(key)
		if err != nil {
			log.Printf("[traffic-suite] load %s: %v", key, err)
			return false
		}
		if row == nil || !row.System {
			return true
		}
		for _, oldDesc := range legacyDescs {
			if row.Description == oldDesc {
				if err := s.m.pg.RefreshToolDefaults(key, mt.Description(), schema); err != nil {
					log.Printf("[traffic-suite] refresh %s defaults: %v", key, err)
					return false
				}
				return true
			}
		}
		return true // preserve customized user descriptions
	}
	if !upgradeOne("traffic_search", legacySearchDescs) || !upgradeOne("traffic_get", legacyGetDescs) {
		return
	}
	for _, role := range []string{"retester", "pentest"} {
		if err := s.m.pg.AddAgentToToolBinding(role, []string{"traffic_search", "traffic_get", "traffic_blob", "traffic_messages"}); err != nil {
			log.Printf("[traffic-suite] bind %s to traffic read tools: %v", role, err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) upgradeTrafficSuiteToolsV2() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "traffic_suite_tools_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	metas := map[string]actool.CoreTool{}
	for _, mt := range traffic.SeedToolMetas() {
		metas[mt.Name()] = mt
	}
	for _, mt := range s.trafficSuiteTools() {
		metas[mt.Name()] = mt
	}
	if ft := s.toolGetFindingTraffic(); ft != nil {
		metas[ft.Name()] = ft
	}
	legacyByKey := map[string][]string{
		"traffic_session": {
			"Manage task-scoped authentication/session profiles ('unauth', 'user_a', 'user_b', 'admin') stored encrypted at rest. Supports action='list' (secret-free summaries), 'upsert', 'capture_from_traffic' (extracts Cookie/Authorization/CSRF headers from a captured from_id), 'verify' (runs validity_oracle), 'refresh' (runs refresh_recipe with singleflight anti-loop protection), and 'delete'. Raw tokens/cookies are never printed back in tool output.",
		},
		"traffic_fuzz": {
			"Run a bounded stateful fuzzing campaign (sniper, battering_ram, pitchfork, or cluster_bomb) over one captured exchange, up to 250 requests at 10 concurrent, paced by the egress governor. Sessions, rotating CSRF and the destructive-endpoint safety classifier are applied automatically; responses are clustered server-side and only outliers are returned with their recorded traffic_id.",
		},
		"traffic_auth_matrix": {
			"Verify access control (IDOR/BOLA/BFLA) across named traffic_session profiles in batch. Replays up to 20 captured request_ids against up to 5 test_profiles (e.g. ['unauth', 'user_b']), optionally applying object_id_swaps. Enforces safe_methods_only=true by default (when false, executes unauth/lower-privilege profiles BEFORE owner_profile). Filters enforced responses server-side and returns up to 15 anomalous candidates with recorded replay traffic_ids.",
		},
		"get_finding_traffic": {
			"Read the real traffic evidence already bound to a finding; does not depend on the capture switch. finding_id is the standalone finding record ID returned by report_finding JSON (not the exploration node ID on the first line). First call without binding_id to get the list and its version; an empty list is normal — for non-HTTP findings such as TCP, or when nothing was captured, reports can still be written from text/command evidence and binding is not mandatory. When bindings exist, read the body in segments by binding_id, side (request/response), and offset. When writing the report, pass the version you read as evidence_version to update_finding_report, whose finding_id is still the exploration node ID.",
		},
	}
	for key, mt := range metas {
		schema, _ := json.Marshal(mt.InputSchema())
		if _, err := s.m.pg.RefreshToolDefaultsIfMatchesAny(key, legacyByKey[key], mt.Description(), schema); err != nil {
			log.Printf("[traffic-suite] refresh %s v2: %v", key, err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func objectProperty(parent map[string]any, key string) map[string]any {
	value, ok := parent[key].(map[string]any)
	if !ok {
		value = map[string]any{}
		parent[key] = value
	}
	return value
}

func (s *Server) agentFindingTrafficAccess(ctx context.Context, id int64, write bool) error {
	if id <= 0 {
		return errors.New("finding_id must be the standalone finding record ID, not an exploration node ID")
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("%w: finding_id=%d. Evidence tools use the standalone finding record ID; read it from the finding_id field of list_task_findings / get_task_node_detail; do not pass id / finding_node_id", db.ErrFindingNotFound, id)
	}
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		task := s.m.ResolveTask(strconv.FormatInt(ri.TaskID, 10))
		if task == nil {
			return errors.New("task not found")
		}
		if _, inherited, allowed := findingProvenanceInTask(task, f.TaskID); !allowed {
			return errors.New("the current task cannot read this finding")
		} else if write && inherited {
			return errors.New("traffic evidence of an inherited finding is read-only; modify it in the source task")
		}
	}
	return nil
}

func defaultAgentTrafficBinding(pg *db.DB, trafficEnabled bool) bool {
	if pg == nil {
		return false
	}
	if v, ok, err := pg.GetSetting(settingAgentTrafficBinding); err == nil && ok {
		return v == "true" || v == "1"
	}
	return trafficEnabled
}

func (s *Server) toolBindFindingTraffic() actool.CoreTool {
	return wrTool("bind_finding_traffic", "Bind verified real HTTP traffic to an already-registered finding. finding_id is the standalone finding record ID; do not pass an exploration node ID. All refs in a batch succeed or fail together; duplicate refs do not overwrite existing notes. Binding marks any existing report as pending update; do not re-probe or create duplicate findings just to attach more evidence.",
		objSchema(map[string]any{"finding_id": strParam("standalone finding record ID, read from the finding_id field of list_task_findings / get_task_node_detail"), "traffic_refs": agent.HintTrafficSchema()}, "finding_id", "traffic_refs"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if !defaultAgentTrafficBinding(s.m.pg, s.m.TrafficEnabled()) {
				return actool.Errorf("agent automatic traffic binding is disabled; enable it in system settings, or bind manually on the page."), nil
			}
			var args struct {
				FindingID json.RawMessage `json:"finding_id"`
				Refs      []db.TrafficRef `json:"traffic_refs"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(args.FindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(args.Refs) == 0 {
				return actool.Errorf("binding requires at least one verified traffic_refs entry; no need to call this tool when there is no traffic"), nil
			}
			var beforeVer int64 = -1
			if cur, gErr := s.m.pg.GetFinding(id); gErr == nil && cur != nil {
				beforeVer = cur.EvidenceVersion
			}
			list, err := s.evidenceStore().Bind(ctx, id, args.Refs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if hasProofOrVerificationRef(args.Refs) && (beforeVer < 0 || list.Version > beforeVer) {
				s.enqueueFindingReverificationOnBind(id)
			}
			return jsonResult(trafficSummary(list))
		})
}
