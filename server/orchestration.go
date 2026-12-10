package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(append(append(s.m.HostTools(), s.orchestrationTools()...), s.findingRetestTools()...), s.platformTools()...)
	deferred := map[string][]string{}
	if s.m != nil && s.m.traffic != nil && s.m.TrafficEnabled() {
		tools = append(tools, s.trafficSuiteTools()...)
		for _, name := range deferredTrafficSuiteTools {
			deferred[name] = trafficToolDefaultAgents(name)
		}
	}
	custom, rows, err := s.customToolsAndRows()
	if err != nil {
		log.Printf("[custom-tool] load failed: %v", err)
		return tools, deferred
	}
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return append(tools, custom...), deferred
}

func (s *Server) trafficSuiteTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolTrafficSession(),
		s.toolTrafficAuthMatrix(),
		s.toolTrafficOOB(),
		s.toolTrafficRewriteRule(),
		s.toolTrafficSignals(),
	}
}

func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(), s.toolListLLMProfiles(), s.toolSpawnTask(), s.toolPauseTask(),
		s.toolGetTaskGraph(), s.toolListTaskFindings(), s.toolAddHint(),
		s.toolGetWorkerTrace(), s.toolListWorkerTraces(), s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(), s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(), s.toolBindFindingTraffic(), s.toolBindFindingScreenshot(),
	}
}

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}
func intParam(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func boolParam(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
func arrParam(itemType, desc string) map[string]any {
	m := map[string]any{"type": "array", "items": map[string]any{"type": itemType}}
	if desc != "" {
		m["description"] = desc
	}
	return m
}

func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func buildTool(name, desc string, schema map[string]any, ro bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	spec := actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	}
	if ro {
		spec.ReadOnly = func(json.RawMessage) bool { return true }
		spec.Concurrent = func(json.RawMessage) bool { return true }
	}
	return actool.Build(spec)
}
func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return buildTool(name, desc, schema, true, run)
}
func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return buildTool(name, desc, schema, false, run)
}

func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id is required"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("task not found: " + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	if tid, err := strconv.ParseInt(t.ID, 10, 64); err == nil && tid > 0 {
		tsx.SetTaskID(tid)
	}
	tsx.SetCoverageEnabled(t.CoverageEnabled)
	tsx.SetTrafficOverviewProvider(s.trafficOverviewForTask)
	tsx.SetFindingRecorder(&serverFindingRecorder{s: s, store: s.evidenceStore()})
	tsx.SetNotify(t.Notify)
	tsx.SetNotifyHint(t.NotifyHint)
	return pick(tsx).Call(ctx, inner, nil)
}

func (s *Server) delegateTool(name, desc string, schema map[string]any, ro bool, pick func(*agent.ToolSet) actool.CoreTool) actool.CoreTool {
	return buildTool(name, desc, schema, ro, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		return s.delegateToTask(ctx, in, pick)
	})
}

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"List all tasks (id/description/goal/status/run duration/parent task/LLM profile). The orchestration agent uses it to keep the big picture, see which tasks have been stuck too long, and which LLM each task uses. Run duration: running = created→now, terminal = created→last activity (seconds). llm_profile: the profile name used by the task's planner/worker; (active profile) = follows the global active one.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := max(lastAct[t.ExpID], s.engine.LastActivity(t.ID))
				var dur int64
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if parentRef := t.lifecycleSnapshot().ParentRef; parentRef != "" {
					row["parent_ref"] = parentRef
				}
				if pid := t.llmStateSnapshot().ProfileID; pid == nil {
					row["llm_profile"] = "(active profile)"
				} else if n, ok := profName[*pid]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(deleted)", *pid)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"List the available LLM profiles: id, name, model, format, and whether one is the currently active profile. Use the id for spawn_task's llm_profile_id parameter to give a subtask its own LLM (e.g. a fast model for broad discovery, a stronger model for deep verification). Never includes API keys.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"Create a subtask and start its exploration engine; returns task_id. Use it to spin one piece of work (e.g. a challenge/a goal) off into an independent task. parent_ref is optional: set the parent task id of the current orchestration to link parent and child.",
		objSchema(map[string]any{
			"description":            strParam("task description (short title)"),
			"goal":                   strParam("task goal (what to achieve)"),
			"parent_ref":             strParam("optional: parent task id (for parent-child linking)"),
			"source_task_ids":        arrParam("string", fmt.Sprintf("optional: ids of source tasks to inherit read-only (at most %d). The subtask may read the assets/conclusions those tasks already explored as its starting point; unlike parent_ref's plain parent-child pointer, this is content inheritance.", db.MaxTaskSourceCount)),
			"llm_profile_id":         intParam("optional: the LLM profile id this subtask's planner/worker uses (see list_llm_profiles); empty inherits the parent task, then falls back to the global active profile"),
			"timeout_seconds":        intParam("optional: task-level timeout (seconds). When it fires, a graceful wrap-up runs and the task enters the timeout terminal state; empty or 0 = no time limit"),
			"plan_heartbeat_seconds": intParam("optional: planner heartbeat interval (seconds). When this much time has passed since the last planning round ended/the task started with no trigger in between → run one planning round (deadlock backstop + wakes the planner to supervise in-flight workers). Empty or 0 = default 600 (10min);"),
			"seed_first_intent":      boolParam("optional: enable for simple tasks to issue one seed intent at creation (content = description + goal) so a worker can start testing right away without waiting for the first planner round; default false (the standard plan-then-execute flow)."),
			"reference_dirs":         arrParam("string", "optional: read-only local reference directory paths; when omitted, inherits from source_task_ids"),
		}, "description", "goal"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var raw struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
				ReferenceDirs        []string        `json:"reference_dirs"`
			}
			_ = json.Unmarshal(in, &raw)
			if strings.TrimSpace(raw.Description) == "" {
				raw.Description = "Unnamed task"
			}
			if strings.TrimSpace(raw.Goal) == "" {
				return actool.Errorf("goal is required"), nil
			}
			if len(raw.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("at most %d source tasks may be selected", db.MaxTaskSourceCount)), nil
			}
			sourceIDs, seen := make([]int64, 0, len(raw.SourceTaskIDs)), map[int64]bool{}
			var inheritedRefDirs []db.ReferenceDir
			for _, rs := range raw.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(rs), 10, 64)
				if err != nil || id <= 0 || seen[id] {
					return actool.Errorf("invalid or duplicate source task id"), nil
				}
				srcTask, ok := s.m.Task(strconv.FormatInt(id, 10))
				if !ok {
					return actool.Errorf(fmt.Sprintf("source task #%d not found", id)), nil
				}
				if len(inheritedRefDirs) == 0 && srcTask != nil {
					inheritedRefDirs = srcTask.ReferenceDirsCopy()
				}
				seen[id], sourceIDs = true, append(sourceIDs, id)
			}
			var refDirs []db.ReferenceDir
			if len(raw.ReferenceDirs) > 0 {
				validated, verr := s.validateReferenceDirs(raw.ReferenceDirs, false)
				if verr != nil {
					return actool.Errorf(verr.Error()), nil
				}
				refDirs = validated
			} else if len(inheritedRefDirs) > 0 {
				refDirs = inheritedRefDirs
			}
			if err := goalGateCheckWithContext(raw.Description, raw.Goal, len(refDirs) > 0); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var llmIDs []int64
			if id := parseProfileID(raw.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM profile #%d not found or not usable (no API key for the key-requiring formats)", id)), nil
				}
				llmIDs = []int64{id}
			} else if pt, ok := s.m.Task(raw.ParentRef); raw.ParentRef != "" && ok {
				if pin := pt.llmStateSnapshot().ProfileID; pin != nil {
					llmIDs = []int64{*pin}
				}
			}
			// Inherit target gate + block rules from caller's context scope (never from model-supplied parent_ref).
			var gate *bool
			var blockRules []db.TaskInterceptRuleInput
			if scope, ok := intercept.TargetScopeFromContext(ctx); ok && scope.Enabled != nil && scope.Enabled() {
				on := true
				gate = &on
				if callerID, err := strconv.ParseInt(scope.TaskID, 10, 64); err == nil && callerID > 0 {
					block, _, err := s.m.Assets().TaskInterceptRulesSplit(callerID)
					if err != nil {
						return actool.Errorf("read the block rules of the calling task: " + err.Error()), nil
					}
					for _, r := range block {
						blockRules = append(blockRules, db.TaskInterceptRuleInput{Enabled: r.Enabled, Action: r.Action, Kind: r.Kind, Pattern: r.Pattern, Note: r.Note})
					}
				}
			}
			slCfg := s.m.StopLossDefaults()
			t, err := s.m.CreateTaskWithOptions(raw.Description, raw.Goal, db.TaskCreateOptions{
				SourceTaskIDs: sourceIDs, LLMProfileIDs: llmIDs, TimeoutSeconds: max(raw.TimeoutSeconds, 0),
				PlanHeartbeatSeconds: raw.PlanHeartbeatSeconds, InterceptRules: blockRules, TargetGate: gate, StopLoss: &slCfg,
				ReferenceDirs: refDirs,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if raw.ParentRef != "" {
				t.updateLifecycle(func(st *taskLifecycleState) { st.ParentRef = raw.ParentRef })
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, raw.ParentRef)
				}
			}
			s.launchTask(t, raw.Description+" "+raw.Goal, raw.SeedFirstIntent)
			return actool.Text("task created: " + t.ID), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "Pause the given task (stops its planner/worker loops).",
		objSchema(map[string]any{"task_id": strParam("the id of the task to pause")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task not found: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return s.delegateTool("get_task_graph", "Read the exploration-graph overview of the given task (same as graph_overview: goals / frontier / findings / facts / coverage etc.), selecting the task via task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"), true, (*agent.ToolSet).GraphOverviewTool)
}
func (s *Server) toolListTaskFindings() actool.CoreTool {
	return s.delegateTool("list_task_findings", "Read the confirmed vulnerabilities of the given task (with flags/PoCs; each carries id/task_id/intent_id/vulnclass/severity/summary/status), selecting the task via task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"), true, (*agent.ToolSet).ListFindingsTool)
}
func (s *Server) toolAddHint() actool.CoreTool {
	return s.delegateTool("add_task_hint", "Inject a strategic hint into the given task (that task's planner will read it when generating intents next round).\n"+
		"★Batch first: submit several hints at once in the hints array (returns an ids array, same length and order as hints, failed entries id=0); for a single hint, omit hints and pass the top-level text directly.",
		objSchema(map[string]any{
			"task_id": strParam("task id"),
			"hints":   map[string]any{"type": "array", "description": "[Prefer this] Array of hints; each element has the same fields as the top level (text/asset_ids/traffic_refs).", "items": objSchema(map[string]any{"text": strParam("hint text"), "asset_ids": arrParam("integer", ""), "traffic_refs": agent.HintTrafficSchema()})},
			"text":    strParam("[single] hint text"), "traffic_refs": agent.HintTrafficSchema(),
			"asset_ids": arrParam("integer", "anchored asset ids (optional, 0/1/many; asset ids within that task)"),
		}, "task_id"), false, (*agent.ToolSet).AddHintTool)
}
func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return s.delegateTool("get_task_worker_trace",
		"View how one work (intent) in the given task ran: get_task_worker_trace(task_id, intent_id) shows step summaries; then pass step_ids=[...] to fetch the full content of those steps (at most 5 per call; passing more returns only the first 5).",
		objSchema(map[string]any{
			"task_id": strParam("task id"), "intent_id": intParam("intent id (the work within that task)"),
			"step_ids": arrParam("integer", "optional: step ids to fetch full content for (at most 5 per call; passing more returns only the first 5, the rest are listed in omitted_step_ids)"),
		}, "task_id", "intent_id"), true, (*agent.ToolSet).GetWorkerTraceTool)
}
func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return s.delegateTool("list_task_worker_traces", "List which works (intents) have run in the given task (intent_id, summary, state), to find which works are worth reviewing (then use get_task_worker_trace).",
		objSchema(map[string]any{
			"task_id": strParam("task id"),
			"q":       strParam("optional keyword filter over intent summaries"),
			"limit":   intParam("optional max number of intents to return"),
		}, "task_id"), true, (*agent.ToolSet).ListWorkerTracesTool)
}
func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return s.delegateTool("search_task_worker_traces", "Search the execution traces of all works in the given task by keyword (returns matching step summaries + intent_id).",
		objSchema(map[string]any{"task_id": strParam("task id"), "q": strParam("search keyword")}, "task_id", "q"), true, (*agent.ToolSet).SearchWorkerTracesTool)
}
func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return s.delegateTool("get_task_node_detail",
		"Read the full content of one exploration-graph node in the given task (finding/fact/intent/goal: summary + details/evidence/PoC). id is the exploration node id (e.g. as returned by report_finding, or the id in list_task_findings). Use it to fetch a vulnerability's full evidence before writing its report.",
		objSchema(map[string]any{"task_id": strParam("task id"), "id": intParam("exploration-graph node id (not an asset id)")}, "task_id", "id"),
		true, (*agent.ToolSet).NodeDetailTool)
}

func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"Write/update the [detailed report] of a registered vulnerability (full Markdown text, replaces the old content wholesale). Pass as finding_id the id report_finding returned (the number in \"finding recorded: <id>\"). A report should cover: vulnerability overview, impact and harm, reproduction steps, evidence/PoC, and fix recommendations.",
		objSchema(map[string]any{
			"finding_id":       intParam("target vulnerability id (the id returned by report_finding)"),
			"report":           strParam("full report text, Markdown format"),
			"evidence_version": intParam("evidence version returned by get_finding_traffic; prevents the report from overwriting newer evidence changes"),
			"poe_level":        intParam("proof-of-exploitation level 0-4: 1 error/timing/response variation, 2 structural manipulation, 3 actual data extracted, 4 critical impact. L3 is the minimum for verified. Omit or 0 when not proven."),
			"evidence_quotes":  arrParam("string", "exact lines copied from a bound proof/verification response body (get_finding_traffic). Never from memory; the server checks each one verbatim after whitespace normalization."),
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
				PoELevel        *int            `json:"poe_level"`
				EvidenceQuotes  []string        `json:"evidence_quotes"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID)
			if nodeID <= 0 {
				return actool.Errorf("invalid finding_id"), nil
			}
			poe := 0
			if a.PoELevel != nil {
				poe = *a.PoELevel
			}
			if poe < 0 || poe > 4 {
				return actool.Errorf(fmt.Sprintf("invalid poe_level %d (want 0-4)", poe)), nil
			}
			notFound := actool.Errorf(fmt.Sprintf("no vulnerability record found for finding_id=%d (register it with report_finding first)", nodeID))
			findingID, err := s.m.pg.FindingIDByNodeID(nodeID)
			if errors.Is(err, sql.ErrNoRows) {
				return notFound, nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
				f, err := s.m.pg.GetFinding(findingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f == nil {
					return notFound, nil
				}
				if f.TaskID == nil || *f.TaskID != ri.TaskID {
					return actool.Errorf(fmt.Sprintf("finding %d does not belong to the current task", nodeID)), nil
				}
			}
			cleanReport, redStats := redactFindingReport(a.Report)
			n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, cleanReport, a.EvidenceVersion)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return notFound, nil
			}
			status, note := s.assessFindingVerification(ctx, findingID, poe, a.EvidenceQuotes)
			effectiveStatus, err := s.m.pg.RecordReportVerification(ctx, findingID, status, poe, note)
			if err != nil {
				return actool.Errorf("report saved, but verification not recorded: " + err.Error()), nil
			}
			if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
				s.extractTaskLessonsAsync(ri.TaskID)
			} else if f, gerr := s.m.pg.GetFinding(findingID); gerr == nil && f != nil && f.TaskID != nil && *f.TaskID > 0 {
				s.extractTaskLessonsAsync(*f.TaskID)
			}
			status = effectiveStatus
			msg := fmt.Sprintf("finding %d report updated (%d chars)\nverification: %s", nodeID, len(cleanReport), status)
			if status == db.VerificationVerified {
				msg += fmt.Sprintf(" (POE L%d)", poe)
				if fid, ferr := s.m.PG().FindingIDByNodeID(nodeID); ferr == nil && fid > 0 {
					s.goBG(func() { s.autoExportVerifiedFindingPlaybook(fid) })
				}
			} else {
				msg += " - " + note + "\nwarning: the report is saved but the finding is not verified. To reach verified, declare poe_level 3 or 4 and pass exact quotes copied from a bound proof/verification response body."
			}
			if redStats.Total > 0 {
				msg += fmt.Sprintf("\nevidence_hygiene: automatically redacted %d item(s) (%d credential, %d pii)", redStats.Total, redStats.Credentials, redStats.PII)
			}
			return actool.Text(msg), nil
		})
}

func (s *Server) deriveTaskStatus(t *Task) string {
	lc := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lc.Status):
		return lc.Status
	case lc.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

var orchestrationToolDefaultAgents = map[string]string{
	"bind_finding_traffic":    `["reporter"]`,
	"bind_finding_screenshot": `["auto","worker","pentest","reporter"]`,
	"mcp_status":              `["auto","worker","pentest"]`,
	"ask_operator":            `["worker"]`,
}

func (s *Server) seedOrchestrationTools() {
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range append(s.orchestrationTools(), s.platformTools()...) {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if b, ok := orchestrationToolDefaultAgents[t.Name()]; ok {
			bindings = json.RawMessage(b)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	for _, t := range s.trafficSuiteTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(trafficToolDefaultAgents(t.Name()))
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	for _, fn := range []func(){
		s.refreshBuiltinToolSchemas, s.seedAutoDefaultBindings, s.seedPlannerDefaultBindings,
		s.seedPlannerListAssetsBinding, s.seedCompanyScopeRebind, s.seedWorkerReadToolsUnbind,
		s.seedWorkerReadbackRebind, s.seedTaskCredentialBindings, s.seedPentestBindingsV2, s.seedPlannerCredentialsAndWorkerReadToolsV2, s.healListTaskCredentialsSchema,
		s.unbindAutoReportFinding, s.unbindGoalMetDefault, s.reseedGoalsPrompt,
		s.reseedMainAgentPrompt, s.reseedPlannerPrompt, s.reseedWorkerPrompt, s.seedReporterAgent,
		s.reseedSystemPromptsForAuthorizedFraming, s.upgradeReporterTriggerMessage, s.upgradeReporterPromptHygieneV1,
		s.seedFindingTrafficTools, s.seedFindingWorkflowTools, s.seedFindingVerificationSchema,
		s.seedFindingEvidenceSchema, s.seedFactInputSchema, s.seedFactSourceSchema,
		s.refreshRecordFactContract, s.seedTaskScopeDescription,
	} {
		fn()
	}
}

func (s *Server) runOnceFlag(flag string, fn func() error) {
	if v, _, _ := s.m.pg.GetSetting(flag); v != "true" && fn() == nil {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}
func (s *Server) runOnceAlways(flag string, fn func()) {
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	fn()
}
func (s *Server) bindToolOnce(flag, agentKey string, tools []string, logLabel string) {
	s.runOnceFlag(flag, func() error {
		if err := s.m.pg.AddAgentToToolBinding(agentKey, tools); err != nil {
			log.Printf("[%s] %s: %v", agentKey, logLabel, err)
			return err
		}
		return nil
	})
}

func (s *Server) reseedPromptOnce(flag, key, note string) {
	s.runOnceAlways(flag, func() {
		a, err := s.m.pg.GetAgentByKey(key)
		tmpl := agent.BuiltinPromptSeeds()[key]
		if err != nil || a == nil || tmpl == "" {
			return
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			return
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] failed to refresh %s prompt to the new default: %v", key, err)
			return
		}
		log.Printf("[prompts] %s prompt: appended a new default version (%s, one-time)", key, note)
	})
}

func (s *Server) refreshSystemPrompts(tag string, targets [][2]string) {
	for _, tgt := range targets {
		key, tmpl := tgt[0], tgt[1]
		if tmpl == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		if by, err := s.m.pg.CurrentPromptUpdatedBy(a.ID); err != nil || by != "system" {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] failed to refresh %s prompt (%s): %v", key, tag, err)
			continue
		}
		log.Printf("[prompts] %s prompt: refreshed built-in default (%s, one-time)", key, tag)
	}
}

func (s *Server) refreshBuiltinToolOnce(flag, key, label string) {
	s.runOnceAlways(flag, func() {
		for _, ts := range agent.BuiltinToolSeeds() {
			if ts.Key != key {
				continue
			}
			schema, _ := json.Marshal(ts.Schema)
			if updated, err := s.m.pg.RefreshToolDefaultsIfUnchanged(ts.Key, ts.Desc, ts.Desc, schema); err != nil {
				log.Printf("[tools] %s %s schema refresh failed: %v", key, label, err)
			} else if updated {
				log.Printf("[tools] %s: refreshed unmodified schema with %s field (one-time)", key, label)
			}
			return
		}
	})
}

func (s *Server) seedFactSourceSchema() {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "record_fact" {
			continue
		}
		raw, err := json.Marshal(seed.Schema)
		if err != nil {
			log.Printf("[facts] record_fact schema: %v", err)
			return
		}
		var obj, props, facts, items, itemProps map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil || json.Unmarshal(obj["properties"], &props) != nil ||
			json.Unmarshal(props["facts"], &facts) != nil || json.Unmarshal(facts["items"], &items) != nil ||
			json.Unmarshal(items["properties"], &itemProps) != nil || len(itemProps["source"]) == 0 {
			return
		}
		if _, err = s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties','facts','items','properties','source'],$1::jsonb,true),updated_at=now()
WHERE key='record_fact' AND system AND (schema->'properties'->'facts'->'items') ? 'properties'
  AND NOT(COALESCE(schema->'properties'->'facts'->'items'->'properties','{}'::jsonb) ? 'source')`, string(itemProps["source"])); err != nil {
			log.Printf("[facts] upgrade record_fact.source: %v", err)
		} else {
			s.m.pg.InvalidateToolCache()
		}
		return
	}
}

const oldTaskScopeDescription = "Add test scope to [this task] — this is the task's authorization boundary, and also the denominator of asset test coverage.\n" +
	"Supported kinds: company (all assets under the company) / root_domain (a whole root domain, including all subdomains) / subdomain (a single precise subdomain) / ip / cidr / icp / keyword.\n" +
	"Note: hosts a worker touches one by one are [automatically] added to the scope by the system (precise subdomains); this tool is for [deliberate widening] — pulling in a whole root domain / whole company, or adding a specific subdomain/IP.\n" +
	"value: for company pass the company name or id (the company must already exist); for root_domain/subdomain pass a domain; for ip/cidr pass an IP or range; for icp/keyword pass an ICP number or company keyword.\n" +
	"Always give reason explaining the basis (auditable). Use the entries array for multiple entries."

func (s *Server) seedTaskScopeDescription() {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "add_task_scope" {
			continue
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now() WHERE key='add_task_scope' AND system AND description=$2`,
			seed.Desc, oldTaskScopeDescription); err != nil {
			log.Printf("[tools] upgrade add_task_scope description: %v", err)
		} else {
			s.m.pg.InvalidateToolCache()
		}
		return
	}
}

func (s *Server) refreshBuiltinToolSchemas() {
	s.runOnceAlways("tool_schema_refresh_v7_list_facts_paging", func() {
		for _, t := range append(s.orchestrationTools(), s.platformTools()...) {
			schema, _ := json.Marshal(t.InputSchema())
			if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
				log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
			}
		}
		for _, sd := range agent.BuiltinToolSeeds() {
			if sd.Key == "goal_met" || sd.Key == "insert_assets" || sd.Key == "list_facts" {
				schema, _ := json.Marshal(sd.Schema)
				if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
					log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
				}
			}
		}
		log.Printf("[tools] refreshed orchestration/platform tool schemas to code defaults (one-time)")
	})
}

func (s *Server) unbindGoalMetDefault() {
	s.runOnceFlag("goal_met_unbind_default_v1", func() error {
		if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
			log.Printf("[tools] failed to unbind goal_met from planner: %v", err)
			return err
		}
		return nil
	})
}
func (s *Server) reseedGoalsPrompt() {
	s.reseedPromptOnce("goals_prompt_constraint_step_v1", "goals", "adds the extract-constraints step")
}
func (s *Server) reseedMainAgentPrompt() {
	s.reseedPromptOnce("mainagent_prompt_goalless_intent_v1", "mainagent", "adds the ask-about-registering-a-goal-after-met step")
}
func (s *Server) reseedPlannerPrompt() {
	s.reseedPromptOnce("planner_prompt_compact_realistic_v2", "planner", "slimmed rework + restraint demoted to dedup + depth-first + bounded negative re-checks")
}
func (s *Server) reseedWorkerPrompt() {
	s.reseedPromptOnce("worker_prompt_compact_v4", "worker", "context-lookup section narrowed to list_assets/list_findings")
}

func (s *Server) reseedSystemPromptsForAuthorizedFraming() {
	s.runOnceAlways("prompts_authorized_framing_v1", func() {
		seeds := agent.BuiltinPromptSeeds()
		s.refreshSystemPrompts("authorized framing", [][2]string{
			{"goals", seeds["goals"]}, {"planner", seeds["planner"]}, {"mainagent", seeds["mainagent"]},
			{"worker", seeds["worker"]}, {"pentest", seeds["pentest"]}, {"reporter", agent.ReporterDefaultPrompt},
		})
	})
}

func (s *Server) reseedSystemPromptsAndToolsHygiene() {
	s.runOnceAlways("prompts_tools_hygiene_v2", s.applyPromptsToolsHygieneV2)
	s.refreshBuiltinToolOnce("add_intent_mode_schema_v1", "add_intent", "mode")
	s.refreshBuiltinToolOnce("add_intent_kb_refs_schema_v1", "add_intent", "kb_refs")
	s.runOnceAlways("kb_prompt_adoption_v1", func() {
		seeds := agent.BuiltinPromptSeeds()
		s.refreshSystemPrompts("kb adoption v1", [][2]string{{"pentest", seeds["pentest"]}, {db.FindingRetestAgentKey, agent.RetesterDefaultPrompt}})
	})
	s.runOnceAlways("pentest_planner_prompt_alignment_v1", func() {
		seeds := agent.BuiltinPromptSeeds()
		s.refreshSystemPrompts("pentest/planner alignment v1", [][2]string{{"pentest", seeds["pentest"]}, {"planner", seeds["planner"]}})
	})
}

func (s *Server) applyPromptsToolsHygieneV2() {
	seeds := agent.BuiltinPromptSeeds()
	s.refreshSystemPrompts("hygiene v2", [][2]string{{"mainagent", seeds["mainagent"]}, {"auto", seeds["auto"]}, {db.FindingRetestAgentKey, agent.RetesterDefaultPrompt}})
	toolOldDesc := map[string]string{
		"add_intent": "Generate [exploration directions] into the frontier and link them into the exploration graph. An intent is an open exploration direction, not a fixed type — describe freely in one summary sentence what to explore/verify/exploit.\n" +
			"★Batch preferred: put multiple new directions filtered in one round into the intents array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as intents (failed items get id=0, details in errors). For a single intent, omit intents and pass the top-level summary.",
		"set_goals": "Add exploration goals (goals) to [this task]. A goal = a final deliverable/verifiable result, not an attack step or recon action.\n" +
			"★Batch preferred: put multiple goals in the goals array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single goal, omit goals and pass the top-level text.\n" +
			"vulnclass is optional: the corresponding vulnerability class (e.g. SQLi/IDOR); leave empty for business-logic goals. Whether a goal is met is judged and marked met by the system; this tool only adds.",
		"set_constraints": "Add operation constraints to [this task] to bound exploration: type=allow (operations permitted) or deny (operations forbidden).\n" +
			"A constraint = a rule about 'which operations may/may not be performed' (e.g. 'test only the current port, don't scan others' / 'no write operations on the production database' / 'passive reconnaissance only') — not a goal, not an attack step.\n" +
			"★Batch preferred: put multiple constraints in the constraints array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single constraint, omit constraints and pass the top-level text/type.\n" +
			"Register only constraints [explicitly stated] in the task goal/description — don't invent any; when unsure about the type, use deny (more conservative).",
		"list_llm_profiles": "List the available LLM profiles: id, name, model, format, and whether one is the currently active profile. Use the id for spawn_task's llm_profile_id parameter to give a subtask its own LLM (e.g. a cheap model for recon, a strong model for exploitation). Never includes API keys.",
	}
	refresh := func(key, oldDesc, newDesc string, schemaObj any) {
		schema, _ := json.Marshal(schemaObj)
		if updated, err := s.m.pg.RefreshToolDefaultsIfUnchanged(key, oldDesc, newDesc, schema); err != nil {
			log.Printf("[tools] hygiene v2 refresh %s failed: %v", key, err)
		} else if updated {
			log.Printf("[tools] %s: refreshed unmodified built-in description/schema (hygiene v2, one-time)", key)
		}
	}
	for _, ts := range agent.BuiltinToolSeeds() {
		if oldDesc, ok := toolOldDesc[ts.Key]; ok {
			refresh(ts.Key, oldDesc, ts.Desc, ts.Schema)
		}
	}
	if oldDesc, ok := toolOldDesc["list_llm_profiles"]; ok {
		tl := s.toolListLLMProfiles()
		refresh(tl.Name(), oldDesc, tl.Description(), tl.InputSchema())
	}
}

const reporterToolCallMessage = "A vulnerability was just registered via report_finding. Read finding_id (the standalone vulnerability record ID) and finding_node_id (the exploration node ID) from the returned JSON, " +
	"then read the current evidence list and its version with get_finding_traffic(finding_id) first (an empty list is normal — write the report as usual); " +
	"if your run instructions enable auto-binding, verify and associate this vulnerability's traffic before reading. Use finding_node_id for node details." +
	"Finally call update_finding_report(finding_id=finding_node_id, report, evidence_version=the version actually read) to save; " +
	"evidence_version must be passed, or the report will be permanently marked as needing an update. Do not mix up the two kinds of id."

const reporterToolCallMessageV1 = "A vulnerability was just registered via report_finding. Take finding_id out of the trigger context" +
	" (the number in the tool's returned \"finding recorded: <id>\") and the task id, write that vulnerability's detailed report per your duties," +
	" and finally call update_finding_report(finding_id, report) to save it."

func (s *Server) upgradeReporterTriggerMessage() {
	s.runOnceAlways("reporter_trigger_evidence_version_v1", func() {
		triggers, err := s.m.pg.ListTriggersFor("reporter")
		if err != nil {
			log.Printf("[reporter] failed to read triggers: %v", err)
			return
		}
		for _, t := range triggers {
			if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
				continue
			}
			t.ToolCallMessage = reporterToolCallMessage
			if err := s.m.pg.UpdateTrigger(t); err != nil {
				log.Printf("[reporter] failed to upgrade trigger message: %v", err)
				return
			}
			log.Printf("[reporter] trigger message upgraded to read and return evidence_version")
		}
	})
}

func (s *Server) upgradeReporterPromptHygieneV1() {
	s.runOnceAlways("reporter_prompt_hygiene_v1", func() {
		a, err := s.m.pg.GetAgentByKey("reporter")
		if err != nil || a == nil {
			return
		}
		cur, err := s.m.pg.CurrentPrompt(a.ID)
		if err != nil {
			return
		}
		if strings.TrimSpace(cur) != "" && cur != agent.ReporterLegacyDefaultPromptV1 {
			return
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, agent.ReporterDefaultPrompt); err != nil {
			log.Printf("[prompts] failed to upgrade reporter prompt for evidence hygiene: %v", err)
			return
		}
		log.Printf("[prompts] reporter prompt: upgraded unmodified default with evidence hygiene & triage sanity")
	})
}

func (s *Server) seedReporterAgent() {
	s.runOnceAlways("reporter_agent_seed_v1", func() {
		if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
			return
		}
		a, err := s.m.pg.CreateAgent("reporter", "Report writer",
			"Detailed vulnerability report writing: triggers automatically when a vulnerability is found, fetches evidence and execution traces, then writes a Markdown report and writes it back.")
		if err != nil {
			log.Printf("[reporter] failed to create agent: %v", err)
			return
		}
		if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
			log.Printf("[reporter] seed prompt failed: %v", err)
		}
		if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
			log.Printf("[reporter] failed to set trigger run policy: %v", err)
		}
		if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
			"update_finding_report", "get_task_node_detail", "list_task_findings",
			"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces", "get_task_graph",
		}); err != nil {
			log.Printf("[reporter] failed to bind tools: %v", err)
		}
		if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
			AgentKey: "reporter", Enabled: true, OnToolCall: true, ToolNames: []string{"report_finding"}, ToolCallMessage: reporterToolCallMessage,
		}); err != nil {
			log.Printf("[reporter] failed to create trigger: %v", err)
		}
		log.Printf("[reporter] seeded the 'report writer' agent + finding trigger")
	})
}

func (s *Server) unbindAutoReportFinding() {
	s.runOnceFlag("auto_report_finding_unbind_v1", func() error {
		if err := s.m.pg.RemoveAgentFromTool("auto", "report_finding"); err != nil {
			log.Printf("[auto] failed to unbind report_finding: %v", err)
			return err
		}
		return nil
	})
}
func (s *Server) seedPlannerDefaultBindings() {
	s.bindToolOnce("planner_report_finding_v1", "planner", []string{"report_finding"}, "report_finding default binding failed")
}
func (s *Server) seedPlannerListAssetsBinding() {
	s.bindToolOnce("planner_list_assets_v1", "planner", []string{"list_assets"}, "list_assets default binding failed")
}
func (s *Server) seedWorkerReadbackRebind() {
	s.bindToolOnce("worker_readback_rebind_v2", "worker", []string{"search_all_worker_traces", "get_worker_trace", "node_detail"}, "failed to re-bind look-back/detail tools")
}
func (s *Server) seedCompanyScopeRebind() {
	s.runOnceFlag("company_scope_rebind_v1", func() error {
		if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
			log.Printf("[planner] add_company_scope default binding failed: %v", err)
			return err
		}
		if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
			log.Printf("[worker] failed to unbind add_company_scope: %v", err)
			return err
		}
		return nil
	})
}
func (s *Server) seedWorkerReadToolsUnbind() {
	s.runOnceFlag("worker_readtools_unbind_v1", func() error {
		for _, k := range []string{"list_facts", "list_companies"} {
			if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
				log.Printf("[worker] failed to unbind %s from worker: %v", k, err)
				return err
			}
		}
		return nil
	})
}
func (s *Server) seedTaskCredentialBindings() {
	s.runOnceFlag("task_credential_bindings_v1", func() error {
		for _, agentKey := range []string{"worker", "pentest"} {
			if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{"save_task_credential", "list_task_credentials"}); err != nil {
				log.Printf("[%s] task-credential default binding failed: %v", agentKey, err)
				return err
			}
		}
		return nil
	})
}
func (s *Server) seedPentestBindingsV2() {
	s.runOnceFlag("pentest_core_bindings_v2", func() error {
		for _, k := range []string{"ask_operator", "report_finding", "list_findings", "save_task_credential", "list_task_credentials"} {
			if err := s.m.pg.RemoveAgentFromTool("pentest", k); err != nil {
				log.Printf("[pentest] failed to unbind %s: %v", k, err)
				return err
			}
		}
		return nil
	})
}
func (s *Server) seedPlannerCredentialsAndWorkerReadToolsV2() {
	s.runOnceFlag("task_credential_bindings_v2", func() error {
		if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_task_credentials"}); err != nil {
			log.Printf("[planner] task-credential default binding failed: %v", err)
			return err
		}
		return nil
	})
	s.runOnceFlag("worker_readonly_tools_v1", func() error {
		if err := s.m.pg.AddAgentToToolBinding("worker", []string{"graph_overview", "expand_digest"}); err != nil {
			log.Printf("[worker] read-only tool binding failed: %v", err)
			return err
		}
		return nil
	})
}
func (s *Server) healListTaskCredentialsSchema() {
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema = schema - 'required', updated_at=now() WHERE key='list_task_credentials' AND schema->'required' = '[""]'::jsonb`); err != nil {
		log.Printf("[tools] heal list_task_credentials schema failed: %v", err)
		return
	}
	s.m.pg.InvalidateToolCache()
}
func (s *Server) seedAutoDefaultBindings() {
	s.runOnceFlag("auto_default_bindings_v4", func() error {
		keys := make([]string, 0, len(platformToolKeys)+16)
		for _, t := range s.orchestrationTools() {
			keys = append(keys, t.Name())
		}
		keys = append(append(keys, platformToolKeys...), "insert_assets", "add_company_scope", "list_assets")
		if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
			log.Printf("[auto] default binding failed: %v", err)
			return err
		}
		return nil
	})
}
