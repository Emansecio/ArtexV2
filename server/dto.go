package server

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// DTO serialization layer mapping db/internal structs to frontend contract shapes.

func i64s(v int64) string                { return strconv.FormatInt(v, 10) }
func rfc3339(t time.Time) string         { return t.Format(time.RFC3339) }
func rawString(r json.RawMessage) string { return string(r) }
func mapSlice[In, Out any](in []In, fn func(In) Out) []Out {
	out := make([]Out, len(in))
	for i, v := range in {
		out[i] = fn(v)
	}
	return out
}
func completedRFC(unix int64) string {
	if unix == 0 {
		return ""
	}
	return rfc3339(time.Unix(unix, 0))
}
func optID(v int64) string {
	if v > 0 {
		return i64s(v)
	}
	return ""
}

type TaskDTO struct {
	ID                 string                `json:"id"`
	ExplorationID      int64                 `json:"exploration_id"`
	Name               string                `json:"name"`
	CategoryID         *int64                `json:"category_id,omitempty"`
	CategoryName       string                `json:"category_name,omitempty"`
	Pinned             bool                  `json:"pinned"`
	PinnedAt           string                `json:"pinned_at,omitempty"`
	Description        string                `json:"description"`
	Goal               string                `json:"goal"`
	Status             string                `json:"status"`
	EngineMode         string                `json:"engine_mode"`
	EndReason          string                `json:"end_reason,omitempty"`
	TimeoutSeconds     int                   `json:"timeout_seconds"`
	ActiveRunSeconds   int64                 `json:"active_run_seconds"`
	StopLoss           TaskStopLossDTO       `json:"stop_loss"`
	CreatedAt          string                `json:"created_at"`
	CreatedUnix        int64                 `json:"created_unix"`
	CompletedAt        string                `json:"completed_at"`
	CompletedUnix      int64                 `json:"completed_unix"`
	LastActivity       int64                 `json:"last_activity_unix"`
	Paused             bool                  `json:"paused"`
	Queued             bool                  `json:"queued"`
	Tokens             TokenTotalDTO         `json:"tokens"`
	GoalsTotal         int                   `json:"goals_total"`
	GoalsMet           int                   `json:"goals_met"`
	InFlight           int                   `json:"in_flight"`
	Findings           FindingSeverityDTO    `json:"findings"`
	LLMProfileID       *int64                `json:"llm_profile_id,omitempty"`
	LLMProfileIDs      []int64               `json:"llm_profile_ids"`
	ActiveLLMProfileID *int64                `json:"active_llm_profile_id,omitempty"`
	LLMRotate          bool                  `json:"llm_rotate"`
	LLMFailoverState   string                `json:"llm_failover_state"`
	LLMFailoverReason  string                `json:"llm_failover_reason,omitempty"`
	RoleLLMProfiles    map[string]int64      `json:"role_llm_profiles,omitempty"`
	MaxWorkers         int                   `json:"max_workers"`
	EffectiveWorkers   int                   `json:"effective_workers"`
	SourceTaskIDs      []string              `json:"source_task_ids"`
	ArchiveBlockedBy   string                `json:"archive_blocked_by_task_id,omitempty"`
	CompanyIDs         []int64               `json:"company_ids"`
	CoverageEnabled    bool                  `json:"coverage_enabled"`
	PlanQuietMode      bool                  `json:"plan_quiet_mode"`
	TargetGate         bool                  `json:"target_gate"`
	EngagementCharter  *db.EngagementCharter `json:"engagement_charter,omitempty"`
	ReferenceDirs      []db.ReferenceDir     `json:"reference_dirs,omitempty"`
}
type FindingSeverityDTO struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}
type TaskStopLossDTO struct {
	Enabled         bool   `json:"enabled"`
	Seconds         int    `json:"seconds"`
	Tokens          int64  `json:"tokens"`
	MinFindings     int    `json:"min_findings"`
	MinSeverity     string `json:"min_severity"`
	RequireVerified bool   `json:"require_verified"`
	Action          string `json:"action"`
	BaseSeconds     int64  `json:"base_seconds"`
	BaseTokens      int64  `json:"base_tokens"`
	CheckedAt       string `json:"checked_at,omitempty"`
	TriggerMetric   string `json:"trigger_metric,omitempty"`
}
type TokenTotalDTO struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

func applyTaskArchiveBlocker(dto *TaskDTO, blockers map[int64]int64) {
	if dto != nil && len(blockers) > 0 {
		if taskID, err := strconv.ParseInt(dto.ID, 10, 64); err == nil {
			applyTaskArchiveBlockerID(dto, blockers[taskID])
		}
	}
}
func applyTaskArchiveBlockerID(dto *TaskDTO, dependentID int64) {
	if dto != nil && dependentID > 0 {
		dto.ArchiveBlockedBy = i64s(dependentID)
	}
}
func tokenTotalDTO(u db.TokenUsage) TokenTotalDTO {
	return TokenTotalDTO{u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens}
}
func taskDTO(t *Task, status string) TaskDTO {
	lc, llmState, maxWorkers := t.lifecycleSnapshot(), t.llmStateSnapshot(), t.MaxWorkers()
	return TaskDTO{
		ID: t.ID, ExplorationID: t.ExpID, Name: lc.Name, CategoryID: lc.CategoryID, CategoryName: lc.CategoryName,
		Pinned: lc.PinnedAt > 0, PinnedAt: completedRFC(lc.PinnedAt), Description: t.Description, Goal: t.Goal,
		Status: status, EndReason: lc.EndReason, TimeoutSeconds: t.TimeoutSeconds,
		ActiveRunSeconds: lc.activeRunSecondsAt(time.Now().Unix()),
		StopLoss: TaskStopLossDTO{
			lc.StopLoss.Enabled(), lc.StopLoss.Seconds, lc.StopLoss.Tokens, max(lc.StopLoss.MinFindings, 1),
			lc.StopLoss.MinSeverity, lc.StopLoss.RequireVerified, cmp.Or(lc.StopLoss.Action, db.StopLossActionStop),
			lc.StopLossBaseSeconds, lc.StopLossBaseTokens, completedRFC(lc.StopLossCheckedAt), lc.StopLossTriggerMetric,
		},
		CreatedAt: rfc3339(time.Unix(t.CreatedAt, 0)), CreatedUnix: t.CreatedAt,
		CompletedAt: completedRFC(lc.CompletedAt), CompletedUnix: lc.CompletedAt, Paused: lc.Paused, Queued: lc.Queued,
		LLMProfileID: llmState.ProfileID, LLMProfileIDs: append(make([]int64, 0, len(llmState.ProfileIDs)), llmState.ProfileIDs...),
		ActiveLLMProfileID: llmState.ActiveID, LLMRotate: llmState.Rotate,
		LLMFailoverState: llmState.FailoverState, LLMFailoverReason: llmState.FailoverReason,
		RoleLLMProfiles: llmState.RoleProfiles, MaxWorkers: maxWorkers, EffectiveWorkers: maxWorkers,
		SourceTaskIDs: idStrings(lc.SourceTaskIDs), CompanyIDs: lc.CompanyIDs,
		CoverageEnabled: t.CoverageEnabled, PlanQuietMode: lc.PlanQuietMode,
		TargetGate: t.targetGate.Load(), EngagementCharter: t.EngagementCharterPtr(),
		ReferenceDirs: t.ReferenceDirsCopy(),
	}
}

type TrafficExchangeDTO struct {
	ID          string `json:"id"`
	TS          string `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Rewritten   bool   `json:"rewritten"`
}
type TaskNodeDTO struct {
	ID           string `json:"id"`
	Type         string `json:"type"`
	Payload      string `json:"payload,omitempty"`
	Priority     int    `json:"priority"`
	State        string `json:"state"`
	Origin       string `json:"origin"`
	TS           string `json:"ts"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
	DeleteReason string `json:"delete_reason,omitempty"`
}
type GoalDTO struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
	State     string `json:"state"`
	Origin    string `json:"origin,omitempty"`
	TS        string `json:"ts"`
}
type ConstraintDTO struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Text   string `json:"text"`
	Origin string `json:"origin,omitempty"`
	TS     string `json:"ts,omitempty"`
}
type EdgeDTO struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Rel string `json:"rel"`
}
type CoverageAssetRefDTO struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

func trafficDTOs(ex []traffic.ExchangeMeta) []TrafficExchangeDTO {
	return mapSlice(ex, func(e traffic.ExchangeMeta) TrafficExchangeDTO {
		return TrafficExchangeDTO{e.ID, rfc3339(time.Unix(e.TS, 0)), e.Host, e.Method, e.URL, e.Status, e.ContentType, e.RespLen, e.Rewritten}
	})
}
func taskNodeDTO(n *db.Node) TaskNodeDTO {
	return TaskNodeDTO{i64s(n.ID), n.Kind, rawString(n.Payload), n.Priority, n.State, n.Origin, rfc3339(n.CreatedAt), optID(n.SourceTaskID), n.Inherited, n.DeleteReason}
}
func goalDTO(n *db.Node) GoalDTO {
	var p struct{ Text, VulnClass string }
	_ = json.Unmarshal(n.Payload, &p)
	return GoalDTO{i64s(n.ID), p.Text, p.VulnClass, n.State, n.Origin, rfc3339(n.CreatedAt)}
}
func goalDTOs(in []*db.Node) []GoalDTO         { return mapSlice(in, goalDTO) }
func taskNodeDTOs(in []*db.Node) []TaskNodeDTO { return mapSlice(in, taskNodeDTO) }
func edgeDTO(e db.Edge) EdgeDTO                { return EdgeDTO{i64s(e.From), i64s(e.To), e.Rel} }
func edgeDTOs(in []db.Edge) []EdgeDTO          { return mapSlice(in, edgeDTO) }
func coverageAssetRefDTO(ref db.AssetRef) CoverageAssetRefDTO {
	return CoverageAssetRefDTO{ref.ID, ref.Kind, ref.State, ref.Summary, optID(ref.SourceTaskID), ref.Inherited}
}

type FindingDTO struct {
	TrafficCount          int                        `json:"traffic_count"`
	EvidenceVersion       int64                      `json:"evidence_version"`
	ReportEvidenceVersion int64                      `json:"report_evidence_version"`
	ReportStale           bool                       `json:"report_stale"`
	TrafficBindings       []db.FindingTrafficBinding `json:"traffic_bindings,omitempty"`
	PoELevel              int                        `json:"poe_level"`
	VerificationStatus    string                     `json:"verification_status"`
	VerificationNote      string                     `json:"verification_note"`
	OracleResult          json.RawMessage            `json:"oracle_result,omitempty"`
	Counterevidence       string                     `json:"counterevidence,omitempty"`
	ConfidenceRationale   string                     `json:"confidence_rationale,omitempty"`
	ID                    string                     `json:"id"`
	FindingID             string                     `json:"finding_id,omitempty"`
	VulnClass             string                     `json:"vulnclass"`
	Name                  string                     `json:"name,omitempty"`
	Severity              string                     `json:"severity"`
	Status                string                     `json:"status"`
	ReportState           string                     `json:"report_state"`
	Summary               string                     `json:"summary"`
	Evidence              string                     `json:"evidence"`
	Report                string                     `json:"report,omitempty"`
	IntentID              string                     `json:"intent_id,omitempty"`
	ParamID               string                     `json:"param_id,omitempty"`
	TaskID                string                     `json:"task_id,omitempty"`
	TaskDescription       string                     `json:"task_description,omitempty"`
	SourceTaskID          string                     `json:"source_task_id,omitempty"`
	Inherited             bool                       `json:"inherited,omitempty"`
	Assets                []FindingAssetDTO          `json:"assets,omitempty"`
	TS                    string                     `json:"ts"`
	PlaybookDocID         *int64                     `json:"playbook_doc_id,omitempty"`
	PlaybookExportedAt    string                     `json:"playbook_exported_at,omitempty"`
	PlaybookContentHash   string                     `json:"playbook_content_hash,omitempty"`
}
type FindingAssetDTO struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}
type findingPayload struct {
	VulnClass string          `json:"vulnclass"`
	Name      string          `json:"name"`
	Severity  string          `json:"severity"`
	Summary   string          `json:"summary"`
	Evidence  json.RawMessage `json:"evidence"`
}

func assetLabel(a *db.Asset) string {
	if a.URL != "" {
		if a.Method != "" {
			return a.Method + " " + a.URL
		}
		return a.URL
	}
	if h := cmp.Or(a.Domain, a.IP); h != "" {
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", h, *a.Port)
		}
		return h
	}
	return cmp.Or(a.AppName, a.BundleID, a.ServiceName, a.RootDomain, "#"+i64s(a.ID))
}
func findingDTO(n *db.Node) FindingDTO {
	var p findingPayload
	_ = json.Unmarshal(n.Payload, &p)
	return FindingDTO{
		ID: i64s(n.ID), VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity,
		Status: db.FindingPending, Summary: p.Summary, Evidence: rawString(p.Evidence),
		TS: rfc3339(n.CreatedAt), SourceTaskID: optID(n.SourceTaskID), Inherited: n.Inherited,
	}
}
func findingDTOsForTask(t *Task, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	return findingDTOsForOwner(t.ID, t.Description, in, meta, assets)
}
func findingDTOsForOwner(taskID, description string, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	return mapSlice(in, func(n *db.Node) FindingDTO {
		d := findingDTO(n)
		d.TaskID, d.TaskDescription = taskID, description
		if m, ok := meta[n.ID]; ok {
			d.FindingID, d.Status, d.TrafficCount, d.Assets = i64s(m.ID), m.Status, m.TrafficCount, findingAssetDTOs(m.AssetIDs, assets)
		}
		return d
	})
}
func findingAssetDTOs(ids []int64, assets map[int64]*db.Asset) (out []FindingAssetDTO) {
	for _, aid := range ids {
		if a := assets[aid]; a != nil {
			out = append(out, FindingAssetDTO{i64s(a.ID), a.Type, assetLabel(a)})
		}
	}
	return out
}
func findingFromDB(f *db.DBFinding, assets map[int64]*db.Asset) FindingDTO {
	d := FindingDTO{
		ID: i64s(f.ID), FindingID: i64s(f.ID),
		TrafficCount: f.TrafficCount, EvidenceVersion: f.EvidenceVersion, ReportEvidenceVersion: f.ReportEvidenceVersion,
		ReportStale: f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion, TrafficBindings: f.TrafficBindings,
		PoELevel: f.PoELevel, VerificationStatus: f.VerificationStatus, VerificationNote: f.VerificationNote,
		Counterevidence: f.Counterevidence, ConfidenceRationale: f.ConfidenceRationale,
		VulnClass: f.VulnClass, Name: f.Name, Severity: f.Severity,
		Status: cmp.Or(f.Status, db.FindingPending), ReportState: cmp.Or(f.ReportState, db.FindingReportNone),
		Summary: f.Summary, Evidence: f.Evidence, Report: f.Report, TS: rfc3339(f.CreatedAt),
		PlaybookDocID: f.PlaybookDocID, PlaybookContentHash: f.PlaybookContentHash,
		Assets: findingAssetDTOs(f.AssetIDs, assets),
	}
	if trimmed := strings.TrimSpace(string(f.OracleResult)); trimmed != "" && trimmed != "{}" {
		d.OracleResult = json.RawMessage(trimmed)
	}
	if f.PlaybookExportedAt != nil {
		d.PlaybookExportedAt = rfc3339(*f.PlaybookExportedAt)
	}
	if f.TaskID != nil {
		d.TaskID, d.TaskDescription = i64s(*f.TaskID), f.TaskDescription
	}
	return d
}

type ActivityDTO struct {
	Seq              int64           `json:"seq"`
	IntentID         string          `json:"intent_id,omitempty"`
	Worker           string          `json:"worker"`
	TS               string          `json:"ts"`
	Kind             string          `json:"kind"`
	Tool             string          `json:"tool,omitempty"`
	ToolUseID        string          `json:"tool_use_id,omitempty"`
	IsError          bool            `json:"is_error"`
	Summary          string          `json:"summary"`
	Detail           string          `json:"detail,omitempty"`
	Metadata         json.RawMessage `json:"metadata,omitempty"`
	SourceTaskID     string          `json:"source_task_id,omitempty"`
	Inherited        bool            `json:"inherited,omitempty"`
	MainSeg          *int            `json:"main_seg,omitempty"`
	InputTokens      *int            `json:"input_tokens,omitempty"`
	OutputTokens     *int            `json:"output_tokens,omitempty"`
	CacheReadTokens  *int            `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int            `json:"cache_write_tokens,omitempty"`
}

func activityDTO(a db.Activity) ActivityDTO {
	intent := ""
	if a.NodeID != nil {
		intent = i64s(*a.NodeID)
	}
	return ActivityDTO{
		a.ID, intent, a.Worker, rfc3339(a.CreatedAt), a.Kind, a.Tool, a.ToolUseID, a.IsError, a.Summary, a.Detail,
		a.Metadata, optID(a.SourceTaskID), a.Inherited, a.MainSeg, a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens,
	}
}
func activityDTOs(in []db.Activity) []ActivityDTO { return mapSlice(in, activityDTO) }

type AgentDTO struct {
	ID                 string `json:"id"`
	Key                string `json:"key"`
	Name               string `json:"name"`
	Description        string `json:"description"`
	Role               string `json:"role"`
	Builtin            bool   `json:"builtin"`
	Enabled            bool   `json:"enabled"`
	MaxTurns           int    `json:"max_turns"`
	RunSecs            int    `json:"run_seconds"`
	WebSearch          bool   `json:"web_search"`
	InteractiveShell   bool   `json:"interactive_shell"`
	LLMProfileID       *int64 `json:"llm_profile_id"`
	TriggerRunMode     string `json:"trigger_run_mode"`
	TriggerMergeMode   string `json:"trigger_merge_mode"`
	TriggerMaxParallel int    `json:"trigger_max_parallel"`
	McpCount           int    `json:"mcp_count"`
	SkillCount         int    `json:"skill_count"`
	ToolCount          int    `json:"tool_count"`
}

func agentDTO(a *db.Agent) AgentDTO {
	return AgentDTO{
		ID: i64s(a.ID), Key: a.Key, Name: a.Name, Description: a.Description, Role: a.Role,
		Builtin: a.Builtin, Enabled: a.Enabled, MaxTurns: a.MaxTurns, RunSecs: a.RunSecs,
		WebSearch: a.WebSearch, InteractiveShell: a.InteractiveShell, LLMProfileID: a.LLMProfileID,
		TriggerRunMode: a.TriggerRunMode, TriggerMergeMode: a.TriggerMergeMode, TriggerMaxParallel: a.TriggerMaxParallel,
	}
}
func agentDTOs(in []*db.Agent) []AgentDTO { return mapSlice(in, agentDTO) }

type LLMProfileDTO struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Format           string           `json:"format"`
	BaseURL          string           `json:"base_url,omitempty"`
	Proxy            string           `json:"proxy,omitempty"`
	ProxySet         bool             `json:"proxy_set"`
	Model            string           `json:"model"`
	APIKeyHint       string           `json:"api_key_hint,omitempty"`
	RatePerSecond    float64          `json:"rate_per_second"`
	RatePerMinute    float64          `json:"rate_per_minute"`
	ContextWindowK   int              `json:"context_window_k"`
	ThinkingType     string           `json:"thinking_type"`
	ThinkingBudget   int              `json:"thinking_budget"`
	ThinkingDisplay  string           `json:"thinking_display"`
	ReasoningEffort  string           `json:"reasoning_effort"`
	IsDefault        bool             `json:"is_default"`
	Priority         int              `json:"priority"`
	PoolExclude      bool             `json:"pool_exclude"`
	Streaming        bool             `json:"streaming"` // no omitempty: false must serialize
	MaxTokens        int              `json:"max_tokens"`
	MaxTokensField   string           `json:"max_tokens_field"`
	SessionHeaderKey string           `json:"session_header_key"`
	UserAgent        string           `json:"user_agent"`
	Retry            db.RetryOverride `json:"retry"`
}

func llmProfileDTO(p *db.LLMProfile) LLMProfileDTO {
	return LLMProfileDTO{
		i64s(p.ID), p.Name, p.Format, p.BaseURL, maskedSecret(p.Proxy), p.Proxy != "", p.Model, p.APIKeyHint,
		p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ThinkingType, p.ThinkingBudget, p.ThinkingDisplay,
		p.ReasoningEffort, p.IsDefault, p.Priority, p.PoolExclude, p.Streaming, p.MaxTokens, p.MaxTokensField,
		p.SessionHeaderKey, p.UserAgent, p.Retry,
	}
}
func llmProfileDTOs(in []*db.LLMProfile) []LLMProfileDTO { return mapSlice(in, llmProfileDTO) }
func idStrings(in []int64) []string                      { return mapSlice(in, i64s) }
