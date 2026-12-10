package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// EngagementCharter stores structured engagement metadata extracted at round 0.
type EngagementCharter struct {
	Program               string   `json:"program,omitempty"`
	AuthorizationBasis    string   `json:"authorization_basis,omitempty"`
	InScope               []string `json:"in_scope,omitempty"`
	OutOfScope            []string `json:"out_of_scope,omitempty"`
	TestingBounds         []string `json:"testing_bounds,omitempty"`
	Objectives            []string `json:"objectives,omitempty"`
	AllowInternalPivoting bool     `json:"allow_internal_pivoting,omitempty"`
	AllowedSubnets        []string `json:"allowed_subnets,omitempty"`
	DeniedIdentities      []string `json:"denied_identities,omitempty"`
	MaxAuthAttempts       int      `json:"max_auth_attempts,omitempty"`
	AutonomyCeiling       string   `json:"autonomy_ceiling,omitempty"`
	CleanupOnFinish       bool     `json:"cleanup_on_finish,omitempty"`
}

func (c EngagementCharter) IsEmpty() bool {
	return strings.TrimSpace(c.Program) == "" && strings.TrimSpace(c.AuthorizationBasis) == "" &&
		len(c.InScope) == 0 && len(c.OutOfScope) == 0 && len(c.TestingBounds) == 0 && len(c.Objectives) == 0 &&
		!c.AllowInternalPivoting && len(c.AllowedSubnets) == 0 && len(c.DeniedIdentities) == 0 &&
		c.MaxAuthAttempts <= 0 && strings.TrimSpace(c.AutonomyCeiling) == "" && !c.CleanupOnFinish
}

func normalizeAutonomyCeiling(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "passive", "read_only", "recon_only":
		return "passive"
	case "active_bounded":
		return "active_bounded"
	case "full_redteam", "full", "unrestricted":
		return "full_redteam"
	default:
		return ""
	}
}

// Normalize trims, deduplicates, and bounds every field of the charter.
func (c EngagementCharter) Normalize() EngagementCharter {
	const (
		maxItems = 12
		maxRunes = 240
	)
	trimCap := func(s string) string {
		s = strings.TrimSpace(s)
		if r := []rune(s); len(r) > maxRunes {
			return string(r[:maxRunes])
		}
		return s
	}
	normList := func(in []string) []string {
		if len(in) == 0 {
			return nil
		}
		seen := make(map[string]struct{}, len(in))
		out := make([]string, 0, min(len(in), maxItems))
		for _, item := range in {
			s := trimCap(item)
			if s == "" {
				continue
			}
			key := strings.ToLower(s)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, s)
			if len(out) >= maxItems {
				break
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	maxAuth := c.MaxAuthAttempts
	if maxAuth < 0 {
		maxAuth = 0
	} else if maxAuth > 100 {
		maxAuth = 100
	}
	return EngagementCharter{
		Program:               trimCap(c.Program),
		AuthorizationBasis:    trimCap(c.AuthorizationBasis),
		InScope:               normList(c.InScope),
		OutOfScope:            normList(c.OutOfScope),
		TestingBounds:         normList(c.TestingBounds),
		Objectives:            normList(c.Objectives),
		AllowInternalPivoting: c.AllowInternalPivoting,
		AllowedSubnets:        normList(c.AllowedSubnets),
		DeniedIdentities:      normList(c.DeniedIdentities),
		MaxAuthAttempts:       maxAuth,
		AutonomyCeiling:       normalizeAutonomyCeiling(c.AutonomyCeiling),
		CleanupOnFinish:       c.CleanupOnFinish,
	}
}

func unmarshalEngagementCharter(raw []byte) *EngagementCharter {
	var c EngagementCharter
	if len(raw) == 0 || json.Unmarshal(raw, &c) != nil {
		return nil
	}
	if c = c.Normalize(); c.IsEmpty() {
		return nil
	}
	return &c
}

func marshalEngagementCharter(c EngagementCharter) string {
	norm := c.Normalize()
	if norm.IsEmpty() {
		return "{}"
	}
	b, err := json.Marshal(norm)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// Task is a row in the task registry (1:1 with an exploration).
type Task struct {
	ID                    int64              `json:"id"`
	Name                  string             `json:"name"`
	CategoryID            *int64             `json:"category_id,omitempty"`
	CategoryName          string             `json:"category_name,omitempty"`
	Pinned                bool               `json:"pinned"`
	PinnedAt              *time.Time         `json:"pinned_at,omitempty"`
	Description           string             `json:"description"`
	Goal                  string             `json:"goal"`
	ExplorationID         int64              `json:"exploration_id"`
	Status                string             `json:"status"`
	Paused                bool               `json:"paused"`
	Queued                bool               `json:"queued"`
	QueuedAt              *time.Time         `json:"queued_at,omitempty"`
	QueueMode             string             `json:"queue_mode,omitempty"`
	LLMProfileID          *int64             `json:"llm_profile_id,omitempty"`
	LLMProfileIDs         []int64            `json:"llm_profile_ids,omitempty"`
	ReadyLLMProfileIDs    []int64            `json:"-"`
	ActiveLLMProfileID    *int64             `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision      int64              `json:"-"`
	LLMFailoverState      string             `json:"llm_failover_state,omitempty"`
	LLMFailoverReason     string             `json:"llm_failover_reason,omitempty"`
	LLMRotate             bool               `json:"llm_rotate"`
	MaxWorkers            int                `json:"max_workers"`
	RoleLLMProfiles       map[string]int64   `json:"role_llm_profiles,omitempty"`
	EngagementCharter     *EngagementCharter `json:"engagement_charter,omitempty"`
	ReferenceDirs         []ReferenceDir     `json:"reference_dirs,omitempty"`
	SourceTaskIDs         []int64            `json:"source_task_ids,omitempty"`
	CompanyIDs            []int64            `json:"company_ids,omitempty"`
	ParentRef             string             `json:"parent_ref,omitempty"`
	CreatedAt             time.Time          `json:"created_at"`
	CompletedAt           *time.Time         `json:"completed_at,omitempty"`
	EndReason             string             `json:"end_reason,omitempty"`
	ActiveRunSeconds      int64              `json:"active_run_seconds"`
	RunSegmentStartedAt   *time.Time         `json:"run_segment_started_at,omitempty"`
	StopLoss              StopLossConfig     `json:"stop_loss"`
	StopLossBaseSeconds   int64              `json:"stop_loss_base_seconds"`
	StopLossBaseTokens    int64              `json:"stop_loss_base_tokens"`
	StopLossCheckedAt     *time.Time         `json:"stop_loss_checked_at,omitempty"`
	StopLossTriggerMetric string             `json:"stop_loss_trigger_metric,omitempty"`
	TimeoutSeconds        int                `json:"timeout_seconds"`
	FirstRunAt            *time.Time         `json:"first_run_at,omitempty"`
	DeadlineAt            *time.Time         `json:"deadline_at,omitempty"`
	PlanHeartbeatSeconds  int                `json:"plan_heartbeat_seconds"`
	PlanQuietMode         bool               `json:"plan_quiet_mode"`
	TargetGate            bool               `json:"target_gate"`
	CoverageEnabled       bool               `json:"coverage_enabled"`
}

// TaskDeleteResult reports optional related-data cleanup from task deletion.
type TaskDeleteResult struct {
	AssetsDeleted     int64
	AssetsDetached    int64
	FindingsDeleted   int64
	LLMRecordsDeleted int64
}

// TaskDeletePreparation is passed to the prepare callback inside the delete transaction.
type TaskDeletePreparation struct {
	ExplorationID int64
	TrafficHosts  []string
}

func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

const (
	MinPlanHeartbeatSeconds = 600
	MaxTaskSourceCount      = 8
	MaxTaskCompanyCount     = 32
	MaxTaskReferenceDirs    = 16
	taskCompanyAssetSource  = "company"
)

// ReferenceDir describes a read-only local directory attached to a task as context.
type ReferenceDir struct {
	Alias    string `json:"alias"`
	HostPath string `json:"host_path"`
	RealPath string `json:"real_path"`
	ReadOnly bool   `json:"read_only"`
}

// NormalizeReferenceDirs trims, deduplicates by RealPath, caps to MaxTaskReferenceDirs,
// and forces ReadOnly = true.
func NormalizeReferenceDirs(in []ReferenceDir) []ReferenceDir {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, min(len(in), MaxTaskReferenceDirs))
	out := make([]ReferenceDir, 0, min(len(in), MaxTaskReferenceDirs))
	for _, rd := range in {
		realPath := strings.TrimSpace(rd.RealPath)
		hostPath := strings.TrimSpace(rd.HostPath)
		if realPath == "" {
			realPath = hostPath
		}
		if realPath == "" {
			continue
		}
		if hostPath == "" {
			hostPath = realPath
		}
		if _, ok := seen[realPath]; ok {
			continue
		}
		seen[realPath] = struct{}{}
		alias := strings.TrimSpace(rd.Alias)
		if alias == "" {
			alias = filepath.Base(realPath)
		}
		out = append(out, ReferenceDir{
			Alias:    alias,
			HostPath: hostPath,
			RealPath: realPath,
			ReadOnly: true,
		})
		if len(out) >= MaxTaskReferenceDirs {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func marshalReferenceDirs(dirs []ReferenceDir) string {
	norm := NormalizeReferenceDirs(dirs)
	if len(norm) == 0 {
		return "[]"
	}
	b, err := json.Marshal(norm)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func unmarshalReferenceDirs(raw []byte) []ReferenceDir {
	if len(raw) == 0 {
		return nil
	}
	var dirs []ReferenceDir
	if json.Unmarshal(raw, &dirs) != nil {
		return nil
	}
	return NormalizeReferenceDirs(dirs)
}

var (
	ErrTaskCompanyIDsInvalid = errors.New("invalid task company ids")
	ErrTaskCompanyNotFound   = errors.New("task company not found")
)

// NormalizeTaskCompanyIDs validates and deduplicates company IDs preserving order.
func NormalizeTaskCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, min(len(ids), MaxTaskCompanyCount))
	out := make([]int64, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: company id must be positive", ErrTaskCompanyIDsInvalid)
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
		if len(out) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrTaskCompanyIDsInvalid, MaxTaskCompanyCount)
		}
	}
	return out, nil
}

func normalizeHeartbeat(sec int) int { return max(sec, MinPlanHeartbeatSeconds) }

func (d *DB) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return d.CreateTaskWithOptions(description, goal, TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

// TaskCreateOptions contains task data committed atomically with task creation.
type TaskCreateOptions struct {
	Name                 string
	CategoryID           *int64
	SourceTaskIDs        []int64
	CompanyIDs           []int64
	LLMProfileIDs        []int64
	TimeoutSeconds       int
	PlanHeartbeatSeconds int
	PlanQuietMode        *bool
	CoverageEnabled      *bool
	InterceptRules       []TaskInterceptRuleInput
	LLMRotate            *bool
	TargetGate           *bool
	MaxWorkers           int
	RoleLLMProfiles      map[string]int64
	ReferenceDirs        []ReferenceDir
	StopLoss             *StopLossConfig
}

// NormalizeRoleLLMProfiles validates task role keys and positive profile IDs.
func NormalizeRoleLLMProfiles(in map[string]int64) (map[string]int64, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]int64, len(in))
	for k, v := range in {
		if k != "planner" && k != "worker" && k != "mainagent" {
			return nil, fmt.Errorf("unsupported LLM role %q (allowed: planner, worker, mainagent)", k)
		}
		if v == 0 {
			continue
		}
		if v < 0 {
			return nil, fmt.Errorf("invalid profile id %d for role %q", v, k)
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func marshalRoleLLMProfiles(m map[string]int64) string {
	if len(m) == 0 {
		return "{}"
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func unmarshalRoleLLMProfiles(raw []byte) map[string]int64 {
	var m map[string]int64
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return nil
	}
	norm, _ := NormalizeRoleLLMProfiles(m)
	return norm
}

// CreateTaskWithOptions creates an exploration, task, source relations, companies, and LLM chain atomically.
func (d *DB) CreateTaskWithOptions(description, goal string, opts TaskCreateOptions) (*Task, error) {
	if len(opts.SourceTaskIDs) > MaxTaskSourceCount {
		return nil, fmt.Errorf("too many source tasks: got %d, maximum is %d", len(opts.SourceTaskIDs), MaxTaskSourceCount)
	}
	companyIDs, err := NormalizeTaskCompanyIDs(opts.CompanyIDs)
	if err != nil {
		return nil, err
	}
	opts.CompanyIDs = companyIDs
	roleProfiles, err := NormalizeRoleLLMProfiles(opts.RoleLLMProfiles)
	if err != nil {
		return nil, err
	}
	refDirs := NormalizeReferenceDirs(opts.ReferenceDirs)
	var stopLossCfg StopLossConfig
	if opts.StopLoss != nil {
		if stopLossCfg, err = NormalizeStopLossConfig(*opts.StopLoss); err != nil {
			return nil, err
		}
	} else {
		stopLossCfg, _ = NormalizeStopLossConfig(StopLossConfig{})
	}
	originPayload, err := originFactPayload(description, goal)
	if err != nil {
		return nil, err
	}

	var t *Task
	err = withTx(d, func(tx *sql.Tx) error {
		expID, err := queryScalar[int64](tx, `INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`, description, goal)
		if err != nil {
			return err
		}
		if err := execIgnore(tx, `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin) VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload)); err != nil {
			return err
		}
		opts.TimeoutSeconds = max(0, opts.TimeoutSeconds)
		opts.MaxWorkers = max(0, opts.MaxWorkers)
		opts.PlanHeartbeatSeconds = normalizeHeartbeat(opts.PlanHeartbeatSeconds)
		coverageEnabled := opts.CoverageEnabled == nil || *opts.CoverageEnabled
		quietMode := opts.PlanQuietMode == nil || *opts.PlanQuietMode
		rotate := opts.LLMRotate != nil && *opts.LLMRotate
		targetGate := opts.TargetGate != nil && *opts.TargetGate

		var categoryName string
		if opts.CategoryID != nil {
			if *opts.CategoryID <= 0 {
				return fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
			}
			if err := tx.QueryRow(`SELECT name FROM task_categories WHERE id=$1`, *opts.CategoryID).Scan(&categoryName); err != nil {
				if err == sql.ErrNoRows {
					return ErrTaskCategoryNotFound
				}
				return err
			}
		}
		var active *int64
		if len(opts.LLMProfileIDs) > 0 {
			id := opts.LLMProfileIDs[0]
			active = &id
		}
		failoverState := "default"
		if len(opts.LLMProfileIDs) > 0 {
			failoverState = "ready"
		}
		t = &Task{
			Name: opts.Name, CategoryID: opts.CategoryID, CategoryName: categoryName,
			Description: description, Goal: goal, ExplorationID: expID,
			LLMProfileID: active, ActiveLLMProfileID: active,
			LLMProfileIDs: slices.Clone(opts.LLMProfileIDs), SourceTaskIDs: slices.Clone(opts.SourceTaskIDs),
			CompanyIDs: slices.Clone(opts.CompanyIDs), TimeoutSeconds: opts.TimeoutSeconds,
			PlanHeartbeatSeconds: opts.PlanHeartbeatSeconds, PlanQuietMode: quietMode,
			CoverageEnabled: coverageEnabled, LLMRotate: rotate, TargetGate: targetGate,
			MaxWorkers: opts.MaxWorkers, RoleLLMProfiles: roleProfiles,
			ReferenceDirs: slices.Clone(refDirs),
			StopLoss:      stopLossCfg, LLMFailoverState: failoverState,
		}
		// Lock order: insert task with NULL llm_profile_id before insertTaskCompanies (assets)
		// and insertTaskRelations (source tasks) so assets -> tasks -> llm_profiles is preserved.
		if err := tx.QueryRow(`INSERT INTO tasks(name, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, plan_heartbeat_seconds, plan_quiet_mode, coverage_enabled, llm_rotate, target_gate, max_workers, role_llm_profiles, reference_dirs, stop_loss_seconds, stop_loss_tokens, stop_loss_min_findings, stop_loss_min_severity, stop_loss_require_verified, stop_loss_action)
			VALUES ($1,$2,$3,$4,$5,NULL,NULL,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14::jsonb,$15,$16,$17,$18,$19,$20)
			RETURNING id, status, paused, created_at`,
			opts.Name, opts.CategoryID, description, goal, expID, opts.TimeoutSeconds, opts.PlanHeartbeatSeconds, quietMode, coverageEnabled, rotate, targetGate, opts.MaxWorkers, marshalRoleLLMProfiles(roleProfiles), marshalReferenceDirs(refDirs), stopLossCfg.Seconds, stopLossCfg.Tokens, stopLossCfg.MinFindings, stopLossCfg.MinSeverity, stopLossCfg.RequireVerified, stopLossCfg.Action).
			Scan(&t.ID, &t.Status, &t.Paused, &t.CreatedAt); err != nil {
			return err
		}
		if err := insertTaskCompanies(tx, t.ID, opts.CompanyIDs); err != nil {
			return err
		}
		if err := insertTaskRelations(tx, t.ID, opts.SourceTaskIDs); err != nil {
			return err
		}
		if err := insertTaskLLMProfiles(tx, t.ID, opts.LLMProfileIDs); err != nil {
			return err
		}
		if err := lockRoleLLMProfiles(tx, roleProfiles); err != nil {
			return err
		}
		if active != nil {
			if err := execIgnore(tx, `UPDATE tasks SET llm_profile_id=$2, active_llm_profile_id=$2 WHERE id=$1`, t.ID, active); err != nil {
				return err
			}
		}
		return insertTaskInterceptRules(tx, t.ID, opts.InterceptRules)
	})
	if err != nil {
		return nil, err
	}
	d.BumpGraphVersion()
	return t, nil
}

func insertTaskCompanies(tx *sql.Tx, taskID int64, companyIDs []int64) error {
	if len(companyIDs) == 0 {
		return nil
	}
	// Exclusive advisory lock prevents AB-BA deadlocks with concurrent asset upserts.
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	inserted, err := queryScalar[int](tx, `
WITH requested(company_id, position) AS (
    SELECT company_id, position FROM unnest($2::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason)
    SELECT $1, 'company', companies.id, 'manual', 'associated with company at task creation'
    FROM requested JOIN companies ON companies.id=requested.company_id ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted`, taskID, companyIDs)
	if err != nil {
		return err
	}
	if inserted != len(companyIDs) {
		return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
	}
	if err := execIgnore(tx, `UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids, $1) END WHERE company_id=ANY($2::bigint[])`, taskID, companyIDs); err != nil {
		return err
	}
	return execIgnore(tx, `INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
		SELECT $1, asset.id, $3, 'associated with company at task creation: ' || company.name
		FROM assets asset JOIN companies company ON company.id=asset.company_id
		WHERE asset.company_id=ANY($2::bigint[]) AND $1=ANY(asset.task_ids)
		ON CONFLICT (task_id, asset_id) DO UPDATE SET source=EXCLUDED.source, source_summary=EXCLUDED.source_summary, source_node_id=NULL`, taskID, companyIDs, taskCompanyAssetSource)
}

func insertTaskRelations(tx *sql.Tx, taskID int64, sourceIDs []int64) error {
	if len(sourceIDs) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(sourceIDs))
	sortedIDs := make([]int64, 0, len(sourceIDs))
	for _, sourceID := range sourceIDs {
		if sourceID <= 0 || sourceID == taskID || seen[sourceID] {
			return fmt.Errorf("invalid or duplicate source task id %d", sourceID)
		}
		seen[sourceID] = true
		sortedIDs = append(sortedIDs, sourceID)
	}
	slices.Sort(sortedIDs)
	// Lock live source tasks in ascending id order to match DeleteProfile.
	lockedIDs, err := queryScalars[int64](tx, `SELECT id FROM tasks WHERE id = ANY($1::bigint[]) AND deleted_at IS NULL ORDER BY id FOR KEY SHARE`, sortedIDs)
	if err != nil {
		return err
	}
	locked := make(map[int64]bool, len(lockedIDs))
	for _, id := range lockedIDs {
		locked[id] = true
	}
	for _, sourceID := range sourceIDs {
		if !locked[sourceID] {
			return fmt.Errorf("source task %d not found", sourceID)
		}
		n, err := execAffected(tx, `INSERT INTO task_relations(task_id, source_task_id) SELECT $1, id FROM tasks WHERE id=$2 AND deleted_at IS NULL`, taskID, sourceID)
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("source task %d not found", sourceID)
		}
	}
	return nil
}

func insertTaskLLMProfiles(tx *sql.Tx, taskID int64, profileIDs []int64) error {
	seen := map[int64]bool{}
	for pos, pid := range profileIDs {
		if pid <= 0 || seen[pid] {
			return fmt.Errorf("invalid or duplicate LLM profile id %d", pid)
		}
		seen[pid] = true
		if err := execIgnore(tx, `INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)`, taskID, pid, pos); err != nil {
			return err
		}
	}
	return nil
}

const taskCols = `id, COALESCE(name,''), category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, queued, queued_at, COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(end_reason,''), COALESCE(active_run_seconds,0), run_segment_started_at, COALESCE(stop_loss_seconds,0), COALESCE(stop_loss_tokens,0), COALESCE(stop_loss_min_findings,1), COALESCE(stop_loss_min_severity,''), COALESCE(stop_loss_require_verified,false), COALESCE(NULLIF(stop_loss_action,''),'stop'), COALESCE(stop_loss_base_seconds,0), COALESCE(stop_loss_base_tokens,0), stop_loss_checked_at, COALESCE(stop_loss_trigger_metric,''), COALESCE(timeout_seconds,0), COALESCE(plan_heartbeat_seconds,300), COALESCE(plan_quiet_mode,true), COALESCE(coverage_enabled,true), COALESCE(llm_rotate,false), first_run_at, deadline_at, target_gate, COALESCE(max_workers,0), COALESCE(role_llm_profiles,'{}'::jsonb), COALESCE(engagement_charter,'{}'::jsonb), COALESCE(reference_dirs,'[]'::jsonb)`

func scanTask(sc rowScanner) (*Task, error) {
	var t Task
	var rawRoleProfiles, rawCharter, rawRefDirs []byte
	if err := sc.Scan(&t.ID, &t.Name, &t.CategoryID, &t.CategoryName, &t.Description, &t.Goal, &t.ExplorationID, &t.Status, &t.Paused, &t.Queued, &t.QueuedAt, &t.QueueMode, &t.LLMProfileID, &t.ActiveLLMProfileID, &t.ParentRef, &t.PinnedAt, &t.CreatedAt, &t.CompletedAt, &t.EndReason, &t.ActiveRunSeconds, &t.RunSegmentStartedAt, &t.StopLoss.Seconds, &t.StopLoss.Tokens, &t.StopLoss.MinFindings, &t.StopLoss.MinSeverity, &t.StopLoss.RequireVerified, &t.StopLoss.Action, &t.StopLossBaseSeconds, &t.StopLossBaseTokens, &t.StopLossCheckedAt, &t.StopLossTriggerMetric, &t.TimeoutSeconds, &t.PlanHeartbeatSeconds, &t.PlanQuietMode, &t.CoverageEnabled, &t.LLMRotate, &t.FirstRunAt, &t.DeadlineAt, &t.TargetGate, &t.MaxWorkers, &rawRoleProfiles, &rawCharter, &rawRefDirs); err != nil {
		return nil, err
	}
	t.RoleLLMProfiles = unmarshalRoleLLMProfiles(rawRoleProfiles)
	t.EngagementCharter = unmarshalEngagementCharter(rawCharter)
	t.ReferenceDirs = unmarshalReferenceDirs(rawRefDirs)
	t.Pinned = t.PinnedAt != nil
	return &t, nil
}

func (d *DB) UpdateTaskEngagementCharter(id int64, charter EngagementCharter) error {
	return execIgnore(d, `UPDATE tasks SET engagement_charter=$2::jsonb WHERE id=$1 AND deleted_at IS NULL`, id, marshalEngagementCharter(charter))
}

func (d *DB) UpdateTaskMaxWorkers(id int64, maxWorkers int) error {
	if maxWorkers < 0 {
		return fmt.Errorf("max_workers must be >= 0")
	}
	return execIgnore(d, `UPDATE tasks SET max_workers=$2 WHERE id=$1 AND deleted_at IS NULL`, id, maxWorkers)
}

func lockRoleLLMProfiles(tx *sql.Tx, roles map[string]int64) error {
	if len(roles) == 0 {
		return nil
	}
	seen := make(map[int64]struct{}, len(roles))
	ids := make([]int64, 0, len(roles))
	for _, id := range roles {
		if id <= 0 {
			return fmt.Errorf("invalid LLM profile id %d", id)
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	found, err := queryScalars[int64](tx, `SELECT id FROM llm_profiles WHERE id = ANY($1::bigint[]) ORDER BY id FOR KEY SHARE`, ids)
	if err != nil {
		return err
	}
	if len(found) < len(ids) {
		return ErrLLMProfileNotFound
	}
	return nil
}

// UpdateTaskRoleLLMProfiles persists per-role LLM overrides in tasks -> llm_profiles lock order.
func (d *DB) UpdateTaskRoleLLMProfiles(id int64, roles map[string]int64) (map[string]int64, error) {
	norm, err := NormalizeRoleLLMProfiles(roles)
	if err != nil {
		return nil, err
	}
	err = withTx(d, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(new(int64)); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("task %d not found", id)
			}
			return err
		}
		if err := lockRoleLLMProfiles(tx, norm); err != nil {
			return err
		}
		return execIgnore(tx, `UPDATE tasks SET role_llm_profiles=$2::jsonb, llm_chain_revision=llm_chain_revision+1 WHERE id=$1 AND deleted_at IS NULL`, id, marshalRoleLLMProfiles(norm))
	})
	if err != nil {
		return nil, err
	}
	return norm, nil
}

func (d *DB) SetParentRef(id int64, parentRef string) error {
	return execIgnore(d, `UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1`, id, parentRef)
}

// ListTasks returns alive tasks (pinned first, then newest).
func (d *DB) ListTasks() ([]*Task, error) {
	out, err := querySlice(d, scanTask, `SELECT `+taskCols+` FROM tasks WHERE deleted_at IS NULL ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC`)
	if err != nil {
		return nil, err
	}
	if err := d.hydrateTasksContext(out); err != nil {
		return nil, err
	}
	return out, nil
}

// TaskPatch updates task list metadata without changing execution state.
type TaskPatch struct {
	Name          *string
	Pinned        *bool
	PlanQuietMode *bool
	TargetGate    *bool
}

func (d *DB) UpdateTask(id int64, patch TaskPatch) (*Task, error) {
	task, err := scanTask(d.QueryRow(`UPDATE tasks SET
		name = CASE WHEN $2::boolean THEN $3 ELSE name END,
		pinned_at = CASE WHEN $4::boolean IS NULL THEN pinned_at WHEN $4::boolean THEN COALESCE(pinned_at, now()) ELSE NULL END,
		plan_quiet_mode = CASE WHEN $5::boolean THEN $6 ELSE plan_quiet_mode END,
		target_gate = CASE WHEN $7::boolean THEN $8 ELSE target_gate END
	WHERE id=$1 AND deleted_at IS NULL RETURNING `+taskCols, id, patch.Name != nil, patch.Name, patch.Pinned, patch.PlanQuietMode != nil, patch.PlanQuietMode, patch.TargetGate != nil, patch.TargetGate))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return task, err
}

func originFactPayload(description, goal string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"summary":     "Task origin: " + description + "; Goal: " + goal,
		"description": description,
		"goal":        goal,
	})
}

// UpdateTaskTexts updates description and goal across tasks, explorations, and origin fact.
func (d *DB) UpdateTaskTexts(id int64, description, goal string) error {
	originPayload, err := originFactPayload(description, goal)
	if err != nil {
		return err
	}
	updated := false
	err = withTx(d, func(tx *sql.Tx) error {
		expID, err := queryScalar[int64](tx, `UPDATE tasks SET description=$2, goal=$3 WHERE id=$1 AND deleted_at IS NULL RETURNING exploration_id`, id, description, goal)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		updated = true
		if err := execIgnore(tx, `UPDATE explorations SET description=$2, goal=$3 WHERE id=$1`, expID, description, goal); err != nil {
			return err
		}
		return execIgnore(tx, `UPDATE exploration_nodes SET payload = COALESCE(payload, '{}'::jsonb) || $2::jsonb, content_version = content_version + 1 WHERE exploration_id=$1 AND kind='fact' AND state='origin'`, expID, string(originPayload))
	})
	if err == nil && updated {
		d.BumpGraphVersion()
	}
	return err
}

// GetTask returns one alive task (nil if not found/deleted).
func (d *DB) GetTask(id int64) (*Task, error) {
	t, err := scanTask(d.QueryRow(`SELECT `+taskCols+` FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := d.hydrateTaskContext(t); err != nil {
		return nil, err
	}
	return t, nil
}

func (d *DB) SetPaused(id int64, paused bool) error {
	return execIgnore(d, `UPDATE tasks SET paused=$1 WHERE id=$2`, paused, id)
}

func (d *DB) Enqueue(id int64, mode string) error {
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	return execIgnore(d, `UPDATE tasks SET queued=true,
		queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		queue_mode=CASE WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap' ELSE 'resume' END
		WHERE id=$1`, id, mode)
}

func (d *DB) Dequeue(id int64, clearMode bool) error {
	return execIgnore(d, `UPDATE tasks SET queued=false, queued_at=NULL, queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END WHERE id=$1`, id, clearMode)
}

func (d *DB) SetQueued(id int64, queued bool) error {
	if queued {
		return d.Enqueue(id, "bootstrap")
	}
	return d.Dequeue(id, true)
}

func (d *DB) SetStatus(id int64, status string) error {
	return execIgnore(d, `UPDATE tasks SET status = $1,
		completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END,
		end_reason = CASE WHEN $1 IN ('done','failed','timeout') THEN end_reason ELSE '' END,
		active_run_seconds = CASE WHEN $1 IN ('done','failed','timeout')
			THEN active_run_seconds + COALESCE(GREATEST(0, EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint), 0)
			ELSE active_run_seconds END,
		run_segment_started_at = CASE
			WHEN $1 IN ('done','failed','timeout') THEN NULL
			WHEN $1 = 'running' AND NOT paused AND NOT queued THEN COALESCE(run_segment_started_at, now())
			ELSE NULL END
		WHERE id = $2`, status, id)
}

func (d *DB) SetTerminalStatusGuarded(id int64, status, endReason string) (bool, error) {
	n, err := execAffected(d, `UPDATE tasks SET status = $1, completed_at = COALESCE(completed_at, now()), end_reason = $3,
		active_run_seconds = active_run_seconds + COALESCE(GREATEST(0, EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint), 0),
		run_segment_started_at = NULL
		WHERE id = $2 AND status NOT IN ('done','failed','timeout')`, status, id, endReason)
	return n > 0, err
}

func (d *DB) ClearRunEndReason(id int64) error {
	return execIgnore(d, `UPDATE tasks SET end_reason='' WHERE id=$1 AND end_reason<>'' AND status NOT IN ('done','failed','timeout')`, id)
}

func (d *DB) StampFirstRun(id int64, timeoutSeconds int) (*time.Time, error) {
	return queryScalar[*time.Time](d, `UPDATE tasks SET
		first_run_at = COALESCE(first_run_at, now()),
		deadline_at = CASE WHEN first_run_at IS NOT NULL THEN deadline_at WHEN $2 > 0 THEN now() + make_interval(secs => $2) ELSE NULL END,
		run_segment_started_at = CASE WHEN paused OR queued THEN NULL ELSE COALESCE(run_segment_started_at, now()) END
		WHERE id = $1 RETURNING deadline_at`, id, timeoutSeconds)
}

func (d *DB) DeleteTask(id int64) error {
	_, err := d.DeleteTaskCascade(id, false, false)
	return err
}

func (d *DB) DeleteTaskCascade(id int64, deleteAssets, deleteFindings bool, deleteLLMRecords ...bool) (TaskDeleteResult, error) {
	return d.DeleteTaskCascadePrepared(id, deleteAssets, deleteFindings, len(deleteLLMRecords) > 0 && deleteLLMRecords[0], nil)
}

// DeleteTaskCascadePrepared coordinates optional external deletion with PostgreSQL task cascade.
func (d *DB) DeleteTaskCascadePrepared(id int64, deleteAssets, deleteFindings, deleteLLMRecords bool, prepare func(TaskDeletePreparation) error) (TaskDeleteResult, error) {
	var result TaskDeleteResult
	deleted := false
	err := withTx(d, func(tx *sql.Tx) error {
		// Lock order: companyScopeMutationLock (shared) -> assets/exploration_anchors -> tasks -> intercept_pending -> target_pins.
		if err := lockCompanyScopeRead(tx); err != nil {
			return err
		}
		if deleteAssets || prepare != nil {
			if err := execIgnore(tx, `LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
				return err
			}
		} else {
			if err := execIgnore(tx, `LOCK TABLE assets, exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
				return err
			}
		}
		expID, err := queryScalar[int64](tx, `SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE`, id)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		deleted = true
		if prepare != nil {
			hosts, err := hostsForTaskDeletion(tx, id, expID)
			if err != nil {
				return err
			}
			if err := prepare(TaskDeletePreparation{ExplorationID: expID, TrafficHosts: hosts}); err != nil {
				return err
			}
		}
		if deleteAssets {
			if result.AssetsDeleted, err = execAffected(tx, `
WITH candidate_assets AS (
  SELECT id FROM assets WHERE task_ids @> ARRAY[$1]::bigint[]
  UNION
  SELECT ea.asset_id FROM exploration_anchors ea JOIN exploration_nodes n ON n.id=ea.node_id WHERE n.exploration_id=$2
), deletable AS (
  SELECT a.id FROM assets a JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids))
    AND NOT EXISTS (SELECT 1 FROM exploration_anchors ea JOIN exploration_nodes n ON n.id=ea.node_id JOIN tasks t ON t.exploration_id=n.exploration_id WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL)
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id`, id, expID); err != nil {
				return err
			}
		}
		if result.AssetsDetached, err = execAffected(tx, `UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE task_ids @> ARRAY[$1]::bigint[]`, id); err != nil {
			return err
		}
		if deleteFindings {
			if result.FindingsDeleted, err = execAffected(tx, `DELETE FROM findings WHERE task_id = $1`, id); err != nil {
				return err
			}
		}
		if deleteLLMRecords {
			if result.LLMRecordsDeleted, err = execAffected(tx, `DELETE FROM llm_records WHERE task_id=$1`, strconv.FormatInt(id, 10)); err != nil {
				return err
			}
		}
		if err := settleTaskTargetRequests(tx, id); err != nil {
			return err
		}
		if err := revokeTaskPins(tx, id); err != nil {
			return err
		}
		for _, q := range []struct {
			sql string
			arg any
		}{
			{`DELETE FROM pending_chat_turns WHERE task_id=$1`, id},
			{`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID},
			{`DELETE FROM llm_context WHERE task_id=$1`, strconv.FormatInt(id, 10)},
			{`DELETE FROM tasks WHERE id=$1`, id},
			{`DELETE FROM explorations WHERE id=$1`, expID},
		} {
			if err := execIgnore(tx, q.sql, q.arg); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && deleted {
		d.BumpGraphVersion()
	}
	return result, err
}
