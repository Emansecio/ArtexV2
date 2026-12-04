package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// EngagementCharter stores structured, operator-declared engagement metadata
// extracted at round 0 (program, authorization basis, scope, bounds, objectives)
// so planner and worker prompts stay concise and unambiguous without repeating
// noisy free-text task descriptions.
type EngagementCharter struct {
	Program            string   `json:"program,omitempty"`
	AuthorizationBasis string   `json:"authorization_basis,omitempty"`
	InScope            []string `json:"in_scope,omitempty"`
	OutOfScope         []string `json:"out_of_scope,omitempty"`
	TestingBounds      []string `json:"testing_bounds,omitempty"`
	Objectives         []string `json:"objectives,omitempty"`
}

// IsEmpty reports whether no charter field has been populated.
func (c EngagementCharter) IsEmpty() bool {
	return strings.TrimSpace(c.Program) == "" &&
		strings.TrimSpace(c.AuthorizationBasis) == "" &&
		len(c.InScope) == 0 &&
		len(c.OutOfScope) == 0 &&
		len(c.TestingBounds) == 0 &&
		len(c.Objectives) == 0
}

// Normalize trims, deduplicates, and bounds every field of the charter so
// prompt injection stays concise and deterministic.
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
	return EngagementCharter{
		Program:            trimCap(c.Program),
		AuthorizationBasis: trimCap(c.AuthorizationBasis),
		InScope:            normList(c.InScope),
		OutOfScope:         normList(c.OutOfScope),
		TestingBounds:      normList(c.TestingBounds),
		Objectives:         normList(c.Objectives),
	}
}

func unmarshalEngagementCharter(raw []byte) *EngagementCharter {
	if len(raw) == 0 {
		return nil
	}
	var c EngagementCharter
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil
	}
	c = c.Normalize()
	if c.IsEmpty() {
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
	ID            int64      `json:"id"`
	Name          string     `json:"name"` // optional task name; empty=unnamed
	CategoryID    *int64     `json:"category_id,omitempty"`
	CategoryName  string     `json:"category_name,omitempty"`
	Pinned        bool       `json:"pinned"`
	PinnedAt      *time.Time `json:"pinned_at,omitempty"`
	Description   string     `json:"description"`
	Goal          string     `json:"goal"`
	ExplorationID int64      `json:"exploration_id"`
	Status        string     `json:"status"`
	Paused        bool       `json:"paused"`
	Queued        bool       `json:"queued"`
	QueuedAt      *time.Time `json:"queued_at,omitempty"`
	QueueMode     string     `json:"queue_mode,omitempty"`
	LLMProfileID  *int64     `json:"llm_profile_id,omitempty"`
	// Task-level ordered LLM chain. LLMProfileID remains the compatibility alias
	// for ActiveLLMProfileID while older API clients still send one profile id.
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ReadyLLMProfileIDs []int64 `json:"-"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	// LLMRotate: per-intent chain-head rotation switch (#85); false = classic
	// ordered failover from the active head.
	LLMRotate bool `json:"llm_rotate"`
	// MaxWorkers is the per-task parallel worker override: 0 = inherit global
	// setting (m.Workers()); >= 1 = explicit count without an artificial upper cap.
	MaxWorkers int `json:"max_workers"`
	// RoleLLMProfiles maps canonical task roles ("planner", "worker", "mainagent")
	// to explicit llm_profiles.id overrides for this task.
	RoleLLMProfiles   map[string]int64   `json:"role_llm_profiles,omitempty"`
	EngagementCharter *EngagementCharter `json:"engagement_charter,omitempty"`
	SourceTaskIDs   []int64          `json:"source_task_ids,omitempty"`
	CompanyIDs    []int64    `json:"company_ids,omitempty"`
	ParentRef     string     `json:"parent_ref,omitempty"` // parent task id (recorded by orchestration spawn; empty=top level)
	CreatedAt             time.Time      `json:"created_at"`
	CompletedAt           *time.Time     `json:"completed_at,omitempty"` // when it entered a terminal state (done/failed/timeout); nil for non-terminal
	EndReason             string         `json:"end_reason,omitempty"`
	ActiveRunSeconds      int64          `json:"active_run_seconds"`
	RunSegmentStartedAt   *time.Time     `json:"run_segment_started_at,omitempty"`
	StopLoss              StopLossConfig `json:"stop_loss"`
	StopLossBaseSeconds   int64          `json:"stop_loss_base_seconds"`
	StopLossBaseTokens    int64          `json:"stop_loss_base_tokens"`
	StopLossCheckedAt     *time.Time     `json:"stop_loss_checked_at,omitempty"`
	StopLossTriggerMetric string         `json:"stop_loss_trigger_metric,omitempty"`
	// Task-level timeout (see the task-level timeout and wrap-up design doc).
	TimeoutSeconds int        `json:"timeout_seconds"`        // 0=no time limit
	FirstRunAt     *time.Time `json:"first_run_at,omitempty"` // when it first actually started running (not created_at); nil=not yet run
	DeadlineAt     *time.Time `json:"deadline_at,omitempty"`  // = first_run_at + timeout_seconds, shifted forward by paused intervals on resume; nil=unlimited or not yet run
	// planner heartbeat trigger interval (seconds): when this much time has passed since the
	// last plan round ended / the task started, with no trigger in between → trigger a round.
	// Floor = default = 300 (5min); anything lower is raised to 300 (normalized in CreateTask). See docs/planner-trigger-impl-plan.md
	PlanHeartbeatSeconds int `json:"plan_heartbeat_seconds"`
	// PlanQuietMode gates the planner quiet-mode (#86): edge-triggered rounds
	// are skipped while work is in flight and the open-goal set is unchanged.
	PlanQuietMode bool `json:"plan_quiet_mode"`
	// TargetGate is the per-task opt-in of the approval gate for asset targets.
	// false (default) = no gate, behaviour unchanged.
	TargetGate bool `json:"target_gate"`
	// CoverageEnabled is the master switch of the "asset coverage" feature (default true). When false:
	// do not compute/show test coverage, do not auto-accumulate task_scope (source=auto), do not open
	// add_task_scope/list_untested_assets to the agent, and do not inject the coverage block into the
	// situation view (the scope field is still kept). company associations (task_scope kind=company)
	// are unrelated to this switch and never affected. See db/task_scope.go.
	CoverageEnabled bool `json:"coverage_enabled"`
}

// TaskDeleteResult reports optional related-data cleanup performed in the same
// transaction as the task/exploration delete.
type TaskDeleteResult struct {
	AssetsDeleted     int64
	AssetsDetached    int64
	FindingsDeleted   int64
	LLMRecordsDeleted int64
}

// TaskDeletePreparation is produced inside the PostgreSQL deletion transaction
// after asset and anchor writers have been excluded. Prepare callbacks may use
// TrafficHosts to stage an external traffic deletion before PostgreSQL commits.
type TaskDeletePreparation struct {
	ExplorationID int64
	TrafficHosts  []string
}

// IsTerminal reports whether a task status is a terminal (finished) state.
// Single source of truth, replacing the scattered hard-coded done/failed checks.
func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

// CreateTask creates an exploration + task in one transaction and returns the task.
// timeoutSeconds is the task-level wall-clock budget (0 = no limit); deadline_at is
// stamped later at first real run (see engine), not here.
// MinPlanHeartbeatSeconds is the floor of the planner heartbeat interval = default = 10min.
// Anything below it (including a missing 0 / negative / misconfigured small value) is
// raised to 10min, to avoid hammering the planner.
const MinPlanHeartbeatSeconds = 600

// MaxTaskSourceCount bounds the amount of live inherited context one task can
// pull into every planner/main-agent prompt. Inheritance is intentionally direct
// only; keeping the fan-in bounded also prevents a single create request from
// multiplying graph and asset-context queries without limit.
const MaxTaskSourceCount = 8

// MaxTaskCompanyCount bounds the number of company asset scopes attached to a
// task. Company scopes are prompt context, and their currently attributed
// assets are snapshotted into the task at creation time.
const MaxTaskCompanyCount = 32

const taskCompanyAssetSource = "company"

var (
	ErrTaskCompanyIDsInvalid = errors.New("invalid task company ids")
	ErrTaskCompanyNotFound   = errors.New("task company not found")
)

// NormalizeTaskCompanyIDs validates IDs and removes duplicates while retaining
// the user's first-seen order.
func NormalizeTaskCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, min(len(ids), MaxTaskCompanyCount))
	normalized := make([]int64, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: company id must be positive", ErrTaskCompanyIDsInvalid)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrTaskCompanyIDsInvalid, MaxTaskCompanyCount)
		}
	}
	return normalized, nil
}

func normalizeHeartbeat(sec int) int {
	if sec < MinPlanHeartbeatSeconds {
		return MinPlanHeartbeatSeconds
	}
	return sec
}

func (d *DB) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return d.CreateTaskWithOptions(description, goal, TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

// TaskCreateOptions contains the task data that must be committed atomically
// with the task/exploration row.
type TaskCreateOptions struct {
	Name                 string // optional task name; empty=unnamed
	CategoryID           *int64
	SourceTaskIDs        []int64
	CompanyIDs           []int64
	LLMProfileIDs        []int64
	TimeoutSeconds       int
	PlanHeartbeatSeconds int
	// PlanQuietMode is the per-task quiet-mode switch; nil = default on (#86).
	PlanQuietMode *bool
	// CoverageEnabled is the "asset coverage" feature switch; nil=default on (true), letting
	// creation paths that do not care about the switch (orchestration spawn, old API) keep the
	// original behavior. Only web task creation can explicitly pass false to turn it off.
	CoverageEnabled *bool
	// InterceptRules are task-level asset interception rules, written into task_intercept_rules in the same transaction as the task at creation.
	InterceptRules []TaskInterceptRuleInput
	// LLMRotate enables per-intent round-robin rotation of the task's LLM chain
	// heads (#85): each claimed worker intent runs on the next profile in the
	// chain instead of the single active head. nil = off (default), preserving
	// the ordered-failover semantics.
	LLMRotate *bool
	// TargetGate opts the task into the approval gate for asset targets; nil = off.
	TargetGate *bool
	// MaxWorkers sets the per-task parallel worker count (0 = inherit global, >= 1 = explicit).
	MaxWorkers int
	// RoleLLMProfiles maps task roles ("planner", "worker", "mainagent") to profile IDs.
	RoleLLMProfiles map[string]int64
	// StopLoss configures result-based stop-loss thresholds for the task; nil uses default disabled config.
	StopLoss *StopLossConfig
}

// NormalizeRoleLLMProfiles keeps only supported task role keys with positive
// profile IDs, returning nil when empty so JSONB serializes cleanly as {}.
func NormalizeRoleLLMProfiles(in map[string]int64) (map[string]int64, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]int64, len(in))
	for k, v := range in {
		switch k {
		case "planner", "worker", "mainagent":
		default:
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
	if len(raw) == 0 {
		return nil
	}
	var m map[string]int64
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	norm, err := NormalizeRoleLLMProfiles(m)
	if err != nil {
		return nil
	}
	return norm
}

// CreateTaskWithOptions creates an exploration, task, direct source relations,
// and the ordered task LLM chain in one transaction.
func (d *DB) CreateTaskWithOptions(description, goal string, opts TaskCreateOptions) (*Task, error) {
	if len(opts.SourceTaskIDs) > MaxTaskSourceCount {
		return nil, fmt.Errorf("too many source tasks: got %d, maximum is %d", len(opts.SourceTaskIDs), MaxTaskSourceCount)
	}
	companyIDs, err := NormalizeTaskCompanyIDs(opts.CompanyIDs)
	if err != nil {
		return nil, err
	}
	opts.CompanyIDs = companyIDs
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`, description, goal).Scan(&expID); err != nil {
		return nil, err
	}
	// origin fact: the exploration graph's root, a KindFact node (state='origin')
	// holding the original task description. Goals/intents/findings descend from
	// it, and the seeded target asset is anchored to it as lineage (the asset graph
	// is global and shared, not isolated per task). Being a fact (not a special 'begin' kind) lets every
	// intent uniformly connect to a fact node, including the first ones.
	originPayload, err := originFactPayload(description, goal)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload)); err != nil {
		return nil, err
	}
	if opts.TimeoutSeconds < 0 {
		opts.TimeoutSeconds = 0
	}
	if opts.MaxWorkers < 0 {
		opts.MaxWorkers = 0
	}
	roleProfiles, err := NormalizeRoleLLMProfiles(opts.RoleLLMProfiles)
	if err != nil {
		return nil, err
	}
	opts.PlanHeartbeatSeconds = normalizeHeartbeat(opts.PlanHeartbeatSeconds)
	coverageEnabled := opts.CoverageEnabled == nil || *opts.CoverageEnabled
	var categoryName string
	if opts.CategoryID != nil {
		if *opts.CategoryID <= 0 {
			return nil, fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
		}
		if err := tx.QueryRow(`SELECT name FROM task_categories WHERE id=$1`, *opts.CategoryID).Scan(&categoryName); err != nil {
			if err == sql.ErrNoRows {
				return nil, ErrTaskCategoryNotFound
			}
			return nil, err
		}
	}
	var active *int64
	if len(opts.LLMProfileIDs) > 0 {
		id := opts.LLMProfileIDs[0]
		active = &id
	}
	quietMode := true
	if opts.PlanQuietMode != nil {
		quietMode = *opts.PlanQuietMode
	}
	var stopLossCfg StopLossConfig
	if opts.StopLoss != nil {
		stopLossCfg, err = NormalizeStopLossConfig(*opts.StopLoss)
		if err != nil {
			return nil, err
		}
	} else {
		stopLossCfg, _ = NormalizeStopLossConfig(StopLossConfig{})
	}
	t := &Task{
		Name: opts.Name, CategoryID: opts.CategoryID, CategoryName: categoryName,
		Description: description, Goal: goal, ExplorationID: expID,
		LLMProfileID: active, ActiveLLMProfileID: active,
		LLMProfileIDs:  append([]int64(nil), opts.LLMProfileIDs...),
		SourceTaskIDs:  append([]int64(nil), opts.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), opts.CompanyIDs...),
		TimeoutSeconds: opts.TimeoutSeconds, PlanHeartbeatSeconds: opts.PlanHeartbeatSeconds,
		PlanQuietMode:   quietMode,
		CoverageEnabled: coverageEnabled,
		StopLoss:        stopLossCfg,
	}
	rotate := false
	if opts.LLMRotate != nil {
		rotate = *opts.LLMRotate
	}
	t.LLMRotate = rotate
	t.TargetGate = opts.TargetGate != nil && *opts.TargetGate
	t.MaxWorkers = opts.MaxWorkers
	t.RoleLLMProfiles = roleProfiles
	// Insert the task row with NULL llm_profile_id / active_llm_profile_id first
	// so no llm_profiles FOR KEY SHARE lock is taken before insertTaskCompanies
	// (assets) and insertTaskRelations (source tasks). This preserves the
	// canonical assets -> tasks -> llm_profiles lock order against DeleteProfile
	// and DeleteTaskCascadePrepared.
	if err := tx.QueryRow(`
INSERT INTO tasks(name, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, plan_heartbeat_seconds, plan_quiet_mode, coverage_enabled, llm_rotate, target_gate, max_workers, role_llm_profiles, stop_loss_seconds, stop_loss_tokens, stop_loss_min_findings, stop_loss_min_severity, stop_loss_require_verified, stop_loss_action)
VALUES ($1,$2,$3,$4,$5,NULL,NULL,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16,$17,$18,$19)
RETURNING id, status, paused, created_at`, opts.Name, opts.CategoryID, description, goal, expID, opts.TimeoutSeconds, opts.PlanHeartbeatSeconds, quietMode, coverageEnabled, rotate, t.TargetGate, t.MaxWorkers, marshalRoleLLMProfiles(roleProfiles), stopLossCfg.Seconds, stopLossCfg.Tokens, stopLossCfg.MinFindings, stopLossCfg.MinSeverity, stopLossCfg.RequireVerified, stopLossCfg.Action).Scan(&t.ID, &t.Status, &t.Paused, &t.CreatedAt); err != nil {
		return nil, err
	}
	// Run insertTaskCompanies (which updates assets) before insertTaskRelations
	// (which takes FOR KEY SHARE on source tasks) to preserve the canonical
	// assets -> tasks lock order against DeleteTaskCascadePrepared and
	// CompleteTaskArchive.
	if err := insertTaskCompanies(tx, t.ID, opts.CompanyIDs); err != nil {
		return nil, err
	}
	if err := insertTaskRelations(tx, t.ID, opts.SourceTaskIDs); err != nil {
		return nil, err
	}
	if err := insertTaskLLMProfiles(tx, t.ID, opts.LLMProfileIDs); err != nil {
		return nil, err
	}
	if err := lockRoleLLMProfiles(tx, roleProfiles); err != nil {
		return nil, err
	}
	if active != nil {
		if _, err := tx.Exec(`UPDATE tasks SET llm_profile_id=$2, active_llm_profile_id=$2 WHERE id=$1`, t.ID, active); err != nil {
			return nil, err
		}
	}
	if err := insertTaskInterceptRules(tx, t.ID, opts.InterceptRules); err != nil {
		return nil, err
	}
	if len(opts.LLMProfileIDs) == 0 {
		t.LLMFailoverState = "default"
	} else {
		t.LLMFailoverState = "ready"
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	d.BumpGraphVersion()
	return t, nil
}

func insertTaskCompanies(tx *sql.Tx, taskID int64, companyIDs []int64) error {
	if len(companyIDs) == 0 {
		return nil
	}
	// Company scope edits rebuild assets.company_id. Serialize the creation-time
	// snapshot with those edits so the task sees one committed attribution state.
	// Use the exclusive advisory lock because the bulk UPDATE on assets below
	// locks rows in heap/index order rather than AssetStore's canonical row-lock
	// order, preventing AB-BA deadlocks with concurrent asset upserts.
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	var inserted int
	err := tx.QueryRow(`
WITH requested(company_id, position) AS (
    SELECT company_id, position
    FROM unnest($2::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason)
    SELECT $1, 'company', companies.id, 'manual', 'associated with company at task creation'
    FROM requested
    JOIN companies ON companies.id=requested.company_id
    ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted`, taskID, companyIDs).Scan(&inserted)
	if err != nil {
		return err
	}
	if inserted != len(companyIDs) {
		return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
	}

	// Updating task_ids fires sync_task_asset_links, which first creates generic
	// source rows. The provenance upsert must therefore run afterwards so the
	// company name and creation-time reason remain visible to operators.
	if _, err := tx.Exec(`
UPDATE assets
SET task_ids=CASE
    WHEN $1=ANY(task_ids) THEN task_ids
    ELSE array_append(task_ids, $1)
END
WHERE company_id=ANY($2::bigint[])`, taskID, companyIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, asset.id, $3, 'associated with company at task creation: ' || company.name
FROM assets asset
JOIN companies company ON company.id=asset.company_id
WHERE asset.company_id=ANY($2::bigint[])
  AND $1=ANY(asset.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=NULL`, taskID, companyIDs, taskCompanyAssetSource); err != nil {
		return err
	}
	return nil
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
	// Pre-lock live source tasks in ascending id order so concurrent DeleteProfile
	// (which locks referencing tasks ORDER BY id FOR UPDATE) cannot deadlock on
	// unsorted SourceTaskIDs.
	rows, err := tx.Query(`SELECT id FROM tasks WHERE id = ANY($1::bigint[]) AND deleted_at IS NULL ORDER BY id FOR KEY SHARE`, sortedIDs)
	if err != nil {
		return err
	}
	locked := make(map[int64]bool, len(sortedIDs))
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		locked[id] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, sourceID := range sourceIDs {
		if !locked[sourceID] {
			return fmt.Errorf("source task %d not found", sourceID)
		}
		res, err := tx.Exec(`INSERT INTO task_relations(task_id, source_task_id)
SELECT $1, id FROM tasks WHERE id=$2 AND deleted_at IS NULL`, taskID, sourceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("source task %d not found", sourceID)
		}
	}
	return nil
}

func insertTaskLLMProfiles(tx *sql.Tx, taskID int64, profileIDs []int64) error {
	seen := map[int64]bool{}
	for position, profileID := range profileIDs {
		if profileID <= 0 || seen[profileID] {
			return fmt.Errorf("invalid or duplicate LLM profile id %d", profileID)
		}
		seen[profileID] = true
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)`, taskID, profileID, position); err != nil {
			return err
		}
	}
	return nil
}

const taskCols = `id, COALESCE(name,''), category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, queued, queued_at, COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(end_reason,''), COALESCE(active_run_seconds,0), run_segment_started_at, COALESCE(stop_loss_seconds,0), COALESCE(stop_loss_tokens,0), COALESCE(stop_loss_min_findings,1), COALESCE(stop_loss_min_severity,''), COALESCE(stop_loss_require_verified,false), COALESCE(NULLIF(stop_loss_action,''),'stop'), COALESCE(stop_loss_base_seconds,0), COALESCE(stop_loss_base_tokens,0), stop_loss_checked_at, COALESCE(stop_loss_trigger_metric,''), COALESCE(timeout_seconds,0), COALESCE(plan_heartbeat_seconds,300), COALESCE(plan_quiet_mode,true), COALESCE(coverage_enabled,true), COALESCE(llm_rotate,false), first_run_at, deadline_at, target_gate, COALESCE(max_workers,0), COALESCE(role_llm_profiles,'{}'::jsonb), COALESCE(engagement_charter,'{}'::jsonb)`

func scanTask(sc interface{ Scan(...any) error }) (*Task, error) {
	var t Task
	var rawRoleProfiles []byte
	var rawCharter []byte
	if err := sc.Scan(&t.ID, &t.Name, &t.CategoryID, &t.CategoryName, &t.Description, &t.Goal, &t.ExplorationID, &t.Status, &t.Paused, &t.Queued, &t.QueuedAt, &t.QueueMode, &t.LLMProfileID, &t.ActiveLLMProfileID, &t.ParentRef, &t.PinnedAt, &t.CreatedAt, &t.CompletedAt, &t.EndReason, &t.ActiveRunSeconds, &t.RunSegmentStartedAt, &t.StopLoss.Seconds, &t.StopLoss.Tokens, &t.StopLoss.MinFindings, &t.StopLoss.MinSeverity, &t.StopLoss.RequireVerified, &t.StopLoss.Action, &t.StopLossBaseSeconds, &t.StopLossBaseTokens, &t.StopLossCheckedAt, &t.StopLossTriggerMetric, &t.TimeoutSeconds, &t.PlanHeartbeatSeconds, &t.PlanQuietMode, &t.CoverageEnabled, &t.LLMRotate, &t.FirstRunAt, &t.DeadlineAt, &t.TargetGate, &t.MaxWorkers, &rawRoleProfiles, &rawCharter); err != nil {
		return nil, err
	}
	t.RoleLLMProfiles = unmarshalRoleLLMProfiles(rawRoleProfiles)
	t.EngagementCharter = unmarshalEngagementCharter(rawCharter)
	t.Pinned = t.PinnedAt != nil
	return &t, nil
}

// UpdateTaskEngagementCharter persists the structured engagement charter extracted
// at round 0 for a task.
func (d *DB) UpdateTaskEngagementCharter(id int64, charter EngagementCharter) error {
	_, err := d.Exec(`UPDATE tasks SET engagement_charter=$2::jsonb WHERE id=$1 AND deleted_at IS NULL`, id, marshalEngagementCharter(charter))
	return err
}

// UpdateTaskMaxWorkers persists the per-task parallel worker override
// (0 = inherit global default, >= 1 = explicit count without artificial cap).
func (d *DB) UpdateTaskMaxWorkers(id int64, maxWorkers int) error {
	if maxWorkers < 0 {
		return fmt.Errorf("max_workers must be >= 0")
	}
	_, err := d.Exec(`UPDATE tasks SET max_workers=$2 WHERE id=$1 AND deleted_at IS NULL`, id, maxWorkers)
	return err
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
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	rows, err := tx.Query(`SELECT id FROM llm_profiles WHERE id = ANY($1::bigint[]) ORDER BY id FOR KEY SHARE`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := 0
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		found++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if found < len(ids) {
		return ErrLLMProfileNotFound
	}
	return nil
}

// UpdateTaskRoleLLMProfiles persists per-role LLM profile overrides for a task.
// Locks the task row before acquiring FOR KEY SHARE on referenced llm_profiles
// to preserve the canonical tasks -> llm_profiles lock order with DeleteProfile.
func (d *DB) UpdateTaskRoleLLMProfiles(id int64, roles map[string]int64) (map[string]int64, error) {
	norm, err := NormalizeRoleLLMProfiles(roles)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(&lockedID); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("task %d not found", id)
		}
		return nil, err
	}
	if err := lockRoleLLMProfiles(tx, norm); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE tasks SET role_llm_profiles=$2::jsonb, llm_chain_revision=llm_chain_revision+1 WHERE id=$1 AND deleted_at IS NULL`, id, marshalRoleLLMProfiles(norm)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return norm, nil
}

// SetParentRef records a task's parent task id (orchestration agent spawn_task association).
func (d *DB) SetParentRef(id int64, parentRef string) error {
	_, err := d.Exec(`UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1`, id, parentRef)
	return err
}

// ListTasks returns alive tasks with pinned tasks first, then newest ids.
func (d *DB) ListTasks() ([]*Task, error) {
	// id is a BIGSERIAL, so tasks created at the same instant still have a stable, unique order.
	rows, err := d.Query(`SELECT ` + taskCols + ` FROM tasks WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := d.hydrateTasksContext(out); err != nil {
		return nil, err
	}
	return out, nil
}

// TaskPatch updates task list metadata without changing execution state.
type TaskPatch struct {
	Name   *string
	Pinned *bool
	// PlanQuietMode flips the per-task quiet-mode switch (#86); nil = leave unchanged.
	PlanQuietMode *bool
	// TargetGate flips the per-task target-gate opt-in; nil = leave unchanged.
	TargetGate *bool
}

// UpdateTask applies a partial task name/pin mutation and returns the updated row.
// Re-pinning an already pinned task preserves its original position.
func (d *DB) UpdateTask(id int64, patch TaskPatch) (*Task, error) {
	task, err := scanTask(d.QueryRow(`UPDATE tasks SET
	name = CASE WHEN $2::boolean THEN $3 ELSE name END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END,
	plan_quiet_mode = CASE WHEN $5::boolean THEN $6 ELSE plan_quiet_mode END,
	target_gate = CASE WHEN $7::boolean THEN $8 ELSE target_gate END
WHERE id=$1 AND deleted_at IS NULL
RETURNING `+taskCols, id, patch.Name != nil, patch.Name, patch.Pinned, patch.PlanQuietMode != nil, patch.PlanQuietMode, patch.TargetGate != nil, patch.TargetGate))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return task, nil
}

func originFactPayload(description, goal string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"summary":     "Task origin: " + description + "; Goal: " + goal,
		"description": description,
		"goal":        goal,
	})
}

// UpdateTaskTexts persists updated description and goal strings for an alive task
// (used when promoting pre-task staging uploads from data/drafts/<uuid>/uploads
// into data/tasks/<id>/uploads), keeping explorations and the origin fact node
// in sync.
func (d *DB) UpdateTaskTexts(id int64, description, goal string) error {
	originPayload, err := originFactPayload(description, goal)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`UPDATE tasks SET description=$2, goal=$3 WHERE id=$1 AND deleted_at IS NULL RETURNING exploration_id`, id, description, goal).Scan(&expID); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	if _, err := tx.Exec(`UPDATE explorations SET description=$2, goal=$3 WHERE id=$1`, expID, description, goal); err != nil {
		return err
	}
	if _, err := tx.Exec(`
UPDATE exploration_nodes
SET payload = COALESCE(payload, '{}'::jsonb) || $2::jsonb,
    content_version = content_version + 1
WHERE exploration_id=$1 AND kind='fact' AND state='origin'`, expID, string(originPayload)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.BumpGraphVersion()
	return nil
}

// GetTask returns one alive task (nil if not found/deleted).
func (d *DB) GetTask(id int64) (*Task, error) {
	t, err := scanTask(d.QueryRow(`SELECT `+taskCols+` FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id))
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return nil, nil
		}
		return nil, err
	}
	if err := d.hydrateTaskContext(t); err != nil {
		return nil, err
	}
	return t, nil
}

// SetPaused persists a task's paused flag.
func (d *DB) SetPaused(id int64, paused bool) error {
	_, err := d.Exec(`UPDATE tasks SET paused=$1 WHERE id=$2`, paused, id)
	return err
}

// Enqueue places a task at the tail of the persistent admission queue. Repeating
// the operation while it is already queued keeps its original FIFO position.
func (d *DB) Enqueue(id int64, mode string) error {
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	_, err := d.Exec(`UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=$1`, id, mode)
	return err
}

// Dequeue removes the concurrency hold. clearMode is false when a user pauses a
// queued task, preserving whether its next admission must bootstrap or resume.
func (d *DB) Dequeue(id int64, clearMode bool) error {
	_, err := d.Exec(`UPDATE tasks
SET queued=false,
    queued_at=NULL,
    queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END
WHERE id=$1`, id, clearMode)
	return err
}

// SetQueued is the compatibility helper used by older callers and tests. New
// scheduling code should use Enqueue/Dequeue so FIFO metadata is explicit.
func (d *DB) SetQueued(id int64, queued bool) error {
	if queued {
		return d.Enqueue(id, "bootstrap")
	}
	return d.Dequeue(id, true)
}

// SetStatus updates a task's lifecycle status. Entering a terminal state
// (done/failed/timeout) stamps completed_at once (COALESCE keeps the first stamp
// stable); moving back to a non-terminal state clears it, so a re-run has no stale
// finish time (and no stale end_reason).
func (d *DB) SetStatus(id int64, status string) error {
	_, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END,
       end_reason = CASE WHEN $1 IN ('done','failed','timeout') THEN end_reason ELSE '' END,
       active_run_seconds = CASE
           WHEN $1 IN ('done','failed','timeout')
               THEN active_run_seconds + COALESCE(GREATEST(0, EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint), 0)
           ELSE active_run_seconds END,
       run_segment_started_at = CASE
           WHEN $1 IN ('done','failed','timeout') THEN NULL
           WHEN $1 = 'running' AND NOT paused AND NOT queued THEN COALESCE(run_segment_started_at, now())
           ELSE NULL END
 WHERE id = $2`, status, id)
	return err
}

// SetTerminalStatusGuarded sets a terminal status only when the task is NOT already
// terminal, so a completed↔timeout race resolves to the first writer (won=true).
// Returns won=false (no error) when another terminal status already stuck — the
// caller then leaves it alone. Non-terminal transitions / re-run still use SetStatus.
// endReason is stored with the status in the same statement (empty = normal end,
// EndReasonBudget = run-budget wrap-up); a losing writer stores nothing.
func (d *DB) SetTerminalStatusGuarded(id int64, status, endReason string) (won bool, err error) {
	res, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = COALESCE(completed_at, now()),
       end_reason = $3,
       active_run_seconds = active_run_seconds + COALESCE(GREATEST(0, EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint), 0),
       run_segment_started_at = NULL
 WHERE id = $2 AND status NOT IN ('done','failed','timeout')`, status, id, endReason)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ClearRunEndReason drops the end_reason of a task that is running again (a
// revived run). A terminal task keeps its reason.
func (d *DB) ClearRunEndReason(id int64) error {
	_, err := d.Exec(`UPDATE tasks SET end_reason='' WHERE id=$1 AND end_reason<>'' AND status NOT IN ('done','failed','timeout')`, id)
	return err
}

// StampFirstRun records a task's first-real-run moment and computes its absolute
// deadline (= now + timeoutSeconds). Idempotent: only stamps when first_run_at is
// still NULL, so restarts / re-entries keep the original clock. timeoutSeconds<=0
// leaves deadline_at NULL (no limit). Returns the resulting deadline (nil = unlimited/unchanged).
func (d *DB) StampFirstRun(id int64, timeoutSeconds int) (*time.Time, error) {
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at            -- already stamped: leave it
           WHEN $2 > 0 THEN now() + make_interval(secs => $2)
           ELSE NULL END,
       run_segment_started_at = CASE
           WHEN paused OR queued THEN NULL
           ELSE COALESCE(run_segment_started_at, now()) END
 WHERE id = $1
 RETURNING deadline_at`, id, timeoutSeconds).Scan(&deadline)
	return deadline, err
}

// DeleteTask preserves the historical behavior: remove the task and its
// exploration subgraph while retaining global assets.
func (d *DB) DeleteTask(id int64) error {
	_, err := d.DeleteTaskCascade(id, false, false)
	return err
}

// DeleteTaskCascade hard-deletes a task and its exploration subgraph
// (nodes/edges/activity via ON DELETE CASCADE). Optional standalone findings and
// assets owned only by this task are deleted in the same transaction; shared
// assets are retained and only have this task id detached. deleteLLMRecords is
// optional to preserve callers of the original two-option API.
func (d *DB) DeleteTaskCascade(id int64, deleteAssets, deleteFindings bool, deleteLLMRecords ...bool) (TaskDeleteResult, error) {
	deleteRecords := len(deleteLLMRecords) > 0 && deleteLLMRecords[0]
	return d.DeleteTaskCascadePrepared(id, deleteAssets, deleteFindings, deleteRecords, nil)
}

// DeleteTaskCascadePrepared coordinates reversible external deletion with the
// PostgreSQL cascade. When prepare is non-nil, host ownership is resolved and
// prepare is invoked inside this transaction while asset and anchor writers are
// excluded. The locks remain held through commit, closing the window where a
// host could become shared after its traffic had already been staged.
//
// prepare must only stage reversible work. Any returned error or later database
// error rolls PostgreSQL back; the caller remains responsible for rolling back
// external work that its callback staged successfully.
func (d *DB) DeleteTaskCascadePrepared(
	id int64,
	deleteAssets, deleteFindings, deleteLLMRecords bool,
	prepare func(TaskDeletePreparation) error,
) (TaskDeleteResult, error) {
	var result TaskDeleteResult
	tx, err := d.Begin()
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	// Acquire lockCompanyScopeRead before locking assets/exploration_anchors so
	// task deletion follows the canonical companyScopeMutationLock (shared) ->
	// assets/exploration_anchors -> tasks lock order (matching restoreTaskArchive)
	// and serializes cleanly against DeleteCompanyWithAssets (which holds
	// lockCompanyScopeMutation before cascading through assets/companies/task_scope).
	if err := lockCompanyScopeRead(tx); err != nil {
		return result, err
	}
	// SHARE ROW EXCLUSIVE conflicts with every INSERT/UPDATE/DELETE on these
	// tables and with another coordinated deletion. Acquire the table locks
	// before FOR UPDATE on tasks so deletion follows the same assets -> tasks
	// lock order as AssetStore.Upsert*, RegisterTaskAssetScopes, and
	// AttachAssetsToTask (which write assets first and then take FOR KEY SHARE
	// on tasks via task_asset_links/task_scope FKs). Taking both in one fixed
	// order prevents phantoms (a distinct asset row for the same host) as well
	// as new ownership/anchor references until the deletion transaction commits.
	if deleteAssets || prepare != nil {
		if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return result, err
		}
	} else {
		// DELETE FROM explorations below cascades through exploration_nodes to
		// exploration_anchors, taking ROW EXCLUSIVE on exploration_anchors.
		// Acquire it before FOR UPDATE on tasks so every path follows the
		// canonical exploration_anchors -> tasks lock order.
		if _, err := tx.Exec(`LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
			return result, err
		}
	}
	var expID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&expID); err != nil {
		if err == sql.ErrNoRows {
			return result, nil // already gone
		}
		return result, err
	}
	if prepare != nil {
		hosts, err := hostsForTaskDeletion(tx, id, expID)
		if err != nil {
			return result, err
		}
		if err := prepare(TaskDeletePreparation{
			ExplorationID: expID,
			TrafficHosts:  hosts,
		}); err != nil {
			return result, err
		}
	}
	if deleteAssets {
		// Ownership is the union of explicit task_ids and this exploration's anchors.
		// An asset is deletable only when no other live task references it through
		// either mechanism. This covers legacy anchor-only seeds without destroying
		// evidence anchored by another task.
		res, err := tx.Exec(`
WITH candidate_assets AS (
  SELECT id FROM assets WHERE task_ids @> ARRAY[$1]::bigint[]
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
),
deletable AS (
  SELECT a.id
  FROM assets a
  JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) AND NOT EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  )
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id`, id, expID)
		if err != nil {
			return result, err
		}
		result.AssetsDeleted, _ = res.RowsAffected()

		res, err = tx.Exec(`UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE task_ids @> ARRAY[$1]::bigint[]`, id)
		if err != nil {
			return result, err
		}
		result.AssetsDetached, _ = res.RowsAffected()
	}
	if deleteFindings {
		res, err := tx.Exec(`DELETE FROM findings WHERE task_id = $1`, id)
		if err != nil {
			return result, err
		}
		result.FindingsDeleted, _ = res.RowsAffected()
	}
	if deleteLLMRecords {
		res, err := tx.Exec(`DELETE FROM llm_records WHERE task_id=$1`, strconv.FormatInt(id, 10))
		if err != nil {
			return result, err
		}
		result.LLMRecordsDeleted, _ = res.RowsAffected()
	}
	// llm_usage (the token metering ledger) is intentionally NOT deleted with the
	// task — it is kept as historical accounting even after the task is gone.
	// Target pins and approval rows are kept as history too: settle open target
	// requests before revoking pins so lock order matches ResolveTargetRequest
	// (intercept_pending -> target_pins), preventing AB-BA deadlocks and
	// ensuring any pin committed by a concurrent approval is revoked here.
	if err := settleTaskTargetRequests(tx, id); err != nil {
		return result, err
	}
	if err := revokeTaskPins(tx, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM pending_chat_turns WHERE task_id=$1`, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1`, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return result, err
	}
	if err := tx.Commit(); err != nil {
		return result, err
	}
	d.BumpGraphVersion()
	return result, nil
}
