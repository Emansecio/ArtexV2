package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// MinStopLossSeconds is the minimum allowed active-time stop-loss threshold (in seconds).
	MinStopLossSeconds = 60
	// MinStopLossTokens is the minimum allowed token-spend stop-loss threshold.
	MinStopLossTokens = 50000

	StopLossActionStop  = "stop"
	StopLossActionPause = "pause"
)

// StopLossConfig defines result-based stop-loss thresholds and enforcement
// action for a task or global defaults. Seconds==0 && Tokens==0 disables it.
type StopLossConfig struct {
	Seconds         int    `json:"seconds"`
	Tokens          int64  `json:"tokens"`
	MinFindings     int    `json:"min_findings"`
	MinSeverity     string `json:"min_severity"`
	RequireVerified bool   `json:"require_verified"`
	Action          string `json:"action"`
}

// Enabled reports whether at least one trigger threshold (active time or
// tokens) is enabled.
func (c StopLossConfig) Enabled() bool {
	return c.Seconds > 0 || c.Tokens > 0
}

// NormalizeStopLossConfig clamps numeric floors and validates severity/action.
func NormalizeStopLossConfig(cfg StopLossConfig) (StopLossConfig, error) {
	if cfg.Seconds < 0 {
		cfg.Seconds = 0
	} else if cfg.Seconds > 0 && cfg.Seconds < MinStopLossSeconds {
		cfg.Seconds = MinStopLossSeconds
	}
	if cfg.Tokens < 0 {
		cfg.Tokens = 0
	} else if cfg.Tokens > 0 && cfg.Tokens < MinStopLossTokens {
		cfg.Tokens = MinStopLossTokens
	}
	if cfg.MinFindings < 1 {
		cfg.MinFindings = 1
	}
	cfg.MinSeverity = strings.ToLower(strings.TrimSpace(cfg.MinSeverity))
	switch cfg.MinSeverity {
	case "", SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
	default:
		return cfg, fmt.Errorf("invalid stop_loss_min_severity %q", cfg.MinSeverity)
	}
	cfg.Action = strings.ToLower(strings.TrimSpace(cfg.Action))
	if cfg.Action == "" {
		cfg.Action = StopLossActionStop
	}
	if cfg.Action != StopLossActionStop && cfg.Action != StopLossActionPause {
		return cfg, fmt.Errorf("invalid stop_loss_action %q", cfg.Action)
	}
	return cfg, nil
}

// StopLossCheckResult summarizes a transactional stop-loss checkpoint evaluation.
type StopLossCheckResult struct {
	AlreadyChecked  bool
	AlreadyTerminal bool
	QualifyingCount int
	Passed          bool
	CheckedAt       *time.Time
}

type ctxQueryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func countQualifyingFindingsTx(ctx context.Context, q ctxQueryRower, taskID int64, minSeverity string, requireVerified bool) (int, error) {
	var count int
	err := q.QueryRowContext(ctx, `
SELECT COUNT(*)
  FROM findings
 WHERE task_id = $1
   AND COALESCE(status, 'pending') NOT IN ('false_positive', 'duplicate', 'ignored')
   AND COALESCE(report_state, 'none') <> 'duplicate'
   AND COALESCE(verification_status, 'unverified') NOT IN ('false_positive', 'candidate')
   AND CASE $2
       WHEN 'critical' THEN LOWER(COALESCE(severity, '')) = 'critical'
       WHEN 'high'     THEN LOWER(COALESCE(severity, '')) IN ('high', 'critical')
       WHEN 'medium'   THEN LOWER(COALESCE(severity, '')) IN ('medium', 'high', 'critical')
       WHEN 'low'      THEN LOWER(COALESCE(severity, '')) IN ('low', 'medium', 'high', 'critical')
       ELSE LOWER(COALESCE(severity, '')) IN ('low', 'medium', 'high', 'critical')
   END
   AND (NOT $3 OR COALESCE(verification_status, 'unverified') = 'verified' OR COALESCE(status, 'pending') = 'confirmed')`,
		taskID, minSeverity, requireVerified).Scan(&count)
	return count, err
}

// CountQualifyingFindingsForStopLoss counts non-excluded findings for taskID
// matching minSeverity and optional verification requirement.
func (d *DB) CountQualifyingFindingsForStopLoss(ctx context.Context, taskID int64, minSeverity string, requireVerified bool) (int, error) {
	sev := strings.ToLower(strings.TrimSpace(minSeverity))
	switch sev {
	case "", SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
	default:
		return 0, fmt.Errorf("invalid stop_loss_min_severity %q", minSeverity)
	}
	return countQualifyingFindingsTx(ctx, d.DB, taskID, sev, requireVerified)
}

// EvaluateTaskStopLossTx locks the task row FOR UPDATE (preserving canonical
// tasks -> findings lock order against finding writes) and counts qualifying
// findings. When Passed and commitPass is true, it permanently stamps
// stop_loss_checked_at so active exploit chains are never interrupted.
func (d *DB) EvaluateTaskStopLossTx(ctx context.Context, taskID int64, cfg StopLossConfig, commitPass bool) (StopLossCheckResult, error) {
	cfg, err := NormalizeStopLossConfig(cfg)
	if err != nil {
		return StopLossCheckResult{}, err
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return StopLossCheckResult{}, err
	}
	defer tx.Rollback()

	var status string
	var paused bool
	var checkedAt *time.Time
	err = tx.QueryRowContext(ctx, `
SELECT status, paused, stop_loss_checked_at
  FROM tasks
 WHERE id = $1 AND deleted_at IS NULL
 FOR UPDATE`, taskID).Scan(&status, &paused, &checkedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return StopLossCheckResult{AlreadyTerminal: true}, nil
	}
	if err != nil {
		return StopLossCheckResult{}, err
	}
	if status == "done" || status == "failed" || status == "timeout" || paused {
		return StopLossCheckResult{AlreadyTerminal: true, CheckedAt: checkedAt}, nil
	}
	if checkedAt != nil {
		return StopLossCheckResult{AlreadyChecked: true, CheckedAt: checkedAt}, nil
	}

	count, err := countQualifyingFindingsTx(ctx, tx, taskID, cfg.MinSeverity, cfg.RequireVerified)
	if err != nil {
		return StopLossCheckResult{}, err
	}
	if count >= cfg.MinFindings {
		if !commitPass {
			return StopLossCheckResult{QualifyingCount: count, Passed: true}, nil
		}
		var stamped time.Time
		if err := tx.QueryRowContext(ctx, `
UPDATE tasks
   SET stop_loss_checked_at = clock_timestamp(),
       stop_loss_trigger_metric = ''
 WHERE id = $1
 RETURNING stop_loss_checked_at`, taskID).Scan(&stamped); err != nil {
			return StopLossCheckResult{}, err
		}
		if err := tx.Commit(); err != nil {
			return StopLossCheckResult{}, err
		}
		return StopLossCheckResult{QualifyingCount: count, Passed: true, CheckedAt: &stamped}, nil
	}
	return StopLossCheckResult{QualifyingCount: count, Passed: false}, nil
}

// CommitStopLossTerminal runs post-drain stop-loss enforcement under FOR UPDATE.
// If a worker wrote a qualifying finding during drain, it stamps
// stop_loss_checked_at and returns rescued=true instead of halting the task.
func (d *DB) CommitStopLossTerminal(ctx context.Context, taskID int64, cfg StopLossConfig, metric string) (won bool, rescued bool, qualifyingCount int, checkedAt time.Time, err error) {
	cfg, err = NormalizeStopLossConfig(cfg)
	if err != nil {
		return false, false, 0, time.Time{}, err
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, false, 0, time.Time{}, err
	}
	defer tx.Rollback()

	var status string
	var paused bool
	var existingCheckedAt *time.Time
	var persisted StopLossConfig
	err = tx.QueryRowContext(ctx, `
SELECT status, paused, stop_loss_checked_at,
       COALESCE(stop_loss_seconds, 0),
       COALESCE(stop_loss_tokens, 0),
       COALESCE(stop_loss_min_findings, 1),
       COALESCE(stop_loss_min_severity, ''),
       COALESCE(stop_loss_require_verified, false),
       COALESCE(stop_loss_action, 'stop')
  FROM tasks
 WHERE id = $1 AND deleted_at IS NULL
 FOR UPDATE`, taskID).Scan(
		&status, &paused, &existingCheckedAt,
		&persisted.Seconds, &persisted.Tokens, &persisted.MinFindings,
		&persisted.MinSeverity, &persisted.RequireVerified, &persisted.Action,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, 0, time.Time{}, nil
	}
	if err != nil {
		return false, false, 0, time.Time{}, err
	}
	if status == "done" || status == "failed" || status == "timeout" || paused {
		if existingCheckedAt != nil {
			return false, false, 0, *existingCheckedAt, nil
		}
		return false, false, 0, time.Time{}, nil
	}
	if existingCheckedAt != nil {
		return false, false, 0, *existingCheckedAt, nil
	}
	// Honor live operator config changes made during the drain grace period:
	// if stop-loss (or the triggering metric) was disabled mid-drain, abort.
	if fresh, nErr := NormalizeStopLossConfig(persisted); nErr == nil {
		cfg = fresh
	}
	if !cfg.Enabled() || (metric == "time" && cfg.Seconds <= 0) || (metric == "tokens" && cfg.Tokens <= 0) {
		return false, false, 0, time.Time{}, nil
	}

	count, err := countQualifyingFindingsTx(ctx, tx, taskID, cfg.MinSeverity, cfg.RequireVerified)
	if err != nil {
		return false, false, 0, time.Time{}, err
	}
	if count >= cfg.MinFindings {
		var stamped time.Time
		if err := tx.QueryRowContext(ctx, `
UPDATE tasks
   SET stop_loss_checked_at = clock_timestamp(),
       stop_loss_trigger_metric = ''
 WHERE id = $1
 RETURNING stop_loss_checked_at`, taskID).Scan(&stamped); err != nil {
			return false, false, 0, time.Time{}, err
		}
		if err := tx.Commit(); err != nil {
			return false, false, 0, time.Time{}, err
		}
		return false, true, count, stamped, nil
	}

	var stamped time.Time
	if cfg.Action == StopLossActionPause {
		err = tx.QueryRowContext(ctx, `
UPDATE tasks
   SET paused = true,
       queued = false,
       queued_at = NULL,
       paused_at = now(),
       active_run_seconds = active_run_seconds + COALESCE(GREATEST(0, EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint), 0),
       run_segment_started_at = NULL,
       stop_loss_checked_at = clock_timestamp(),
       stop_loss_trigger_metric = $2,
       end_reason = $3
 WHERE id = $1
 RETURNING stop_loss_checked_at`, taskID, metric, EndReasonNoResultPaused).Scan(&stamped)
	} else {
		err = tx.QueryRowContext(ctx, `
UPDATE tasks
   SET status = 'timeout',
       completed_at = COALESCE(completed_at, now()),
       active_run_seconds = active_run_seconds + COALESCE(GREATEST(0, EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint), 0),
       run_segment_started_at = NULL,
       stop_loss_checked_at = clock_timestamp(),
       stop_loss_trigger_metric = $2,
       end_reason = $3
 WHERE id = $1
 RETURNING stop_loss_checked_at`, taskID, metric, EndReasonNoResult).Scan(&stamped)
	}
	if err != nil {
		return false, false, count, time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return false, false, count, time.Time{}, err
	}
	return true, false, count, stamped, nil
}

// UpdateTaskStopLoss persists per-task stop-loss settings and optionally
// rebases the evaluation window (resetting stop_loss_checked_at).
func (d *DB) UpdateTaskStopLoss(id int64, cfg StopLossConfig, resetWindow bool, baseSeconds, baseTokens int64) (*Task, error) {
	norm, err := NormalizeStopLossConfig(cfg)
	if err != nil {
		return nil, err
	}
	if baseSeconds < 0 {
		baseSeconds = 0
	}
	if baseTokens < 0 {
		baseTokens = 0
	}
	var t *Task
	if resetWindow {
		t, err = scanTask(d.QueryRow(`
UPDATE tasks
   SET stop_loss_seconds = $2,
       stop_loss_tokens = $3,
       stop_loss_min_findings = $4,
       stop_loss_min_severity = $5,
       stop_loss_require_verified = $6,
       stop_loss_action = $7,
       stop_loss_base_seconds = $8,
       stop_loss_base_tokens = $9,
       stop_loss_checked_at = NULL,
       stop_loss_trigger_metric = ''
 WHERE id = $1 AND deleted_at IS NULL
 RETURNING `+taskCols,
			id, norm.Seconds, norm.Tokens, norm.MinFindings, norm.MinSeverity, norm.RequireVerified, norm.Action, baseSeconds, baseTokens))
	} else {
		t, err = scanTask(d.QueryRow(`
UPDATE tasks
   SET stop_loss_seconds = $2,
       stop_loss_tokens = $3,
       stop_loss_min_findings = $4,
       stop_loss_min_severity = $5,
       stop_loss_require_verified = $6,
       stop_loss_action = $7
 WHERE id = $1 AND deleted_at IS NULL
 RETURNING `+taskCols,
			id, norm.Seconds, norm.Tokens, norm.MinFindings, norm.MinSeverity, norm.RequireVerified, norm.Action))
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("task %d not found", id)
		}
		return nil, err
	}
	return t, nil
}
