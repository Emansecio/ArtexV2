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
	MinStopLossSeconds  = 60
	MinStopLossTokens   = 50000
	StopLossActionStop  = "stop"
	StopLossActionPause = "pause"
)

// StopLossConfig defines result-based stop-loss thresholds and enforcement action.
type StopLossConfig struct {
	Seconds         int    `json:"seconds"`
	Tokens          int64  `json:"tokens"`
	MinFindings     int    `json:"min_findings"`
	MinSeverity     string `json:"min_severity"`
	RequireVerified bool   `json:"require_verified"`
	Action          string `json:"action"`
}

// Enabled reports whether at least one trigger threshold (active time or tokens) is enabled.
func (c StopLossConfig) Enabled() bool { return c.Seconds > 0 || c.Tokens > 0 }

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

func countQualifyingFindingsTx(ctx context.Context, q ctxRowQueryer, taskID int64, minSeverity string, requireVerified bool) (int, error) {
	var count int
	err := q.QueryRowContext(ctx, `
SELECT COUNT(*) FROM findings
 WHERE task_id = $1
   AND COALESCE(status, 'pending') NOT IN ('false_positive', 'duplicate', 'ignored')
   AND COALESCE(report_state, 'none') <> 'duplicate'
   AND COALESCE(verification_status, 'unverified') NOT IN ('false_positive', 'candidate')
   AND CASE $2
       WHEN 'critical' THEN LOWER(COALESCE(severity, '')) = 'critical'
       WHEN 'high'     THEN LOWER(COALESCE(severity, '')) IN ('high', 'critical')
       WHEN 'medium'   THEN LOWER(COALESCE(severity, '')) IN ('medium', 'high', 'critical')
       ELSE LOWER(COALESCE(severity, '')) IN ('low', 'medium', 'high', 'critical')
   END
   AND (NOT $3 OR COALESCE(verification_status, 'unverified') = 'verified' OR COALESCE(status, 'pending') = 'confirmed')`,
		taskID, minSeverity, requireVerified).Scan(&count)
	return count, err
}

func stampStopLossPassTx(ctx context.Context, tx *sql.Tx, taskID int64) (time.Time, error) {
	var stamped time.Time
	err := tx.QueryRowContext(ctx, `
UPDATE tasks SET stop_loss_checked_at = clock_timestamp(), stop_loss_trigger_metric = ''
 WHERE id = $1 RETURNING stop_loss_checked_at`, taskID).Scan(&stamped)
	return stamped, err
}

func isStopLossTerminal(status string, paused bool) bool {
	return status == "done" || status == "failed" || status == "timeout" || paused
}

// CountQualifyingFindingsForStopLoss counts non-excluded findings matching minSeverity/requireVerified.
func (d *DB) CountQualifyingFindingsForStopLoss(ctx context.Context, taskID int64, minSeverity string, requireVerified bool) (int, error) {
	sev := strings.ToLower(strings.TrimSpace(minSeverity))
	switch sev {
	case "", SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
	default:
		return 0, fmt.Errorf("invalid stop_loss_min_severity %q", minSeverity)
	}
	return countQualifyingFindingsTx(ctx, d.DB, taskID, sev, requireVerified)
}

// HasInflightCandidateVerification reports whether taskID has any finding
// awaiting verification ('candidate') or an active auto_verify run.
func (d *DB) HasInflightCandidateVerification(ctx context.Context, taskID int64) (bool, error) {
	var exists bool
	err := d.QueryRowContext(ctx, `
SELECT EXISTS(
    SELECT 1 FROM findings
     WHERE task_id = $1
       AND COALESCE(verification_status, 'unverified') = 'candidate'
       AND COALESCE(status, 'pending') NOT IN ('false_positive', 'duplicate', 'ignored')
    UNION ALL
    SELECT 1 FROM finding_retests r
      JOIN findings f ON f.id = r.finding_id
     WHERE f.task_id = $1
       AND r.mode = 'auto_verify'
       AND r.status IN ('pending', 'running')
)`, taskID).Scan(&exists)
	return exists, err
}

// EvaluateTaskStopLossTx locks the task row FOR UPDATE (tasks -> findings lock order) and counts qualifying findings.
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
	err = tx.QueryRowContext(ctx, `SELECT status, paused, stop_loss_checked_at FROM tasks WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`, taskID).
		Scan(&status, &paused, &checkedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return StopLossCheckResult{AlreadyTerminal: true}, nil
	}
	if err != nil {
		return StopLossCheckResult{}, err
	}
	if isStopLossTerminal(status, paused) {
		return StopLossCheckResult{AlreadyTerminal: true, CheckedAt: checkedAt}, nil
	}
	if checkedAt != nil {
		return StopLossCheckResult{AlreadyChecked: true, CheckedAt: checkedAt}, nil
	}
	count, err := countQualifyingFindingsTx(ctx, tx, taskID, cfg.MinSeverity, cfg.RequireVerified)
	if err != nil || count < cfg.MinFindings || !commitPass {
		return StopLossCheckResult{QualifyingCount: count, Passed: count >= cfg.MinFindings && err == nil}, err
	}
	stamped, err := stampStopLossPassTx(ctx, tx, taskID)
	if err != nil {
		return StopLossCheckResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return StopLossCheckResult{}, err
	}
	return StopLossCheckResult{QualifyingCount: count, Passed: true, CheckedAt: &stamped}, nil
}

// CommitStopLossTerminal runs post-drain stop-loss enforcement under FOR UPDATE.
func (d *DB) CommitStopLossTerminal(ctx context.Context, taskID int64, cfg StopLossConfig, metric string) (won, rescued bool, qualifyingCount int, checkedAt time.Time, err error) {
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
       COALESCE(stop_loss_seconds, 0), COALESCE(stop_loss_tokens, 0),
       COALESCE(stop_loss_min_findings, 1), COALESCE(stop_loss_min_severity, ''),
       COALESCE(stop_loss_require_verified, false), COALESCE(stop_loss_action, 'stop')
  FROM tasks WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(
		&status, &paused, &existingCheckedAt,
		&persisted.Seconds, &persisted.Tokens, &persisted.MinFindings,
		&persisted.MinSeverity, &persisted.RequireVerified, &persisted.Action)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, 0, time.Time{}, nil
	}
	if err != nil {
		return false, false, 0, time.Time{}, err
	}
	if isStopLossTerminal(status, paused) || existingCheckedAt != nil {
		if existingCheckedAt != nil {
			checkedAt = *existingCheckedAt
		}
		return false, false, 0, checkedAt, nil
	}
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
		stamped, err := stampStopLossPassTx(ctx, tx, taskID)
		if err != nil {
			return false, false, 0, time.Time{}, err
		}
		if err := tx.Commit(); err != nil {
			return false, false, 0, time.Time{}, err
		}
		return false, true, count, stamped, nil
	}
	const activeSecExpr = `active_run_seconds = active_run_seconds + COALESCE(GREATEST(0, EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint), 0), run_segment_started_at = NULL, stop_loss_checked_at = clock_timestamp(), stop_loss_trigger_metric = $2, end_reason = $3`
	q, endReason := `UPDATE tasks SET status = 'timeout', completed_at = COALESCE(completed_at, now()), `+activeSecExpr+` WHERE id = $1 RETURNING stop_loss_checked_at`, EndReasonNoResult
	if cfg.Action == StopLossActionPause {
		q, endReason = `UPDATE tasks SET paused = true, queued = false, queued_at = NULL, paused_at = now(), `+activeSecExpr+` WHERE id = $1 RETURNING stop_loss_checked_at`, EndReasonNoResultPaused
	}
	var stamped time.Time
	if err := tx.QueryRowContext(ctx, q, taskID, metric, endReason).Scan(&stamped); err != nil {
		return false, false, count, time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return false, false, count, time.Time{}, err
	}
	return true, false, count, stamped, nil
}

// UpdateTaskStopLoss persists per-task stop-loss settings and optionally rebases the window.
func (d *DB) UpdateTaskStopLoss(id int64, cfg StopLossConfig, resetWindow bool, baseSeconds, baseTokens int64) (*Task, error) {
	norm, err := NormalizeStopLossConfig(cfg)
	if err != nil {
		return nil, err
	}
	baseSeconds, baseTokens = max(int64(0), baseSeconds), max(int64(0), baseTokens)
	t, err := scanTask(d.QueryRow(`
UPDATE tasks
   SET stop_loss_seconds = $2, stop_loss_tokens = $3, stop_loss_min_findings = $4,
       stop_loss_min_severity = $5, stop_loss_require_verified = $6, stop_loss_action = $7,
       stop_loss_base_seconds = CASE WHEN $8 THEN $9 ELSE stop_loss_base_seconds END,
       stop_loss_base_tokens = CASE WHEN $8 THEN $10 ELSE stop_loss_base_tokens END,
       stop_loss_checked_at = CASE WHEN $8 THEN NULL ELSE stop_loss_checked_at END,
       stop_loss_trigger_metric = CASE WHEN $8 THEN '' ELSE stop_loss_trigger_metric END
 WHERE id = $1 AND deleted_at IS NULL RETURNING `+taskCols,
		id, norm.Seconds, norm.Tokens, norm.MinFindings, norm.MinSeverity, norm.RequireVerified, norm.Action, resetWindow, baseSeconds, baseTokens))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("task %d not found", id)
	}
	return t, err
}
