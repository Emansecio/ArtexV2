package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	// CompanySurfaceMemoryTTL caps cross-task advisory surface memory at 7 days
	// so stale observations naturally expire as targets drift.
	CompanySurfaceMemoryTTL       = 7 * 24 * time.Hour
	defaultSurfaceMemoryLimit     = 50
	maxSurfaceMemoryLimit         = 200
	maxSurfaceMemorySummaryLength = 400
)

var (
	ErrSurfaceMemoryCompanyRequired  = errors.New("company_surface_memory requires a positive single company_id")
	ErrSurfaceMemoryEndpointRequired = errors.New("company_surface_memory requires non-empty host and endpoint")
)

// SurfaceMemoryEntry is one single-company, TTL-bounded advisory surface record.
// It is strictly read-only context and must never mark endpoints clean or suppress testing.
type SurfaceMemoryEntry struct {
	ID         int64     `json:"id,string"`
	CompanyID  int64     `json:"company_id,string"`
	TaskID     *int64    `json:"task_id,string,omitempty"`
	Host       string    `json:"host"`
	Endpoint   string    `json:"endpoint"`
	Method     string    `json:"method"`
	AuthRole   string    `json:"auth_role"`
	Summary    string    `json:"summary"`
	LastSeenAt time.Time `json:"last_seen_at"`
	CreatedAt  time.Time `json:"created_at"`
}

func normalizeSurfaceMemoryEntry(in SurfaceMemoryEntry) (SurfaceMemoryEntry, error) {
	if in.CompanyID <= 0 {
		return in, ErrSurfaceMemoryCompanyRequired
	}
	in.Host = strings.ToLower(strings.TrimSpace(utf8Clean(in.Host)))
	in.Endpoint = strings.TrimSpace(utf8Clean(in.Endpoint))
	if in.Host == "" || in.Endpoint == "" {
		return in, ErrSurfaceMemoryEndpointRequired
	}
	in.Method = strings.ToUpper(strings.TrimSpace(utf8Clean(in.Method)))
	if in.Method == "" {
		in.Method = "GET"
	}
	in.AuthRole = strings.ToLower(strings.TrimSpace(utf8Clean(in.AuthRole)))
	if in.AuthRole == "" {
		in.AuthRole = "anonymous"
	}
	summary := strings.TrimSpace(utf8Clean(in.Summary))
	if r := []rune(summary); len(r) > maxSurfaceMemorySummaryLength {
		summary = string(r[:maxSurfaceMemorySummaryLength])
	}
	in.Summary = summary
	if in.LastSeenAt.IsZero() {
		in.LastSeenAt = time.Now().UTC()
	} else {
		in.LastSeenAt = in.LastSeenAt.UTC()
	}
	return in, nil
}

func scanSurfaceMemoryEntry(r rowScanner) (SurfaceMemoryEntry, error) {
	var e SurfaceMemoryEntry
	var taskID sql.NullInt64
	if err := r.Scan(&e.ID, &e.CompanyID, &taskID, &e.Host, &e.Endpoint, &e.Method, &e.AuthRole, &e.Summary, &e.LastSeenAt, &e.CreatedAt); err != nil {
		return e, err
	}
	if taskID.Valid {
		id := taskID.Int64
		e.TaskID = &id
	}
	return e, nil
}

// UpsertCompanySurfaceMemory records or refreshes a single-company advisory surface observation.
func (d *DB) UpsertCompanySurfaceMemory(ctx context.Context, in SurfaceMemoryEntry) (*SurfaceMemoryEntry, error) {
	norm, err := normalizeSurfaceMemoryEntry(in)
	if err != nil {
		return nil, err
	}
	var taskID any
	if norm.TaskID != nil && *norm.TaskID > 0 {
		taskID = *norm.TaskID
	}
	row := d.QueryRowContext(ctx, `INSERT INTO company_surface_memory(company_id, task_id, host, endpoint, method, auth_role, summary, last_seen_at)
VALUES($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (company_id, host, endpoint, method, auth_role) DO UPDATE SET
	task_id      = COALESCE(EXCLUDED.task_id, company_surface_memory.task_id),
	summary      = CASE WHEN EXCLUDED.summary <> '' THEN EXCLUDED.summary ELSE company_surface_memory.summary END,
	last_seen_at = GREATEST(company_surface_memory.last_seen_at, EXCLUDED.last_seen_at)
RETURNING id, company_id, task_id, host, endpoint, method, auth_role, summary, last_seen_at, created_at`,
		norm.CompanyID, taskID, norm.Host, norm.Endpoint, norm.Method, norm.AuthRole, norm.Summary, norm.LastSeenAt)
	out, err := scanSurfaceMemoryEntry(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListCompanySurfaceMemory returns non-expired (within 7-day TTL) advisory surface
// memory entries strictly scoped to a single companyID.
func (d *DB) ListCompanySurfaceMemory(ctx context.Context, companyID int64, now time.Time, limit int) ([]SurfaceMemoryEntry, error) {
	if companyID <= 0 {
		return nil, ErrSurfaceMemoryCompanyRequired
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if limit <= 0 {
		limit = defaultSurfaceMemoryLimit
	} else if limit > maxSurfaceMemoryLimit {
		limit = maxSurfaceMemoryLimit
	}
	cutoff := now.UTC().Add(-CompanySurfaceMemoryTTL)
	return querySliceCtx(ctx, d, scanSurfaceMemoryEntry, `SELECT id, company_id, task_id, host, endpoint, method, auth_role, summary, last_seen_at, created_at
FROM company_surface_memory
WHERE company_id = $1 AND last_seen_at >= $2
ORDER BY last_seen_at DESC, id DESC
LIMIT $3`, companyID, cutoff, limit)
}

// ResolveTaskSingleCompanyID returns the task's sole company_id if and only if
// the task is unambiguously scoped to one company (via manual task_scope and/or
// tasks.company_id, with no conflicting multi-company asset links). Otherwise returns 0.
func (d *DB) ResolveTaskSingleCompanyID(ctx context.Context, taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	scopeCompanyIDs, err := d.TaskCompanyIDsContext(ctx, taskID)
	if err != nil {
		return 0, err
	}
	if len(scopeCompanyIDs) > 1 {
		return 0, nil
	}
	var taskCompanyID sql.NullInt64
	if err := d.QueryRowContext(ctx, `SELECT company_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&taskCompanyID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	var resolved int64
	switch {
	case len(scopeCompanyIDs) == 1:
		resolved = scopeCompanyIDs[0]
		if taskCompanyID.Valid && taskCompanyID.Int64 > 0 && taskCompanyID.Int64 != resolved {
			return 0, nil
		}
	case taskCompanyID.Valid && taskCompanyID.Int64 > 0:
		resolved = taskCompanyID.Int64
	default:
		return 0, nil
	}
	var hasOtherCompanyAsset bool
	if err := d.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM task_asset_links l
		JOIN assets a ON a.id = l.asset_id
		WHERE l.task_id = $1 AND a.company_id IS NOT NULL AND a.company_id <> $2
	)`, taskID, resolved).Scan(&hasOtherCompanyAsset); err != nil {
		return 0, err
	}
	if hasOtherCompanyAsset {
		return 0, nil
	}
	return resolved, nil
}

// ListTaskCompanySurfaceMemory enforces strict single-company isolation for taskID
// and returns non-expired (7-day TTL) advisory surface memory entries.
// Multi-company or unscoped tasks receive (0, nil, nil).
func (d *DB) ListTaskCompanySurfaceMemory(ctx context.Context, taskID int64, now time.Time, limit int) (int64, []SurfaceMemoryEntry, error) {
	companyID, err := d.ResolveTaskSingleCompanyID(ctx, taskID)
	if err != nil || companyID <= 0 {
		return 0, nil, err
	}
	entries, err := d.ListCompanySurfaceMemory(ctx, companyID, now, limit)
	if err != nil {
		return 0, nil, err
	}
	return companyID, entries, nil
}

// PruneExpiredCompanySurfaceMemory deletes entries older than the 7-day TTL relative to now.
func (d *DB) PruneExpiredCompanySurfaceMemory(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.UTC().Add(-CompanySurfaceMemoryTTL)
	res, err := d.ExecContext(ctx, `DELETE FROM company_surface_memory WHERE last_seen_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
