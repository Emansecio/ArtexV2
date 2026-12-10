package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	defaultKBOutcomesLimit = 100
	maxKBOutcomesLimit     = 500
)

var ErrKBOutcomeDocRequired = errors.New("kb_outcomes requires a non-empty kb_doc_id")

// KBOutcome records PostgreSQL-backed attribution between a SecRAG KB document/section
// and downstream task/intent/finding verification outcomes.
// It is always stored in PostgreSQL and never mutates read-only kb.sqlite.
type KBOutcome struct {
	ID                 int64     `json:"id,string"`
	KBDocID            string    `json:"kb_doc_id"`
	SectionID          string    `json:"section_id"`
	TaskID             *int64    `json:"task_id,string,omitempty"`
	IntentID           *int64    `json:"intent_id,string,omitempty"`
	FindingID          *int64    `json:"finding_id,string,omitempty"`
	VerificationStatus string    `json:"verification_status"`
	CreatedAt          time.Time `json:"created_at"`
}

// KBDocOutcomeStats aggregates verification outcomes per (kb_doc_id, section_id)
// for offline/sidecar regularized ranking without writing to kb.sqlite.
type KBDocOutcomeStats struct {
	KBDocID       string `json:"kb_doc_id"`
	SectionID     string `json:"section_id"`
	Total         int    `json:"total"`
	Verified      int    `json:"verified"`
	FalsePositive int    `json:"false_positive"`
	Unverified    int    `json:"unverified"`
}

func scanKBOutcome(r rowScanner) (KBOutcome, error) {
	var o KBOutcome
	var taskID, intentID, findingID sql.NullInt64
	if err := r.Scan(&o.ID, &o.KBDocID, &o.SectionID, &taskID, &intentID, &findingID, &o.VerificationStatus, &o.CreatedAt); err != nil {
		return o, err
	}
	if taskID.Valid {
		v := taskID.Int64
		o.TaskID = &v
	}
	if intentID.Valid {
		v := intentID.Int64
		o.IntentID = &v
	}
	if findingID.Valid {
		v := findingID.Int64
		o.FindingID = &v
	}
	return o, nil
}

func nullablePositiveInt64(p *int64) any {
	if p == nil || *p <= 0 {
		return nil
	}
	return *p
}

// RecordKBOutcome persists one KB attribution event in PostgreSQL.
func (d *DB) RecordKBOutcome(ctx context.Context, in KBOutcome) (*KBOutcome, error) {
	docID := strings.TrimSpace(utf8Clean(in.KBDocID))
	if docID == "" {
		return nil, ErrKBOutcomeDocRequired
	}
	sectionID := strings.TrimSpace(utf8Clean(in.SectionID))
	status := strings.ToLower(strings.TrimSpace(utf8Clean(in.VerificationStatus)))
	if status == "" {
		status = "unverified"
	}
	row := d.QueryRowContext(ctx, `INSERT INTO kb_outcomes(kb_doc_id, section_id, task_id, intent_id, finding_id, verification_status)
VALUES($1, $2, $3, $4, $5, $6)
RETURNING id, kb_doc_id, section_id, task_id, intent_id, finding_id, verification_status, created_at`,
		docID, sectionID, nullablePositiveInt64(in.TaskID), nullablePositiveInt64(in.IntentID), nullablePositiveInt64(in.FindingID), status)
	out, err := scanKBOutcome(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateKBOutcomeVerificationByFinding synchronizes verification_status for all
// PostgreSQL kb_outcomes rows linked to findingID.
func (d *DB) UpdateKBOutcomeVerificationByFinding(ctx context.Context, findingID int64, verificationStatus string) (int64, error) {
	if findingID <= 0 {
		return 0, nil
	}
	status := strings.ToLower(strings.TrimSpace(utf8Clean(verificationStatus)))
	if status == "" {
		status = "unverified"
	}
	res, err := d.ExecContext(ctx, `UPDATE kb_outcomes SET verification_status=$1 WHERE finding_id=$2`, status, findingID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListKBOutcomesByTask returns KB attribution rows recorded for taskID.
func (d *DB) ListKBOutcomesByTask(ctx context.Context, taskID int64, limit int) ([]KBOutcome, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = defaultKBOutcomesLimit
	} else if limit > maxKBOutcomesLimit {
		limit = maxKBOutcomesLimit
	}
	return querySliceCtx(ctx, d, scanKBOutcome, `SELECT id, kb_doc_id, section_id, task_id, intent_id, finding_id, verification_status, created_at
FROM kb_outcomes
WHERE task_id = $1
ORDER BY created_at DESC, id DESC
LIMIT $2`, taskID, limit)
}

// SummarizeKBOutcomes aggregates PostgreSQL kb_outcomes grouped by (kb_doc_id, section_id).
func (d *DB) SummarizeKBOutcomes(ctx context.Context, limit int) ([]KBDocOutcomeStats, error) {
	if limit <= 0 {
		limit = defaultKBOutcomesLimit
	} else if limit > maxKBOutcomesLimit {
		limit = maxKBOutcomesLimit
	}
	return querySliceCtx(ctx, d, func(r rowScanner) (KBDocOutcomeStats, error) {
		var st KBDocOutcomeStats
		return st, r.Scan(&st.KBDocID, &st.SectionID, &st.Total, &st.Verified, &st.FalsePositive, &st.Unverified)
	}, `SELECT kb_doc_id, section_id,
	COUNT(*) AS total,
	COUNT(*) FILTER (WHERE verification_status = 'verified') AS verified,
	COUNT(*) FILTER (WHERE verification_status = 'false_positive') AS false_positive,
	COUNT(*) FILTER (WHERE verification_status NOT IN ('verified', 'false_positive')) AS unverified
FROM kb_outcomes
GROUP BY kb_doc_id, section_id
ORDER BY verified DESC, total DESC, kb_doc_id ASC, section_id ASC
LIMIT $1`, limit)
}
