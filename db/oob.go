package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrOOBCorrelationInvalid = errors.New("oob correlation task_id, corr_id, and fqdn are required")
	ErrOOBInteractionInvalid = errors.New("oob interaction task_id, corr_id, and protocol are required")
)

// OOBCorrelation maps a minted out-of-band token/FQDN back to its task, intent,
// and injection context.
type OOBCorrelation struct {
	ID              int64     `json:"id"`
	TaskID          int64     `json:"task_id"`
	IntentID        int64     `json:"intent_id,omitempty"`
	CorrID          string    `json:"corr_id"`
	FQDN            string    `json:"fqdn"`
	OriginTrafficID string    `json:"origin_traffic_id,omitempty"`
	Param           string    `json:"param,omitempty"`
	VulnClass       string    `json:"vuln_class,omitempty"`
	Tag             string    `json:"tag,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// OOBInteraction is one recorded DNS/HTTP/SMTP callback for a task.
// RawRequest is encrypted at rest in oob_interactions.raw_request_enc.
type OOBInteraction struct {
	ID         int64      `json:"id"`
	TaskID     int64      `json:"task_id"`
	CorrID     string     `json:"corr_id"`
	Protocol   string     `json:"protocol"` // dns | http | smtp
	RemoteAddr string     `json:"remote_addr,omitempty"`
	RawRequest string     `json:"raw_request,omitempty"`
	Summary    string     `json:"summary,omitempty"`
	ReceivedAt time.Time  `json:"received_at"`
	ConsumedAt *time.Time `json:"consumed_at,omitempty"`
	// Enriched from oob_correlations via LEFT JOIN in ListOOBInteractions.
	FQDN            string `json:"fqdn,omitempty"`
	OriginTrafficID string `json:"origin_traffic_id,omitempty"`
	Param           string `json:"param,omitempty"`
	VulnClass       string `json:"vuln_class,omitempty"`
	Tag             string `json:"tag,omitempty"`
}

const oobCorrelationCols = `id, task_id, intent_id, corr_id, fqdn, origin_traffic_id, param, vuln_class, tag, created_at`

func scanOOBCorrelation(row rowScanner) (OOBCorrelation, error) {
	var c OOBCorrelation
	var intentID sql.NullInt64
	err := row.Scan(
		&c.ID, &c.TaskID, &intentID, &c.CorrID, &c.FQDN,
		&c.OriginTrafficID, &c.Param, &c.VulnClass, &c.Tag, &c.CreatedAt,
	)
	if err != nil {
		return c, err
	}
	if intentID.Valid {
		c.IntentID = intentID.Int64
	}
	return c, nil
}

func scanOOBInteraction(row rowScanner, withCorr bool) (OOBInteraction, error) {
	var in OOBInteraction
	var rawEnc string
	var consumedAt sql.NullTime
	var err error
	if withCorr {
		err = row.Scan(
			&in.ID, &in.TaskID, &in.CorrID, &in.Protocol, &in.RemoteAddr,
			&rawEnc, &in.Summary, &in.ReceivedAt, &consumedAt,
			&in.FQDN, &in.OriginTrafficID, &in.Param, &in.VulnClass, &in.Tag,
		)
	} else {
		err = row.Scan(
			&in.ID, &in.TaskID, &in.CorrID, &in.Protocol, &in.RemoteAddr,
			&rawEnc, &in.Summary, &in.ReceivedAt, &consumedAt,
		)
	}
	if err != nil {
		return in, err
	}
	if in.RawRequest, err = openSecret(colOOBRawRequest, rawEnc); err != nil {
		return in, err
	}
	if consumedAt.Valid {
		t := consumedAt.Time
		in.ConsumedAt = &t
	}
	return in, nil
}

// CreateOOBCorrelation inserts a new OOB correlation token for a task.
func (d *DB) CreateOOBCorrelation(c OOBCorrelation) (OOBCorrelation, error) {
	c.CorrID = utf8Clean(strings.TrimSpace(c.CorrID))
	c.FQDN = utf8Clean(strings.TrimSpace(c.FQDN))
	c.OriginTrafficID = utf8Clean(strings.TrimSpace(c.OriginTrafficID))
	c.Param = utf8Clean(strings.TrimSpace(c.Param))
	c.VulnClass = utf8Clean(strings.TrimSpace(c.VulnClass))
	c.Tag = utf8Clean(strings.TrimSpace(c.Tag))
	if c.TaskID <= 0 || c.CorrID == "" || c.FQDN == "" {
		return OOBCorrelation{}, ErrOOBCorrelationInvalid
	}
	var intentID any
	if c.IntentID > 0 {
		intentID = c.IntentID
	}
	return scanOOBCorrelation(d.QueryRow(`
INSERT INTO oob_correlations (
    task_id, intent_id, corr_id, fqdn, origin_traffic_id, param, vuln_class, tag
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING `+oobCorrelationCols,
		c.TaskID, intentID, c.CorrID, c.FQDN, c.OriginTrafficID, c.Param, c.VulnClass, c.Tag))
}

// GetOOBCorrelation looks up one correlation by (task_id, corr_id).
func (d *DB) GetOOBCorrelation(taskID int64, corrID string) (OOBCorrelation, error) {
	corrID = strings.TrimSpace(corrID)
	if taskID <= 0 || corrID == "" {
		return OOBCorrelation{}, sql.ErrNoRows
	}
	return scanOOBCorrelation(d.QueryRow(
		`SELECT `+oobCorrelationCols+` FROM oob_correlations WHERE task_id = $1 AND corr_id = $2`,
		taskID, corrID))
}

// ListOOBCorrelations returns a task's minted OOB correlations newest-first.
func (d *DB) ListOOBCorrelations(taskID int64, limit int) ([]OOBCorrelation, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return querySlice(d, scanOOBCorrelation,
		`SELECT `+oobCorrelationCols+` FROM oob_correlations WHERE task_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2`,
		taskID, limit)
}

// RecordOOBInteraction persists a captured OOB callback with RawRequest sealed at rest.
func (d *DB) RecordOOBInteraction(in OOBInteraction) (OOBInteraction, error) {
	in.CorrID = utf8Clean(strings.TrimSpace(in.CorrID))
	in.Protocol = strings.ToLower(utf8Clean(strings.TrimSpace(in.Protocol)))
	in.RemoteAddr = utf8Clean(strings.TrimSpace(in.RemoteAddr))
	in.Summary = utf8Clean(strings.TrimSpace(in.Summary))
	if in.TaskID <= 0 || in.CorrID == "" || in.Protocol == "" {
		return OOBInteraction{}, ErrOOBInteractionInvalid
	}
	rawEnc, err := sealSecret(colOOBRawRequest, in.RawRequest)
	if err != nil {
		return OOBInteraction{}, err
	}
	receivedAt := in.ReceivedAt
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	out, err := scanOOBInteraction(d.QueryRow(`
INSERT INTO oob_interactions (
    task_id, corr_id, protocol, remote_addr, raw_request_enc, summary, received_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, task_id, corr_id, protocol, remote_addr, raw_request_enc, summary, received_at, consumed_at`,
		in.TaskID, in.CorrID, in.Protocol, in.RemoteAddr, rawEnc, in.Summary, receivedAt), false)
	if err != nil {
		return OOBInteraction{}, err
	}
	d.BumpGraphVersion()
	return out, nil
}

// ListOOBInteractions returns interactions for taskID newest-first, optionally
// filtered by corrID and unconsumed state, enriched with correlation metadata.
func (d *DB) ListOOBInteractions(taskID int64, corrID string, onlyUnconsumed bool, limit int) ([]OOBInteraction, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	corrID = strings.TrimSpace(corrID)

	args := []any{taskID}
	var where []string
	where = append(where, "i.task_id = $1")
	if corrID != "" {
		args = append(args, corrID)
		where = append(where, fmt.Sprintf("i.corr_id = $%d", len(args)))
	}
	if onlyUnconsumed {
		where = append(where, "i.consumed_at IS NULL")
	}
	args = append(args, limit)
	limitArg := fmt.Sprintf("$%d", len(args))

	query := `
SELECT i.id, i.task_id, i.corr_id, i.protocol, i.remote_addr,
       i.raw_request_enc, i.summary, i.received_at, i.consumed_at,
       COALESCE(c.fqdn, ''), COALESCE(c.origin_traffic_id, ''),
       COALESCE(c.param, ''), COALESCE(c.vuln_class, ''), COALESCE(c.tag, '')
  FROM oob_interactions i
  LEFT JOIN oob_correlations c
    ON c.task_id = i.task_id AND c.corr_id = i.corr_id
 WHERE ` + strings.Join(where, " AND ") + `
 ORDER BY i.received_at DESC, i.id DESC
 LIMIT ` + limitArg

	return querySlice(d, func(r rowScanner) (OOBInteraction, error) {
		return scanOOBInteraction(r, true)
	}, query, args...)
}

// CountUnconsumedOOBInteractions returns how many unconsumed callbacks exist for taskID.
func (d *DB) CountUnconsumedOOBInteractions(taskID int64) (int, error) {
	if taskID <= 0 {
		return 0, nil
	}
	return queryScalar[int](d, `SELECT count(*) FROM oob_interactions WHERE task_id = $1 AND consumed_at IS NULL`, taskID)
}

// MarkOOBInteractionsConsumed marks the given interaction IDs belonging to taskID
// as consumed (idempotently) and returns the number of newly consumed rows.
func (d *DB) MarkOOBInteractionsConsumed(taskID int64, ids []int64) (int64, error) {
	if taskID <= 0 || len(ids) == 0 {
		return 0, nil
	}
	res, err := d.Exec(`
UPDATE oob_interactions
   SET consumed_at = now()
 WHERE task_id = $1
   AND id = ANY($2::bigint[])
   AND consumed_at IS NULL`, taskID, ids)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		d.BumpGraphVersion()
	}
	return n, nil
}
