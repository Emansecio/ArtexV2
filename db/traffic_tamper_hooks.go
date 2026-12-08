package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	MaxTrafficTamperHooks        = 50
	MaxEnabledTrafficTamperHooks = 20
	MaxTamperHookVersions        = 20
	MaxTaskTamperHooks           = 15
)

var (
	ErrTrafficTamperHookLimit        = errors.New("the limit of 50 tampering hooks is reached")
	ErrTrafficTamperHookEnabledLimit = errors.New("the limit of 20 enabled tampering hooks is reached")
	ErrTaskTamperHookLimit           = errors.New("the limit of 15 task tampering hooks is reached")
)

// TrafficTamperHook is one row of traffic_tamper_hooks (Source/Matchers sealed at rest).
// TaskID is nil for global operator hooks and non-nil for task-scoped hooks.
type TrafficTamperHook struct {
	ID           int64
	TaskID       *int64
	CreatedBy    string
	ExpiresAt    *time.Time
	Name         string
	Enabled      bool
	Phase        string // request | response
	Priority     int
	Matchers     json.RawMessage
	Source       string
	SourceSHA256 string
	Version      int
	Note         string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// TrafficTamperHookVersion is one immutable historical revision in traffic_tamper_hook_versions.
type TrafficTamperHookVersion struct {
	ID           int64
	HookID       int64
	Version      int
	Name         string
	Phase        string
	Priority     int
	Matchers     json.RawMessage
	Source       string
	SourceSHA256 string
	Note         string
	CreatedAt    time.Time
}

const (
	tamperHookCols    = `id, task_id, created_by, expires_at, name, enabled, phase, priority, matchers::text, source, source_sha256, version, note, created_at, updated_at`
	tamperHookVerCols = `id, hook_id, version, name, phase, priority, matchers::text, source, source_sha256, note, created_at`
)

func hookSourceSHA256(src string) string {
	sum := sha256.Sum256([]byte(src))
	return hex.EncodeToString(sum[:])
}

func openHookPair(mCol, sCol secretColumn, matchers, source string) (json.RawMessage, string, error) {
	m, err := openSecret(mCol, matchers)
	if err != nil {
		return nil, "", err
	}
	s, err := openSecret(sCol, source)
	return json.RawMessage(m), s, err
}

func sealHookPair(mCol, sCol secretColumn, h TrafficTamperHook) (string, string, error) {
	m, err := sealSecret(mCol, string(defaultJSON(h.Matchers, "{}")))
	if err != nil {
		return "", "", err
	}
	s, err := sealSecret(sCol, h.Source)
	return m, s, err
}

func scanTamperHook(row rowScanner) (TrafficTamperHook, error) {
	var h TrafficTamperHook
	var taskID sql.NullInt64
	var expiresAt sql.NullTime
	var matchers, source string
	err := row.Scan(&h.ID, &taskID, &h.CreatedBy, &expiresAt, &h.Name, &h.Enabled, &h.Phase, &h.Priority, &matchers, &source, &h.SourceSHA256, &h.Version, &h.Note, &h.CreatedAt, &h.UpdatedAt)
	if err == nil {
		if taskID.Valid {
			v := taskID.Int64
			h.TaskID = &v
		}
		if expiresAt.Valid {
			t := expiresAt.Time
			h.ExpiresAt = &t
		}
		h.Matchers, h.Source, err = openHookPair(colHookMatchers, colHookSource, matchers, source)
	}
	return h, err
}

func scanTamperHookVersion(row rowScanner) (TrafficTamperHookVersion, error) {
	var v TrafficTamperHookVersion
	var matchers, source string
	err := row.Scan(&v.ID, &v.HookID, &v.Version, &v.Name, &v.Phase, &v.Priority, &matchers, &source, &v.SourceSHA256, &v.Note, &v.CreatedAt)
	if err == nil {
		v.Matchers, v.Source, err = openHookPair(colHookVerMatchers, colHookVerSource, matchers, source)
	}
	return v, err
}

func (d *DB) tamperHookTx(fn func(tx *sql.Tx) error) error {
	return withTx(d, func(tx *sql.Tx) error {
		if err := execIgnore(tx, `LOCK TABLE traffic_tamper_hooks IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		return fn(tx)
	})
}

func tamperHookEnabledRoom(tx *sql.Tx, id int64) error {
	n, err := queryScalar[int](tx, `SELECT count(*) FROM traffic_tamper_hooks WHERE task_id IS NULL AND enabled AND id<>$1 AND (expires_at IS NULL OR expires_at > now())`, id)
	if err != nil {
		return err
	}
	if n >= MaxEnabledTrafficTamperHooks {
		return ErrTrafficTamperHookEnabledLimit
	}
	return nil
}

func recordTamperHookVersionTx(tx *sql.Tx, h TrafficTamperHook) error {
	matchers, source, err := sealHookPair(colHookVerMatchers, colHookVerSource, h)
	if err != nil {
		return err
	}
	if err := execIgnore(tx, `
INSERT INTO traffic_tamper_hook_versions(hook_id, version, name, phase, priority, matchers, source, source_sha256, note)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)`,
		h.ID, h.Version, h.Name, h.Phase, h.Priority, matchers, source, h.SourceSHA256, h.Note); err != nil {
		return err
	}
	return execIgnore(tx, `
DELETE FROM traffic_tamper_hook_versions
 WHERE hook_id=$1 AND id NOT IN (
   SELECT id FROM traffic_tamper_hook_versions WHERE hook_id=$1 ORDER BY version DESC LIMIT $2
 )`, h.ID, MaxTamperHookVersions)
}

// ListTrafficTamperHooks returns all global hooks (task_id IS NULL) in execution order (priority ASC, id ASC).
func (d *DB) ListTrafficTamperHooks() ([]TrafficTamperHook, error) {
	return querySlice(d, scanTamperHook, `SELECT `+tamperHookCols+` FROM traffic_tamper_hooks WHERE task_id IS NULL ORDER BY priority, id`)
}

// GetTrafficTamperHook returns one hook, or sql.ErrNoRows when absent.
func (d *DB) GetTrafficTamperHook(id int64) (TrafficTamperHook, error) {
	return scanTamperHook(d.QueryRow(`SELECT `+tamperHookCols+` FROM traffic_tamper_hooks WHERE id=$1`, id))
}

// CreateTrafficTamperHook inserts a new disabled global hook (version 1) and records its revision.
func (d *DB) CreateTrafficTamperHook(h TrafficTamperHook) (out TrafficTamperHook, err error) {
	h.Enabled, h.Version, h.SourceSHA256 = false, 1, hookSourceSHA256(h.Source)
	matchers, source, err := sealHookPair(colHookMatchers, colHookSource, h)
	if err != nil {
		return out, err
	}
	createdBy := strings.TrimSpace(h.CreatedBy)
	if createdBy == "" {
		createdBy = "user"
	}
	err = d.tamperHookTx(func(tx *sql.Tx) error {
		n, err := queryScalar[int](tx, `SELECT count(*) FROM traffic_tamper_hooks WHERE task_id IS NULL`)
		if err != nil {
			return err
		}
		if n >= MaxTrafficTamperHooks {
			return ErrTrafficTamperHookLimit
		}
		out, err = scanTamperHook(tx.QueryRow(`
INSERT INTO traffic_tamper_hooks(task_id, created_by, expires_at, name, enabled, phase, priority, matchers, source, source_sha256, version, note)
VALUES (NULL, $1, $2, $3, false, $4, $5, $6::jsonb, $7, $8, 1, $9) RETURNING `+tamperHookCols,
			createdBy, h.ExpiresAt, h.Name, h.Phase, h.Priority, matchers, source, h.SourceSHA256, h.Note))
		if err != nil {
			return err
		}
		return recordTamperHookVersionTx(tx, out)
	})
	return out, err
}

func saveUpdatedHookTx(tx *sql.Tx, next TrafficTamperHook) (TrafficTamperHook, error) {
	matchers, source, err := sealHookPair(colHookMatchers, colHookSource, next)
	if err != nil {
		return TrafficTamperHook{}, err
	}
	out, err := scanTamperHook(tx.QueryRow(`
UPDATE traffic_tamper_hooks
   SET name=$2, enabled=$3, phase=$4, priority=$5, matchers=$6::jsonb, source=$7, source_sha256=$8, version=$9, note=$10
 WHERE id=$1 AND task_id IS NULL RETURNING `+tamperHookCols,
		next.ID, next.Name, next.Enabled, next.Phase, next.Priority, matchers, source, next.SourceSHA256, next.Version, next.Note))
	if err != nil {
		return out, err
	}
	return out, recordTamperHookVersionTx(tx, out)
}

// UpdateTrafficTamperHook updates a global hook, increments its version, and appends a revision.
func (d *DB) UpdateTrafficTamperHook(id int64, edit func(stored TrafficTamperHook) (TrafficTamperHook, error)) (out TrafficTamperHook, err error) {
	err = d.tamperHookTx(func(tx *sql.Tx) error {
		stored, err := scanTamperHook(tx.QueryRow(`SELECT `+tamperHookCols+` FROM traffic_tamper_hooks WHERE id=$1`, id))
		if err != nil {
			return err
		}
		if stored.TaskID != nil {
			return ErrTaskScopedRule
		}
		next, err := edit(stored)
		if err != nil {
			return err
		}
		if next.Enabled && !stored.Enabled {
			if err := tamperHookEnabledRoom(tx, id); err != nil {
				return err
			}
		}
		next.ID, next.Version, next.SourceSHA256 = id, stored.Version+1, hookSourceSHA256(next.Source)
		out, err = saveUpdatedHookTx(tx, next)
		return err
	})
	return out, err
}

// ToggleTrafficTamperHook sets enabled on a global hook without creating a new source version.
func (d *DB) ToggleTrafficTamperHook(id int64, enabled bool) error {
	return d.tamperHookTx(func(tx *sql.Tx) error {
		var taskID sql.NullInt64
		if err := tx.QueryRow(`SELECT task_id FROM traffic_tamper_hooks WHERE id=$1`, id).Scan(&taskID); err != nil {
			return err
		}
		if taskID.Valid {
			return ErrTaskScopedRule
		}
		if enabled {
			if err := tamperHookEnabledRoom(tx, id); err != nil {
				return err
			}
		}
		return oneRow(tx.Exec(`UPDATE traffic_tamper_hooks SET enabled=$2 WHERE id=$1 AND task_id IS NULL`, id, enabled))
	})
}

// DeleteTrafficTamperHook removes a global hook and cascades its version history.
func (d *DB) DeleteTrafficTamperHook(id int64) error {
	return d.tamperHookTx(func(tx *sql.Tx) error {
		var taskID sql.NullInt64
		if err := tx.QueryRow(`SELECT task_id FROM traffic_tamper_hooks WHERE id=$1`, id).Scan(&taskID); err != nil {
			return err
		}
		if taskID.Valid {
			return ErrTaskScopedRule
		}
		return oneRow(tx.Exec(`DELETE FROM traffic_tamper_hooks WHERE id=$1 AND task_id IS NULL`, id))
	})
}

// ListTrafficTamperHookVersions returns stored revisions of hookID newest-first.
func (d *DB) ListTrafficTamperHookVersions(hookID int64) ([]TrafficTamperHookVersion, error) {
	return querySlice(d, scanTamperHookVersion, `SELECT `+tamperHookVerCols+` FROM traffic_tamper_hook_versions WHERE hook_id=$1 ORDER BY version DESC`, hookID)
}

// RollbackTrafficTamperHook restores a global hookID to targetVersion as a new monotonic version.
func (d *DB) RollbackTrafficTamperHook(hookID int64, targetVersion int) (out TrafficTamperHook, err error) {
	err = d.tamperHookTx(func(tx *sql.Tx) error {
		stored, err := scanTamperHook(tx.QueryRow(`SELECT `+tamperHookCols+` FROM traffic_tamper_hooks WHERE id=$1`, hookID))
		if err != nil {
			return err
		}
		if stored.TaskID != nil {
			return ErrTaskScopedRule
		}
		rev, err := scanTamperHookVersion(tx.QueryRow(`SELECT `+tamperHookVerCols+` FROM traffic_tamper_hook_versions WHERE hook_id=$1 AND version=$2`, hookID, targetVersion))
		if err != nil {
			return err
		}
		next := TrafficTamperHook{
			ID: hookID, Name: rev.Name, Enabled: stored.Enabled, Phase: rev.Phase,
			Priority: rev.Priority, Matchers: rev.Matchers, Source: rev.Source,
			SourceSHA256: hookSourceSHA256(rev.Source), Version: stored.Version + 1, Note: rev.Note,
		}
		out, err = saveUpdatedHookTx(tx, next)
		return err
	})
	return out, err
}

// ListTaskTamperHooks returns non-expired tampering hooks scoped to taskID in execution order.
func (d *DB) ListTaskTamperHooks(taskID int64) ([]TrafficTamperHook, error) {
	if taskID <= 0 {
		return nil, nil
	}
	return querySlice(d, scanTamperHook, `
SELECT `+tamperHookCols+`
  FROM traffic_tamper_hooks
 WHERE task_id = $1
   AND (expires_at IS NULL OR expires_at > now())
 ORDER BY priority, id`, taskID)
}

// CreateTaskTamperHook inserts a tampering hook scoped to taskID (default created_by='agent')
// and records its initial revision.
func (d *DB) CreateTaskTamperHook(taskID int64, h TrafficTamperHook) (out TrafficTamperHook, err error) {
	if taskID <= 0 {
		return out, errors.New("task_id must be positive")
	}
	h.Version, h.SourceSHA256 = 1, hookSourceSHA256(h.Source)
	matchers, source, err := sealHookPair(colHookMatchers, colHookSource, h)
	if err != nil {
		return out, err
	}
	createdBy := strings.TrimSpace(h.CreatedBy)
	if createdBy == "" {
		createdBy = "agent"
	}
	err = d.tamperHookTx(func(tx *sql.Tx) error {
		n, err := queryScalar[int](tx, `SELECT count(*) FROM traffic_tamper_hooks WHERE task_id=$1 AND (expires_at IS NULL OR expires_at > now())`, taskID)
		if err != nil {
			return err
		}
		if n >= MaxTaskTamperHooks {
			return ErrTaskTamperHookLimit
		}
		out, err = scanTamperHook(tx.QueryRow(`
INSERT INTO traffic_tamper_hooks(task_id, created_by, expires_at, name, enabled, phase, priority, matchers, source, source_sha256, version, note)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, 1, $11) RETURNING `+tamperHookCols,
			taskID, createdBy, h.ExpiresAt, h.Name, h.Enabled, h.Phase, h.Priority, matchers, source, h.SourceSHA256, h.Note))
		if err != nil {
			return err
		}
		return recordTamperHookVersionTx(tx, out)
	})
	if err == nil {
		d.BumpGraphVersion()
	}
	return out, err
}

// ToggleTaskTamperHook toggles a task-scoped tampering hook belonging to taskID.
func (d *DB) ToggleTaskTamperHook(taskID, id int64, enabled bool) error {
	if taskID <= 0 {
		return sql.ErrNoRows
	}
	if err := oneRow(d.Exec(`UPDATE traffic_tamper_hooks SET enabled=$3 WHERE id=$1 AND task_id=$2`, id, taskID, enabled)); err != nil {
		return err
	}
	d.BumpGraphVersion()
	return nil
}

// DeleteTaskTamperHook deletes one task-scoped tampering hook belonging to taskID.
func (d *DB) DeleteTaskTamperHook(taskID, id int64) error {
	if taskID <= 0 {
		return sql.ErrNoRows
	}
	if err := oneRow(d.Exec(`DELETE FROM traffic_tamper_hooks WHERE id=$1 AND task_id=$2`, id, taskID)); err != nil {
		return err
	}
	d.BumpGraphVersion()
	return nil
}

// DeleteTaskAgentTamperHooks removes all agent-created tampering hooks for taskID.
func (d *DB) DeleteTaskAgentTamperHooks(taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	res, err := d.Exec(`DELETE FROM traffic_tamper_hooks WHERE task_id=$1 AND created_by='agent'`, taskID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		d.BumpGraphVersion()
	}
	return n, nil
}
