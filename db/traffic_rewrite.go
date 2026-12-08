package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	MaxTrafficRewriteRules        = 100
	MaxEnabledTrafficRewriteRules = 50
	MaxTaskRewriteRules           = 25
)

var (
	ErrTrafficRewriteRuleLimit    = errors.New("the limit of 100 rewrite rules is reached")
	ErrTrafficRewriteEnabledLimit = errors.New("the limit of 50 enabled rewrite rules is reached")
	ErrTaskRewriteRuleLimit       = errors.New("the limit of 25 task rewrite rules is reached")
	ErrTaskScopedRule             = errors.New("rule or hook is task-scoped; use task endpoints")
)

// TrafficRewriteRule is one row of traffic_rewrite_rules (Matchers/Actions sealed at rest).
// TaskID is nil for global operator rules and non-nil for task-scoped rules.
type TrafficRewriteRule struct {
	ID        int64
	TaskID    *int64
	CreatedBy string
	ExpiresAt *time.Time
	Name      string
	Enabled   bool
	Phase     string // request | response
	Priority  int
	Matchers  json.RawMessage
	Actions   json.RawMessage
	Note      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

const trafficRewriteRuleCols = `id, task_id, created_by, expires_at, name, enabled, phase, priority, matchers::text, actions::text, note, created_at, updated_at`

func scanTrafficRewriteRule(row rowScanner) (TrafficRewriteRule, error) {
	var r TrafficRewriteRule
	var taskID sql.NullInt64
	var expiresAt sql.NullTime
	var matchers, actions string
	err := row.Scan(&r.ID, &taskID, &r.CreatedBy, &expiresAt, &r.Name, &r.Enabled, &r.Phase, &r.Priority, &matchers, &actions, &r.Note, &r.CreatedAt, &r.UpdatedAt)
	if err == nil {
		if taskID.Valid {
			v := taskID.Int64
			r.TaskID = &v
		}
		if expiresAt.Valid {
			t := expiresAt.Time
			r.ExpiresAt = &t
		}
		matchers, err = openSecret(colRewriteMatchers, matchers)
	}
	if err == nil {
		actions, err = openSecret(colRewriteActions, actions)
	}
	r.Matchers, r.Actions = json.RawMessage(matchers), json.RawMessage(actions)
	return r, err
}

func sealTrafficRewriteRule(r TrafficRewriteRule) (matchers, actions string, err error) {
	if matchers, err = sealSecret(colRewriteMatchers, string(r.Matchers)); err != nil {
		return "", "", err
	}
	actions, err = sealSecret(colRewriteActions, string(r.Actions))
	return matchers, actions, err
}

// ListTrafficRewriteRules returns every global rule (task_id IS NULL) in execution order (priority ASC, id ASC).
func (d *DB) ListTrafficRewriteRules() ([]TrafficRewriteRule, error) {
	return querySlice(d, scanTrafficRewriteRule, `SELECT `+trafficRewriteRuleCols+` FROM traffic_rewrite_rules WHERE task_id IS NULL ORDER BY priority, id`)
}

// GetTrafficRewriteRule returns one rule, or sql.ErrNoRows when absent.
func (d *DB) GetTrafficRewriteRule(id int64) (TrafficRewriteRule, error) {
	return scanTrafficRewriteRule(d.QueryRow(`SELECT `+trafficRewriteRuleCols+` FROM traffic_rewrite_rules WHERE id=$1`, id))
}

func (d *DB) trafficRewriteTx(fn func(tx *sql.Tx) error) error {
	return withTx(d, func(tx *sql.Tx) error {
		if err := execIgnore(tx, `LOCK TABLE traffic_rewrite_rules IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		return fn(tx)
	})
}

func trafficRewriteEnabledRoom(tx *sql.Tx, id int64) error {
	n, err := queryScalar[int](tx, `SELECT count(*) FROM traffic_rewrite_rules WHERE task_id IS NULL AND enabled AND id<>$1 AND (expires_at IS NULL OR expires_at > now())`, id)
	if err != nil {
		return err
	}
	if n >= MaxEnabledTrafficRewriteRules {
		return ErrTrafficRewriteEnabledLimit
	}
	return nil
}

// CreateTrafficRewriteRule inserts a global rule (task_id IS NULL), enforcing total and enabled limits.
func (d *DB) CreateTrafficRewriteRule(r TrafficRewriteRule) (out TrafficRewriteRule, err error) {
	matchers, actions, err := sealTrafficRewriteRule(r)
	if err != nil {
		return out, err
	}
	createdBy := strings.TrimSpace(r.CreatedBy)
	if createdBy == "" {
		createdBy = "user"
	}
	err = d.trafficRewriteTx(func(tx *sql.Tx) error {
		if n, err := queryScalar[int](tx, `SELECT count(*) FROM traffic_rewrite_rules WHERE task_id IS NULL`); err != nil {
			return err
		} else if n >= MaxTrafficRewriteRules {
			return ErrTrafficRewriteRuleLimit
		}
		if r.Enabled {
			if err := trafficRewriteEnabledRoom(tx, 0); err != nil {
				return err
			}
		}
		out, err = scanTrafficRewriteRule(tx.QueryRow(`
INSERT INTO traffic_rewrite_rules(task_id, created_by, expires_at, name, enabled, phase, priority, matchers, actions, note)
VALUES (NULL, $1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9) RETURNING `+trafficRewriteRuleCols,
			createdBy, r.ExpiresAt, r.Name, r.Enabled, r.Phase, r.Priority, matchers, actions, r.Note))
		return err
	})
	return out, err
}

// UpdateTrafficRewriteRule updates rule id transactionally via edit.
func (d *DB) UpdateTrafficRewriteRule(id int64, edit func(stored TrafficRewriteRule) (TrafficRewriteRule, error)) (out TrafficRewriteRule, err error) {
	err = d.trafficRewriteTx(func(tx *sql.Tx) error {
		stored, err := scanTrafficRewriteRule(tx.QueryRow(`SELECT `+trafficRewriteRuleCols+` FROM traffic_rewrite_rules WHERE id=$1`, id))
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
			if err := trafficRewriteEnabledRoom(tx, id); err != nil {
				return err
			}
		}
		matchers, actions, err := sealTrafficRewriteRule(next)
		if err != nil {
			return err
		}
		out, err = scanTrafficRewriteRule(tx.QueryRow(`
UPDATE traffic_rewrite_rules
   SET name=$2, enabled=$3, phase=$4, priority=$5, matchers=$6::jsonb, actions=$7::jsonb, note=$8
 WHERE id=$1 AND task_id IS NULL RETURNING `+trafficRewriteRuleCols,
			id, next.Name, next.Enabled, next.Phase, next.Priority, matchers, actions, next.Note))
		return err
	})
	return out, err
}

// ToggleTrafficRewriteRule sets enabled on a global rule, enforcing the enabled limit.
func (d *DB) ToggleTrafficRewriteRule(id int64, enabled bool) error {
	return d.trafficRewriteTx(func(tx *sql.Tx) error {
		var taskID sql.NullInt64
		if err := tx.QueryRow(`SELECT task_id FROM traffic_rewrite_rules WHERE id=$1`, id).Scan(&taskID); err != nil {
			return err
		}
		if taskID.Valid {
			return ErrTaskScopedRule
		}
		if enabled {
			if err := trafficRewriteEnabledRoom(tx, id); err != nil {
				return err
			}
		}
		return oneRow(tx.Exec(`UPDATE traffic_rewrite_rules SET enabled=$2 WHERE id=$1 AND task_id IS NULL`, id, enabled))
	})
}

// DeleteTrafficRewriteRule removes a global rule, returning ErrTaskScopedRule for task-scoped rows.
func (d *DB) DeleteTrafficRewriteRule(id int64) error {
	return d.trafficRewriteTx(func(tx *sql.Tx) error {
		var taskID sql.NullInt64
		if err := tx.QueryRow(`SELECT task_id FROM traffic_rewrite_rules WHERE id=$1`, id).Scan(&taskID); err != nil {
			return err
		}
		if taskID.Valid {
			return ErrTaskScopedRule
		}
		return oneRow(tx.Exec(`DELETE FROM traffic_rewrite_rules WHERE id=$1 AND task_id IS NULL`, id))
	})
}

// ListTaskRewriteRules returns non-expired rewrite rules scoped to taskID in execution order.
func (d *DB) ListTaskRewriteRules(taskID int64) ([]TrafficRewriteRule, error) {
	if taskID <= 0 {
		return nil, nil
	}
	return querySlice(d, scanTrafficRewriteRule, `
SELECT `+trafficRewriteRuleCols+`
  FROM traffic_rewrite_rules
 WHERE task_id = $1
   AND (expires_at IS NULL OR expires_at > now())
 ORDER BY priority, id`, taskID)
}

// CreateTaskRewriteRule inserts a rewrite rule scoped to taskID (default created_by='agent').
func (d *DB) CreateTaskRewriteRule(taskID int64, r TrafficRewriteRule) (out TrafficRewriteRule, err error) {
	if taskID <= 0 {
		return out, errors.New("task_id must be positive")
	}
	matchers, actions, err := sealTrafficRewriteRule(r)
	if err != nil {
		return out, err
	}
	createdBy := strings.TrimSpace(r.CreatedBy)
	if createdBy == "" {
		createdBy = "agent"
	}
	err = d.trafficRewriteTx(func(tx *sql.Tx) error {
		n, err := queryScalar[int](tx, `SELECT count(*) FROM traffic_rewrite_rules WHERE task_id=$1 AND (expires_at IS NULL OR expires_at > now())`, taskID)
		if err != nil {
			return err
		}
		if n >= MaxTaskRewriteRules {
			return ErrTaskRewriteRuleLimit
		}
		out, err = scanTrafficRewriteRule(tx.QueryRow(`
INSERT INTO traffic_rewrite_rules(task_id, created_by, expires_at, name, enabled, phase, priority, matchers, actions, note)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10) RETURNING `+trafficRewriteRuleCols,
			taskID, createdBy, r.ExpiresAt, r.Name, r.Enabled, r.Phase, r.Priority, matchers, actions, r.Note))
		return err
	})
	if err == nil {
		d.BumpGraphVersion()
	}
	return out, err
}

// ToggleTaskRewriteRule toggles a task-scoped rewrite rule belonging to taskID.
func (d *DB) ToggleTaskRewriteRule(taskID, id int64, enabled bool) error {
	if taskID <= 0 {
		return sql.ErrNoRows
	}
	if err := oneRow(d.Exec(`UPDATE traffic_rewrite_rules SET enabled=$3 WHERE id=$1 AND task_id=$2`, id, taskID, enabled)); err != nil {
		return err
	}
	d.BumpGraphVersion()
	return nil
}

// DeleteTaskRewriteRule deletes one task-scoped rewrite rule belonging to taskID.
func (d *DB) DeleteTaskRewriteRule(taskID, id int64) error {
	if taskID <= 0 {
		return sql.ErrNoRows
	}
	if err := oneRow(d.Exec(`DELETE FROM traffic_rewrite_rules WHERE id=$1 AND task_id=$2`, id, taskID)); err != nil {
		return err
	}
	d.BumpGraphVersion()
	return nil
}

// DeleteTaskAgentRewriteRules removes all agent-created rewrite rules for taskID.
func (d *DB) DeleteTaskAgentRewriteRules(taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	res, err := d.Exec(`DELETE FROM traffic_rewrite_rules WHERE task_id=$1 AND created_by='agent'`, taskID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		d.BumpGraphVersion()
	}
	return n, nil
}

func oneRow(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
