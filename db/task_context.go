package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
)

const (
	IntentBlockedLLMQuota     = "llm_quota_exhausted"
	IntentBlockedLLMTransient = "llm_transient"
	IntentBlockedLLMRefusal   = "llm_refusal"
)

// TaskLLMProfile is one ordered entry in a task's explicit failover chain.
type TaskLLMProfile struct {
	ProfileID   int64      `json:"profile_id"`
	Position    int        `json:"position"`
	Status      string     `json:"status"`
	LastError   string     `json:"last_error,omitempty"`
	ExhaustedAt *time.Time `json:"exhausted_at,omitempty"`
}

// TaskSource identifies one directly related task and its exploration.
type TaskSource struct {
	TaskID        int64
	ExplorationID int64
	Description   string
	Goal          string
	Status        string
}

// TaskLLMTransition reports the result of marking one profile quota-exhausted.
type TaskLLMTransition struct {
	PreviousProfileID int64
	NextProfileID     *int64
	ChainExhausted    bool
	Advanced          bool
	Stale             bool
}

func (d *DB) hydrateTaskContext(t *Task) error {
	if t == nil {
		return nil
	}
	return d.hydrateTasksContext([]*Task{t})
}

func applyTaskLLMContext(t *Task, legacyProfileID, activeProfileID *int64, revision int64, rotate bool, roleProfiles map[string]int64, chain []TaskLLMProfile) {
	t.LLMProfileID, t.ActiveLLMProfileID, t.LLMChainRevision, t.LLMRotate, t.RoleLLMProfiles = legacyProfileID, activeProfileID, revision, rotate, roleProfiles
	t.LLMProfileIDs = make([]int64, 0, len(chain))
	t.ReadyLLMProfileIDs, t.LLMFailoverState, t.LLMFailoverReason = nil, "default", ""
	var latest *TaskLLMProfile
	activeReady := false
	for i := range chain {
		entry := chain[i]
		if entry.Status == "ready" {
			t.ReadyLLMProfileIDs = append(t.ReadyLLMProfileIDs, entry.ProfileID)
		}
		t.LLMProfileIDs = append(t.LLMProfileIDs, entry.ProfileID)
		if t.ActiveLLMProfileID != nil && entry.ProfileID == *t.ActiveLLMProfileID && entry.Status == "ready" {
			activeReady = true
		}
		if entry.ExhaustedAt != nil && (latest == nil || entry.ExhaustedAt.After(*latest.ExhaustedAt)) {
			cp := entry
			latest = &cp
		}
	}
	if len(chain) > 0 {
		if activeReady {
			t.LLMFailoverState = "ready"
		} else {
			t.LLMFailoverState = "chain_exhausted"
		}
	}
	if latest != nil {
		t.LLMFailoverReason = latest.LastError
	}
}

type taskBatchContext struct {
	legacyProfileID, activeProfileID *int64
	revision                         int64
	rotate                           bool
	roleProfiles                     map[string]int64
	chain                            []TaskLLMProfile
	sourceIDs, companyIDs            []int64
}

// hydrateTasksContext bulk-loads LLM chains, source tasks, and company scopes in 3 queries.
func (d *DB) hydrateTasksContext(tasks []*Task) error {
	if len(tasks) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(tasks))
	contexts := make(map[int64]*taskBatchContext, len(tasks))
	byID := make(map[int64]*Task, len(tasks))
	for _, task := range tasks {
		if task != nil {
			ids = append(ids, task.ID)
			contexts[task.ID] = &taskBatchContext{}
			byID[task.ID] = task
		}
	}
	if len(ids) == 0 {
		return nil
	}

	type llmRow struct {
		taskID, revision               int64
		rotate                         bool
		rawRoles                       []byte
		legacy, active, profileID, pos sql.NullInt64
		status, lastError              sql.NullString
		exhaustedAt                    sql.NullTime
	}
	llmRows, err := querySlice(d, func(r rowScanner) (llmRow, error) {
		var x llmRow
		return x, r.Scan(&x.taskID, &x.legacy, &x.active, &x.revision, &x.rotate, &x.rawRoles, &x.profileID, &x.pos, &x.status, &x.lastError, &x.exhaustedAt)
	}, `SELECT t.id, t.llm_profile_id, t.active_llm_profile_id, t.llm_chain_revision,
		COALESCE(t.llm_rotate,false), COALESCE(t.role_llm_profiles,'{}'::jsonb),
		p.profile_id, p.position, p.status, COALESCE(p.last_error,''), p.exhausted_at
		FROM tasks t LEFT JOIN task_llm_profiles p ON p.task_id=t.id
		WHERE t.id=ANY($1::bigint[]) ORDER BY t.id, p.position NULLS LAST`, ids)
	if err != nil {
		return err
	}
	for _, x := range llmRows {
		c := contexts[x.taskID]
		if c == nil {
			continue
		}
		c.revision, c.rotate, c.roleProfiles = x.revision, x.rotate, unmarshalRoleLLMProfiles(x.rawRoles)
		c.legacyProfileID, c.activeProfileID = nullPtrInt64(x.legacy), nullPtrInt64(x.active)
		if x.profileID.Valid {
			c.chain = append(c.chain, TaskLLMProfile{
				ProfileID: x.profileID.Int64, Position: int(x.pos.Int64),
				Status: x.status.String, LastError: x.lastError.String, ExhaustedAt: nullPtrTime(x.exhaustedAt),
			})
		}
	}

	scanPair := func(r rowScanner) ([2]int64, error) {
		var p [2]int64
		return p, r.Scan(&p[0], &p[1])
	}
	srcPairs, err := querySlice(d, scanPair, `SELECT task_id, source_task_id FROM task_relations WHERE task_id=ANY($1::bigint[]) ORDER BY task_id, created_at, source_task_id`, ids)
	if err != nil {
		return err
	}
	for _, p := range srcPairs {
		if c := contexts[p[0]]; c != nil {
			c.sourceIDs = append(c.sourceIDs, p[1])
		}
	}
	compPairs, err := querySlice(d, scanPair, `SELECT task_id, company_id FROM task_scope WHERE task_id=ANY($1::bigint[]) AND kind='company' AND source='manual' AND company_id IS NOT NULL ORDER BY task_id, id`, ids)
	if err != nil {
		return err
	}
	for _, p := range compPairs {
		if c := contexts[p[0]]; c != nil {
			c.companyIDs = append(c.companyIDs, p[1])
		}
	}
	for id, c := range contexts {
		task := byID[id]
		task.SourceTaskIDs, task.CompanyIDs = c.sourceIDs, c.companyIDs
		applyTaskLLMContext(task, c.legacyProfileID, c.activeProfileID, c.revision, c.rotate, c.roleProfiles, c.chain)
	}
	return nil
}

func (d *DB) TaskSourceIDs(taskID int64) ([]int64, error) {
	return queryScalars[int64](d, `SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at, source_task_id`, taskID)
}

func (d *DB) TaskCompanyIDs(taskID int64) ([]int64, error) {
	return d.TaskCompanyIDsContext(context.Background(), taskID)
}

func (d *DB) TaskCompanyIDsContext(ctx context.Context, taskID int64) ([]int64, error) {
	return querySliceCtx(ctx, d, func(r rowScanner) (int64, error) {
		var id int64
		return id, r.Scan(&id)
	}, `SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND source='manual' AND company_id IS NOT NULL ORDER BY id`, taskID)
}

func (d *DB) TaskSources(taskID int64) ([]TaskSource, error) {
	return querySlice(d, func(r rowScanner) (TaskSource, error) {
		var s TaskSource
		return s, r.Scan(&s.TaskID, &s.ExplorationID, &s.Description, &s.Goal, &s.Status)
	}, `SELECT t.id, t.exploration_id, t.description, t.goal, t.status FROM task_relations r
		JOIN tasks t ON t.id=r.source_task_id AND t.deleted_at IS NULL
		WHERE r.task_id=$1 ORDER BY r.created_at, r.source_task_id`, taskID)
}

func (d *DB) TaskLLMProfiles(taskID int64) ([]TaskLLMProfile, error) {
	return querySlice(d, func(r rowScanner) (TaskLLMProfile, error) {
		var e TaskLLMProfile
		return e, r.Scan(&e.ProfileID, &e.Position, &e.Status, &e.LastError, &e.ExhaustedAt)
	}, `SELECT profile_id, position, status, COALESCE(last_error,''), exhausted_at FROM task_llm_profiles WHERE task_id=$1 ORDER BY position`, taskID)
}

// ReplaceTaskLLMProfiles atomically replaces the explicit task LLM chain (tasks -> llm_profiles lock order).
func (d *DB) ReplaceTaskLLMProfiles(taskID int64, profileIDs []int64, activeProfileID int64, rotate ...*bool) error {
	return withTx(d, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(new(int64)); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("task %d not found", taskID)
			}
			return err
		}
		if err := execIgnore(tx, `DELETE FROM task_llm_profiles WHERE task_id=$1`, taskID); err != nil {
			return err
		}
		if err := insertTaskLLMProfiles(tx, taskID, profileIDs); err != nil {
			return err
		}
		if len(profileIDs) == 0 {
			activeProfileID = 0
		} else if activeProfileID == 0 {
			activeProfileID = profileIDs[0]
		}
		if activeProfileID > 0 {
			found := false
			for _, id := range profileIDs {
				found = found || id == activeProfileID
			}
			if !found {
				return fmt.Errorf("active LLM profile %d is not in the task chain", activeProfileID)
			}
		}
		var active, rotation any
		if activeProfileID > 0 {
			active = activeProfileID
		}
		if len(rotate) > 0 && rotate[0] != nil {
			rotation = *rotate[0]
		}
		return execIgnore(tx, `UPDATE tasks SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1, llm_rotate=COALESCE($3::boolean,llm_rotate) WHERE id=$1`, taskID, active, rotation)
	})
}

func (d *DB) MarkTaskLLMProfileQuotaExhausted(taskID, profileID int64, reason string) (TaskLLMTransition, error) {
	return d.markTaskLLMProfileQuotaExhausted(taskID, profileID, 0, false, reason)
}

func (d *DB) MarkTaskLLMProfileQuotaExhaustedAtRevision(taskID, profileID, revision int64, reason string) (TaskLLMTransition, error) {
	return d.markTaskLLMProfileQuotaExhausted(taskID, profileID, revision, true, reason)
}

func (d *DB) markTaskLLMProfileQuotaExhausted(taskID, profileID, revision int64, checkRevision bool, reason string) (TaskLLMTransition, error) {
	var out TaskLLMTransition
	err := withTx(d, func(tx *sql.Tx) error {
		var active sql.NullInt64
		var currentRevision int64
		var rotate bool
		if err := tx.QueryRow(`SELECT active_llm_profile_id, llm_chain_revision, llm_rotate FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&active, &currentRevision, &rotate); err != nil {
			return err
		}
		out.PreviousProfileID = profileID
		if checkRevision && revision != currentRevision {
			out.Stale = true
			return nil
		}
		var position int
		var entryStatus string
		if err := tx.QueryRow(`SELECT position, status FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`, taskID, profileID).Scan(&position, &entryStatus); err == sql.ErrNoRows {
			return nil
		} else if err != nil {
			return err
		}
		if !active.Valid {
			out.ChainExhausted = true
			return nil
		}
		if entryStatus != "quota_exhausted" {
			if err := execIgnore(tx, `UPDATE task_llm_profiles SET status='quota_exhausted', last_error=$3, exhausted_at=now() WHERE task_id=$1 AND profile_id=$2`, taskID, profileID, truncateUTF8(strings.TrimSpace(reason), 1000)); err != nil {
				return err
			}
		}
		if active.Int64 != profileID {
			next := active.Int64
			out.NextProfileID = &next
			return nil
		}
		next, err := queryScalar[int64](tx, `SELECT profile_id FROM task_llm_profiles WHERE task_id=$1 AND ($3 OR position>$2) AND status='ready' ORDER BY position LIMIT 1`, taskID, position, rotate)
		switch err {
		case nil:
			out.Advanced, out.NextProfileID = true, &next
			return execIgnore(tx, `UPDATE tasks SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, taskID, next)
		case sql.ErrNoRows:
			out.Advanced, out.ChainExhausted = true, true
			return execIgnore(tx, `UPDATE tasks SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, taskID)
		default:
			return err
		}
	})
	return out, err
}

func isPermanentChainExhaustError(reason string) bool {
	r := strings.TrimSpace(reason)
	if r == "" {
		return false
	}
	if llm.IsQuotaExhaustedMessage(r) {
		return true
	}
	low := strings.ToLower(r)
	for _, marker := range []string{
		"status 401", "status 402", "status 403", "status 404",
		"invalid_api_key", "unauthorized", "unauthenticated",
		"authentication_error", "permission_denied", "oauth session expired",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

// RecoverTransientExhaustedTaskChain resets transiently exhausted chain profiles older than minAge.
func (d *DB) RecoverTransientExhaustedTaskChain(taskID int64, minAge time.Duration) (recovered bool, activeID int64, err error) {
	err = withTx(d, func(tx *sql.Tx) error {
		active, err := queryScalar[sql.NullInt64](tx, `SELECT active_llm_profile_id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		if active.Valid {
			activeID = active.Int64
			return nil
		}
		type exRow struct {
			pid     int64
			lastErr string
			ageSecs float64
		}
		rows, err := querySlice(tx, func(r rowScanner) (exRow, error) {
			var x exRow
			return x, r.Scan(&x.pid, &x.lastErr, &x.ageSecs)
		}, `SELECT profile_id, COALESCE(last_error,''), GREATEST(0, EXTRACT(EPOCH FROM now() - COALESCE(exhausted_at, now())))::double precision
			FROM task_llm_profiles WHERE task_id=$1 AND status='quota_exhausted' ORDER BY position ASC`, taskID)
		if err != nil {
			return err
		}
		var eligible []int64
		minSecs := minAge.Seconds()
		for _, x := range rows {
			if !isPermanentChainExhaustError(x.lastErr) && (minSecs <= 0 || x.ageSecs >= minSecs) {
				eligible = append(eligible, x.pid)
			}
		}
		if len(eligible) == 0 {
			return nil
		}
		if err := execIgnore(tx, `UPDATE task_llm_profiles SET status='ready', last_error=NULL, exhausted_at=NULL WHERE task_id=$1 AND profile_id = ANY($2::bigint[])`, taskID, eligible); err != nil {
			return err
		}
		activeID = eligible[0]
		if err := execIgnore(tx, `UPDATE tasks SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, taskID, activeID); err != nil {
			return err
		}
		recovered = true
		return nil
	})
	return
}

func truncateUTF8(value string, maxBytes int) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	if maxBytes <= 0 {
		return ""
	}
	if len(value) <= maxBytes {
		return value
	}
	end := maxBytes
	for end > 0 && !utf8.ValidString(value[:end]) {
		end--
	}
	return value[:end]
}

func (s *ExplorationStore) SetIntentBlockedReason(id int64, reason string) error {
	return execIgnore(s.db, `UPDATE exploration_nodes SET state='blocked', blocked_reason=NULLIF($1,''), completed_at=now() WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, reason, id, s.expID)
}

func (s *ExplorationStore) ReopenIntentsByBlockedReason(reason string) (int64, error) {
	return execAffected(s.db, `UPDATE exploration_nodes SET state='open', blocked_reason=NULL, completed_at=NULL WHERE exploration_id=$1 AND kind='intent' AND state='blocked' AND blocked_reason=$2`, s.expID, reason)
}

type BlockedIntentAge struct {
	ID         int64
	BlockedFor time.Duration
}

// ListBlockedIntentsByReason lists blocked intents matching reason with DB-clock age.
func (s *ExplorationStore) ListBlockedIntentsByReason(reason string) ([]BlockedIntentAge, error) {
	return querySlice(s.db.DB, func(r rowScanner) (BlockedIntentAge, error) {
		var id int64
		var secs float64
		err := r.Scan(&id, &secs)
		return BlockedIntentAge{ID: id, BlockedFor: time.Duration(secs * float64(time.Second))}, err
	}, `SELECT id, GREATEST(0, EXTRACT(EPOCH FROM now() - COALESCE(completed_at, now())))::double precision
		FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='blocked' AND blocked_reason=$2
		ORDER BY priority DESC, id ASC`, s.expID, reason)
}
