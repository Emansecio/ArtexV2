package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	TaskArchiveFormatVersion       = 3
	TaskArchiveLegacyFormatVersion = 1
	TaskArchiveLLMRecordsPath      = "database/llm_records.ndjson"
)

func IsTaskArchiveFormatSupported(version int) bool {
	return version >= TaskArchiveLegacyFormatVersion && version <= TaskArchiveFormatVersion
}

const (
	ArchiveQueued = "archive_queued"
	Archiving     = "archiving"
	ArchiveFailed = "archive_failed"
	ArchiveReady  = "ready"
	RestoreQueued = "restore_queued"
	Restoring     = "restoring"
	RestoreFailed = "restore_failed"
	DeleteQueued  = "delete_queued"
	Deleting      = "deleting"
	DeleteFailed  = "delete_failed"
)

var (
	ErrTaskArchiveNotFound       = errors.New("task archive not found")
	ErrTaskArchiveIneligible     = errors.New("task must be paused or terminal before archiving")
	ErrTaskArchiveQueued         = errors.New("queued task must be paused before archiving")
	ErrTaskArchiveDependent      = errors.New("task is inherited by a live task")
	ErrTaskArchiveState          = errors.New("task archive state does not allow this operation")
	ErrTaskArchiveDeleteBlocked  = errors.New("task archive is required by another archive")
	ErrTaskArchiveFormatMismatch = errors.New("task archive format is not supported")
)

// TaskArchive is the compact PostgreSQL record retained while a task is cold.
type TaskArchive struct {
	ID                      int64           `json:"id"`
	TaskID                  int64           `json:"task_id"`
	State                   string          `json:"state"`
	Phase                   string          `json:"phase"`
	Progress                int             `json:"progress"`
	Error                   string          `json:"error,omitempty"`
	Warnings                json.RawMessage `json:"warnings"`
	FormatVersion           int             `json:"format_version"`
	ArchivePath             string          `json:"-"`
	Storage                 string          `json:"storage,omitempty"`
	SHA256                  string          `json:"sha256,omitempty"`
	OriginalSize            int64           `json:"original_size"`
	CompressedSize          int64           `json:"compressed_size"`
	TaskName                string          `json:"task_name"`
	TaskDescription         string          `json:"task_description"`
	TaskGoal                string          `json:"task_goal"`
	OriginalStatus          string          `json:"original_status"`
	CategoryIDSnapshot      *int64          `json:"category_id,omitempty"`
	CategoryNameSnapshot    string          `json:"category_name,omitempty"`
	SourceTaskIDs           []int64         `json:"source_task_ids"`
	RemainingTimeoutSeconds int64           `json:"remaining_timeout_seconds"`
	DataCounts              json.RawMessage `json:"data_counts"`
	AggregateStats          json.RawMessage `json:"aggregate_stats"`
	ArchivedAt              *time.Time      `json:"archived_at,omitempty"`
	RequestedAt             time.Time       `json:"requested_at"`
	CreatedAt               time.Time       `json:"created_at"`
	UpdatedAt               time.Time       `json:"updated_at"`
}

const archiveBlockerScope = `
FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
LEFT JOIN task_archives pending ON pending.task_id=child.id
WHERE (pending.id IS NULL OR pending.state NOT IN ('archive_queued','archiving'))`

func (d *DB) TaskArchiveBlockers() (map[int64]int64, error) {
	return queryMap[int64, int64](d, `SELECT relation.source_task_id, MIN(child.id)`+archiveBlockerScope+` GROUP BY relation.source_task_id`)
}

func (d *DB) TaskArchiveBlocker(taskID int64) (int64, error) {
	dep, err := queryScalar[sql.NullInt64](d, `SELECT MIN(child.id)`+archiveBlockerScope+` AND relation.source_task_id=$1`, taskID)
	return dep.Int64, err
}

type TaskArchivePage struct {
	Items []TaskArchive `json:"items"`
	Total int           `json:"total"`
	Page  int           `json:"page"`
	Size  int           `json:"size"`
}

type TaskArchiveSnapshot struct {
	FormatVersion     int                        `json:"format_version"`
	CreatedAt         time.Time                  `json:"created_at"`
	TaskID            int64                      `json:"task_id"`
	ExplorationID     int64                      `json:"exploration_id"`
	SourceTaskIDs     []int64                    `json:"source_task_ids"`
	Hosts             []string                   `json:"hosts"`
	ExclusiveHosts    []string                   `json:"exclusive_hosts"`
	ExclusiveAssetIDs []int64                    `json:"exclusive_asset_ids"`
	Tables            map[string]json.RawMessage `json:"tables"`
	StreamedTables    map[string]string          `json:"streamed_tables,omitempty"`
	DataCounts        map[string]int64           `json:"data_counts"`
	AggregateStats    map[string]any             `json:"aggregate_stats"`
}

func scanTaskArchive(sc rowScanner) (*TaskArchive, error) {
	var item TaskArchive
	var sources string
	if err := sc.Scan(
		&item.ID, &item.TaskID, &item.State, &item.Phase, &item.Progress, &item.Error,
		&item.Warnings, &item.FormatVersion, &item.ArchivePath, &item.SHA256,
		&item.OriginalSize, &item.CompressedSize, &item.TaskName, &item.TaskDescription,
		&item.TaskGoal, &item.OriginalStatus, &item.CategoryIDSnapshot,
		&item.CategoryNameSnapshot, &sources, &item.RemainingTimeoutSeconds,
		&item.DataCounts, &item.AggregateStats, &item.ArchivedAt, &item.RequestedAt,
		&item.CreatedAt, &item.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if item.ArchivePath != "" {
		item.Storage = "local"
		if strings.HasPrefix(item.ArchivePath, "s3://") {
			item.Storage = "s3"
		}
	}
	if err := json.Unmarshal([]byte(sources), &item.SourceTaskIDs); err != nil {
		return nil, err
	}
	if len(item.Warnings) == 0 {
		item.Warnings = json.RawMessage("[]")
	}
	if len(item.DataCounts) == 0 {
		item.DataCounts = json.RawMessage("{}")
	}
	if len(item.AggregateStats) == 0 {
		item.AggregateStats = json.RawMessage("{}")
	}
	return &item, nil
}

const taskArchiveCols = `id, task_id, state, phase, progress, COALESCE(error,''), warnings,
format_version, COALESCE(archive_path,''), COALESCE(sha256,''), original_size,
compressed_size, COALESCE(task_name,''), COALESCE(task_description,''),
COALESCE(task_goal,''), COALESCE(original_status,''), category_id_snapshot,
COALESCE(category_name_snapshot,''), array_to_json(source_task_ids)::text,
remaining_timeout_seconds, data_counts, aggregate_stats, archived_at,
requested_at, created_at, updated_at`

func (d *DB) GetTaskArchive(id int64) (*TaskArchive, error) {
	item, err := scanTaskArchive(d.QueryRow(`SELECT `+taskArchiveCols+` FROM task_archives WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return item, err
}

func (d *DB) GetTaskArchiveByTask(taskID int64) (*TaskArchive, error) {
	item, err := scanTaskArchive(d.QueryRow(`SELECT `+taskArchiveCols+` FROM task_archives WHERE task_id=$1`, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return item, err
}

func (d *DB) ListTaskArchives(search, state string, page, size int) (TaskArchivePage, error) {
	if page < 1 {
		page = 1
	}
	if size <= 0 || size > 100 {
		size = 20
	}
	search, state = strings.TrimSpace(search), strings.TrimSpace(state)
	where := `WHERE ($1='' OR task_id::text ILIKE '%'||$1||'%' OR task_name ILIKE '%'||$1||'%' OR task_description ILIKE '%'||$1||'%') AND ($2='' OR state=$2)`
	out := TaskArchivePage{Page: page, Size: size}
	var err error
	if out.Total, err = queryScalar[int](d, `SELECT count(*) FROM task_archives `+where, search, state); err != nil {
		return out, err
	}
	out.Items, err = querySlice(d, func(r rowScanner) (TaskArchive, error) {
		item, err := scanTaskArchive(r)
		if err != nil {
			return TaskArchive{}, err
		}
		return *item, nil
	}, `SELECT `+taskArchiveCols+` FROM task_archives `+where+` ORDER BY COALESCE(archived_at, requested_at) DESC, id DESC LIMIT $3 OFFSET $4`, search, state, size, (page-1)*size)
	return out, err
}

// QueueTaskArchive validates lifecycle and direct inheritance while holding the task row.
func (d *DB) QueueTaskArchive(taskID int64) (*TaskArchive, error) {
	var item *TaskArchive
	err := withTx(d, func(tx *sql.Tx) error {
		var name, description, goal, status, categoryName string
		var categoryID *int64
		var paused, queued bool
		var deadline, pausedAt *time.Time
		err := tx.QueryRow(`SELECT COALESCE(t.name,''), t.description, t.goal, t.status, t.category_id, COALESCE(c.name,''), t.paused, t.queued, t.deadline_at, t.paused_at
			FROM tasks t LEFT JOIN task_categories c ON c.id=t.category_id WHERE t.id=$1 AND t.deleted_at IS NULL FOR UPDATE OF t`, taskID).
			Scan(&name, &description, &goal, &status, &categoryID, &categoryName, &paused, &queued, &deadline, &pausedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskArchiveNotFound
		}
		if err != nil {
			return err
		}
		if queued {
			return ErrTaskArchiveQueued
		}
		if !paused && !IsTerminal(status) {
			return ErrTaskArchiveIneligible
		}
		dep, err := queryScalar[int64](tx, `SELECT child.id`+archiveBlockerScope+` AND relation.source_task_id=$1 LIMIT 1`, taskID)
		if err == nil {
			return fmt.Errorf("%w: task %d", ErrTaskArchiveDependent, dep)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		sources, err := queryScalars[int64](tx, `SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at, source_task_id`, taskID)
		if err != nil {
			return err
		}
		sources = nonNil(sources)
		remaining := int64(0)
		if paused && deadline != nil {
			if pausedAt != nil {
				remaining = int64(deadline.Sub(*pausedAt).Seconds())
			} else {
				remaining = int64(time.Until(*deadline).Seconds())
			}
			remaining = max(0, remaining)
		}
		if err := execIgnore(tx, `INSERT INTO task_archives(
			task_id,state,phase,progress,error,warnings,format_version,task_name,
			task_description,task_goal,original_status,category_id_snapshot,
			category_name_snapshot,source_task_ids,remaining_timeout_seconds,requested_at)
		VALUES ($1,$2,'queued',0,'','[]',$3,$4,$5,$6,$7,$8,$9,$10,$11,now())
		ON CONFLICT (task_id) DO UPDATE SET
			state=EXCLUDED.state, phase='queued', progress=0, error='', warnings=EXCLUDED.warnings,
			format_version=EXCLUDED.format_version, task_name=EXCLUDED.task_name,
			task_description=EXCLUDED.task_description, task_goal=EXCLUDED.task_goal,
			original_status=EXCLUDED.original_status, category_id_snapshot=EXCLUDED.category_id_snapshot,
			category_name_snapshot=EXCLUDED.category_name_snapshot, source_task_ids=EXCLUDED.source_task_ids,
			remaining_timeout_seconds=EXCLUDED.remaining_timeout_seconds, requested_at=now()
		WHERE task_archives.state = 'archive_failed'`,
			taskID, ArchiveQueued, TaskArchiveFormatVersion, name, description, goal, status, categoryID, categoryName, sources, remaining); err != nil {
			return err
		}
		if item, err = scanTaskArchive(tx.QueryRow(`SELECT `+taskArchiveCols+` FROM task_archives WHERE task_id=$1`, taskID)); err != nil {
			return err
		}
		if item.State != ArchiveQueued && item.State != ArchiveFailed {
			return fmt.Errorf("%w: current state %s", ErrTaskArchiveState, item.State)
		}
		return nil
	})
	return item, err
}

func (d *DB) QueueTaskArchiveRestore(id int64) (*TaskArchive, error) {
	item, err := scanTaskArchive(d.QueryRow(`UPDATE task_archives SET state=$2, phase='queued', progress=0, error='', requested_at=now() WHERE id=$1 AND state IN ('ready','restore_failed') RETURNING `+taskArchiveCols, id, RestoreQueued))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskArchiveState
	}
	return item, err
}

func (d *DB) QueueTaskArchiveDelete(id int64) (*TaskArchive, error) {
	var item *TaskArchive
	err := withTx(d, func(tx *sql.Tx) error {
		taskID, err := queryScalar[int64](tx, `SELECT task_id FROM task_archives WHERE id=$1 AND state IN ('ready','delete_failed') FOR UPDATE`, id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskArchiveState
		}
		if err != nil {
			return err
		}
		dep, err := queryScalar[int64](tx, `SELECT task_id FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids) AND state NOT IN ('delete_queued','deleting') LIMIT 1`, id, taskID)
		if err == nil {
			return fmt.Errorf("%w: task %d", ErrTaskArchiveDeleteBlocked, dep)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		item, err = scanTaskArchive(tx.QueryRow(`UPDATE task_archives SET state=$2, phase='queued', progress=0, error='', requested_at=now() WHERE id=$1 RETURNING `+taskArchiveCols, id, DeleteQueued))
		return err
	})
	return item, err
}

func (d *DB) RecoverTaskArchiveJobs() error {
	return execIgnore(d, `UPDATE task_archives SET
		state=CASE state WHEN 'archiving' THEN 'archive_failed' WHEN 'restoring' THEN 'restore_queued' WHEN 'deleting' THEN 'delete_queued' ELSE state END,
		phase='interrupted',
		error=CASE WHEN state='archiving' THEN 'the previous archive process exited abnormally; please retry manually' ELSE '' END
		WHERE state IN ('archiving','restoring','deleting')`)
}

func (d *DB) ClaimTaskArchiveJob(ctx context.Context) (*TaskArchive, error) {
	var item *TaskArchive
	err := withTxCtx(ctx, d, func(tx *sql.Tx) error {
		var id int64
		var queuedState string
		err := tx.QueryRowContext(ctx, `SELECT id,state FROM task_archives WHERE state IN ('archive_queued','restore_queued','delete_queued') ORDER BY requested_at,id FOR UPDATE SKIP LOCKED LIMIT 1`).Scan(&id, &queuedState)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		active := map[string]string{ArchiveQueued: Archiving, RestoreQueued: Restoring, DeleteQueued: Deleting}[queuedState]
		item, err = scanTaskArchive(tx.QueryRowContext(ctx, `UPDATE task_archives SET state=$2,phase='starting',progress=1,error='' WHERE id=$1 RETURNING `+taskArchiveCols, id, active))
		return err
	})
	return item, err
}

func (d *DB) UpdateTaskArchiveProgress(id int64, phase string, progress int) error {
	return execIgnore(d, `UPDATE task_archives SET phase=$2,progress=$3 WHERE id=$1`, id, phase, min(100, max(0, progress)))
}

func (d *DB) AppendTaskArchiveWarning(id int64, warning string) error {
	if strings.TrimSpace(warning) == "" {
		return nil
	}
	return execIgnore(d, `UPDATE task_archives SET warnings=warnings || jsonb_build_array($2::text) WHERE id=$1`, id, warning)
}

func (d *DB) IsTaskArchiveRestored(id int64) (bool, error) {
	restored, err := queryScalar[bool](d, `SELECT task.deleted_at IS NULL AND task.archived_at IS NULL FROM task_archives archive JOIN tasks task ON task.id=archive.task_id WHERE archive.id=$1`, id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrTaskArchiveNotFound
	}
	return restored, err
}

func (d *DB) FailTaskArchiveJob(id int64, activeState string, cause error) error {
	failed := map[string]string{Archiving: ArchiveFailed, Restoring: RestoreFailed, Deleting: DeleteFailed}[activeState]
	if failed == "" {
		return fmt.Errorf("unknown active archive state %q", activeState)
	}
	message := "unknown archive failure"
	if cause != nil {
		message = cause.Error()
	}
	return execIgnore(d, `UPDATE task_archives SET state=$2,phase='failed',error=$3 WHERE id=$1 AND state=$4`, id, failed, message, activeState)
}

type archiveRowCursor interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
}

func queryArchiveRows(q queryer, inner string, args ...any) (json.RawMessage, int64, error) {
	rows, err := q.Query(`SELECT row_to_json(row_data)::text FROM (`+inner+`) row_data`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	return encodeArchiveRows(rows)
}

func encodeArchiveRows(rows archiveRowCursor) (json.RawMessage, int64, error) {
	var out bytes.Buffer
	out.WriteByte('[')
	var count int64
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, 0, err
		}
		if count > 0 {
			out.WriteByte(',')
		}
		out.Write(raw)
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	out.WriteByte(']')
	return json.RawMessage(out.Bytes()), count, nil
}

func writeArchiveRows(rows archiveRowCursor, writer io.Writer) (int64, error) {
	var count int64
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return 0, err
		}
		if n, err := writer.Write(raw); err != nil {
			return 0, err
		} else if n != len(raw) {
			return 0, io.ErrShortWrite
		}
		if n, err := io.WriteString(writer, "\n"); err != nil {
			return 0, err
		} else if n != 1 {
			return 0, io.ErrShortWrite
		}
		count++
	}
	return count, rows.Err()
}

func streamArchiveRows(q queryer, writer io.Writer, inner string, args ...any) (int64, error) {
	rows, err := q.Query(`SELECT row_to_json(row_data)::text FROM (`+inner+`) row_data`, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	return writeArchiveRows(rows, writer)
}

func rawRowCount(raw json.RawMessage) int64 {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil {
		return 0
	}
	return int64(len(rows))
}

func archiveAssetIDsQuery() string {
	return `SELECT id FROM assets WHERE task_ids @> ARRAY[$1]::bigint[]
UNION SELECT link.asset_id FROM task_asset_links link WHERE link.task_id=$1
UNION SELECT anchor.asset_id FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id WHERE node.exploration_id=$2
UNION SELECT value::bigint FROM findings finding CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(finding.asset_ids)='array' THEN finding.asset_ids ELSE '[]'::jsonb END) value WHERE finding.task_id=$1 AND value ~ '^[0-9]+$'`
}

func (d *DB) SnapshotTaskArchive(taskID int64) (*TaskArchiveSnapshot, error) {
	return d.snapshotTaskArchive(taskID, nil)
}

func (d *DB) SnapshotTaskArchiveWithLLMRecords(taskID int64, llmRecords io.Writer) (*TaskArchiveSnapshot, error) {
	if llmRecords == nil {
		return nil, errors.New("nil LLM record archive writer")
	}
	return d.snapshotTaskArchive(taskID, llmRecords)
}

func (d *DB) snapshotTaskArchive(taskID int64, llmRecords io.Writer) (*TaskArchiveSnapshot, error) {
	tx, err := d.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return nil, err
	}
	expID, err := queryScalar[int64](tx, `SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskArchiveNotFound
	}
	if err != nil {
		return nil, err
	}
	taskStr := strconv.FormatInt(taskID, 10)
	queries := []struct {
		name, query string
		args        []any
	}{
		{"tasks", `SELECT * FROM tasks WHERE id=$1`, []any{taskID}},
		{"explorations", `SELECT * FROM explorations WHERE id=$1`, []any{expID}},
		{"exploration_nodes", `SELECT * FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id`, []any{expID}},
		{"exploration_edges", `SELECT * FROM exploration_edges WHERE exploration_id=$1 ORDER BY src_id,dst_id`, []any{expID}},
		{"exploration_anchors", `SELECT anchor.* FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id WHERE node.exploration_id=$1 ORDER BY node_id,asset_id`, []any{expID}},
		{"task_constraints", `SELECT * FROM task_constraints WHERE exploration_id=$1 ORDER BY id`, []any{expID}},
		{"activity", `SELECT * FROM activity WHERE exploration_id=$1 ORDER BY id`, []any{expID}},
		{"task_relations", `SELECT * FROM task_relations WHERE task_id=$1 ORDER BY created_at,source_task_id`, []any{taskID}},
		{"task_asset_links", `SELECT * FROM task_asset_links WHERE task_id=$1 ORDER BY asset_id`, []any{taskID}},
		{"task_llm_profiles", `SELECT * FROM task_llm_profiles WHERE task_id=$1 ORDER BY position`, []any{taskID}},
		{"task_scope", `SELECT * FROM task_scope WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"findings", `SELECT * FROM findings WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"finding_retests", `SELECT r.* FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$1 ORDER BY r.finding_id,r.id`, []any{taskID}},
		{"finding_traffic_bindings", `SELECT b.* FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE f.task_id=$1 ORDER BY b.finding_id,b.position,b.id`, []any{taskID}},
		{"traffic_evidence_snapshots", `SELECT s.* FROM traffic_evidence_snapshots s WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE b.snapshot_id=s.id AND f.task_id=$1) ORDER BY s.id`, []any{taskID}},
		{"verification_pipeline_events", `SELECT e.* FROM verification_pipeline_events e WHERE e.task_id=$1 OR EXISTS(SELECT 1 FROM findings f WHERE f.id=e.finding_id AND f.task_id=$1) ORDER BY e.id`, []any{taskID}},
		{"finding_screenshot_bindings", `SELECT sb.* FROM finding_screenshot_bindings sb JOIN findings f ON f.id=sb.finding_id WHERE f.task_id=$1 ORDER BY sb.finding_id,sb.position,sb.id`, []any{taskID}},
		{"kb_outcomes", `SELECT k.* FROM kb_outcomes k WHERE k.task_id=$1 OR EXISTS(SELECT 1 FROM findings f WHERE f.id=k.finding_id AND f.task_id=$1) OR EXISTS(SELECT 1 FROM exploration_nodes n WHERE n.id=k.intent_id AND n.exploration_id=$2) ORDER BY k.id`, []any{taskID, expID}},
		{"llm_records", `SELECT * FROM llm_records WHERE task_id=$1 ORDER BY id`, []any{taskStr}},
		{"llm_usage", `SELECT * FROM llm_usage WHERE task_id=$1 OR exploration_id=$2 ORDER BY id`, []any{taskStr, expID}},
		{"skill_usage", `SELECT * FROM skill_usage WHERE task_id=$1 OR exploration_id=$2 ORDER BY id`, []any{taskID, expID}},
		{"tool_usage", `SELECT * FROM tool_usage WHERE task_id=$1 OR exploration_id=$2 ORDER BY id`, []any{taskID, expID}},
		{"passive_signals", `SELECT * FROM passive_signals WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"task_auth_profiles", `SELECT * FROM task_auth_profiles WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"oob_correlations", `SELECT * FROM oob_correlations WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"oob_interactions", `SELECT * FROM oob_interactions WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"traffic_rewrite_rules", `SELECT * FROM traffic_rewrite_rules WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"traffic_tamper_hooks", `SELECT * FROM traffic_tamper_hooks WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"traffic_tamper_hook_versions", `SELECT v.* FROM traffic_tamper_hook_versions v JOIN traffic_tamper_hooks h ON h.id=v.hook_id WHERE h.task_id=$1 ORDER BY v.hook_id,v.version,v.id`, []any{taskID}},
		{"task_credentials", `SELECT * FROM task_credentials WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"task_intercept_rules", `SELECT * FROM task_intercept_rules WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"coverage_ledger", `SELECT * FROM coverage_ledger WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"coverage_ledger_history", `SELECT * FROM coverage_ledger_history WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"main_sessions", `SELECT * FROM main_sessions WHERE exploration_id=$1 ORDER BY seq`, []any{expID}},
		{"rsi_lesson_usage", `SELECT * FROM rsi_lesson_usage WHERE task_id=$1 ORDER BY lesson_id,mode`, []any{taskID}},
		{"activity_outbox", `SELECT * FROM activity_outbox WHERE exploration_id=$1 ORDER BY id`, []any{expID}},
		{"llm_context", `SELECT * FROM llm_context WHERE task_id=$1 ORDER BY id`, []any{taskStr}},
		{"intercept_pending", `SELECT * FROM intercept_pending WHERE task_id=$1 ORDER BY id`, []any{taskStr}},
		{"side_question_sessions", `SELECT * FROM side_question_sessions WHERE task_id=$1 ORDER BY session_key`, []any{taskID}},
		{"side_question_requests", `SELECT r.* FROM side_question_requests r JOIN side_question_sessions s ON s.session_key=r.session_key WHERE s.task_id=$1 ORDER BY r.ordinal`, []any{taskID}},
		{"assets", `SELECT asset.* FROM assets asset WHERE asset.id IN (` + archiveAssetIDsQuery() + `) ORDER BY asset.id`, []any{taskID, expID}},
	}
	tables := make(map[string]json.RawMessage, len(queries))
	counts := make(map[string]int64, len(queries))
	streamedTables := map[string]string{}
	for _, q := range queries {
		if q.name == "llm_records" && llmRecords != nil {
			count, err := streamArchiveRows(tx, llmRecords, q.query, q.args...)
			if err != nil {
				return nil, fmt.Errorf("snapshot %s: %w", q.name, err)
			}
			tables[q.name], counts[q.name], streamedTables[q.name] = json.RawMessage("[]"), count, TaskArchiveLLMRecordsPath
			continue
		}
		raw, count, err := queryArchiveRows(tx, q.query, q.args...)
		if err != nil {
			return nil, fmt.Errorf("snapshot %s: %w", q.name, err)
		}
		tables[q.name], counts[q.name] = raw, count
	}

	_, exclusiveAssetIDs, hosts, exclusiveHosts, err := archiveAssetMetadata(tx, taskID, expID, tables["assets"])
	if err != nil {
		return nil, err
	}
	sources, err := queryScalars[int64](tx, `SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at,source_task_id`, taskID)
	if err != nil {
		return nil, err
	}
	stats, err := taskArchiveAggregates(tx, taskID, expID)
	if err != nil {
		return nil, err
	}
	return &TaskArchiveSnapshot{
		FormatVersion: TaskArchiveFormatVersion, CreatedAt: time.Now().UTC(), TaskID: taskID,
		ExplorationID: expID, SourceTaskIDs: sources, Hosts: hosts, ExclusiveHosts: exclusiveHosts,
		ExclusiveAssetIDs: exclusiveAssetIDs, Tables: tables, StreamedTables: streamedTables,
		DataCounts: counts, AggregateStats: stats,
	}, tx.Commit()
}

func archiveAssetMetadata(tx *sql.Tx, taskID, expID int64, assetRows json.RawMessage) ([]int64, []int64, []string, []string, error) {
	var rows []map[string]any
	if err := json.Unmarshal(assetRows, &rows); err != nil {
		return nil, nil, nil, nil, err
	}
	allHosts := map[string]struct{}{}
	assetIDs := make([]int64, 0, len(rows))
	for _, row := range rows {
		if id, ok := jsonInt64(row["id"]); ok {
			assetIDs = append(assetIDs, id)
		}
		for _, key := range []string{"domain", "ip"} {
			if v, _ := row[key].(string); strings.TrimSpace(v) != "" {
				allHosts[strings.ToLower(strings.TrimSpace(v))] = struct{}{}
			}
		}
		if rawURL, _ := row["url"].(string); rawURL != "" {
			if parsed, err := url.Parse(rawURL); err == nil && parsed.Hostname() != "" {
				allHosts[strings.ToLower(parsed.Hostname())] = struct{}{}
			}
		}
	}
	exclusiveHosts, err := hostsForTaskDeletion(tx, taskID, expID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	exclusiveIDs, err := queryScalars[int64](tx, `WITH candidate AS (`+archiveAssetIDsQuery()+`)
		SELECT asset.id FROM assets asset JOIN candidate ON candidate.id=asset.id
		WHERE asset.company_id IS NULL
		AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
		AND NOT EXISTS (SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id JOIN tasks task ON task.exploration_id=node.exploration_id WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL)
		ORDER BY asset.id`, taskID, expID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	hosts := make([]string, 0, len(allHosts))
	for h := range allHosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return assetIDs, exclusiveIDs, hosts, exclusiveHosts, nil
}

func taskArchiveAggregates(tx *sql.Tx, taskID, expID int64) (map[string]any, error) {
	stats := map[string]any{}
	taskStr := strconv.FormatInt(taskID, 10)
	var calls, input, output, cacheRead, cacheWrite int64
	if err := tx.QueryRow(`SELECT count(*),COALESCE(sum(input_tokens),0),COALESCE(sum(output_tokens),0),COALESCE(sum(cache_read),0),COALESCE(sum(cache_write),0)
		FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2`, taskStr, expID).Scan(&calls, &input, &output, &cacheRead, &cacheWrite); err != nil {
		return nil, err
	}
	stats["tokens"] = map[string]int64{"calls": calls, "input_tokens": input, "output_tokens": output, "cache_read_tokens": cacheRead, "cache_write_tokens": cacheWrite}
	for _, item := range []struct {
		name, query string
		args        []any
	}{
		{"token_profiles", `SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (SELECT COALESCE(profile_name,'') profile_name,count(*) calls,1 tasks,COALESCE(sum(input_tokens),0) input_tokens,COALESCE(sum(output_tokens),0) output_tokens,COALESCE(sum(cache_read),0) cache_read_tokens,COALESCE(sum(cache_write),0) cache_write_tokens FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2 GROUP BY profile_name ORDER BY sum(input_tokens)+sum(output_tokens) DESC) x`, []any{taskStr, expID}},
		{"token_daily", `SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (SELECT COALESCE(profile_name,'') profile_name,to_char(ts AT TIME ZONE 'UTC','YYYY-MM-DD') date,COALESCE(sum(input_tokens),0) input_tokens,COALESCE(sum(output_tokens),0) output_tokens,COALESCE(sum(cache_read),0) cache_read_tokens FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2 GROUP BY profile_name,date ORDER BY date) x`, []any{taskStr, expID}},
		{"skills", `SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM (SELECT skill name,count(*) n FROM skill_usage WHERE (task_id=$1 OR exploration_id=$2) AND found GROUP BY skill) x`, []any{taskID, expID}},
		{"skill_stats", `SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (SELECT skill,count(*) calls,1 tasks,COALESCE(array_agg(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL),ARRAY[]::text[]) agents,max(ts) last_used FROM skill_usage WHERE (task_id=$1 OR exploration_id=$2) AND found GROUP BY skill) x`, []any{taskID, expID}},
		{"missing_skill_stats", `SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (SELECT skill,count(*) calls,0 tasks,COALESCE(array_agg(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL),ARRAY[]::text[]) agents,max(ts) last_used FROM skill_usage WHERE (task_id=$1 OR exploration_id=$2) AND NOT found GROUP BY skill) x`, []any{taskID, expID}},
		{"tools", `SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM (SELECT tool_key name,count(*) n FROM tool_usage WHERE task_id=$1 OR exploration_id=$2 GROUP BY tool_key) x`, []any{taskID, expID}},
		{"findings", `SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM (SELECT COALESCE(NULLIF(severity,''),'unknown') name,count(*) n FROM findings WHERE task_id=$1 GROUP BY severity) x`, []any{taskID}},
		{"finding_stats", `SELECT jsonb_build_object('total',count(*),'pending',count(*) FILTER (WHERE status='pending'),'submitted',count(*) FILTER (WHERE report_state='submitted'),'accepted',count(*) FILTER (WHERE report_state='accepted'),'critical',count(*) FILTER (WHERE severity='critical'),'high',count(*) FILTER (WHERE severity='high'),'medium',count(*) FILTER (WHERE severity='medium'),'low',count(*) FILTER (WHERE severity='low'),'verified',count(*) FILTER (WHERE verification_status='verified'),'candidate',count(*) FILTER (WHERE verification_status='candidate'),'needs_review',count(*) FILTER (WHERE verification_status='needs_review'),'unverified',count(*) FILTER (WHERE COALESCE(verification_status,'unverified') IN ('unverified','not_assessed','blocked','')),'false_positive',count(*) FILTER (WHERE verification_status='false_positive' OR status='false_positive'),'vulnclasses',COALESCE(jsonb_agg(DISTINCT vulnclass) FILTER (WHERE vulnclass<>''),'[]'::jsonb)) FROM findings WHERE task_id=$1`, []any{taskID}},
	} {
		raw, err := queryScalar[[]byte](tx, item.query, item.args...)
		if err != nil {
			return nil, err
		}
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, err
		}
		stats[item.name] = value
	}
	return stats, nil
}

func jsonInt64(value any) (int64, bool) {
	switch value := value.(type) {
	case int64:
		return value, true
	case float64:
		return int64(value), value == float64(int64(value))
	case json.Number:
		id, err := value.Int64()
		return id, err == nil
	case string:
		id, err := strconv.ParseInt(value, 10, 64)
		return id, err == nil
	default:
		return 0, false
	}
}
