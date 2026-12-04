package db

import (
	"bytes"
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CompleteTaskArchive performs the hot-store compaction only after the external
// package has been fully written and checksummed. The task/exploration rows remain
// as minimal ID stubs; all heavyweight task-owned rows move into the package.
func (d *DB) CompleteTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	archivePath, sha256 string,
	originalSize, compressedSize int64,
) error {
	if snapshot == nil || snapshot.FormatVersion != TaskArchiveFormatVersion {
		return ErrTaskArchiveFormatMismatch
	}
	countsRaw, err := json.Marshal(snapshot.DataCounts)
	if err != nil {
		return err
	}
	statsRaw, err := json.Marshal(snapshot.AggregateStats)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	// Acquire lockCompanyScopeRead before locking assets/exploration_anchors so
	// archive compaction follows the canonical companyScopeMutationLock (shared) ->
	// assets/exploration_anchors -> tasks lock order (matching DeleteTaskCascadePrepared
	// and restoreTaskArchive) and serializes cleanly against DeleteCompanyWithAssets.
	if err := lockCompanyScopeRead(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM tasks task JOIN task_archives archive ON archive.task_id=task.id
WHERE archive.id=$1 FOR UPDATE OF task,archive`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Archiving || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return fmt.Errorf("%w: archive snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	var dependent int64
	err = tx.QueryRow(`SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
WHERE relation.source_task_id=$1 LIMIT 1`, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDependent, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_records WHERE task_id=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2`, strconv.FormatInt(taskID, 10), expID); err != nil {
		return err
	}
	for _, table := range []string{"skill_usage", "tool_usage"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE task_id=$1 OR exploration_id=$2`, taskID, expID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM side_question_sessions WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1`, []any{taskID}},
		{`DELETE FROM task_asset_links WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_llm_profiles WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_scope WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_constraints WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM activity WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM pending_chat_turns WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM passive_signals WHERE task_id=$1`, []any{taskID}},
	} {
		if _, err := tx.Exec(statement.query, statement.args...); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE task_ids @> ARRAY[$1]::bigint[]`, taskID); err != nil {
		return err
	}
	if len(snapshot.ExclusiveAssetIDs) > 0 {
		if _, err := tx.Exec(`DELETE FROM assets asset
WHERE asset.id=ANY($2::bigint[]) AND asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
 SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
 JOIN tasks task ON task.exploration_id=node.exploration_id
 WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL
)`, taskID, snapshot.ExclusiveAssetIDs); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE explorations SET description='',goal='',status='open',round_no=0 WHERE id=$1`, expID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE tasks SET
 name='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,
 llm_rotate=false,max_workers=0,role_llm_profiles='{}'::jsonb,engagement_charter='{}'::jsonb,
 company_id=NULL,parent_ref=NULL,timeout_seconds=0,plan_quiet_mode=true,coverage_enabled=true,
 pinned_at=NULL,first_run_at=NULL,paused_at=NULL,deadline_at=NULL,
 active_run_seconds=0,run_segment_started_at=NULL,
 stop_loss_seconds=0,stop_loss_tokens=0,stop_loss_min_findings=1,stop_loss_min_severity='',
 stop_loss_require_verified=false,stop_loss_action='stop',stop_loss_base_seconds=0,stop_loss_base_tokens=0,
 stop_loss_checked_at=NULL,stop_loss_trigger_metric='',
 end_reason='',archived_at=now(),deleted_at=now()
WHERE id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE task_archives SET
	 state=$2,phase='ready',progress=100,error='',archive_path=$3,sha256=$4,
	 original_size=$5,compressed_size=$6,data_counts=$7,aggregate_stats=$8,
	 format_version=$9,archived_at=now(),warnings='[]'
WHERE id=$1`, archiveID, ArchiveReady, archivePath, sha256, originalSize, compressedSize,
		string(countsRaw), string(statsRaw), snapshot.FormatVersion); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.BumpGraphVersion()
	return nil
}

// RestoreTaskArchive restores PostgreSQL rows from a verified manifest. It is
// idempotent for accounting/traffic retry scenarios and returns non-fatal
// warnings for global objects that intentionally are not recreated.
func (d *DB) RestoreTaskArchive(archiveID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) ([]string, error) {
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, nil)
}

// RestoreTaskArchiveWithLLMRecords restores a v2 package whose heavyweight LLM
// record history is stored as a sequence of JSON objects outside manifest.json.
func (d *DB) RestoreTaskArchiveWithLLMRecords(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if llmRecords == nil {
		return nil, errors.New("nil streamed LLM record reader")
	}
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, llmRecords)
}

func (d *DB) restoreTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if snapshot == nil || !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return nil, ErrTaskArchiveFormatMismatch
	}
	streamedLLMRecords := snapshot.StreamedTables["llm_records"]
	if (len(snapshot.StreamedTables) > 0 && snapshot.FormatVersion < 2) ||
		len(snapshot.StreamedTables) > 1 ||
		(len(snapshot.StreamedTables) == 1 && streamedLLMRecords != TaskArchiveLLMRecordsPath) {
		return nil, fmt.Errorf("%w: unsupported streamed table metadata", ErrTaskArchiveFormatMismatch)
	}
	if streamedLLMRecords != "" && llmRecords == nil {
		return nil, fmt.Errorf("%w: streamed LLM records are missing", ErrTaskArchiveFormatMismatch)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return nil, err
	}
	if err := lockCompanyScopeRead(tx); err != nil {
		return nil, err
	}
	// Match CompleteTaskArchive and DeleteTaskCascadePrepared lock order:
	// companyScopeLockKey -> assets/exploration_anchors before tasks FOR UPDATE
	// to avoid AB-BA deadlocks with DeleteCompanyWithAssets and asset writers.
	if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return nil, err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM tasks task JOIN task_archives archive ON archive.task_id=task.id
WHERE archive.id=$1 FOR UPDATE OF task,archive`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return nil, err
	}
	if state != Restoring || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return nil, fmt.Errorf("%w: restore snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	warnings := []string{}
	assetMap, assetWarnings, err := restoreArchiveAssets(tx, taskID, snapshot.Tables["assets"])
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, assetWarnings...)

	// The task row exists as an archived stub. Restore its global references only
	// when the current instance still owns them; never recreate categories/profiles.
	taskRows, err := decodeArchiveRows(snapshot.Tables["tasks"])
	if err != nil || len(taskRows) != 1 {
		return nil, fmt.Errorf("restore task row: expected one row: %w", err)
	}
	taskRow := taskRows[0]
	categoryID, _ := jsonInt64(taskRow["category_id"])
	if categoryID > 0 && !rowExists(tx, "task_categories", categoryID) {
		taskRow["category_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task category %d has been deleted; restored as uncategorized", categoryID))
	}
	companyID, _ := jsonInt64(taskRow["company_id"])
	if companyID > 0 && !rowExists(tx, "companies", companyID) {
		taskRow["company_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task company %d has been deleted; company association skipped", companyID))
	}
	archivedLLMProfileID, _ := jsonInt64(taskRow["llm_profile_id"])
	archivedActiveProfileID, _ := jsonInt64(taskRow["active_llm_profile_id"])
	archivedRoleProfiles := taskRow["role_llm_profiles"]
	// Clear profile references before restoreTaskStub so no llm_profiles
	// FOR KEY SHARE lock is acquired prior to restoreTaskRelations (preserving
	// the canonical tasks -> llm_profiles lock order against DeleteProfile).
	taskRow["llm_profile_id"] = nil
	taskRow["active_llm_profile_id"] = nil
	taskRow["role_llm_profiles"] = map[string]int64{}
	if err := restoreExplorationStub(tx, snapshot.Tables["explorations"], expID); err != nil {
		return nil, err
	}
	if err := restoreTaskStub(tx, taskRow, taskID, remainingTimeoutSeconds); err != nil {
		return nil, err
	}

	remappedTables, err := remapArchiveAssetReferences(snapshot.Tables, assetMap)
	if err != nil {
		return nil, err
	}
	remappedTables["findings"], err = normalizeArchivedFindingVersions(remappedTables["findings"])
	if err != nil {
		return nil, err
	}
	// Insert graph rows in foreign-key order. The archived stub has no graph rows,
	// so an ID conflict signals external corruption and must stop the restore.
	for _, table := range []string{"exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if warning, err := restoreTaskRelations(tx, taskID, remappedTables["task_relations"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	for _, table := range []string{"side_question_sessions", "side_question_requests"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if warning, err := restoreTaskScopes(tx, remappedTables["task_scope"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	if warning, err := restoreTaskLLMConfig(tx, taskID, archivedLLMProfileID, archivedActiveProfileID, archivedRoleProfiles, remappedTables["task_llm_profiles"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	for _, table := range []string{"task_asset_links", "findings"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if warning, err := restoreFindingRetests(tx, remappedTables["finding_retests"]); err != nil {
		return nil, fmt.Errorf("restore finding_retests: %w", err)
	} else {
		warnings = append(warnings, warning...)
	}
	if err := restoreFindingTrafficTx(tx, snapshot); err != nil {
		return nil, fmt.Errorf("restore finding traffic: %w", err)
	}
	if streamedLLMRecords != "" {
		count, err := insertArchiveJSONSequenceRows(tx, "llm_records", llmRecords)
		if err != nil {
			return nil, fmt.Errorf("restore llm_records: %w", err)
		}
		if expected := snapshot.DataCounts["llm_records"]; count != expected {
			return nil, fmt.Errorf("restore llm_records: row count %d does not match manifest %d", count, expected)
		}
	} else if err := insertArchiveRows(tx, "llm_records", remappedTables["llm_records"]); err != nil {
		return nil, fmt.Errorf("restore llm_records: %w", err)
	}
	for _, table := range []string{"llm_usage", "skill_usage", "tool_usage", "passive_signals"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if warning, err := restoreInterceptRows(tx, remappedTables["intercept_pending"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	warningsRaw, _ := json.Marshal(warnings)
	if _, err := tx.Exec(`UPDATE task_archives SET warnings=$2,phase='database_restored',progress=85,error='' WHERE id=$1`, archiveID, string(warningsRaw)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	d.BumpGraphVersion()
	return warnings, nil
}

func restoreExplorationStub(tx *sql.Tx, raw json.RawMessage, expID int64) error {
	filled, err := fillArchiveDefaults("explorations", raw)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE explorations current SET
 description=archived.description,goal=archived.goal,status=archived.status,
 round_no=COALESCE(archived.round_no,0),
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::explorations,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, expID, string(firstArchiveRow(filled)))
	return err
}

func restoreTaskStub(tx *sql.Tx, row map[string]any, taskID, remaining int64) error {
	raw, err := json.Marshal([]map[string]any{row})
	if err != nil {
		return err
	}
	filled, err := fillArchiveDefaults("tasks", raw)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE tasks current SET
 name=archived.name,category_id=archived.category_id,description=archived.description,goal=archived.goal,
 status=archived.status,paused=archived.paused,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=NULL,active_llm_profile_id=NULL,
 llm_chain_revision=archived.llm_chain_revision,
 llm_rotate=archived.llm_rotate,max_workers=archived.max_workers,
 role_llm_profiles='{}'::jsonb,engagement_charter=archived.engagement_charter,
 company_id=archived.company_id,parent_ref=archived.parent_ref,
 timeout_seconds=archived.timeout_seconds,plan_heartbeat_seconds=archived.plan_heartbeat_seconds,
 plan_quiet_mode=archived.plan_quiet_mode,coverage_enabled=archived.coverage_enabled,
 target_gate=(current.target_gate OR archived.target_gate),pinned_at=archived.pinned_at,first_run_at=archived.first_run_at,
 paused_at=CASE WHEN archived.paused AND $3>0 THEN now() ELSE archived.paused_at END,
 deadline_at=CASE WHEN archived.paused AND $3>0 THEN now()+make_interval(secs=>$3::double precision)
                  ELSE archived.deadline_at END,
 deleted_at=NULL,archived_at=NULL,completed_at=archived.completed_at,
 active_run_seconds=archived.active_run_seconds,run_segment_started_at=archived.run_segment_started_at,
 stop_loss_seconds=archived.stop_loss_seconds,stop_loss_tokens=archived.stop_loss_tokens,
 stop_loss_min_findings=archived.stop_loss_min_findings,stop_loss_min_severity=archived.stop_loss_min_severity,
 stop_loss_require_verified=archived.stop_loss_require_verified,stop_loss_action=archived.stop_loss_action,
 stop_loss_base_seconds=archived.stop_loss_base_seconds,stop_loss_base_tokens=archived.stop_loss_base_tokens,
 stop_loss_checked_at=archived.stop_loss_checked_at,stop_loss_trigger_metric=archived.stop_loss_trigger_metric,
 end_reason=archived.end_reason,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::tasks,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, taskID, string(firstArchiveRow(filled)), remaining)
	return err
}

func firstArchiveRow(raw json.RawMessage) json.RawMessage {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 {
		return json.RawMessage("{}")
	}
	return rows[0]
}

func decodeArchiveRows(raw json.RawMessage) ([]map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var rows []map[string]any
	if err := decoder.Decode(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func rowExists(tx *sql.Tx, table string, id int64) bool {
	if table != "task_categories" && table != "llm_profiles" && table != "companies" && table != "tasks" && table != "assets" && table != "conversations" && table != "intercept_rules" {
		return false
	}
	var exists bool
	_ = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id=$1)`, id).Scan(&exists)
	return exists
}

func restoreFindingRetests(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	if rawRowCount(raw) == 0 {
		return nil, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	var warnings []string
	for _, row := range rows {
		convID, _ := jsonInt64(row["conversation_id"])
		if convID > 0 && !rowExists(tx, "conversations", convID) {
			row["conversation_id"] = nil
			warnings = append(warnings, fmt.Sprintf("finding retest conversation %d has been deleted; restored without conversation link", convID))
		}
		if snap := row["snapshot"]; snap != nil {
			snapRaw, err := json.Marshal(snap)
			if err != nil {
				return nil, err
			}
			sealed, changed, err := sealRetestSnapshotAuth(snapRaw, nil)
			if err != nil {
				return nil, err
			}
			if changed {
				row["snapshot"] = json.RawMessage(sealed)
			}
		}
	}
	cleaned, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	return warnings, insertArchiveRows(tx, "finding_retests", cleaned)
}

// archiveDefaults are the columns that did not exist when older archives were
// written. json_populate_recordset inserts NULL for an absent key, bypassing the
// SQL default, and a NOT NULL column then rejects the whole restore.
var archiveDefaults = map[string]map[string]string{
	"explorations": {
		"round_no": `0`,
	},
	"tasks": {
		"name":                   `""`,
		"llm_chain_revision":     `0`,
		"llm_rotate":             `false`,
		"max_workers":            `0`,
		"role_llm_profiles":      `{}`,
		"engagement_charter":     `{}`,
		"timeout_seconds":        `0`,
		"plan_heartbeat_seconds": `300`,
		"plan_quiet_mode":        `true`,
		"coverage_enabled":           `true`,
		"target_gate":                `false`,
		"active_run_seconds":         `0`,
		"stop_loss_seconds":          `0`,
		"stop_loss_tokens":           `0`,
		"stop_loss_min_findings":     `1`,
		"stop_loss_min_severity":     `""`,
		"stop_loss_require_verified": `false`,
		"stop_loss_action":           `"stop"`,
		"stop_loss_base_seconds":     `0`,
		"stop_loss_base_tokens":      `0`,
		"stop_loss_trigger_metric":   `""`,
		"end_reason":                 `""`,
	},
	"exploration_nodes": {
		"content_version": `0`,
	},
	"side_question_sessions": {"memory": `{}`},
	"side_question_requests": {"context_info": `{}`},
	"findings": {
		"report_state":          `"none"`,
		"poe_level":             `0`,
		"verification_status":   `"unverified"`,
		"verification_note":     `""`,
		"counterevidence":       `""`,
		"confidence_rationale":  `""`,
		"oracle_result":         `{}`,
		"playbook_content_hash": `""`,
	},
	"finding_retests": {
		"mode":          `"manual"`,
		"oracle_result": `{}`,
	},
}

// fillArchiveDefaults restores the default of a column an older archive
// predates, so a restore keeps working across schema additions.
func fillArchiveDefaults(table string, raw json.RawMessage) (json.RawMessage, error) {
	defaults, ok := archiveDefaults[table]
	if !ok || len(raw) == 0 {
		return raw, nil
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	for _, row := range rows {
		for field, def := range defaults {
			if len(row[field]) == 0 || string(row[field]) == "null" {
				row[field] = json.RawMessage(def)
			}
		}
	}
	return json.Marshal(rows)
}

func insertArchiveRows(tx *sql.Tx, table string, raw json.RawMessage) error {
	raw, err := fillArchiveDefaults(table, raw)
	if err != nil {
		return err
	}
	allowed := map[string]bool{
		"exploration_nodes": true, "exploration_edges": true, "exploration_anchors": true,
		"task_constraints": true, "activity": true, "task_asset_links": true, "findings": true,
		"finding_retests": true, "passive_signals": true,
		"llm_records": true, "llm_usage": true, "skill_usage": true, "tool_usage": true,
		"side_question_sessions": true, "side_question_requests": true,
	}
	if !allowed[table] {
		return fmt.Errorf("archive restore table %q is not allowed", table)
	}
	if rawRowCount(raw) == 0 {
		return nil
	}
	suffix := ""
	if table == "exploration_anchors" || table == "task_asset_links" {
		suffix = " ON CONFLICT DO NOTHING"
	}
	_, err = tx.Exec(`INSERT INTO `+table+` SELECT * FROM json_populate_recordset(NULL::`+table+`,$1::json)`+suffix, string(raw))
	return err
}

func insertArchiveJSONSequenceRows(tx *sql.Tx, table string, reader io.Reader) (int64, error) {
	if table != "llm_records" {
		return 0, fmt.Errorf("archive streamed restore table %q is not allowed", table)
	}
	statement, err := tx.Prepare(`INSERT INTO llm_records SELECT * FROM json_populate_record(NULL::llm_records,$1::json)`)
	if err != nil {
		return 0, err
	}
	defer statement.Close()
	decoder := json.NewDecoder(reader)
	var count int64
	for {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return 0, err
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return 0, errors.New("streamed archive row must be a JSON object")
		}
		if _, err := statement.Exec(string(trimmed)); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

func restoreArchiveAssets(tx *sql.Tx, taskID int64, raw json.RawMessage) (map[int64]int64, []string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, nil, err
	}
	mapping := make(map[int64]int64, len(rows))
	warnings := []string{}
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			return nil, nil, errors.New("archived asset has invalid id")
		}
		if companyID, ok := jsonInt64(row["company_id"]); ok && companyID > 0 && !rowExists(tx, "companies", companyID) {
			row["company_id"] = nil
			row["company_source"] = "explicit"
			warnings = append(warnings, fmt.Sprintf("asset %d's company %d has been deleted; restored as unaffiliated", oldID, companyID))
		}
		// Archives taken before normalizeURL stripped userinfo can hold
		// http://user:pass@host URLs. Normalise like the live upserts so the
		// restore neither stores the credential nor misses the clean row.
		if typeName, _ := row["type"].(string); typeName == "service" || typeName == "endpoint" {
			if rawURL, ok := row["url"].(string); ok {
				row["url"] = normalizeURL(rawURL)
			}
		}
		if existing, found, err := findArchiveAssetNaturalID(tx, row); err != nil {
			return nil, nil, err
		} else if found {
			mapping[oldID] = existing
			if _, err := tx.Exec(`UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
				return nil, nil, err
			}
			continue
		}
		candidate := oldID
		if rowExists(tx, "assets", oldID) {
			if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('assets','id'))`).Scan(&candidate); err != nil {
				return nil, nil, err
			}
			row["id"] = candidate
			warnings = append(warnings, fmt.Sprintf("asset ID %d is already taken; restored as %d", oldID, candidate))
		}
		row["task_ids"] = mergeJSONTaskID(row["task_ids"], taskID)
		if err := sealArchiveAssetAuth(row); err != nil {
			return nil, nil, err
		}
		assetRaw, _ := json.Marshal(row)
		res, err := tx.Exec(`INSERT INTO assets SELECT * FROM json_populate_record(NULL::assets,$1::json) ON CONFLICT DO NOTHING`, string(assetRaw))
		if err != nil {
			return nil, nil, err
		}
		inserted, _ := res.RowsAffected()
		if inserted == 0 {
			existing, found, findErr := findArchiveAssetNaturalID(tx, row)
			if findErr != nil || !found {
				return nil, nil, errors.Join(findErr, fmt.Errorf("could not restore asset %d", oldID))
			}
			candidate = existing
			if _, err := tx.Exec(`UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
				return nil, nil, err
			}
		}
		mapping[oldID] = candidate
	}
	return mapping, warnings, nil
}

func mergeJSONTaskID(value any, taskID int64) []int64 {
	out := []int64{}
	seen := map[int64]bool{}
	if values, ok := value.([]any); ok {
		for _, item := range values {
			if id, ok := jsonInt64(item); ok && id > 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	if !seen[taskID] {
		out = append(out, taskID)
	}
	return out
}

// sealArchiveAssetAuth seals legacy plaintext assets.auth elements on restore
// and verifies already-sealed elements open under the active key (never
// double-sealing).
func sealArchiveAssetAuth(row map[string]any) error {
	items, ok := row["auth"].([]any)
	if !ok || len(items) == 0 {
		return nil
	}
	for i, item := range items {
		raw, err := json.Marshal(item)
		if err != nil {
			return err
		}
		s := string(raw)
		if isSealed(colAssetAuth, s) {
			if _, err := openSecret(colAssetAuth, s); err != nil {
				return err
			}
			continue
		}
		sealed, err := sealSecret(colAssetAuth, s)
		if err != nil {
			return err
		}
		if sealed == s {
			continue
		}
		var obj any
		if err := json.Unmarshal([]byte(sealed), &obj); err != nil {
			return err
		}
		items[i] = obj
	}
	row["auth"] = items
	return nil
}

func findArchiveAssetNaturalID(tx *sql.Tx, row map[string]any) (int64, bool, error) {
	typeName, _ := row["type"].(string)
	stringValue := func(key string) string {
		value, _ := row[key].(string)
		return value
	}
	var query string
	var args []any
	switch typeName {
	case "root_domain":
		query, args = `SELECT id FROM assets WHERE type='root_domain' AND domain=$1`, []any{stringValue("domain")}
	case "ip":
		query, args = `SELECT id FROM assets WHERE type='ip' AND ip=$1`, []any{stringValue("ip")}
	case "subdomain":
		query, args = `SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2`, []any{stringValue("domain"), stringValue("record_type")}
	case "app":
		if bundle := stringValue("bundle_id"); bundle != "" {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id=$1`, []any{bundle}
		} else {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1`, []any{stringValue("app_name")}
		}
	case "service":
		if stringValue("service_type") == "http" {
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1`, []any{stringValue("url")}
		} else {
			port, _ := jsonInt64(row["port"])
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4`, []any{stringValue("domain"), stringValue("ip"), port, stringValue("service_name")}
		}
	case "endpoint":
		query, args = `SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2`, []any{stringValue("url"), stringValue("method")}
	default:
		return 0, false, fmt.Errorf("unsupported archived asset type %q", typeName)
	}
	var id int64
	err := tx.QueryRow(query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

func remapArchiveAssetReferences(tables map[string]json.RawMessage, mapping map[int64]int64) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage, len(tables))
	for name, raw := range tables {
		out[name] = raw
	}
	for _, table := range []string{"exploration_anchors", "task_asset_links"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		type compositeKey struct {
			first, asset int64
		}
		firstKeyCol := "node_id"
		if table == "task_asset_links" {
			firstKeyCol = "task_id"
		}
		deduped := make([]map[string]any, 0, len(rows))
		indexByKey := make(map[compositeKey]int, len(rows))
		for _, row := range rows {
			assetID, okAsset := jsonInt64(row["asset_id"])
			if okAsset {
				if replacement, exists := mapping[assetID]; exists {
					assetID = replacement
					row["asset_id"] = replacement
				}
			}
			firstID, okFirst := jsonInt64(row[firstKeyCol])
			if okFirst && okAsset {
				key := compositeKey{first: firstID, asset: assetID}
				if existingIdx, seen := indexByKey[key]; seen {
					if table == "task_asset_links" {
						deduped[existingIdx] = mergeDuplicateTaskAssetLink(deduped[existingIdx], row)
					}
					continue
				}
				indexByKey[key] = len(deduped)
			}
			deduped = append(deduped, row)
		}
		out[table], err = json.Marshal(deduped)
		if err != nil {
			return nil, err
		}
	}
	for _, table := range []string{"exploration_nodes", "findings"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			key := "asset_ids"
			container := row
			if table == "exploration_nodes" {
				payload, ok := row["payload"].(map[string]any)
				if !ok {
					continue
				}
				container = payload
			}
			if values, ok := container[key].([]any); ok {
				seen := make(map[int64]bool, len(values))
				deduped := make([]any, 0, len(values))
				for _, value := range values {
					if old, ok := jsonInt64(value); ok {
						id := old
						if replacement, exists := mapping[old]; exists {
							id = replacement
						}
						if seen[id] {
							continue
						}
						seen[id] = true
						deduped = append(deduped, id)
					} else {
						deduped = append(deduped, value)
					}
				}
				container[key] = deduped
			}
		}
		out[table], err = json.Marshal(rows)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// mergeDuplicateTaskAssetLink picks the richer provenance row when multiple
// archived asset IDs collapse onto the same live asset ID, preferring
// non-generic sources (anything other than "", "system", "legacy").
func mergeDuplicateTaskAssetLink(existing, candidate map[string]any) map[string]any {
	winner, loser := existing, candidate
	if taskAssetLinkRank(candidate) > taskAssetLinkRank(existing) {
		winner, loser = candidate, existing
	}
	if winner["source_node_id"] == nil && loser["source_node_id"] != nil {
		winner["source_node_id"] = loser["source_node_id"]
	}
	return winner
}

func taskAssetLinkRank(row map[string]any) int {
	source, _ := row["source"].(string)
	source = strings.TrimSpace(strings.ToLower(source))
	rank := 0
	switch source {
	case "":
		rank = 0
	case "system", "legacy":
		rank = 10
	default:
		rank = 20
	}
	if row["source_node_id"] != nil {
		rank += 2
	}
	if summary, _ := row["source_summary"].(string); strings.TrimSpace(summary) != "" {
		rank += 1
	}
	return rank
}

func restoreTaskRelations(tx *sql.Tx, taskID int64, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	seen := make(map[int64]bool, len(rows))
	sortedIDs := make([]int64, 0, len(rows))
	for _, row := range rows {
		if sourceID, ok := jsonInt64(row["source_task_id"]); ok && sourceID > 0 && !seen[sourceID] {
			seen[sourceID] = true
			sortedIDs = append(sortedIDs, sourceID)
		}
	}
	live := make(map[int64]bool, len(sortedIDs))
	if len(sortedIDs) > 0 {
		slices.Sort(sortedIDs)
		// Pre-lock live source tasks in ascending id order before inserting
		// task_relations so concurrent DeleteProfile cannot form an AB-BA
		// deadlock on unsorted archived source_task_id rows.
		lockRows, err := tx.Query(`SELECT id FROM tasks WHERE id = ANY($1::bigint[]) AND deleted_at IS NULL ORDER BY id FOR KEY SHARE`, sortedIDs)
		if err != nil {
			return nil, err
		}
		for lockRows.Next() {
			var id int64
			if err := lockRows.Scan(&id); err != nil {
				lockRows.Close()
				return nil, err
			}
			live[id] = true
		}
		if err := lockRows.Err(); err != nil {
			lockRows.Close()
			return nil, err
		}
		if err := lockRows.Close(); err != nil {
			return nil, err
		}
	}
	warnings := []string{}
	for _, row := range rows {
		sourceID, ok := jsonInt64(row["source_task_id"])
		if !ok || !live[sourceID] {
			warnings = append(warnings, fmt.Sprintf("source task %d is unavailable; inheritance skipped", sourceID))
			continue
		}
		created, _ := row["created_at"].(string)
		if _, err := tx.Exec(`INSERT INTO task_relations(task_id,source_task_id,created_at) VALUES($1,$2,COALESCE($3::timestamptz,now())) ON CONFLICT DO NOTHING`, taskID, sourceID, nilIfEmptyString(created)); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func restoreTaskScopes(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	kept := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if companyID, ok := jsonInt64(row["company_id"]); ok && companyID > 0 && !rowExists(tx, "companies", companyID) {
			warnings = append(warnings, fmt.Sprintf("company %d has been deleted; associated scope skipped", companyID))
			continue
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	encoded, _ := json.Marshal(kept)
	_, err = tx.Exec(`INSERT INTO task_scope SELECT * FROM json_populate_recordset(NULL::task_scope,$1::json) ON CONFLICT DO NOTHING`, string(encoded))
	return warnings, err
}

type archivedTaskLLMProfileRow struct {
	origPos   int64
	profileID int64
	row       map[string]any
}

func restoreTaskLLMConfig(
	tx *sql.Tx,
	taskID, archivedLLMProfileID, archivedActiveProfileID int64,
	rawRoleProfiles any,
	rawChain json.RawMessage,
) ([]string, error) {
	chainRows, err := decodeArchiveRows(rawChain)
	if err != nil {
		return nil, err
	}
	ordered := make([]archivedTaskLLMProfileRow, 0, len(chainRows))
	candidateSet := map[int64]struct{}{}
	addCandidate := func(id int64) {
		if id > 0 {
			candidateSet[id] = struct{}{}
		}
	}
	addCandidate(archivedLLMProfileID)
	addCandidate(archivedActiveProfileID)
	for i, row := range chainRows {
		origPos, ok := jsonInt64(row["position"])
		if !ok {
			origPos = int64(i)
		}
		profileID, _ := jsonInt64(row["profile_id"])
		addCandidate(profileID)
		ordered = append(ordered, archivedTaskLLMProfileRow{
			origPos:   origPos,
			profileID: profileID,
			row:       row,
		})
	}
	slices.SortStableFunc(ordered, func(a, b archivedTaskLLMProfileRow) int {
		return cmp.Compare(a.origPos, b.origPos)
	})
	rawRoles, _ := rawRoleProfiles.(map[string]any)
	roleKeys := make([]string, 0, len(rawRoles))
	for role, val := range rawRoles {
		roleKeys = append(roleKeys, role)
		if profileID, ok := jsonInt64(val); ok {
			addCandidate(profileID)
		}
	}
	slices.Sort(roleKeys)

	// Lock all surviving referenced llm_profiles in ascending id order.
	// This runs after restoreTaskRelations so tasks -> llm_profiles lock order
	// matches DeleteProfile, and prevents a concurrent DeleteProfile from
	// removing a surviving profile before the INSERT/UPDATE below.
	survivingProfiles := make(map[int64]bool, len(candidateSet))
	if len(candidateSet) > 0 {
		candidateIDs := make([]int64, 0, len(candidateSet))
		for id := range candidateSet {
			candidateIDs = append(candidateIDs, id)
		}
		slices.Sort(candidateIDs)
		lockRows, err := tx.Query(`SELECT id FROM llm_profiles WHERE id = ANY($1::bigint[]) ORDER BY id FOR KEY SHARE`, candidateIDs)
		if err != nil {
			return nil, err
		}
		for lockRows.Next() {
			var id int64
			if err := lockRows.Scan(&id); err != nil {
				lockRows.Close()
				return nil, err
			}
			survivingProfiles[id] = true
		}
		if err := lockRows.Err(); err != nil {
			lockRows.Close()
			return nil, err
		}
		if err := lockRows.Close(); err != nil {
			return nil, err
		}
	}

	warnings := []string{}
	var finalLLMProfileID *int64
	if archivedLLMProfileID > 0 {
		if survivingProfiles[archivedLLMProfileID] {
			id := archivedLLMProfileID
			finalLLMProfileID = &id
		} else {
			warnings = append(warnings, fmt.Sprintf("LLM profile %d has been deleted; removed from the task configuration", archivedLLMProfileID))
		}
	}
	var finalActiveProfileID *int64
	activeProfileDeleted := false
	if archivedActiveProfileID > 0 {
		if survivingProfiles[archivedActiveProfileID] {
			id := archivedActiveProfileID
			finalActiveProfileID = &id
		} else {
			activeProfileDeleted = true
			warnings = append(warnings, fmt.Sprintf("LLM profile %d has been deleted; removed from the task configuration", archivedActiveProfileID))
		}
	}

	restoredRoles := map[string]int64{}
	rolesPruned := false
	for _, role := range roleKeys {
		switch role {
		case "planner", "worker", "mainagent":
		default:
			warnings = append(warnings, fmt.Sprintf("unsupported LLM role %q removed from restored task", role))
			rolesPruned = true
			continue
		}
		profileID, ok := jsonInt64(rawRoles[role])
		if !ok || profileID == 0 {
			continue
		}
		if profileID < 0 || !survivingProfiles[profileID] {
			warnings = append(warnings, fmt.Sprintf("LLM profile %d for role %s has been deleted; role override removed", profileID, role))
			rolesPruned = true
			continue
		}
		restoredRoles[role] = profileID
	}

	bumpRevision := rolesPruned
	if len(ordered) > 0 {
		surviving := make([]archivedTaskLLMProfileRow, 0, len(ordered))
		var (
			archivedActivePos   int64
			archivedActiveFound bool
			skippedAny          bool
		)
		for _, entry := range ordered {
			if activeProfileDeleted && entry.profileID > 0 && entry.profileID == archivedActiveProfileID {
				archivedActivePos = entry.origPos
				archivedActiveFound = true
			}
			if entry.profileID <= 0 || !survivingProfiles[entry.profileID] {
				warnings = append(warnings, fmt.Sprintf("LLM profile %d has been deleted; chain entry skipped", entry.profileID))
				skippedAny = true
				continue
			}
			surviving = append(surviving, entry)
		}

		// Apply DeleteProfile's cursor rule when the archived active profile was
		// deleted while the task was cold: advance to the first surviving 'ready'
		// successor after the deleted cursor, or clear the explicit chain so the
		// task falls back cleanly to its Agent/global profile instead of wedging in
		// chain_exhausted. Tasks that were already legitimately chain_exhausted
		// (active_llm_profile_id == NULL in the archive) skip this reconciliation.
		if activeProfileDeleted {
			var nextActive int64
			if archivedActiveFound {
				for _, entry := range surviving {
					status, _ := entry.row["status"].(string)
					if entry.origPos > archivedActivePos && status == "ready" {
						nextActive = entry.profileID
						break
					}
				}
			}
			bumpRevision = true
			if nextActive == 0 {
				if len(surviving) > 0 {
					warnings = append(warnings, fmt.Sprintf("LLM failover chain cleared after active profile %d was deleted with no ready successor", archivedActiveProfileID))
				}
				if _, err := tx.Exec(`DELETE FROM task_llm_profiles WHERE task_id=$1`, taskID); err != nil {
					return nil, err
				}
				finalLLMProfileID = nil
				finalActiveProfileID = nil
			} else {
				if err := insertRestoredTaskLLMProfiles(tx, taskID, surviving); err != nil {
					return nil, err
				}
				id := nextActive
				finalLLMProfileID = &id
				finalActiveProfileID = &id
			}
		} else {
			if err := insertRestoredTaskLLMProfiles(tx, taskID, surviving); err != nil {
				return nil, err
			}
			if skippedAny {
				bumpRevision = true
			}
		}
	}

	if finalLLMProfileID != nil || finalActiveProfileID != nil || len(restoredRoles) > 0 || bumpRevision {
		revDelta := 0
		if bumpRevision {
			revDelta = 1
		}
		if _, err := tx.Exec(`UPDATE tasks
SET llm_profile_id=$2,
    active_llm_profile_id=$3,
    role_llm_profiles=$4::jsonb,
    llm_chain_revision=llm_chain_revision + $5
WHERE id=$1`, taskID, finalLLMProfileID, finalActiveProfileID, marshalRoleLLMProfiles(restoredRoles), revDelta); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func insertRestoredTaskLLMProfiles(tx *sql.Tx, taskID int64, entries []archivedTaskLLMProfileRow) error {
	for position, entry := range entries {
		row := entry.row
		rowTaskID, ok := jsonInt64(row["task_id"])
		if !ok || rowTaskID <= 0 {
			rowTaskID = taskID
		}
		status, _ := row["status"].(string)
		lastError, _ := row["last_error"].(string)
		exhaustedAt, _ := row["exhausted_at"].(string)
		createdAt, _ := row["created_at"].(string)
		updatedAt, _ := row["updated_at"].(string)
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
	VALUES($1,$2,$3,$4,NULLIF($5,''),$6::timestamptz,COALESCE($7::timestamptz,now()),COALESCE($8::timestamptz,now()))
	ON CONFLICT DO NOTHING`, rowTaskID, entry.profileID, position, status, lastError,
			nilIfEmptyString(exhaustedAt), nilIfEmptyString(createdAt), nilIfEmptyString(updatedAt)); err != nil {
			return err
		}
	}
	return nil
}

func restoreInterceptRows(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	var warnings []string
	for _, row := range rows {
		// Archives predating approval snapshots lack this NOT NULL column.
		if source, _ := row["decision_source"].(string); source == "" {
			source = "unknown"
			if row["rule_id"] != nil {
				source = "rule"
			} else if reason, _ := row["reason"].(string); isModelReason(reason) {
				source = "model"
			}
			row["decision_source"] = source
		}
		if ruleID, ok := jsonInt64(row["rule_id"]); ok && ruleID > 0 && !rowExists(tx, "intercept_rules", ruleID) {
			row["rule_id"] = nil
			warnings = append(warnings, fmt.Sprintf("intercept rule %d has been deleted; approval history restored without rule link", ruleID))
		}
		if convID, ok := jsonInt64(row["conversation_id"]); ok && convID > 0 && !rowExists(tx, "conversations", convID) {
			row["conversation_id"] = nil
			warnings = append(warnings, fmt.Sprintf("intercept conversation %d has been deleted; approval history restored without conversation link", convID))
		}
		// Archives predating decided_by lack this NOT NULL column too.
		if row["decided_by"] == nil {
			row["decided_by"] = ""
		}
		if status, _ := row["status"].(string); status == "pending" {
			row["status"] = "timeout"
			row["decided_by"] = "system"
			row["reason"] = "approval timed out while the task was archived"
			row["decided_at"] = time.Now().UTC()
			if audit, ok := row["audit"].(map[string]any); ok {
				audit["effective_action"] = "deny"
				audit["decision_reason"] = "approval timed out while the task was archived"
				audit["execution_status"] = "not_executed"
			}
		} else if audit, ok := row["audit"].(map[string]any); ok && audit["execution_status"] == "awaiting_result" {
			// An archived run cannot resume its former result callback.
			audit["execution_status"] = "unknown"
		}
	}
	if len(rows) == 0 {
		return warnings, nil
	}
	encoded, _ := json.Marshal(rows)
	_, err = tx.Exec(`INSERT INTO intercept_pending SELECT * FROM json_populate_recordset(NULL::intercept_pending,$1::json)`, string(encoded))
	return warnings, err
}

func nilIfEmptyString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

// CompleteTaskArchiveRestore removes compact metadata after every external
// component has been verified and the package has been consumed.
func (d *DB) CompleteTaskArchiveRestore(archiveID int64) error {
	res, err := d.Exec(`DELETE FROM task_archives archive USING tasks task
WHERE archive.id=$1 AND archive.task_id=task.id AND task.deleted_at IS NULL AND task.archived_at IS NULL`, archiveID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return ErrTaskArchiveState
	}
	return nil
}

// DeleteTaskArchiveStub permanently removes the cold task after its package has
// been staged for deletion. Dependency protection is rechecked transactionally.
func (d *DB) DeleteTaskArchiveStub(archiveID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM tasks task JOIN task_archives archive ON archive.task_id=task.id
WHERE archive.id=$1 FOR UPDATE OF task,archive`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Deleting {
		return ErrTaskArchiveState
	}
	var dependent int64
	err = tx.QueryRow(`SELECT task_id FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids) LIMIT 1`, archiveID, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDeleteBlocked, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// As in DeleteTaskCascadePrepared: settle pending requests before revoking
	// pins to preserve canonical intercept_pending -> target_pins lock order.
	if err := settleTaskTargetRequests(tx, taskID); err != nil {
		return err
	}
	if err := revokeTaskPins(tx, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM pending_chat_turns WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1 AND archived_at IS NOT NULL`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return err
	}
	return tx.Commit()
}

// ArchivedAggregateStats returns compact summaries used by global dashboards so
// cold data does not disappear from historical totals.
func (d *DB) ArchivedAggregateStats() ([]json.RawMessage, error) {
	rows, err := d.Query(`SELECT archive.aggregate_stats
FROM task_archives archive
JOIN tasks task ON task.id=archive.task_id
WHERE task.archived_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}
