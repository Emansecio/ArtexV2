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

func lockArchiveTaskRow(tx *sql.Tx, archiveID int64) (taskID, expID int64, state string, err error) {
	err = tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
		FROM tasks task JOIN task_archives archive ON archive.task_id=task.id
		WHERE archive.id=$1 FOR UPDATE OF task,archive`, archiveID).Scan(&taskID, &expID, &state)
	return
}

func nullIfMissingRef(tx *sql.Tx, row map[string]any, col, table, warnFmt string, warnings *[]string) {
	if id, ok := jsonInt64(row[col]); ok && id > 0 && !rowExists(tx, table, id) {
		row[col] = nil
		*warnings = append(*warnings, fmt.Sprintf(warnFmt, id))
	}
}

func attachTaskIDToAsset(tx *sql.Tx, taskID, assetID int64) error {
	return execIgnore(tx, `UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, assetID)
}

// CompleteTaskArchive compacts hot PostgreSQL rows into an archived stub after package write.
func (d *DB) CompleteTaskArchive(archiveID int64, snapshot *TaskArchiveSnapshot, archivePath, sha256 string, originalSize, compressedSize int64) error {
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
	err = withTx(d, func(tx *sql.Tx) error {
		if err := coordinateWithSchemaMigration(tx); err != nil {
			return err
		}
		// Lock order: companyScopeMutationLock (shared) -> assets/exploration_anchors -> tasks.
		if err := lockCompanyScopeRead(tx); err != nil {
			return err
		}
		if err := execIgnore(tx, `LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		taskID, expID, state, err := lockArchiveTaskRow(tx, archiveID)
		if err != nil {
			return err
		}
		if state != Archiving || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
			return fmt.Errorf("%w: archive snapshot identity/state mismatch", ErrTaskArchiveState)
		}
		if dep, err := queryScalar[int64](tx, `SELECT child.id FROM task_relations relation JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL WHERE relation.source_task_id=$1 LIMIT 1`, taskID); err == nil {
			return fmt.Errorf("%w: task %d", ErrTaskArchiveDependent, dep)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		taskStr := strconv.FormatInt(taskID, 10)
		for _, stmt := range []struct {
			q    string
			args []any
		}{
			{`DELETE FROM intercept_pending WHERE task_id=$1`, []any{taskStr}},
			{`DELETE FROM llm_records WHERE task_id=$1`, []any{taskStr}},
			{`DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2`, []any{taskStr, expID}},
			{`DELETE FROM llm_context WHERE task_id=$1`, []any{taskStr}},
			{`DELETE FROM skill_usage WHERE task_id=$1 OR exploration_id=$2`, []any{taskID, expID}},
			{`DELETE FROM tool_usage WHERE task_id=$1 OR exploration_id=$2`, []any{taskID, expID}},
			{`DELETE FROM side_question_sessions WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM verification_pipeline_events WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM kb_outcomes WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM findings WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1`, []any{taskID}},
			{`DELETE FROM task_asset_links WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM task_llm_profiles WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM task_scope WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM task_constraints WHERE exploration_id=$1`, []any{expID}},
			{`DELETE FROM activity WHERE exploration_id=$1`, []any{expID}},
			{`DELETE FROM activity_outbox WHERE exploration_id=$1`, []any{expID}},
			{`DELETE FROM main_sessions WHERE exploration_id=$1`, []any{expID}},
			{`DELETE FROM pending_chat_turns WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM passive_signals WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM task_auth_profiles WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM oob_correlations WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM oob_interactions WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM traffic_rewrite_rules WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM traffic_tamper_hooks WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM task_credentials WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM task_intercept_rules WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM coverage_ledger WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM coverage_ledger_history WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM rsi_lesson_usage WHERE task_id=$1`, []any{taskID}},
			{`DELETE FROM exploration_nodes WHERE exploration_id=$1`, []any{expID}},
			{`UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE task_ids @> ARRAY[$1]::bigint[]`, []any{taskID}},
		} {
			if err := execIgnore(tx, stmt.q, stmt.args...); err != nil {
				return err
			}
		}
		if len(snapshot.ExclusiveAssetIDs) > 0 {
			if err := execIgnore(tx, `DELETE FROM assets asset WHERE asset.id=ANY($2::bigint[]) AND asset.company_id IS NULL
				AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
				AND NOT EXISTS (SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id JOIN tasks task ON task.exploration_id=node.exploration_id WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL)`,
				taskID, snapshot.ExclusiveAssetIDs); err != nil {
				return err
			}
		}
		if err := execIgnore(tx, `UPDATE explorations SET description='',goal='',status='open',round_no=0 WHERE id=$1`, expID); err != nil {
			return err
		}
		if err := execIgnore(tx, `UPDATE tasks SET
			name='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
			llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,
			llm_rotate=false,max_workers=0,role_llm_profiles='{}'::jsonb,engagement_charter='{}'::jsonb,reference_dirs='[]'::jsonb,
			company_id=NULL,parent_ref=NULL,timeout_seconds=0,plan_quiet_mode=true,coverage_enabled=true,
			pinned_at=NULL,first_run_at=NULL,paused_at=NULL,deadline_at=NULL,
			active_run_seconds=0,run_segment_started_at=NULL,
			stop_loss_seconds=0,stop_loss_tokens=0,stop_loss_min_findings=1,stop_loss_min_severity='',
			stop_loss_require_verified=false,stop_loss_action='stop',stop_loss_base_seconds=0,stop_loss_base_tokens=0,
			stop_loss_checked_at=NULL,stop_loss_trigger_metric='',end_reason='',archived_at=now(),deleted_at=now()
		WHERE id=$1`, taskID); err != nil {
			return err
		}
		return execIgnore(tx, `UPDATE task_archives SET
			state=$2,phase='ready',progress=100,error='',archive_path=$3,sha256=$4,
			original_size=$5,compressed_size=$6,data_counts=$7,aggregate_stats=$8,
			format_version=$9,archived_at=now(),warnings='[]' WHERE id=$1`,
			archiveID, ArchiveReady, archivePath, sha256, originalSize, compressedSize, string(countsRaw), string(statsRaw), snapshot.FormatVersion)
	})
	if err == nil {
		d.BumpGraphVersion()
	}
	return err
}

func (d *DB) RestoreTaskArchive(archiveID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) ([]string, error) {
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, nil)
}

func (d *DB) RestoreTaskArchiveWithLLMRecords(archiveID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64, llmRecords io.Reader) ([]string, error) {
	if llmRecords == nil {
		return nil, errors.New("nil streamed LLM record reader")
	}
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, llmRecords)
}

func (d *DB) restoreTaskArchive(archiveID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64, llmRecords io.Reader) ([]string, error) {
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
	warnings := []string{}
	err := withTx(d, func(tx *sql.Tx) error {
		if err := coordinateWithSchemaMigration(tx); err != nil {
			return err
		}
		// Lock order: companyScopeLockKey -> assets/exploration_anchors -> tasks.
		if err := lockCompanyScopeRead(tx); err != nil {
			return err
		}
		if err := execIgnore(tx, `LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		taskID, expID, state, err := lockArchiveTaskRow(tx, archiveID)
		if err != nil {
			return err
		}
		if state != Restoring || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
			return fmt.Errorf("%w: restore snapshot identity/state mismatch", ErrTaskArchiveState)
		}
		assetMap, assetWarnings, err := restoreArchiveAssets(tx, taskID, snapshot.Tables["assets"])
		if err != nil {
			return err
		}
		warnings = append(warnings, assetWarnings...)

		taskRows, err := decodeArchiveRows(snapshot.Tables["tasks"])
		if err != nil || len(taskRows) != 1 {
			return fmt.Errorf("restore task row: expected one row: %w", err)
		}
		taskRow := taskRows[0]
		nullIfMissingRef(tx, taskRow, "category_id", "task_categories", "task category %d has been deleted; restored as uncategorized", &warnings)
		nullIfMissingRef(tx, taskRow, "company_id", "companies", "task company %d has been deleted; company association skipped", &warnings)
		archivedLLMProfileID, _ := jsonInt64(taskRow["llm_profile_id"])
		archivedActiveProfileID, _ := jsonInt64(taskRow["active_llm_profile_id"])
		archivedRoleProfiles := taskRow["role_llm_profiles"]
		// Clear profile refs before restoreTaskStub to keep tasks -> llm_profiles lock order.
		taskRow["llm_profile_id"], taskRow["active_llm_profile_id"], taskRow["role_llm_profiles"] = nil, nil, map[string]int64{}
		if err := restoreExplorationStub(tx, snapshot.Tables["explorations"], expID); err != nil {
			return err
		}
		if err := restoreTaskStub(tx, taskRow, taskID, remainingTimeoutSeconds); err != nil {
			return err
		}

		remapped, err := remapArchiveAssetReferences(snapshot.Tables, assetMap)
		if err != nil {
			return err
		}
		if remapped["findings"], err = normalizeArchivedFindingVersions(remapped["findings"]); err != nil {
			return err
		}
		insertBatch := func(tables ...string) error {
			for _, t := range tables {
				if err := insertArchiveRows(tx, t, remapped[t]); err != nil {
					return fmt.Errorf("restore %s: %w", t, err)
				}
			}
			return nil
		}
		for _, step := range []func() error{
			func() error {
				return insertBatch("exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity")
			},
			func() error {
				w, e := restoreTaskRelations(tx, taskID, remapped["task_relations"])
				warnings = append(warnings, w...)
				return e
			},
			func() error { return insertBatch("side_question_sessions", "side_question_requests") },
			func() error {
				w, e := restoreTaskScopes(tx, remapped["task_scope"])
				warnings = append(warnings, w...)
				return e
			},
			func() error {
				w, e := restoreTaskLLMConfig(tx, taskID, archivedLLMProfileID, archivedActiveProfileID, archivedRoleProfiles, remapped["task_llm_profiles"])
				warnings = append(warnings, w...)
				return e
			},
			func() error { return insertBatch("task_asset_links", "findings") },
			func() error {
				w, e := restoreFindingRetests(tx, remapped["finding_retests"])
				warnings = append(warnings, w...)
				if e != nil {
					return fmt.Errorf("restore finding_retests: %w", e)
				}
				return nil
			},
			func() error {
				if err := restoreFindingTrafficTx(tx, snapshot); err != nil {
					return fmt.Errorf("restore finding traffic: %w", err)
				}
				return nil
			},
			func() error {
				return insertBatch("verification_pipeline_events", "finding_screenshot_bindings", "kb_outcomes")
			},
			func() error {
				if streamedLLMRecords != "" {
					count, err := insertArchiveJSONSequenceRows(tx, "llm_records", llmRecords)
					if err != nil {
						return fmt.Errorf("restore llm_records: %w", err)
					}
					if expected := snapshot.DataCounts["llm_records"]; count != expected {
						return fmt.Errorf("restore llm_records: row count %d does not match manifest %d", count, expected)
					}
					return nil
				}
				return insertBatch("llm_records")
			},
			func() error {
				return insertBatch("llm_usage", "llm_context", "skill_usage", "tool_usage", "passive_signals",
					"oob_correlations", "task_intercept_rules", "coverage_ledger", "coverage_ledger_history",
					"main_sessions", "activity_outbox")
			},
			func() error { return restoreTaskCredentials(tx, taskID, remapped["task_credentials"]) },
			func() error { return restoreTaskAuthProfiles(tx, taskID, remapped["task_auth_profiles"]) },
			func() error { return restoreOOBInteractions(tx, taskID, remapped["oob_interactions"]) },
			func() error { return restoreTaskTrafficRewriteRules(tx, taskID, remapped["traffic_rewrite_rules"]) },
			func() error {
				return restoreTaskTrafficTamperHooks(tx, taskID, remapped["traffic_tamper_hooks"], remapped["traffic_tamper_hook_versions"])
			},
			func() error {
				w, e := restoreRSILessonUsage(tx, taskID, remapped["rsi_lesson_usage"])
				warnings = append(warnings, w...)
				return e
			},
			func() error {
				w, e := restoreInterceptRows(tx, remapped["intercept_pending"])
				warnings = append(warnings, w...)
				return e
			},
		} {
			if err := step(); err != nil {
				return err
			}
		}
		warningsRaw, _ := json.Marshal(warnings)
		return execIgnore(tx, `UPDATE task_archives SET warnings=$2,phase='database_restored',progress=85,error='' WHERE id=$1`, archiveID, string(warningsRaw))
	})
	if err != nil {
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
	return execIgnore(tx, `UPDATE explorations current SET
		description=archived.description,goal=archived.goal,status=archived.status,
		round_no=COALESCE(archived.round_no,0),created_at=archived.created_at,updated_at=archived.updated_at
		FROM json_populate_record(NULL::explorations,$2::json) archived WHERE current.id=$1 AND archived.id=$1`, expID, string(firstArchiveRow(filled)))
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
	return execIgnore(tx, `UPDATE tasks current SET
		name=archived.name,category_id=archived.category_id,description=archived.description,goal=archived.goal,
		status=archived.status,paused=archived.paused,queued=false,queued_at=NULL,queue_mode='',
		llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=archived.llm_chain_revision,
		llm_rotate=archived.llm_rotate,max_workers=archived.max_workers,
		role_llm_profiles='{}'::jsonb,engagement_charter=archived.engagement_charter,reference_dirs=archived.reference_dirs,
		company_id=archived.company_id,parent_ref=archived.parent_ref,
		timeout_seconds=archived.timeout_seconds,plan_heartbeat_seconds=archived.plan_heartbeat_seconds,
		plan_quiet_mode=archived.plan_quiet_mode,coverage_enabled=archived.coverage_enabled,
		target_gate=(current.target_gate OR archived.target_gate),pinned_at=archived.pinned_at,first_run_at=archived.first_run_at,
		paused_at=CASE WHEN archived.paused AND $3>0 THEN now() ELSE archived.paused_at END,
		deadline_at=CASE WHEN archived.paused AND $3>0 THEN now()+make_interval(secs=>$3::double precision) ELSE archived.deadline_at END,
		deleted_at=NULL,archived_at=NULL,completed_at=archived.completed_at,
		active_run_seconds=archived.active_run_seconds,run_segment_started_at=archived.run_segment_started_at,
		stop_loss_seconds=archived.stop_loss_seconds,stop_loss_tokens=archived.stop_loss_tokens,
		stop_loss_min_findings=archived.stop_loss_min_findings,stop_loss_min_severity=archived.stop_loss_min_severity,
		stop_loss_require_verified=archived.stop_loss_require_verified,stop_loss_action=archived.stop_loss_action,
		stop_loss_base_seconds=archived.stop_loss_base_seconds,stop_loss_base_tokens=archived.stop_loss_base_tokens,
		stop_loss_checked_at=archived.stop_loss_checked_at,stop_loss_trigger_metric=archived.stop_loss_trigger_metric,
		end_reason=archived.end_reason,created_at=archived.created_at,updated_at=archived.updated_at
		FROM json_populate_record(NULL::tasks,$2::json) archived WHERE current.id=$1 AND archived.id=$1`, taskID, string(firstArchiveRow(filled)), remaining)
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
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var rows []map[string]any
	return rows, dec.Decode(&rows)
}

func rowExists(tx *sql.Tx, table string, id int64) bool {
	switch table {
	case "task_categories", "llm_profiles", "companies", "tasks", "assets", "conversations", "intercept_rules", "rsi_lessons":
		exists, _ := queryScalar[bool](tx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id=$1)`, id)
		return exists
	}
	return false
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
		nullIfMissingRef(tx, row, "conversation_id", "conversations", "finding retest conversation %d has been deleted; restored without conversation link", &warnings)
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

var archiveDefaults = map[string]map[string]string{
	"explorations": {"round_no": `0`},
	"tasks": {
		"name": `""`, "llm_chain_revision": `0`, "llm_rotate": `false`, "max_workers": `0`,
		"role_llm_profiles": `{}`, "engagement_charter": `{}`, "reference_dirs": `[]`, "timeout_seconds": `0`,
		"plan_heartbeat_seconds": `300`, "plan_quiet_mode": `true`, "coverage_enabled": `true`,
		"target_gate": `false`, "active_run_seconds": `0`, "stop_loss_seconds": `0`,
		"stop_loss_tokens": `0`, "stop_loss_min_findings": `1`, "stop_loss_min_severity": `""`,
		"stop_loss_require_verified": `false`, "stop_loss_action": `"stop"`,
		"stop_loss_base_seconds": `0`, "stop_loss_base_tokens": `0`, "stop_loss_trigger_metric": `""`, "end_reason": `""`,
	},
	"exploration_nodes":      {"content_version": `0`},
	"side_question_sessions": {"memory": `{}`},
	"side_question_requests": {"context_info": `{}`},
	"findings": {
		"report_state": `"none"`, "poe_level": `0`, "verification_status": `"unverified"`,
		"verification_note": `""`, "counterevidence": `""`, "confidence_rationale": `""`,
		"oracle_result": `{}`, "playbook_content_hash": `""`,
	},
	"finding_retests": {"mode": `"manual"`, "oracle_result": `{}`},
	"task_auth_profiles": {
		"role": `"user"`, "domain": `""`, "cookies_enc": `""`, "headers_enc": `""`,
		"validity_oracle": `{}`, "refresh_recipe_enc": `""`, "status": `"unverified"`,
	},
	"oob_correlations":             {"origin_traffic_id": `""`, "param": `""`, "vuln_class": `""`, "tag": `""`},
	"oob_interactions":             {"remote_addr": `""`, "raw_request_enc": `""`, "summary": `""`},
	"traffic_rewrite_rules":        {"created_by": `"user"`, "note": `""`},
	"traffic_tamper_hooks":         {"created_by": `"user"`, "matchers": `{}`, "version": `1`, "note": `""`},
	"traffic_tamper_hook_versions": {"matchers": `{}`, "note": `""`},
	"task_credentials":             {"password": `""`, "source": `"user"`, "note": `""`},
	"task_intercept_rules":         {"enabled": `true`, "action": `"block"`, "note": `""`},
	"coverage_ledger":              {"evidence": `""`, "reason": `""`, "worker": `""`},
	"coverage_ledger_history":      {"evidence": `""`, "reason": `""`, "worker": `""`},
	"activity_outbox":              {"attempts": `0`},
	"llm_context":                  {"status": `"ok"`},
	"verification_pipeline_events": {
		"oracle_name": `""`, "vuln_class": `""`, "verdict": `""`, "reason": `""`,
		"duration_ms": `0`, "input_tokens": `0`, "output_tokens": `0`,
	},
	"finding_screenshot_bindings": {"mime_type": `"image/png"`, "caption": `""`, "metadata": `{}`, "position": `0`},
	"kb_outcomes":                 {"section_id": `""`, "verification_status": `"unverified"`},
}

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

var allowedRestoreTables = map[string]bool{
	"exploration_nodes": true, "exploration_edges": true, "exploration_anchors": true,
	"task_constraints": true, "activity": true, "activity_outbox": true, "main_sessions": true,
	"task_asset_links": true, "findings": true, "finding_retests": true,
	"verification_pipeline_events": true, "finding_screenshot_bindings": true, "kb_outcomes": true,
	"passive_signals": true, "llm_records": true, "llm_usage": true, "llm_context": true,
	"skill_usage": true, "tool_usage": true, "side_question_sessions": true, "side_question_requests": true,
	"task_auth_profiles": true, "oob_correlations": true, "oob_interactions": true,
	"traffic_rewrite_rules": true, "traffic_tamper_hooks": true, "traffic_tamper_hook_versions": true,
	"task_credentials": true, "task_intercept_rules": true,
	"coverage_ledger": true, "coverage_ledger_history": true, "rsi_lesson_usage": true,
}

func insertArchiveRows(tx *sql.Tx, table string, raw json.RawMessage) error {
	raw, err := fillArchiveDefaults(table, raw)
	if err != nil {
		return err
	}
	if !allowedRestoreTables[table] {
		return fmt.Errorf("archive restore table %q is not allowed", table)
	}
	if rawRowCount(raw) == 0 {
		return nil
	}
	suffix := ""
	if table == "exploration_anchors" || table == "task_asset_links" || table == "main_sessions" || table == "rsi_lesson_usage" {
		suffix = " ON CONFLICT DO NOTHING"
	}
	return execIgnore(tx, `INSERT INTO `+table+` SELECT * FROM json_populate_recordset(NULL::`+table+`,$1::json)`+suffix, string(raw))
}

func insertArchiveJSONSequenceRows(tx *sql.Tx, table string, reader io.Reader) (int64, error) {
	if table != "llm_records" {
		return 0, fmt.Errorf("archive streamed restore table %q is not allowed", table)
	}
	stmt, err := tx.Prepare(`INSERT INTO llm_records SELECT * FROM json_populate_record(NULL::llm_records,$1::json)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	dec := json.NewDecoder(reader)
	var count int64
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return 0, err
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return 0, errors.New("streamed archive row must be a JSON object")
		}
		if _, err := stmt.Exec(string(trimmed)); err != nil {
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
			row["company_id"], row["company_source"] = nil, "explicit"
			warnings = append(warnings, fmt.Sprintf("asset %d's company %d has been deleted; restored as unaffiliated", oldID, companyID))
		}
		if typeName, _ := row["type"].(string); typeName == "service" || typeName == "endpoint" {
			if rawURL, ok := row["url"].(string); ok {
				row["url"] = normalizeURL(rawURL)
			}
		}
		if existing, found, err := findArchiveAssetNaturalID(tx, row); err != nil {
			return nil, nil, err
		} else if found {
			mapping[oldID] = existing
			if err := attachTaskIDToAsset(tx, taskID, existing); err != nil {
				return nil, nil, err
			}
			continue
		}
		candidate := oldID
		if rowExists(tx, "assets", oldID) {
			if candidate, err = queryScalar[int64](tx, `SELECT nextval(pg_get_serial_sequence('assets','id'))`); err != nil {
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
		inserted, err := execAffected(tx, `INSERT INTO assets SELECT * FROM json_populate_record(NULL::assets,$1::json) ON CONFLICT DO NOTHING`, string(assetRaw))
		if err != nil {
			return nil, nil, err
		}
		if inserted == 0 {
			existing, found, findErr := findArchiveAssetNaturalID(tx, row)
			if findErr != nil || !found {
				return nil, nil, errors.Join(findErr, fmt.Errorf("could not restore asset %d", oldID))
			}
			candidate = existing
			if err := attachTaskIDToAsset(tx, taskID, existing); err != nil {
				return nil, nil, err
			}
		}
		mapping[oldID] = candidate
	}
	return mapping, warnings, nil
}

func mergeJSONTaskID(value any, taskID int64) []int64 {
	out, seen := []int64{}, map[int64]bool{}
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
	str := func(k string) string { v, _ := row[k].(string); return v }
	var query string
	var args []any
	switch str("type") {
	case "root_domain":
		query, args = `SELECT id FROM assets WHERE type='root_domain' AND domain=$1`, []any{str("domain")}
	case "ip":
		query, args = `SELECT id FROM assets WHERE type='ip' AND ip=$1`, []any{str("ip")}
	case "subdomain":
		query, args = `SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2`, []any{str("domain"), str("record_type")}
	case "app":
		if b := str("bundle_id"); b != "" {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id=$1`, []any{b}
		} else {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1`, []any{str("app_name")}
		}
	case "service":
		if str("service_type") == "http" {
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1`, []any{str("url")}
		} else {
			port, _ := jsonInt64(row["port"])
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4`, []any{str("domain"), str("ip"), port, str("service_name")}
		}
	case "endpoint":
		query, args = `SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2`, []any{str("url"), str("method")}
	default:
		return 0, false, fmt.Errorf("unsupported archived asset type %q", str("type"))
	}
	id, err := queryScalar[int64](tx, query, args...)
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
	for _, spec := range []struct{ table, firstKey string }{
		{"exploration_anchors", "node_id"},
		{"task_asset_links", "task_id"},
	} {
		rows, err := decodeArchiveRows(tables[spec.table])
		if err != nil {
			return nil, err
		}
		type compositeKey struct{ first, asset int64 }
		deduped := make([]map[string]any, 0, len(rows))
		indexByKey := make(map[compositeKey]int, len(rows))
		for _, row := range rows {
			assetID, okAsset := jsonInt64(row["asset_id"])
			if okAsset {
				if repl, exists := mapping[assetID]; exists {
					assetID = repl
					row["asset_id"] = repl
				}
			}
			if firstID, okFirst := jsonInt64(row[spec.firstKey]); okFirst && okAsset {
				key := compositeKey{firstID, assetID}
				if idx, seen := indexByKey[key]; seen {
					if spec.table == "task_asset_links" {
						deduped[idx] = mergeDuplicateTaskAssetLink(deduped[idx], row)
					}
					continue
				}
				indexByKey[key] = len(deduped)
			}
			deduped = append(deduped, row)
		}
		if out[spec.table], err = json.Marshal(deduped); err != nil {
			return nil, err
		}
	}
	for _, table := range []string{"exploration_nodes", "findings"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			container := row
			if table == "exploration_nodes" {
				payload, ok := row["payload"].(map[string]any)
				if !ok {
					continue
				}
				container = payload
			}
			if values, ok := container["asset_ids"].([]any); ok {
				seen := make(map[int64]bool, len(values))
				deduped := make([]any, 0, len(values))
				for _, v := range values {
					if old, ok := jsonInt64(v); ok {
						id := old
						if repl, exists := mapping[old]; exists {
							id = repl
						}
						if !seen[id] {
							seen[id] = true
							deduped = append(deduped, id)
						}
					} else {
						deduped = append(deduped, v)
					}
				}
				container["asset_ids"] = deduped
			}
		}
		if out[table], err = json.Marshal(rows); err != nil {
			return nil, err
		}
	}
	return out, nil
}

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
	src, _ := row["source"].(string)
	rank := 20
	switch strings.TrimSpace(strings.ToLower(src)) {
	case "":
		rank = 0
	case "system", "legacy":
		rank = 10
	}
	if row["source_node_id"] != nil {
		rank += 2
	}
	if s, _ := row["source_summary"].(string); strings.TrimSpace(s) != "" {
		rank++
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
		if sid, ok := jsonInt64(row["source_task_id"]); ok && sid > 0 && !seen[sid] {
			seen[sid] = true
			sortedIDs = append(sortedIDs, sid)
		}
	}
	live := make(map[int64]bool, len(sortedIDs))
	if len(sortedIDs) > 0 {
		slices.Sort(sortedIDs)
		// Lock live source tasks in ascending id order to match DeleteProfile.
		ids, err := queryScalars[int64](tx, `SELECT id FROM tasks WHERE id = ANY($1::bigint[]) AND deleted_at IS NULL ORDER BY id FOR KEY SHARE`, sortedIDs)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			live[id] = true
		}
	}
	warnings := []string{}
	for _, row := range rows {
		sid, ok := jsonInt64(row["source_task_id"])
		if !ok || !live[sid] {
			warnings = append(warnings, fmt.Sprintf("source task %d is unavailable; inheritance skipped", sid))
			continue
		}
		created, _ := row["created_at"].(string)
		if err := execIgnore(tx, `INSERT INTO task_relations(task_id,source_task_id,created_at) VALUES($1,$2,COALESCE($3::timestamptz,now())) ON CONFLICT DO NOTHING`, taskID, sid, nilIfEmptyString(created)); err != nil {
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
		if cid, ok := jsonInt64(row["company_id"]); ok && cid > 0 && !rowExists(tx, "companies", cid) {
			warnings = append(warnings, fmt.Sprintf("company %d has been deleted; associated scope skipped", cid))
			continue
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	encoded, _ := json.Marshal(kept)
	return warnings, execIgnore(tx, `INSERT INTO task_scope SELECT * FROM json_populate_recordset(NULL::task_scope,$1::json) ON CONFLICT DO NOTHING`, string(encoded))
}

type archivedTaskLLMProfileRow struct {
	origPos   int64
	profileID int64
	row       map[string]any
}

func restoreTaskLLMConfig(tx *sql.Tx, taskID, archivedLLMProfileID, archivedActiveProfileID int64, rawRoleProfiles any, rawChain json.RawMessage) ([]string, error) {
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
		pid, _ := jsonInt64(row["profile_id"])
		addCandidate(pid)
		ordered = append(ordered, archivedTaskLLMProfileRow{origPos: origPos, profileID: pid, row: row})
	}
	slices.SortStableFunc(ordered, func(a, b archivedTaskLLMProfileRow) int { return cmp.Compare(a.origPos, b.origPos) })
	rawRoles, _ := rawRoleProfiles.(map[string]any)
	roleKeys := make([]string, 0, len(rawRoles))
	for role, val := range rawRoles {
		roleKeys = append(roleKeys, role)
		if pid, ok := jsonInt64(val); ok {
			addCandidate(pid)
		}
	}
	slices.Sort(roleKeys)

	// Lock surviving llm_profiles in ascending id order (tasks -> llm_profiles lock order).
	survivingProfiles := make(map[int64]bool, len(candidateSet))
	if len(candidateSet) > 0 {
		candidateIDs := make([]int64, 0, len(candidateSet))
		for id := range candidateSet {
			candidateIDs = append(candidateIDs, id)
		}
		slices.Sort(candidateIDs)
		ids, err := queryScalars[int64](tx, `SELECT id FROM llm_profiles WHERE id = ANY($1::bigint[]) ORDER BY id FOR KEY SHARE`, candidateIDs)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			survivingProfiles[id] = true
		}
	}

	warnings := []string{}
	var finalLLMProfileID, finalActiveProfileID *int64
	activeProfileDeleted := false
	if archivedLLMProfileID > 0 {
		if survivingProfiles[archivedLLMProfileID] {
			id := archivedLLMProfileID
			finalLLMProfileID = &id
		} else {
			warnings = append(warnings, fmt.Sprintf("LLM profile %d has been deleted; removed from the task configuration", archivedLLMProfileID))
		}
	}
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
		if role != "planner" && role != "worker" && role != "mainagent" {
			warnings = append(warnings, fmt.Sprintf("unsupported LLM role %q removed from restored task", role))
			rolesPruned = true
			continue
		}
		pid, ok := jsonInt64(rawRoles[role])
		if !ok || pid == 0 {
			continue
		}
		if pid < 0 || !survivingProfiles[pid] {
			warnings = append(warnings, fmt.Sprintf("LLM profile %d for role %s has been deleted; role override removed", pid, role))
			rolesPruned = true
			continue
		}
		restoredRoles[role] = pid
	}

	bumpRevision := rolesPruned
	if len(ordered) > 0 {
		surviving := make([]archivedTaskLLMProfileRow, 0, len(ordered))
		var archivedActivePos int64
		var archivedActiveFound, skippedAny bool
		for _, entry := range ordered {
			if activeProfileDeleted && entry.profileID > 0 && entry.profileID == archivedActiveProfileID {
				archivedActivePos, archivedActiveFound = entry.origPos, true
			}
			if entry.profileID <= 0 || !survivingProfiles[entry.profileID] {
				warnings = append(warnings, fmt.Sprintf("LLM profile %d has been deleted; chain entry skipped", entry.profileID))
				skippedAny = true
				continue
			}
			surviving = append(surviving, entry)
		}
		if activeProfileDeleted {
			var nextActive int64
			if archivedActiveFound {
				for _, entry := range surviving {
					if status, _ := entry.row["status"].(string); entry.origPos > archivedActivePos && status == "ready" {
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
				if err := execIgnore(tx, `DELETE FROM task_llm_profiles WHERE task_id=$1`, taskID); err != nil {
					return nil, err
				}
				finalLLMProfileID, finalActiveProfileID = nil, nil
			} else {
				if err := insertRestoredTaskLLMProfiles(tx, taskID, surviving); err != nil {
					return nil, err
				}
				id := nextActive
				finalLLMProfileID, finalActiveProfileID = &id, &id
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
		if err := execIgnore(tx, `UPDATE tasks SET llm_profile_id=$2, active_llm_profile_id=$3, role_llm_profiles=$4::jsonb, llm_chain_revision=llm_chain_revision + $5 WHERE id=$1`,
			taskID, finalLLMProfileID, finalActiveProfileID, marshalRoleLLMProfiles(restoredRoles), revDelta); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func insertRestoredTaskLLMProfiles(tx *sql.Tx, taskID int64, entries []archivedTaskLLMProfileRow) error {
	for pos, entry := range entries {
		row := entry.row
		rowTaskID, ok := jsonInt64(row["task_id"])
		if !ok || rowTaskID <= 0 {
			rowTaskID = taskID
		}
		str := func(k string) string { v, _ := row[k].(string); return v }
		if err := execIgnore(tx, `INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
			VALUES($1,$2,$3,$4,NULLIF($5,''),$6::timestamptz,COALESCE($7::timestamptz,now()),COALESCE($8::timestamptz,now())) ON CONFLICT DO NOTHING`,
			rowTaskID, entry.profileID, pos, str("status"), str("last_error"),
			nilIfEmptyString(str("exhausted_at")), nilIfEmptyString(str("created_at")), nilIfEmptyString(str("updated_at"))); err != nil {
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
		if source, _ := row["decision_source"].(string); source == "" {
			source = "unknown"
			if row["rule_id"] != nil {
				source = "rule"
			} else if reason, _ := row["reason"].(string); isModelReason(reason) {
				source = "model"
			}
			row["decision_source"] = source
		}
		nullIfMissingRef(tx, row, "rule_id", "intercept_rules", "intercept rule %d has been deleted; approval history restored without rule link", &warnings)
		nullIfMissingRef(tx, row, "conversation_id", "conversations", "intercept conversation %d has been deleted; approval history restored without conversation link", &warnings)
		if row["decided_by"] == nil {
			row["decided_by"] = ""
		}
		if status, _ := row["status"].(string); status == "pending" {
			row["status"], row["decided_by"], row["reason"], row["decided_at"] = "timeout", "system", "approval timed out while the task was archived", time.Now().UTC()
			if audit, ok := row["audit"].(map[string]any); ok {
				audit["effective_action"] = "deny"
				audit["decision_reason"] = "approval timed out while the task was archived"
				audit["execution_status"] = "not_executed"
			}
		} else if audit, ok := row["audit"].(map[string]any); ok && audit["execution_status"] == "awaiting_result" {
			audit["execution_status"] = "unknown"
		}
	}
	if len(rows) == 0 {
		return warnings, nil
	}
	encoded, _ := json.Marshal(rows)
	return warnings, execIgnore(tx, `INSERT INTO intercept_pending SELECT * FROM json_populate_recordset(NULL::intercept_pending,$1::json)`, string(encoded))
}

func ensureArchiveTextSecret(row map[string]any, col secretColumn) error {
	s, _ := row[col.col].(string)
	if s == "" {
		return nil
	}
	if isSealed(col, s) {
		_, err := openSecret(col, s)
		return err
	}
	sealed, err := sealSecret(col, s)
	if err != nil {
		return err
	}
	row[col.col] = sealed
	return nil
}

func ensureArchiveJSONSecret(row map[string]any, col secretColumn) error {
	val, ok := row[col.col]
	if !ok || val == nil {
		return nil
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	s := string(raw)
	if isSealed(col, s) {
		_, err := openSecret(col, s)
		return err
	}
	sealed, err := sealSecret(col, s)
	if err != nil {
		return err
	}
	if sealed == s {
		return nil
	}
	var obj any
	if err := json.Unmarshal([]byte(sealed), &obj); err != nil {
		return err
	}
	row[col.col] = obj
	return nil
}

func restoreTaskCredentials(tx *sql.Tx, taskID int64, raw json.RawMessage) error {
	if rawRowCount(raw) == 0 {
		return nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return fmt.Errorf("restore task_credentials: %w", err)
	}
	for _, row := range rows {
		if rowTaskID, ok := jsonInt64(row["task_id"]); !ok || rowTaskID != taskID {
			return fmt.Errorf("restore task_credentials: row references task %v outside archived task %d", row["task_id"], taskID)
		}
		if err := ensureArchiveTextSecret(row, colCredPass); err != nil {
			return fmt.Errorf("restore task_credentials: %w", err)
		}
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("restore task_credentials: %w", err)
	}
	return insertArchiveRows(tx, "task_credentials", encoded)
}

func restoreTaskAuthProfiles(tx *sql.Tx, taskID int64, raw json.RawMessage) error {
	if rawRowCount(raw) == 0 {
		return nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return fmt.Errorf("restore task_auth_profiles: %w", err)
	}
	for _, row := range rows {
		if rowTaskID, ok := jsonInt64(row["task_id"]); !ok || rowTaskID != taskID {
			return fmt.Errorf("restore task_auth_profiles: row references task %v outside archived task %d", row["task_id"], taskID)
		}
		for _, col := range []secretColumn{colAuthCookies, colAuthHeaders, colAuthRefreshRecipe} {
			if err := ensureArchiveTextSecret(row, col); err != nil {
				return fmt.Errorf("restore task_auth_profiles: %w", err)
			}
		}
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("restore task_auth_profiles: %w", err)
	}
	return insertArchiveRows(tx, "task_auth_profiles", encoded)
}

func restoreOOBInteractions(tx *sql.Tx, taskID int64, raw json.RawMessage) error {
	if rawRowCount(raw) == 0 {
		return nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return fmt.Errorf("restore oob_interactions: %w", err)
	}
	for _, row := range rows {
		if rowTaskID, ok := jsonInt64(row["task_id"]); !ok || rowTaskID != taskID {
			return fmt.Errorf("restore oob_interactions: row references task %v outside archived task %d", row["task_id"], taskID)
		}
		if err := ensureArchiveTextSecret(row, colOOBRawRequest); err != nil {
			return fmt.Errorf("restore oob_interactions: %w", err)
		}
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("restore oob_interactions: %w", err)
	}
	return insertArchiveRows(tx, "oob_interactions", encoded)
}

func restoreTaskTrafficRewriteRules(tx *sql.Tx, taskID int64, raw json.RawMessage) error {
	if rawRowCount(raw) == 0 {
		return nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return fmt.Errorf("restore traffic_rewrite_rules: %w", err)
	}
	for _, row := range rows {
		if rowTaskID, ok := jsonInt64(row["task_id"]); !ok || rowTaskID != taskID {
			return fmt.Errorf("restore traffic_rewrite_rules: row references task %v outside archived task %d", row["task_id"], taskID)
		}
		for _, col := range []secretColumn{colRewriteMatchers, colRewriteActions} {
			if err := ensureArchiveJSONSecret(row, col); err != nil {
				return fmt.Errorf("restore traffic_rewrite_rules: %w", err)
			}
		}
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("restore traffic_rewrite_rules: %w", err)
	}
	return insertArchiveRows(tx, "traffic_rewrite_rules", encoded)
}

func restoreTaskTrafficTamperHooks(tx *sql.Tx, taskID int64, rawHooks, rawVersions json.RawMessage) error {
	allowedHooks := map[int64]bool{}
	if rawRowCount(rawHooks) > 0 {
		rows, err := decodeArchiveRows(rawHooks)
		if err != nil {
			return fmt.Errorf("restore traffic_tamper_hooks: %w", err)
		}
		for _, row := range rows {
			if rowTaskID, ok := jsonInt64(row["task_id"]); !ok || rowTaskID != taskID {
				return fmt.Errorf("restore traffic_tamper_hooks: row references task %v outside archived task %d", row["task_id"], taskID)
			}
			hookID, ok := jsonInt64(row["id"])
			if !ok || hookID <= 0 {
				return errors.New("restore traffic_tamper_hooks: invalid hook id")
			}
			allowedHooks[hookID] = true
			if err := ensureArchiveJSONSecret(row, colHookMatchers); err != nil {
				return fmt.Errorf("restore traffic_tamper_hooks: %w", err)
			}
			if err := ensureArchiveTextSecret(row, colHookSource); err != nil {
				return fmt.Errorf("restore traffic_tamper_hooks: %w", err)
			}
		}
		encoded, err := json.Marshal(rows)
		if err != nil {
			return fmt.Errorf("restore traffic_tamper_hooks: %w", err)
		}
		if err := insertArchiveRows(tx, "traffic_tamper_hooks", encoded); err != nil {
			return fmt.Errorf("restore traffic_tamper_hooks: %w", err)
		}
	}
	if rawRowCount(rawVersions) > 0 {
		rows, err := decodeArchiveRows(rawVersions)
		if err != nil {
			return fmt.Errorf("restore traffic_tamper_hook_versions: %w", err)
		}
		for _, row := range rows {
			hookID, ok := jsonInt64(row["hook_id"])
			if !ok || !allowedHooks[hookID] {
				return fmt.Errorf("restore traffic_tamper_hook_versions: row references hook %v outside archived task %d", row["hook_id"], taskID)
			}
			if err := ensureArchiveJSONSecret(row, colHookVerMatchers); err != nil {
				return fmt.Errorf("restore traffic_tamper_hook_versions: %w", err)
			}
			if err := ensureArchiveTextSecret(row, colHookVerSource); err != nil {
				return fmt.Errorf("restore traffic_tamper_hook_versions: %w", err)
			}
		}
		encoded, err := json.Marshal(rows)
		if err != nil {
			return fmt.Errorf("restore traffic_tamper_hook_versions: %w", err)
		}
		if err := insertArchiveRows(tx, "traffic_tamper_hook_versions", encoded); err != nil {
			return fmt.Errorf("restore traffic_tamper_hook_versions: %w", err)
		}
	}
	return nil
}

func restoreRSILessonUsage(tx *sql.Tx, taskID int64, raw json.RawMessage) ([]string, error) {
	if rawRowCount(raw) == 0 {
		return nil, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, fmt.Errorf("restore rsi_lesson_usage: %w", err)
	}
	warnings := []string{}
	kept := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if rowTaskID, ok := jsonInt64(row["task_id"]); !ok || rowTaskID != taskID {
			return nil, fmt.Errorf("restore rsi_lesson_usage: row references task %v outside archived task %d", row["task_id"], taskID)
		}
		lessonID, ok := jsonInt64(row["lesson_id"])
		if !ok || lessonID <= 0 || !rowExists(tx, "rsi_lessons", lessonID) {
			warnings = append(warnings, fmt.Sprintf("RSI lesson %v has been deleted; lesson usage entry skipped", row["lesson_id"]))
			continue
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	encoded, err := json.Marshal(kept)
	if err != nil {
		return nil, fmt.Errorf("restore rsi_lesson_usage: %w", err)
	}
	return warnings, insertArchiveRows(tx, "rsi_lesson_usage", encoded)
}

func nilIfEmptyString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

func (d *DB) CompleteTaskArchiveRestore(archiveID int64) error {
	n, err := execAffected(d, `DELETE FROM task_archives archive USING tasks task WHERE archive.id=$1 AND archive.task_id=task.id AND task.deleted_at IS NULL AND task.archived_at IS NULL`, archiveID)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrTaskArchiveState
	}
	return nil
}

func (d *DB) DeleteTaskArchiveStub(archiveID int64) error {
	return withTx(d, func(tx *sql.Tx) error {
		if err := coordinateWithSchemaMigration(tx); err != nil {
			return err
		}
		taskID, expID, state, err := lockArchiveTaskRow(tx, archiveID)
		if err != nil {
			return err
		}
		if state != Deleting {
			return ErrTaskArchiveState
		}
		if dep, err := queryScalar[int64](tx, `SELECT task_id FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids) LIMIT 1`, archiveID, taskID); err == nil {
			return fmt.Errorf("%w: task %d", ErrTaskArchiveDeleteBlocked, dep)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// Lock order: intercept_pending -> target_pins (matches DeleteTaskCascadePrepared).
		if err := settleTaskTargetRequests(tx, taskID); err != nil {
			return err
		}
		if err := revokeTaskPins(tx, taskID); err != nil {
			return err
		}
		for _, q := range []struct {
			sql string
			arg any
		}{
			{`DELETE FROM pending_chat_turns WHERE task_id=$1`, taskID},
			{`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID},
			{`DELETE FROM llm_context WHERE task_id=$1`, strconv.FormatInt(taskID, 10)},
			{`DELETE FROM tasks WHERE id=$1 AND archived_at IS NOT NULL`, taskID},
			{`DELETE FROM explorations WHERE id=$1`, expID},
		} {
			if err := execIgnore(tx, q.sql, q.arg); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *DB) ArchivedAggregateStats() ([]json.RawMessage, error) {
	return queryScalars[json.RawMessage](d, `SELECT archive.aggregate_stats FROM task_archives archive JOIN tasks task ON task.id=archive.task_id WHERE task.archived_at IS NOT NULL`)
}
