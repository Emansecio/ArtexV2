package db

import (
	"database/sql"
	"time"
)

// PendingChatTurn tracks an in-flight main-agent (task) or conversation turn so
// an unexpected crash or app restart can immediately resume it without re-emitting
// the human bubble. Cleared on normal completion, API error, or manual stop.
type PendingChatTurn struct {
	ScopeKey  string
	TaskID    int64
	MainSeg   int
	ConvID    int64
	AgentMsg  string
	CreatedAt time.Time
}

func (d *DB) UpsertPendingChatTurn(turn PendingChatTurn) error {
	if d == nil || turn.ScopeKey == "" {
		return nil
	}
	var taskID, convID any
	if turn.TaskID > 0 {
		taskID = turn.TaskID
	}
	if turn.ConvID > 0 {
		convID = turn.ConvID
	}
	_, err := d.Exec(`
INSERT INTO pending_chat_turns(scope_key, task_id, main_seg, conv_id, agent_msg, created_at)
VALUES ($1, $2, $3, $4, $5, now())
ON CONFLICT (scope_key) DO UPDATE
SET task_id=EXCLUDED.task_id,
    main_seg=EXCLUDED.main_seg,
    conv_id=EXCLUDED.conv_id,
    agent_msg=EXCLUDED.agent_msg,
    created_at=now()`, turn.ScopeKey, taskID, turn.MainSeg, convID, utf8Clean(turn.AgentMsg))
	return err
}

func (d *DB) DeletePendingChatTurn(scopeKey string) error {
	if d == nil || scopeKey == "" {
		return nil
	}
	_, err := d.Exec(`DELETE FROM pending_chat_turns WHERE scope_key=$1`, scopeKey)
	return err
}

func (d *DB) ListPendingChatTurns() ([]PendingChatTurn, error) {
	if d == nil {
		return nil, nil
	}
	rows, err := d.Query(`
SELECT scope_key, task_id, main_seg, conv_id, agent_msg, created_at
FROM pending_chat_turns
ORDER BY created_at ASC, scope_key ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingChatTurn
	for rows.Next() {
		var t PendingChatTurn
		var taskID, convID sql.NullInt64
		if err := rows.Scan(&t.ScopeKey, &taskID, &t.MainSeg, &convID, &t.AgentMsg, &t.CreatedAt); err != nil {
			return nil, err
		}
		if taskID.Valid {
			t.TaskID = taskID.Int64
		}
		if convID.Valid {
			t.ConvID = convID.Int64
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
