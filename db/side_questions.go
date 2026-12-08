package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/Autumn-27/artex/sidequestion"
	"github.com/google/uuid"
)

var (
	ErrSideBusy       = errors.New("the current session already has a side question being answered")
	ErrSideParentGone = errors.New("the side question's parent session has been deleted or archived")
)

// Lock real parent before side session so delayed checkpoints cannot resurrect archived/deleted parents.
func lockSideParent(ctx context.Context, tx *sql.Tx, p sidequestion.Parent) error {
	var id int64
	var err error
	if p.ConversationID > 0 {
		err = tx.QueryRowContext(ctx, `SELECT id FROM conversations WHERE id=$1 FOR SHARE`, p.ConversationID).Scan(&id)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1 AND exploration_id=$2 AND deleted_at IS NULL AND archived_at IS NULL FOR SHARE`, p.TaskID, p.ExplorationID).Scan(&id)
		if err == nil && p.IntentID > 0 {
			err = tx.QueryRowContext(ctx, `SELECT id FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state NOT IN ('stopped','deleted') FOR SHARE`, p.IntentID, p.ExplorationID).Scan(&id)
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrSideParentGone
	}
	return err
}

func nullableSideID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func (d *DB) SaveSideSnapshot(ctx context.Context, s sidequestion.Snapshot) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return withTxCtx(ctx, d, func(tx *sql.Tx) error {
		if err := lockSideParent(ctx, tx, s.Parent); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO side_question_sessions(session_key,conversation_id,task_id,exploration_id,intent_id,run_id,version,snapshot)
VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(session_key) DO UPDATE SET run_id=EXCLUDED.run_id,version=EXCLUDED.version,snapshot=EXCLUDED.snapshot
WHERE (side_question_sessions.run_id,side_question_sessions.version)<(EXCLUDED.run_id,EXCLUDED.version)`,
			s.Parent.Key(), nullableSideID(s.Parent.ConversationID), nullableSideID(s.Parent.TaskID), nullableSideID(s.Parent.ExplorationID), nullableSideID(s.Parent.IntentID), s.RunID, s.Version, string(jsonbClean(b)))
		return err
	})
}

func (d *DB) SideSnapshot(ctx context.Context, key string) (*sidequestion.Snapshot, error) {
	return queryOneCtx(ctx, d, func(r rowScanner) (sidequestion.Snapshot, error) {
		var b []byte
		var s sidequestion.Snapshot
		if err := r.Scan(&b); err != nil {
			return s, err
		}
		return s, json.Unmarshal(b, &s)
	}, `SELECT snapshot FROM side_question_sessions WHERE session_key=$1`, key)
}

const sideCols = `id,ordinal,session_key,generation,client_id,question,answer,status,error,model,snapshot_at,created_at,sequence,usage,context_info`

func scanSide(row rowScanner) (sidequestion.Exchange, error) {
	var e sidequestion.Exchange
	var model, usage, info []byte
	if err := row.Scan(&e.ID, &e.Ordinal, &e.SessionKey, &e.Generation, &e.ClientID, &e.Question, &e.Answer, &e.Status, &e.Error, &model, &e.SnapshotAt, &e.CreatedAt, &e.Sequence, &usage, &info); err != nil {
		return e, err
	}
	if err := json.Unmarshal(model, &e.Model); err != nil {
		return e, err
	}
	if err := json.Unmarshal(info, &e.Context); err != nil {
		return e, err
	}
	return e, json.Unmarshal(usage, &e.Usage)
}

func (d *DB) ExistingSideRequest(ctx context.Context, key, client string) (*sidequestion.Exchange, error) {
	return queryOneCtx(ctx, d, scanSide, `SELECT `+sideCols+` FROM side_question_requests WHERE session_key=$1 AND client_id=$2 AND generation=(SELECT generation FROM side_question_sessions WHERE session_key=$1)`, utf8Clean(key), utf8Clean(client))
}

func (d *DB) SideRequest(ctx context.Context, id string) (*sidequestion.Exchange, error) {
	return queryOneCtx(ctx, d, scanSide, `SELECT `+sideCols+` FROM side_question_requests WHERE id=$1`, id)
}

func (d *DB) CurrentSideRequest(ctx context.Context, key string) (*sidequestion.Exchange, error) {
	return queryOneCtx(ctx, d, scanSide, `SELECT `+sideCols+` FROM side_question_requests WHERE session_key=$1 AND status='running'`, key)
}

func (d *DB) SideHistory(ctx context.Context, key string, before int64, limit int) ([]sidequestion.Exchange, error) {
	out, err := querySliceCtx(ctx, d, scanSide, `SELECT `+sideCols+` FROM side_question_requests WHERE session_key=$1 AND ($2::bigint=0 OR ordinal<$2) ORDER BY ordinal DESC LIMIT $3`, key, before, limit)
	return nonNil(out), err
}

func (d *DB) SideReplay(ctx context.Context, key string) ([]sidequestion.Exchange, error) {
	out, err := querySliceCtx(ctx, d, scanSide, `SELECT `+sideCols+` FROM side_question_requests WHERE session_key=$1 AND status='completed' ORDER BY ordinal DESC LIMIT 20`, key)
	if err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return nonNil(out), nil
}

func (d *DB) StartSideRequest(ctx context.Context, s sidequestion.Snapshot, clientID, question string) (*sidequestion.Exchange, bool, error) {
	clientID, question = utf8Clean(clientID), utf8Clean(question)
	var out sidequestion.Exchange
	var created bool
	err := withTxCtx(ctx, d, func(tx *sql.Tx) error {
		if err := lockSideParent(ctx, tx, s.Parent); err != nil {
			return err
		}
		var generation int64
		if err := tx.QueryRowContext(ctx, `SELECT generation FROM side_question_sessions WHERE session_key=$1 FOR UPDATE`, s.Parent.Key()).Scan(&generation); err != nil {
			return err
		}
		e, err := scanSide(tx.QueryRowContext(ctx, `SELECT `+sideCols+` FROM side_question_requests WHERE session_key=$1 AND generation=$2 AND client_id=$3`, s.Parent.Key(), generation, clientID))
		if err == nil {
			if e.Question != question {
				return fmt.Errorf("the same request ID cannot be used for different questions")
			}
			out = e
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var busy bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM side_question_requests WHERE session_key=$1 AND status='running')`, s.Parent.Key()).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return ErrSideBusy
		}
		model, err := json.Marshal(s.Model)
		if err != nil {
			return err
		}
		out, err = scanSide(tx.QueryRowContext(ctx, `INSERT INTO side_question_requests(id,session_key,generation,client_id,question,status,model,snapshot_at) VALUES($1,$2,$3,$4,$5,'running',$6,$7) RETURNING `+sideCols,
			uuid.NewString(), s.Parent.Key(), generation, clientID, question, string(jsonbClean(model)), s.CapturedAt))
		created = err == nil
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return &out, created, nil
}

func (d *DB) UpdateSideRequest(ctx context.Context, e sidequestion.Exchange) (bool, error) {
	usage, err := json.Marshal(e.Usage)
	if err != nil {
		return false, err
	}
	info, err := json.Marshal(e.Context)
	if err != nil {
		return false, err
	}
	r, err := d.ExecContext(ctx, `UPDATE side_question_requests r SET answer=$2,status=$3,error=$4,sequence=$5,usage=$6,context_info=$7
WHERE r.id=$1 AND r.status='running' AND r.sequence<$5 AND EXISTS(SELECT 1 FROM side_question_sessions s WHERE s.session_key=r.session_key AND s.generation=r.generation)`,
		utf8Clean(e.ID), utf8Clean(e.Answer), utf8Clean(e.Status), utf8Clean(e.Error), e.Sequence, string(jsonbClean(usage)), string(jsonbClean(info)))
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

func (d *DB) ClearSideHistory(ctx context.Context, key string) error {
	return withTxCtx(ctx, d, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE side_question_sessions SET generation=generation+1,memory='{}' WHERE session_key=$1`, key); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM side_question_requests WHERE session_key=$1`, key)
		return err
	})
}

func (d *DB) SideMemory(ctx context.Context, e sidequestion.Exchange) (sidequestion.Memory, error) {
	var memory sidequestion.Memory
	var raw []byte
	if err := d.QueryRowContext(ctx, `SELECT s.memory FROM side_question_sessions s JOIN side_question_requests r ON r.session_key=s.session_key
WHERE r.id=$1 AND r.generation=s.generation AND s.generation=$2 AND r.status='running'`, e.ID, e.Generation).Scan(&raw); err != nil {
		return memory, err
	}
	return memory, json.Unmarshal(raw, &memory)
}

func (d *DB) SideReplayPage(ctx context.Context, e sidequestion.Exchange, after int64) ([]sidequestion.Exchange, error) {
	return querySliceCtx(ctx, d, scanSide, `SELECT `+sideCols+` FROM side_question_requests WHERE session_key=$1 AND generation=$2
AND status='completed' AND ordinal>$3 AND ordinal<$4 ORDER BY ordinal LIMIT 20`, e.SessionKey, e.Generation, after, e.Ordinal)
}

func (d *DB) SaveSideMemory(ctx context.Context, e sidequestion.Exchange, memory sidequestion.Memory) error {
	raw, err := json.Marshal(memory)
	if err != nil {
		return err
	}
	result, err := d.ExecContext(ctx, `UPDATE side_question_sessions s SET memory=$3 WHERE s.session_key=$1 AND s.generation=$2
AND EXISTS(SELECT 1 FROM side_question_requests r WHERE r.id=$4 AND r.session_key=s.session_key AND r.generation=s.generation AND r.status='running')`,
		utf8Clean(e.SessionKey), e.Generation, string(jsonbClean(raw)), utf8Clean(e.ID))
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrSideParentGone
	}
	return nil
}

func (d *DB) InterruptSideRequests(ctx context.Context) error {
	_, err := d.ExecContext(ctx, `UPDATE side_question_requests SET status='interrupted',error='service restarted; the answer was interrupted',sequence=sequence+1 WHERE status='running'`)
	return err
}
