package db

import (
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log"
)

// activityOutboxMaxAttempts is how many times a row may fail AppendActivity
// before it is dropped. One stuck row must not sit at the head of the queue
// and keep every later row from being replayed.
const activityOutboxMaxAttempts = 5

// activityOutboxBatchSize caps rows replayed per transaction so a large queue
// stays bounded in memory and lock duration while avoiding per-row round-trips.
const activityOutboxBatchSize = 200

// activityOutboxLockKey derives a dedicated 64-bit PostgreSQL advisory lock key
// per exploration_id so concurrent flushes serialize cleanly without colliding
// with global schema/company/evidence advisory locks.
func activityOutboxLockKey(expID int64) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("artex.activity_outbox:"))
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(expID))
	_, _ = h.Write(buf[:])
	return int64(h.Sum64())
}

// activityOutboxPayload is Activity plus Detail. Activity.Detail is omitted
// from ordinary JSON (the list payload stays small); the outbox has to keep it
// so a replayed row is the same step that failed to store.
type activityOutboxPayload struct {
	Activity
	Detail string `json:"detail,omitempty"`
}

func marshalActivity(a Activity) ([]byte, error) {
	return json.Marshal(activityOutboxPayload{Activity: a, Detail: a.Detail})
}

func unmarshalActivity(raw []byte) (Activity, error) {
	var payload activityOutboxPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Activity{}, err
	}
	a := payload.Activity
	a.Detail = payload.Detail
	return a, nil
}

// EnqueueActivity keeps one activity that AppendActivity could not store.
func (s *ExplorationStore) EnqueueActivity(a Activity, cause string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("activity outbox: no store")
	}
	raw, err := marshalActivity(a)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO activity_outbox (exploration_id, payload, last_error) VALUES ($1, $2::jsonb, $3)`, s.expID, string(jsonbClean(raw)), utf8Clean(cause))
	return err
}

type outboxItem struct {
	id       int64
	payload  []byte
	attempts int
}

// loadOutboxBatchTx acquires the per-exploration transaction advisory lock as
// its own statement first so the subsequent SELECT takes a fresh READ COMMITTED
// MVCC snapshot after any concurrent flusher has committed.
func (s *ExplorationStore) loadOutboxBatchTx(tx *sql.Tx, lockKey int64) ([]outboxItem, bool, error) {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return nil, false, err
	}
	rows, err := tx.Query(`
SELECT id, payload, attempts
FROM activity_outbox
WHERE exploration_id = $1
ORDER BY id
LIMIT $2
FOR UPDATE`, s.expID, activityOutboxBatchSize+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	items := make([]outboxItem, 0, 16)
	for rows.Next() {
		var it outboxItem
		if err := rows.Scan(&it.id, &it.payload, &it.attempts); err != nil {
			return nil, false, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := false
	if len(items) > activityOutboxBatchSize {
		more = true
		items = items[:activityOutboxBatchSize]
	}
	return items, more, nil
}

// FlushActivityOutbox inserts queued activities in strict FIFO order and
// deletes each row that lands. Concurrent flushes for the same exploration are
// serialized via a transaction-scoped advisory lock so attempts cannot race and
// rows cannot be replayed out of order or duplicated.
//
// Happy path: batches up to 200 rows in a single transaction with one bulk
// INSERT + DELETE. If the batch insert fails, falls back to sequential per-row
// processing inside a locked transaction using SAVEPOINTs. A transient failure
// (< activityOutboxMaxAttempts) increments attempts and stops the flush pass so
// later rows never overtake an earlier row; corrupt JSON payloads and poison
// rows reaching activityOutboxMaxAttempts are dropped so subsequent rows can
// proceed.
func (s *ExplorationStore) FlushActivityOutbox() (int, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("activity outbox: no store")
	}
	lockKey := activityOutboxLockKey(s.expID)
	stored := 0

	for {
		n, more, blocked, err := s.flushOutboxBatch(lockKey)
		stored += n
		if err != nil || blocked || !more {
			return stored, err
		}
	}
}

func (s *ExplorationStore) flushOutboxBatch(lockKey int64) (stored int, more bool, blocked bool, err error) {
	// Fast path: execute advisory lock, FIFO fetch, atomic delete, and bulk
	// JSONB->activity insert in a single PostgreSQL statement (1 round-trip,
	// zero JSON unmarshal/re-encode overhead in Go). Any corrupt non-object
	// payload, type cast error, or FK violation aborts the statement cleanly
	// and falls back to sequential per-row processing under the same lock.
	var peekCount, inserted int
	fastErr := s.db.QueryRow(`
WITH _lk AS MATERIALIZED (
	SELECT pg_advisory_xact_lock($2)
),
picked AS MATERIALIZED (
	SELECT a.id, row_number() OVER (ORDER BY a.id) AS rn
	FROM _lk
	JOIN activity_outbox a ON a.exploration_id = $1
	ORDER BY a.id
	LIMIT $3
),
cutoff AS (
	SELECT max(id) AS max_id FROM picked WHERE rn <= $4
),
del AS (
	DELETE FROM activity_outbox
	WHERE exploration_id = $1 AND id <= (SELECT max_id FROM cutoff)
	RETURNING id, payload
),
ins AS (
	INSERT INTO activity(
		exploration_id, node_id, worker, kind, tool, tool_use_id,
		is_error, summary, detail, metadata,
		input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg
	)
	SELECT
		$1,
		CASE WHEN jsonb_typeof(d.payload) = 'object' THEN (d.payload->>'node_id')::bigint ELSE ('invalid:' || jsonb_typeof(d.payload))::bigint END,
		NULLIF(d.payload->>'worker', ''),
		NULLIF(d.payload->>'kind', ''),
		NULLIF(d.payload->>'tool', ''),
		NULLIF(d.payload->>'tool_use_id', ''),
		COALESCE((d.payload->>'is_error')::boolean, false),
		NULLIF(d.payload->>'summary', ''),
		NULLIF(d.payload->>'detail', ''),
		COALESCE(NULLIF(d.payload->'metadata', 'null'::jsonb), '{}'::jsonb),
		(d.payload->>'input_tokens')::integer,
		(d.payload->>'output_tokens')::integer,
		(d.payload->>'cache_read_tokens')::integer,
		(d.payload->>'cache_write_tokens')::integer,
		(d.payload->>'main_seg')::integer
	FROM del d
	ORDER BY d.id
)
SELECT (SELECT count(*) FROM picked), (SELECT count(*) FROM del)`,
		s.expID, lockKey, activityOutboxBatchSize+1, activityOutboxBatchSize,
	).Scan(&peekCount, &inserted)
	if fastErr == nil {
		return inserted, peekCount > activityOutboxBatchSize, false, nil
	}

	// Fast path failed (e.g. FK violation or corrupt payload on one row):
	// replay sequentially under the same per-exploration advisory lock.
	return s.flushOutboxSequential(lockKey)
}

func (s *ExplorationStore) flushOutboxSequential(lockKey int64) (stored int, more bool, blocked bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, false, err
	}
	items, more, err := s.loadOutboxBatchTx(tx, lockKey)
	if err != nil {
		_ = tx.Rollback()
		return 0, false, false, err
	}
	if len(items) == 0 {
		_ = tx.Rollback()
		return 0, false, false, nil
	}

	for _, it := range items {
		a, uErr := unmarshalActivity(it.payload)
		if uErr != nil {
			if _, delErr := tx.Exec(`DELETE FROM activity_outbox WHERE id=$1`, it.id); delErr != nil {
				_ = tx.Rollback()
				return 0, false, false, delErr
			}
			continue
		}
		if _, spErr := tx.Exec(`SAVEPOINT sp_outbox_row`); spErr != nil {
			_ = tx.Rollback()
			return 0, false, false, spErr
		}
		if _, insErr := s.appendActivity(tx, a); insErr != nil {
			if _, rbErr := tx.Exec(`ROLLBACK TO SAVEPOINT sp_outbox_row`); rbErr != nil {
				_ = tx.Rollback()
				return 0, false, false, rbErr
			}
			if _, relErr := tx.Exec(`RELEASE SAVEPOINT sp_outbox_row`); relErr != nil {
				_ = tx.Rollback()
				return 0, false, false, relErr
			}
			next := it.attempts + 1
			if next >= activityOutboxMaxAttempts {
				log.Printf("[activity] outbox %d for exploration %d dropped after %d attempts: %v", it.id, s.expID, next, insErr)
				if _, delErr := tx.Exec(`DELETE FROM activity_outbox WHERE id=$1`, it.id); delErr != nil {
					_ = tx.Rollback()
					return 0, false, false, delErr
				}
				continue
			}
			if _, updErr := tx.Exec(`UPDATE activity_outbox SET attempts=$2, last_error=$3 WHERE id=$1`, it.id, next, utf8Clean(insErr.Error())); updErr != nil {
				_ = tx.Rollback()
				return 0, false, false, updErr
			}
			// Preserve strict FIFO ordering: stop this flush pass on a transient failure.
			blocked = true
			break
		}
		if _, relErr := tx.Exec(`RELEASE SAVEPOINT sp_outbox_row`); relErr != nil {
			_ = tx.Rollback()
			return 0, false, false, relErr
		}
		if _, delErr := tx.Exec(`DELETE FROM activity_outbox WHERE id=$1`, it.id); delErr != nil {
			_ = tx.Rollback()
			return 0, false, false, delErr
		}
		stored++
	}

	if err := tx.Commit(); err != nil {
		return 0, false, false, err
	}
	return stored, more, blocked, nil
}
