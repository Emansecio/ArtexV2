package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrIntentStateConflict marks a failed compare-and-set transition (HTTP 409).
var ErrIntentStateConflict = errors.New("intent state changed concurrently")

// ErrIntentClaimLost marks a heartbeat or settlement rejected by the claim fence.
var ErrIntentClaimLost = errors.New("intent claim lost")

// IntentClaimTTL is how long an intent claim stays valid without a heartbeat (6 intervals).
const IntentClaimTTL = 90 * time.Second

// IntentClaimHeartbeatInterval is the worker lease-renewal and stale-claim sweep interval.
const IntentClaimHeartbeatInterval = 15 * time.Second

func newUnclaimToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// utf8Clean strips NUL bytes and replaces invalid UTF-8 sequences for PostgreSQL text columns.
func utf8Clean(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// jsonbClean strips unescaped \u0000 sequences rejected by PostgreSQL jsonb (SQLSTATE 22P05).
func jsonbClean(b []byte) []byte {
	if !bytes.Contains(b, []byte("\\u0000")) {
		return b
	}
	out := make([]byte, 0, len(b))
	bs := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' && bs%2 == 0 && i+5 < len(b) &&
			b[i+1] == 'u' && b[i+2] == '0' && b[i+3] == '0' && b[i+4] == '0' && b[i+5] == '0' {
			i += 5
			bs = 0
			continue
		}
		if b[i] == '\\' {
			bs++
		} else {
			bs = 0
		}
		out = append(out, b[i])
	}
	return out
}

func isTerminalIntentState(state string) bool {
	return state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
}

// Node is a typed reasoning node (kind in goal|intent|finding|hint|fact|digest).
type Node struct {
	FindingID     int64           `json:"finding_id,omitempty"`
	FindingNodeID int64           `json:"finding_node_id,omitempty"`
	TrafficCount  int             `json:"traffic_count,omitempty"`
	ID            int64           `json:"id"`
	Kind          string          `json:"kind"`
	Payload       json.RawMessage `json:"payload"`
	Priority      int             `json:"priority"`
	State         string          `json:"state"`
	Origin        string          `json:"origin,omitempty"`
	Owner         string          `json:"owner,omitempty"`
	BlockedReason string          `json:"blocked_reason,omitempty"`
	DeleteReason  string          `json:"delete_reason,omitempty"`
	Anchors       []int64         `json:"anchors,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	SourceTaskID  int64           `json:"source_task_id,omitempty"`
	Inherited     bool            `json:"inherited,omitempty"`
}

// Activity is one worker execution step.
type Activity struct {
	ID               int64           `json:"id"`
	NodeID           *int64          `json:"node_id,omitempty"`
	Worker           string          `json:"worker,omitempty"`
	Kind             string          `json:"kind,omitempty"`
	Tool             string          `json:"tool,omitempty"`
	ToolUseID        string          `json:"tool_use_id,omitempty"`
	IsError          bool            `json:"is_error"`
	Summary          string          `json:"summary,omitempty"`
	Detail           string          `json:"-"`
	Metadata         json.RawMessage `json:"metadata,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	InputTokens      *int            `json:"input_tokens,omitempty"`
	OutputTokens     *int            `json:"output_tokens,omitempty"`
	CacheReadTokens  *int            `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int            `json:"cache_write_tokens,omitempty"`
	SourceTaskID     int64           `json:"source_task_id,omitempty"`
	Inherited        bool            `json:"inherited,omitempty"`
	MainSeg          *int            `json:"main_seg,omitempty"`
}

// TokenUsage is a per-worker token aggregate.
type TokenUsage struct {
	Worker           string `json:"worker"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// SessionTokenUsage is the authoritative completed-run total for one task UI session.
type SessionTokenUsage struct {
	Session          string `json:"session"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// DailyTokenBucket is one day's global token aggregate across all tasks.
type DailyTokenBucket struct {
	Day             string `json:"day"`
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

// TokenDailyAll aggregates token consumption by UTC calendar day for the past days.
func (d *DB) TokenDailyAll(days int) ([]DailyTokenBucket, error) {
	if days <= 0 {
		days = 30
	}
	return querySlice(d, func(r rowScanner) (DailyTokenBucket, error) {
		var b DailyTokenBucket
		return b, r.Scan(&b.Day, &b.InputTokens, &b.OutputTokens, &b.CacheReadTokens)
	}, `SELECT TO_CHAR(DATE_TRUNC('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
		       COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), COALESCE(SUM(cache_read_tokens), 0)
		FROM activity WHERE kind = 'result' AND created_at >= NOW() - ($1 * INTERVAL '1 day')
		GROUP BY day ORDER BY day`, days)
}

// ExplorationStore is a handle onto one exploration's reasoning graph and activity.
type ExplorationStore struct {
	db    *DB
	expID int64
}

// CreateExploration creates a new exploration root and returns its id.
func (d *DB) CreateExploration(description, goal string) (int64, error) {
	return queryScalar[int64](d, `INSERT INTO explorations(description, goal) VALUES ($1, $2) RETURNING id`, description, goal)
}

// Exploration returns a handle bound to an exploration id.
func (d *DB) Exploration(id int64) *ExplorationStore { return &ExplorationStore{db: d, expID: id} }
func (s *ExplorationStore) ID() int64                { return s.expID }

// GraphVersion returns the parent DB's monotonic graph mutation counter.
func (s *ExplorationStore) GraphVersion() uint64 {
	if s == nil || s.db == nil {
		return 0
	}
	return s.db.GraphVersion()
}

// Root returns the exploration's description and goal.
func (s *ExplorationStore) Root() (description, goal string, err error) {
	var d sql.NullString
	err = s.db.QueryRow(`SELECT description, goal FROM explorations WHERE id=$1`, s.expID).Scan(&d, &goal)
	return d.String, goal, err
}

// AddNode writes a typed reasoning node with optional anchors to asset ids.
func (s *ExplorationStore) AddNode(kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error) {
	raw, _ := json.Marshal(payload)
	var id int64
	err := withTx(s.db, func(tx *sql.Tx) error {
		// Lock order: exploration_anchors ROW EXCLUSIVE before FOR KEY SHARE on assets/explorations
		// so concurrent DeleteTaskCascadePrepared / CompleteTaskArchive cannot deadlock.
		if len(anchors) > 0 {
			if err := execIgnore(tx, `LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
				return err
			}
		}
		if kind == KindFact && len(anchors) > 0 {
			if err := checkFactAnchorAssets(tx, anchors); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			s.expID, kind, string(jsonbClean(raw)), priority, state, origin).Scan(&id); err != nil {
			return err
		}
		for _, a := range anchors {
			if err := execIgnore(tx, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, a); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	s.db.BumpGraphVersion()
	return id, nil
}

func checkFactAnchorAssets(tx *sql.Tx, ids []int64) error {
	foundIDs, err := queryScalars[int64](tx, `SELECT id FROM assets WHERE id = ANY($1::bigint[]) ORDER BY id FOR KEY SHARE`, ids)
	if err != nil {
		return err
	}
	found := make(map[int64]bool, len(foundIDs))
	for _, id := range foundIDs {
		found[id] = true
	}
	var missing []int64
	for _, id := range ids {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("asset IDs do not exist: %v; use existing IDs or register the assets first", missing)
	}
	return nil
}

// AddIntent writes an open intent node.
func (s *ExplorationStore) AddIntent(payload map[string]any, priority int, anchors []int64, origin string) (int64, error) {
	if origin == "" {
		origin = "planner"
	}
	return s.AddNode("intent", payload, priority, "open", origin, anchors)
}

// AddGoal writes an open goal node.
func (s *ExplorationStore) AddGoal(payload map[string]any, origin string) (int64, error) {
	return s.AddNode("goal", payload, 0, "open", origin, nil)
}

// OriginFactID returns this exploration's root fact id (0 when none exists).
func (s *ExplorationStore) OriginFactID() (int64, error) {
	id, err := queryScalar[int64](s.db, `SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, s.expID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

// Anchor records an idempotent node->asset provenance edge.
func (s *ExplorationStore) Anchor(nodeID, assetID int64) error {
	if nodeID <= 0 || assetID <= 0 {
		return nil
	}
	return execIgnore(s.db, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, nodeID, assetID)
}

// Link adds an idempotent typed exploration edge.
func (s *ExplorationStore) Link(from int64, rel string, to int64) error {
	return execIgnore(s.db, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4) ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, from, rel, to)
}

// SetNodeState updates any node's state and bumps content_version.
func (s *ExplorationStore) SetNodeState(id int64, state string) error {
	return execIgnore(s.db, `UPDATE exploration_nodes SET state=$1, blocked_reason=NULL, content_version=content_version+1 WHERE id=$2 AND exploration_id=$3`, state, id, s.expID)
}

// UpdateGoalPayload rewrites a goal node's text and optional vulnclass.
func (s *ExplorationStore) UpdateGoalPayload(id int64, text, vulnclass string) error {
	payload := map[string]any{"text": text}
	if vulnclass != "" {
		payload["vulnclass"] = vulnclass
	}
	raw, _ := json.Marshal(payload)
	n, err := execAffected(s.db, `UPDATE exploration_nodes SET payload=$1 WHERE id=$2 AND exploration_id=$3 AND kind='goal'`, string(raw), id, s.expID)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("goal does not exist")
	}
	return nil
}

// UpdateNodePayload replaces the JSON payload of a node in this exploration and
// bumps content_version so caches observe the change.
func (s *ExplorationStore) UpdateNodePayload(id int64, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	n, err := execAffected(s.db, `UPDATE exploration_nodes SET payload=$1, content_version=content_version+1 WHERE id=$2 AND exploration_id=$3`, string(raw), id, s.expID)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("node %d does not exist", id)
	}
	return nil
}

// ListNodesByOrigin returns nodes matching kind and origin for this exploration,
// newest first, without scanning unrelated nodes of the same kind.
func (s *ExplorationStore) ListNodesByOrigin(kind, origin string, limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 200
	}
	return querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 AND origin=$3 ORDER BY id DESC LIMIT $4`, s.expID, kind, origin, limit)
}

// DeleteGoal hard-deletes a goal node in this exploration.
func (s *ExplorationStore) DeleteGoal(id int64) error {
	n, err := execAffected(s.db, `DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, id, s.expID)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("goal does not exist")
	}
	return nil
}

// ResetRunningIntents resets expired running intents back to open (atomic DB clock check).
func (s *ExplorationStore) ResetRunningIntents() (int64, error) {
	// Bypass s.db.Exec so empty periodic sweeps do not thrash overviewCache.
	n, err := execAffected(s.db.DB, `UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL, unclaim_token=NULL
		WHERE exploration_id=$1 AND kind='intent' AND state='running'
		  AND (last_heartbeat_at IS NULL OR last_heartbeat_at < now() - $2 * INTERVAL '1 second')`, s.expID, IntentClaimTTL.Seconds())
	if err == nil && n > 0 {
		s.db.BumpGraphVersion()
	}
	return n, err
}

// ResetAllRunningIntents unconditionally resets every running intent to open on startup.
func (s *ExplorationStore) ResetAllRunningIntents() (int64, error) {
	n, err := execAffected(s.db.DB, `UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL, unclaim_token=NULL
		WHERE exploration_id=$1 AND kind='intent' AND state='running'`, s.expID)
	if err == nil && n > 0 {
		s.db.BumpGraphVersion()
	}
	return n, err
}

// HasAnyGoal reports whether this exploration has at least one goal node.
func (s *ExplorationStore) HasAnyGoal() (bool, error) {
	return queryScalar[bool](s.db.DB, `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal')`, s.expID)
}

// ReopenIntent flips a blocked/exhausted/stopped intent back to open.
func (s *ExplorationStore) ReopenIntent(id int64) (bool, error) {
	n, err := execAffected(s.db, `UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state IN ('blocked','exhausted','stopped')`, id, s.expID)
	return n > 0, err
}

// ReopenBlockedIntents flips every blocked intent in this exploration back to open.
func (s *ExplorationStore) ReopenBlockedIntents() (int64, error) {
	return execAffected(s.db, `UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL
		WHERE exploration_id=$1 AND kind='intent' AND state='blocked'`, s.expID)
}

// SetIntentState updates an intent node's state and completed_at timestamp.
func (s *ExplorationStore) SetIntentState(id int64, state string) error {
	return execIgnore(s.db, `UPDATE exploration_nodes
		SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $4 THEN now() ELSE NULL END
		WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, state, id, s.expID, isTerminalIntentState(state))
}

// CompareAndSetIntentState transitions an intent only when its state matches expected.
func (s *ExplorationStore) CompareAndSetIntentState(id int64, expected, state string) (bool, error) {
	n, err := execAffected(s.db, `UPDATE exploration_nodes
		SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $5 THEN now() ELSE NULL END
		WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4`, state, id, s.expID, expected, isTerminalIntentState(state))
	return n == 1, err
}

// IntentCleanup summarizes blackboard records removed when cancelling an intent.
type IntentCleanup struct {
	Intents    int64 `json:"intents"`
	Facts      int64 `json:"facts"`
	Findings   int64 `json:"findings"`
	Activities int64 `json:"activities"`
}

// SoftDeleteIntent marks an open/running/paused intent deleted and cleans up its side sessions.
func (s *ExplorationStore) SoftDeleteIntent(id int64, reason string) (string, error) {
	var summary string
	err := withTx(s.db, func(tx *sql.Tx) error {
		// Lock order: tasks FOR SHARE -> exploration_nodes FOR UPDATE -> side_question_sessions.
		if err := tx.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 FOR SHARE`, s.expID).Scan(new(int64)); err != nil && err != sql.ErrNoRows {
			return err
		}
		var state string
		var rawPayload []byte
		if err := tx.QueryRow(`SELECT state, payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(&state, &rawPayload); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("intent not found")
			}
			return err
		}
		if state != "running" && state != "paused" && state != "open" {
			return fmt.Errorf("%w: intent state %s cannot be deleted", ErrIntentStateConflict, state)
		}
		if err := execIgnore(tx, `UPDATE exploration_nodes SET state='deleted', delete_reason=$3, blocked_reason=NULL, content_version=content_version+1, completed_at=now() WHERE id=$1 AND exploration_id=$2`, id, s.expID, reason); err != nil {
			return err
		}
		if err := execIgnore(tx, `DELETE FROM side_question_sessions WHERE intent_id=$1`, id); err != nil {
			return err
		}
		var p map[string]any
		if json.Unmarshal(rawPayload, &p) == nil {
			if sm, ok := p["summary"].(string); ok {
				summary = sm
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	s.db.BumpGraphVersion()
	return summary, nil
}

// CancelIntent hard-deletes an intent and exclusively-owned descendants, rolling up tokens first.
func (s *ExplorationStore) CancelIntent(id int64) (IntentCleanup, error) {
	var out IntentCleanup
	err := s.db.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		// Lock order: WithEvidenceTx -> exploration_anchors -> tasks -> exploration_nodes -> side_question_sessions/findings.
		if err := execIgnore(tx, `LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		if err := tx.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 FOR SHARE`, s.expID).Scan(new(int64)); err != nil && err != sql.ErrNoRows {
			return err
		}
		if err := tx.QueryRow(`SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(new(int)); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("intent not found")
			}
			return err
		}

		type nodeMeta struct {
			id    int64
			kind  string
			state string
		}
		allNodes, err := querySlice(tx, func(r rowScanner) (nodeMeta, error) {
			var m nodeMeta
			return m, r.Scan(&m.id, &m.kind, &m.state)
		}, `SELECT id, kind, state FROM exploration_nodes WHERE exploration_id=$1`, s.expID)
		if err != nil {
			return err
		}
		kind := make(map[int64]string, len(allNodes))
		protected := map[int64]bool{}
		for _, m := range allNodes {
			kind[m.id] = m.kind
			if m.kind == KindGoal || (m.kind == KindFact && m.state == StateOrigin) {
				protected[m.id] = true
			}
		}

		allEdges, err := querySlice(tx, scanEdge, `SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1`, s.expID)
		if err != nil {
			return err
		}
		parentsOf := map[int64][]int64{}
		downOf := map[int64][]int64{}
		for _, e := range allEdges {
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
			if e.Rel == RelYields || e.Rel == RelDerivedFrom {
				downOf[e.From] = append(downOf[e.From], e.To)
			}
		}

		del := map[int64]bool{id: true}
		for changed := true; changed; {
			changed = false
			for src := range del {
				for _, dst := range downOf[src] {
					if del[dst] || protected[dst] {
						continue
					}
					exclusive := true
					for _, p := range parentsOf[dst] {
						if !del[p] {
							exclusive = false
							break
						}
					}
					if exclusive {
						del[dst] = true
						changed = true
					}
				}
			}
		}

		var res IntentCleanup
		var ids, intentIDs, findingIDs []int64
		for nid := range del {
			ids = append(ids, nid)
			switch kind[nid] {
			case KindIntent:
				intentIDs = append(intentIDs, nid)
				res.Intents++
			case KindFact:
				res.Facts++
			case KindFinding:
				findingIDs = append(findingIDs, nid)
				res.Findings++
			}
		}

		for _, iid := range intentIDs {
			tokenBuckets, err := intentTokenRollup(tx, s.expID, iid)
			if err != nil {
				return err
			}
			n, err := execAffected(tx, `DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, s.expID, iid)
			if err != nil {
				return err
			}
			res.Activities += n
			for _, bucket := range tokenBuckets {
				metadata, _ := json.Marshal(map[string]any{
					"cancelled_intent_id": iid,
					"token_day":           bucket.Day.Format(time.DateOnly),
					"token_rollup":        true,
				})
				if err := execIgnore(tx, `INSERT INTO activity(
					exploration_id, worker, kind, summary, metadata,
					input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
					VALUES ($1,'token-ledger','result',$2,$3,$4,$5,$6,$7,$8)`,
					s.expID, fmt.Sprintf("Token metering for cancelled intent #%d", iid), metadata,
					bucket.Usage.InputTokens, bucket.Usage.OutputTokens,
					bucket.Usage.CacheReadTokens, bucket.Usage.CacheWriteTokens, bucket.Day); err != nil {
					return err
				}
			}
			if err := execIgnore(tx, `DELETE FROM side_question_sessions WHERE intent_id=$1`, iid); err != nil {
				return err
			}
		}

		for _, fid := range findingIDs {
			if err := execIgnore(tx, `DELETE FROM findings WHERE node_id=$1`, fid); err != nil {
				return err
			}
		}

		var removed int64
		for _, nid := range ids {
			n, err := execAffected(tx, `DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, nid, s.expID)
			if err != nil {
				return err
			}
			removed += n
		}
		if removed != int64(len(ids)) {
			return fmt.Errorf("intent cleanup changed concurrently")
		}
		out = res
		return nil
	})
	if err != nil {
		return IntentCleanup{}, err
	}
	return out, nil
}

type tokenUsageBucket struct {
	Day   time.Time
	Usage TokenUsage
}

func intentTokenRollup(tx *sql.Tx, explorationID, intentID int64) ([]tokenUsageBucket, error) {
	rows, err := tx.Query(`SELECT kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
		FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('usage','result') ORDER BY id`, explorationID, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byDay := make(map[time.Time]TokenUsage)
	add := func(at time.Time, usage TokenUsage) {
		if usage.InputTokens == 0 && usage.OutputTokens == 0 && usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
			return
		}
		utc := at.UTC()
		day := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
		total := byDay[day]
		total.add(usage)
		byDay[day] = total
	}

	var pending TokenUsage
	var pendingAt time.Time
	hasPending := false
	for rows.Next() {
		var kind string
		var input, output, read, write sql.NullInt64
		var createdAt time.Time
		if err := rows.Scan(&kind, &input, &output, &read, &write, &createdAt); err != nil {
			return nil, err
		}
		current := TokenUsage{
			InputTokens: int(input.Int64), OutputTokens: int(output.Int64),
			CacheReadTokens: int(read.Int64), CacheWriteTokens: int(write.Int64),
		}
		hasCurrent := input.Valid || output.Valid || read.Valid || write.Valid
		if kind == "usage" {
			if hasCurrent {
				pending, pendingAt, hasPending = current, createdAt, true
			}
			continue
		}
		if hasCurrent {
			if hasPending {
				if !input.Valid {
					current.InputTokens = pending.InputTokens
				}
				if !output.Valid {
					current.OutputTokens = pending.OutputTokens
				}
				if !read.Valid {
					current.CacheReadTokens = pending.CacheReadTokens
				}
				if !write.Valid {
					current.CacheWriteTokens = pending.CacheWriteTokens
				}
			}
			add(createdAt, current)
		} else if hasPending {
			add(createdAt, pending)
		}
		pending, pendingAt, hasPending = TokenUsage{}, time.Time{}, false
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if hasPending {
		add(pendingAt, pending)
	}
	buckets := make([]tokenUsageBucket, 0, len(byDay))
	for day, usage := range byDay {
		buckets = append(buckets, tokenUsageBucket{Day: day, Usage: usage})
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Day.Before(buckets[j].Day) })
	return buckets, nil
}

func (u *TokenUsage) add(other TokenUsage) {
	u.InputTokens += other.InputTokens
	u.OutputTokens += other.OutputTokens
	u.CacheReadTokens += other.CacheReadTokens
	u.CacheWriteTokens += other.CacheWriteTokens
}

const nodeCols = `id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(owner,''), COALESCE(blocked_reason,''), COALESCE(delete_reason,''), created_at`

func scanNode(sc rowScanner) (*Node, error) {
	var n Node
	var payload []byte
	if err := sc.Scan(&n.ID, &n.Kind, &payload, &n.Priority, &n.State, &n.Origin, &n.Owner, &n.BlockedReason, &n.DeleteReason, &n.CreatedAt); err != nil {
		return nil, err
	}
	n.Payload = json.RawMessage(payload)
	return &n, nil
}

func scanNodes(rows *sql.Rows) ([]*Node, error) {
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// FindLatestNodeByOrigin returns the newest node matching kind and origin scoped to this exploration.
func (s *ExplorationStore) FindLatestNodeByOrigin(kind, origin string) (*Node, error) {
	nodes, err := querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 AND origin=$3 ORDER BY id DESC LIMIT 1`, s.expID, kind, origin)
	if err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return nil, nil
	}
	return nodes[0], nil
}

// ListByKind lists nodes of a kind (newest first).
func (s *ExplorationStore) ListByKind(kind string, limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 500
	}
	return querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 ORDER BY id DESC LIMIT $3`, s.expID, kind, limit)
}

// ListByKindPage returns one newest-first page of nodes of a kind for reverse pagination.
func (s *ExplorationStore) ListByKindPage(kind string, before int64, limit int) ([]*Node, bool, error) {
	if limit <= 0 {
		limit = 300
	}
	nodes, err := querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3) ORDER BY id DESC LIMIT $4`, s.expID, kind, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	hasMore := len(nodes) > limit
	if hasMore {
		nodes = nodes[:limit]
	}
	return nodes, hasMore, nil
}

func (s *ExplorationStore) listByKindPageFiltered(kind string, before int64, limit int, q string) ([]*Node, error) {
	where := `exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)`
	args := []any{s.expID, kind, before}
	if q != "" {
		args = append(args, "%"+q+"%")
		where += fmt.Sprintf(` AND payload->>'summary' ILIKE $%d`, len(args))
	}
	args = append(args, limit+1)
	return querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes WHERE `+where+fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args)), args...)
}

func (s *ExplorationStore) countByKindFiltered(kind, q string) (int, error) {
	where := `exploration_id=$1 AND kind=$2`
	args := []any{s.expID, kind}
	if q != "" {
		args = append(args, "%"+q+"%")
		where += fmt.Sprintf(` AND payload->>'summary' ILIKE $%d`, len(args))
	}
	return queryScalar[int](s.db, `SELECT COUNT(*) FROM exploration_nodes WHERE `+where, args...)
}

// CountFinishedIntents counts terminal explored intents (done/blocked/exhausted).
func (s *ExplorationStore) CountFinishedIntents() (int, error) {
	return queryScalar[int](s.db, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','blocked','exhausted')`, s.expID)
}

// CountOpenIntents counts open intents in this exploration.
func (s *ExplorationStore) CountOpenIntents() (int, error) {
	return queryScalar[int](s.db, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID)
}

// GetNode returns one node of this exploration by id (nil, nil if not found).
func (s *ExplorationStore) GetNode(id int64) (*Node, error) {
	n, err := scanNode(s.db.QueryRow(`SELECT `+nodeCols+` FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, id, s.expID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return n, err
}

// Nodes lists all nodes (for graph viz).
func (s *ExplorationStore) Nodes(limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 2000
	}
	return querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id LIMIT $2`, s.expID, limit)
}

// NodeFilter narrows a NodesPage query.
type NodeFilter struct {
	Kinds  []string
	States []string
	Query  string
	Asc    bool
}

// NodesPage returns one 1-based page of this exploration's nodes plus total count.
func (s *ExplorationStore) NodesPage(f NodeFilter, page, size int) ([]*Node, int, error) {
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 20
	} else if size > 200 {
		size = 200
	}
	conds := []string{"exploration_id=$1"}
	args := []any{s.expID}
	addIn := func(col string, vals []string) {
		if len(vals) == 0 {
			return
		}
		args = append(args, vals)
		conds = append(conds, fmt.Sprintf("%s = ANY($%d::text[])", col, len(args)))
	}
	addIn("kind", f.Kinds)
	addIn("state", f.States)
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, "%"+q+"%")
		mark := "$" + fmt.Sprint(len(args))
		ors := []string{"payload::text ILIKE " + mark, "COALESCE(origin,'') ILIKE " + mark}
		if idStr := strings.TrimPrefix(q, "#"); idStr != "" {
			if id, err := strconv.ParseInt(idStr, 10, 64); err == nil {
				args = append(args, id)
				ors = append(ors, "id = $"+fmt.Sprint(len(args)))
			}
		}
		conds = append(conds, "("+strings.Join(ors, " OR ")+")")
	}
	where := " WHERE " + strings.Join(conds, " AND ")
	total, err := queryScalar[int](s.db, `SELECT COUNT(*) FROM exploration_nodes`+where, args...)
	if err != nil {
		return nil, 0, err
	}
	order := "DESC"
	if f.Asc {
		order = "ASC"
	}
	args = append(args, size, (page-1)*size)
	nodes, err := querySlice(s.db, scanNode, fmt.Sprintf(`SELECT `+nodeCols+` FROM exploration_nodes%s ORDER BY id %s LIMIT $%d OFFSET $%d`, where, order, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	return nodes, total, nil
}

// NodesByIDs loads the given nodes of this exploration in id order.
func (s *ExplorationStore) NodesByIDs(ids []int64) ([]*Node, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	return querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 AND id = ANY($2::bigint[]) ORDER BY id`, s.expID, ids)
}

// Edge is one row from exploration_edges.
type Edge struct {
	From int64
	Rel  string
	To   int64
}

func scanEdge(r rowScanner) (Edge, error) {
	var e Edge
	return e, r.Scan(&e.From, &e.Rel, &e.To)
}

// EdgesTouching returns every edge with at least one endpoint among ids.
func (s *ExplorationStore) EdgesTouching(ids []int64) ([]Edge, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	return querySlice(s.db, scanEdge, `SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1 AND (src_id = ANY($2::bigint[]) OR dst_id = ANY($2::bigint[]))`, s.expID, ids)
}

// Edges lists exploration edges (for graph viz).
func (s *ExplorationStore) Edges(limit int) ([]Edge, error) {
	if limit <= 0 {
		limit = 5000
	}
	return querySlice(s.db, scanEdge, `SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1 LIMIT $2`, s.expID, limit)
}

// FactsYielded returns the ids of fact nodes produced by intentID, oldest first.
func (s *ExplorationStore) FactsYielded(intentID int64) ([]int64, error) {
	return queryScalars[int64](s.db, `SELECT n.id FROM exploration_edges e
		JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
		WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel=$3 AND n.kind=$4 ORDER BY n.id`, s.expID, intentID, RelYields, KindFact)
}

// FindingLineage returns the ancestor sub-DAG leading to nodeID.
func (s *ExplorationStore) FindingLineage(nodeID int64) ([]*Node, []Edge, error) {
	nodes, err := querySlice(s.db, scanNode, `WITH RECURSIVE anc(id) AS (
			SELECT $2::bigint
		  UNION
			SELECT e.src_id FROM exploration_edges e JOIN anc ON e.dst_id = anc.id WHERE e.exploration_id = $1
		)
		SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id = $1 AND id IN (SELECT id FROM anc) ORDER BY id`, s.expID, nodeID)
	if err != nil || len(nodes) == 0 {
		return nil, nil, err
	}
	ids := make([]int64, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}
	edges, err := querySlice(s.db, scanEdge, `SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id = $1 AND src_id = ANY($2::bigint[]) AND dst_id = ANY($2::bigint[])`, s.expID, ids)
	if err != nil {
		return nil, nil, err
	}
	return nodes, edges, nil
}

// FindingIntents maps each finding node id to its producing intent id.
func (s *ExplorationStore) FindingIntents() (map[int64]int64, error) {
	return queryMap[int64, int64](s.db, `SELECT e.dst_id, e.src_id FROM exploration_edges e
		JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
		WHERE e.exploration_id=$1 AND e.rel=$2 AND n.kind='finding'`, s.expID, RelYields)
}

// FindingIntentsTerminal returns finding lineage only for terminal producing intents.
func (s *ExplorationStore) FindingIntentsTerminal() (map[int64]int64, error) {
	return queryMap[int64, int64](s.db, `SELECT e.dst_id, e.src_id FROM exploration_edges e
		JOIN exploration_nodes finding ON finding.id=e.dst_id AND finding.exploration_id=e.exploration_id
		JOIN exploration_nodes intent ON intent.id=e.src_id AND intent.exploration_id=e.exploration_id
		WHERE e.exploration_id=$1 AND e.rel=$2 AND finding.kind='finding'
		  AND intent.kind='intent' AND intent.state IN ('done','blocked','exhausted','stopped')`, s.expID, RelYields)
}

// ActiveIntents returns open and running intent nodes ordered by id asc.
func (s *ExplorationStore) ActiveIntents() ([]*Node, error) {
	if s == nil {
		return nil, nil
	}
	return querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running') ORDER BY id ASC`, s.expID)
}

func sortedUniquePositiveIDs(ids []int64) []int64 {
	var out []int64
	for _, id := range ids {
		if id > 0 {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func extractPayloadInt64s(v any) []int64 {
	var out []int64
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			switch n := item.(type) {
			case float64:
				if n > 0 {
					out = append(out, int64(n))
				}
			case json.Number:
				if id, err := n.Int64(); err == nil && id > 0 {
					out = append(out, id)
				}
			case string:
				if id, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil && id > 0 {
					out = append(out, id)
				}
			}
		}
	case float64:
		if x > 0 {
			out = append(out, int64(x))
		}
	case string:
		if id, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil && id > 0 {
			out = append(out, id)
		}
	}
	return sortedUniquePositiveIDs(out)
}

// FindDuplicateActiveIntent checks open/running intents for an exact match on
// (trimmed_lower_summary, sorted_asset_ids, mode) without collapsing digits.
func (s *ExplorationStore) FindDuplicateActiveIntent(summary string, assetIDs []int64, mode string) (int64, error) {
	if s == nil {
		return 0, nil
	}
	wantSummary := strings.ToLower(strings.TrimSpace(summary))
	if wantSummary == "" {
		return 0, nil
	}
	wantAssets := sortedUniquePositiveIDs(assetIDs)
	wantMode := strings.ToLower(strings.TrimSpace(mode))
	active, err := s.ActiveIntents()
	if err != nil {
		return 0, err
	}
	for _, n := range active {
		if n == nil {
			continue
		}
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		gotSummary, _ := p["summary"].(string)
		if strings.ToLower(strings.TrimSpace(gotSummary)) != wantSummary {
			continue
		}
		gotMode, _ := p["mode"].(string)
		if strings.ToLower(strings.TrimSpace(gotMode)) != wantMode {
			continue
		}
		var gotAssets []int64
		if raw, ok := p["asset_ids"]; ok && raw != nil {
			gotAssets = extractPayloadInt64s(raw)
		} else if raw, ok := p["target_ids"]; ok && raw != nil {
			gotAssets = extractPayloadInt64s(raw)
		} else if raw, ok := p["target_id"]; ok && raw != nil {
			gotAssets = extractPayloadInt64s(raw)
		}
		if slices.Equal(gotAssets, wantAssets) {
			return n.ID, nil
		}
	}
	return 0, nil
}

// AnchorsByNodeIDs returns asset IDs anchored to each given exploration node ID.
func (s *ExplorationStore) AnchorsByNodeIDs(nodeIDs []int64) (map[int64][]int64, error) {
	out := map[int64][]int64{}
	if s == nil || len(nodeIDs) == 0 {
		return out, nil
	}
	ids := sortedUniquePositiveIDs(nodeIDs)
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(`SELECT node_id, asset_id FROM exploration_anchors WHERE node_id = ANY($1::bigint[]) ORDER BY node_id, asset_id`, formatBigintArray(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nid, aid int64
		if err := rows.Scan(&nid, &aid); err != nil {
			return nil, err
		}
		out[nid] = append(out[nid], aid)
	}
	return out, rows.Err()
}

// MergeIntentKBRefs atomically merges deduplicated kb_refs into an intent node's payload.kb_refs.
func (s *ExplorationStore) MergeIntentKBRefs(intentID int64, refs []string) error {
	if s == nil || intentID <= 0 || len(refs) == 0 {
		return nil
	}
	return withTx(s.db, func(tx *sql.Tx) error {
		var raw []byte
		err := tx.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, intentID, s.expID).Scan(&raw)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		payload := map[string]any{}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &payload)
		}
		seen := map[string]bool{}
		var merged []string
		add := func(v string) {
			v = strings.TrimSpace(v)
			if v == "" || seen[v] {
				return
			}
			seen[v] = true
			merged = append(merged, v)
		}
		if existing, ok := payload["kb_refs"].([]any); ok {
			for _, it := range existing {
				if str, ok := it.(string); ok {
					add(str)
				}
			}
		}
		before := len(merged)
		for _, r := range refs {
			add(r)
		}
		if len(merged) == before {
			return nil
		}
		payload["kb_refs"] = merged
		nextRaw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		return execIgnore(tx, `UPDATE exploration_nodes SET payload=$1, content_version=content_version+1 WHERE id=$2 AND exploration_id=$3`, string(jsonbClean(nextRaw)), intentID, s.expID)
	})
}

// Frontier returns open intents ordered by priority desc then id asc.
func (s *ExplorationStore) Frontier(limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 50
	}
	return querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open' ORDER BY priority DESC, id ASC LIMIT $2`, s.expID, limit)
}

// HasActiveIntent reports whether any intent is open or running.
func (s *ExplorationStore) HasActiveIntent() (bool, error) {
	return queryScalar[bool](s.db, `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running'))`, s.expID)
}

// ActiveIntentCounts returns open and running intent counts without touching caches.
func (s *ExplorationStore) ActiveIntentCounts() (openCount, runningCount int, err error) {
	err = s.db.DB.QueryRow(`SELECT COUNT(*) FILTER (WHERE state = 'open'), COUNT(*) FILTER (WHERE state = 'running')
		FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running')`, s.expID).Scan(&openCount, &runningCount)
	return openCount, runningCount, err
}

// HasOpenGoal reports whether this exploration still has any open goal.
func (s *ExplorationStore) HasOpenGoal() (bool, error) {
	return queryScalar[bool](s.db, `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open')`, s.expID)
}

// OpenGoalFingerprint returns sorted "id:updated_at_ns" pairs for open goals.
func (s *ExplorationStore) OpenGoalFingerprint() (string, error) {
	parts, err := querySlice(s.db, func(r rowScanner) (string, error) {
		var id int64
		var ts time.Time
		if err := r.Scan(&id, &ts); err != nil {
			return "", err
		}
		return strconv.FormatInt(id, 10) + ":" + strconv.FormatInt(ts.UnixNano(), 10), nil
	}, `SELECT id, updated_at FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open' ORDER BY id`, s.expID)
	if err != nil {
		return "", err
	}
	return strings.Join(parts, ","), nil
}

// ClaimIntent atomically moves an open intent to running.
func (s *ExplorationStore) ClaimIntent(id int64, owner string) (bool, error) {
	token, err := s.ClaimIntentToken(id, owner)
	return token != "", err
}

// ClaimIntentToken claims an open intent and returns its fresh unclaim token ("" if unavailable).
func (s *ExplorationStore) ClaimIntentToken(id int64, owner string) (string, error) {
	token, err := newUnclaimToken()
	if err != nil {
		return "", err
	}
	n, err := execAffected(s.db, `UPDATE exploration_nodes SET state='running', owner=$1, unclaim_token=$4, last_heartbeat_at=now()
		WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='open'`, owner, id, s.expID, token)
	if err != nil || n != 1 {
		return "", err
	}
	return token, nil
}

// ClaimPausedIntentToken claims a paused intent and returns its fresh unclaim token.
func (s *ExplorationStore) ClaimPausedIntentToken(id int64) (string, error) {
	token, err := newUnclaimToken()
	if err != nil {
		return "", err
	}
	n, err := execAffected(s.db, `UPDATE exploration_nodes
		SET state='running', blocked_reason=NULL, content_version=content_version+1, completed_at=NULL, unclaim_token=$3, last_heartbeat_at=now()
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='paused'`, id, s.expID, token)
	if err != nil || n != 1 {
		return "", err
	}
	return token, nil
}

// ClaimNextIntentToken atomically claims the highest-priority open intent via SKIP LOCKED.
func (s *ExplorationStore) ClaimNextIntentToken(owner string) (*Node, string, error) {
	token, err := newUnclaimToken()
	if err != nil {
		return nil, "", err
	}
	// Use raw s.db.DB so empty frontier polls do not bump graphVer.
	n, err := scanNode(s.db.DB.QueryRow(`UPDATE exploration_nodes
		SET state='running', owner=$1, unclaim_token=$2, last_heartbeat_at=now()
		WHERE id = (
			SELECT id FROM exploration_nodes
			WHERE exploration_id=$3 AND kind='intent' AND state='open'
			ORDER BY priority DESC, id ASC FOR UPDATE SKIP LOCKED LIMIT 1
		) RETURNING `+nodeCols, owner, token, s.expID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	s.db.BumpGraphVersion()
	return n, token, nil
}

// HeartbeatIntentClaim renews the lease for token or returns ErrIntentClaimLost.
func (s *ExplorationStore) HeartbeatIntentClaim(id int64, token string) error {
	// Bypass s.db.Exec so routine heartbeats do not invalidate overviewCache.
	n, err := execAffected(s.db.DB, `UPDATE exploration_nodes SET last_heartbeat_at=now()
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='running' AND unclaim_token=$3`, id, s.expID, token)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: heartbeat for intent %d rejected", ErrIntentClaimLost, id)
	}
	return nil
}

// SettleIntentClaim transitions a running intent under token fencing.
func (s *ExplorationStore) SettleIntentClaim(id int64, token, state string) error {
	res, err := s.db.Exec(`UPDATE exploration_nodes
		SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $5 THEN now() ELSE NULL END, unclaim_token=NULL
		WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='running' AND unclaim_token=$4`, state, id, s.expID, token, isTerminalIntentState(state))
	return s.settleIntentClaimResult(id, token, res, err)
}

// SettleIntentClaimBlocked settles a running intent as blocked with reason under token fencing.
func (s *ExplorationStore) SettleIntentClaimBlocked(id int64, token, reason string) error {
	res, err := s.db.Exec(`UPDATE exploration_nodes
		SET state='blocked', blocked_reason=NULLIF($1,''), completed_at=now(), unclaim_token=NULL
		WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='running' AND unclaim_token=$4`, reason, id, s.expID, token)
	return s.settleIntentClaimResult(id, token, res, err)
}

func (s *ExplorationStore) settleIntentClaimResult(id int64, token string, res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var current sql.NullString
	if err := s.db.QueryRow(`SELECT unclaim_token FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, id, s.expID).Scan(&current); err != nil && err != sql.ErrNoRows {
		return err
	}
	if current.Valid && current.String == token {
		return fmt.Errorf("%w: intent %d is no longer in the running state", ErrIntentStateConflict, id)
	}
	return fmt.Errorf("%w: result write for intent %d rejected", ErrIntentClaimLost, id)
}

// Stats returns node counts grouped by kind.
func (s *ExplorationStore) Stats() (map[string]int, error) {
	return queryMap[string, int](s.db, `SELECT kind, count(*) FROM exploration_nodes WHERE exploration_id=$1 GROUP BY kind`, s.expID)
}

// QuickCounts returns running intents, total goals, and met goals in one query.
func (s *ExplorationStore) QuickCounts() (inFlightIntents, goalsTotal, goalsMet int, err error) {
	err = s.db.QueryRow(`SELECT
		COUNT(*) FILTER (WHERE kind='intent' AND state='running'),
		COUNT(*) FILTER (WHERE kind='goal'),
		COUNT(*) FILTER (WHERE kind='goal' AND state='met')
		FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('intent','goal')`, s.expID).Scan(&inFlightIntents, &goalsTotal, &goalsMet)
	return
}

// OverviewFingerprint returns a lightweight mutation stamp for this exploration's graph.
func (s *ExplorationStore) OverviewFingerprint() (string, error) {
	if s == nil {
		return "", nil
	}
	var maxID, nodeCnt, edgeCnt int64
	var maxUpd sql.NullTime
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(id), 0), COUNT(*), MAX(updated_at),
		COALESCE((SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1), 0)
		FROM exploration_nodes WHERE exploration_id=$1`, s.expID).Scan(&maxID, &nodeCnt, &maxUpd, &edgeCnt); err != nil {
		return "", err
	}
	var updNs int64
	if maxUpd.Valid {
		updNs = maxUpd.Time.UnixNano()
	}
	return fmt.Sprintf("%d:%d:%d:%d", maxID, nodeCnt, updNs, edgeCnt), nil
}

// AppendActivity records one worker step and returns its id.
func (s *ExplorationStore) AppendActivity(a Activity) (int64, error) {
	return s.appendActivity(s.db, a)
}

// AppendActivitiesBatch persists multiple activities in a single multi-row INSERT.
func (s *ExplorationStore) AppendActivitiesBatch(items []Activity) ([]int64, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if len(items) == 1 {
		id, err := s.AppendActivity(items[0])
		if err != nil {
			return nil, err
		}
		return []int64{id}, nil
	}
	var sb strings.Builder
	sb.WriteString(`INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg) VALUES `)
	args := make([]any, 0, len(items)*15)
	for i, a := range items {
		if i > 0 {
			sb.WriteByte(',')
		}
		base := i * 15
		fmt.Fprintf(&sb, "($%d,$%d,NULLIF($%d,''),NULLIF($%d,''),NULLIF($%d,''),NULLIF($%d,''),$%d,NULLIF($%d,''),NULLIF($%d,''),$%d,$%d,$%d,$%d,$%d,$%d)",
			base+1, base+2, base+3, base+4, base+5, base+6, base+7, base+8, base+9, base+10, base+11, base+12, base+13, base+14, base+15)
		metadata := a.Metadata
		if len(metadata) == 0 {
			metadata = json.RawMessage(`{}`)
		}
		args = append(args, s.expID, a.NodeID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool),
			utf8Clean(a.ToolUseID), a.IsError, utf8Clean(a.Summary), utf8Clean(a.Detail),
			json.RawMessage(jsonbClean(metadata)), a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens, a.MainSeg)
	}
	sb.WriteString(` RETURNING id`)
	ids, err := queryScalars[int64](s.db, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	if len(ids) != len(items) {
		return nil, fmt.Errorf("activity batch insert returned %d ids for %d items", len(ids), len(items))
	}
	return ids, nil
}

// TriggerBatchInfo carries pre-fetched planner trigger metadata for one intent.
type TriggerBatchInfo struct {
	Summary string
	Output  string
	FactIDs []int64
}

// BatchTriggerContext loads intent summaries, latest worker outputs, and yielded fact IDs in 3 queries.
func (s *ExplorationStore) BatchTriggerContext(intentIDs []int64) (map[int64]TriggerBatchInfo, error) {
	out := make(map[int64]TriggerBatchInfo, len(intentIDs))
	if s == nil || s.db == nil || len(intentIDs) == 0 {
		return out, nil
	}
	if summaries, err := queryMap[int64, []byte](s.db, `SELECT id, payload FROM exploration_nodes WHERE exploration_id=$1 AND id = ANY($2::bigint[])`, s.expID, intentIDs); err == nil {
		for id, raw := range summaries {
			var p map[string]any
			if json.Unmarshal(raw, &p) == nil {
				if sm, ok := p["summary"].(string); ok && sm != "" {
					info := out[id]
					info.Summary = sm
					out[id] = info
				}
			}
		}
	}
	if outputs, err := queryMap[int64, sql.NullString](s.db, `SELECT DISTINCT ON (node_id) node_id, COALESCE(NULLIF(detail,''), summary)
		FROM activity WHERE exploration_id=$1 AND node_id = ANY($2::bigint[]) AND kind IN ('result','text')
		ORDER BY node_id, (kind='result') DESC, id DESC`, s.expID, intentIDs); err == nil {
		for id, txt := range outputs {
			if txt.Valid {
				info := out[id]
				info.Output = txt.String
				out[id] = info
			}
		}
	}
	if pairs, err := querySlice(s.db, func(r rowScanner) ([2]int64, error) {
		var p [2]int64
		return p, r.Scan(&p[0], &p[1])
	}, `SELECT e.src_id, n.id FROM exploration_edges e
		JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
		WHERE e.exploration_id=$1 AND e.src_id = ANY($2::bigint[]) AND e.rel=$3 AND n.kind=$4
		ORDER BY e.src_id, n.id`, s.expID, intentIDs, RelYields, KindFact); err == nil {
		for _, p := range pairs {
			info := out[p[0]]
			info.FactIDs = append(info.FactIDs, p[1])
			out[p[0]] = info
		}
	}
	return out, nil
}

func (s *ExplorationStore) appendActivity(q rowQueryer, a Activity) (int64, error) {
	metadata := a.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	return queryScalar[int64](q, `INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg)
		VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14,$15) RETURNING id`,
		s.expID, a.NodeID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError, utf8Clean(a.Summary), utf8Clean(a.Detail),
		json.RawMessage(jsonbClean(metadata)), a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens, a.MainSeg)
}

// ExplorationDiag probes exploration existence, referencing task count, and max exploration id.
func (d *DB) ExplorationDiag(expID int64) (expExists bool, taskRefs int, maxExpID int64, err error) {
	err = d.QueryRow(`SELECT EXISTS(SELECT 1 FROM explorations WHERE id=$1), (SELECT COUNT(*) FROM tasks WHERE exploration_id=$1), COALESCE((SELECT MAX(id) FROM explorations),0)`, expID).Scan(&expExists, &taskRefs, &maxExpID)
	return
}

// TokenTotal sums token usage across all workers for this exploration.
func (s *ExplorationStore) TokenTotal() (TokenUsage, error) {
	var u TokenUsage
	err := s.db.QueryRow(`SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
		FROM activity WHERE exploration_id=$1 AND kind='result'`, s.expID).Scan(&u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens)
	return u, err
}

// TokenTotalsAll returns whole-task token totals per exploration.
func (d *DB) TokenTotalsAll() (map[int64]TokenUsage, error) {
	type row struct {
		eid int64
		u   TokenUsage
	}
	items, err := querySlice(d, func(r rowScanner) (row, error) {
		var it row
		return it, r.Scan(&it.eid, &it.u.InputTokens, &it.u.OutputTokens, &it.u.CacheReadTokens, &it.u.CacheWriteTokens)
	}, `SELECT exploration_id, COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0) FROM activity WHERE kind='result' GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]TokenUsage, len(items))
	for _, it := range items {
		out[it.eid] = it.u
	}
	return out, nil
}

// LastActivityAll returns the latest activity unix epoch per exploration.
func (d *DB) LastActivityAll() (map[int64]int64, error) {
	return queryMap[int64, int64](d, `SELECT exploration_id, EXTRACT(EPOCH FROM MAX(created_at))::bigint FROM activity GROUP BY exploration_id`)
}

// GoalCounts is the goal summary for one exploration.
type GoalCounts struct{ Total, Met int }

// FindingSeverityCounts breaks a task's findings down by severity.
type FindingSeverityCounts struct{ Critical, High, Medium, Low int }

// TaskListMetrics contains the aggregates rendered in task lists.
type TaskListMetrics struct {
	Tokens         TokenUsage
	LastActivity   int64
	Goals          GoalCounts
	RunningIntents int
	Findings       FindingSeverityCounts
}

const taskListMetricsQuery = `
		SELECT task.exploration_id,
		       COALESCE(token_metrics.input_tokens,0), COALESCE(token_metrics.output_tokens,0),
		       COALESCE(token_metrics.cache_read_tokens,0), COALESCE(token_metrics.cache_write_tokens,0),
		       COALESCE(latest_activity.created_at,0),
		       COALESCE(goal_metrics.total,0), COALESCE(goal_metrics.met,0),
		       COALESCE(intent_metrics.running,0),
		       COALESCE(finding_metrics.critical,0), COALESCE(finding_metrics.high,0),
		       COALESCE(finding_metrics.medium,0), COALESCE(finding_metrics.low,0)
		FROM tasks task
		LEFT JOIN LATERAL (
			SELECT SUM(input_tokens) AS input_tokens, SUM(output_tokens) AS output_tokens,
			       SUM(cache_read_tokens) AS cache_read_tokens, SUM(cache_write_tokens) AS cache_write_tokens
			FROM activity WHERE exploration_id=task.exploration_id AND kind='result'
		) token_metrics ON true
		LEFT JOIN LATERAL (
			SELECT EXTRACT(EPOCH FROM activity.created_at)::bigint AS created_at
			FROM activity WHERE activity.exploration_id=task.exploration_id
			ORDER BY activity.created_at DESC LIMIT 1
		) latest_activity ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE state='met') AS met
			FROM exploration_nodes WHERE exploration_id=task.exploration_id AND kind='goal'
		) goal_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS running FROM exploration_nodes
			WHERE exploration_id=task.exploration_id AND kind='intent' AND state='running'
		) intent_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) FILTER (WHERE severity='critical') AS critical, COUNT(*) FILTER (WHERE severity='high') AS high,
			       COUNT(*) FILTER (WHERE severity='medium') AS medium, COUNT(*) FILTER (WHERE severity='low') AS low
			FROM findings WHERE task_id=task.id
		) finding_metrics ON true
		WHERE task.deleted_at IS NULL`

func scanTaskListMetrics(row rowScanner) (int64, TaskListMetrics, error) {
	var explorationID int64
	var m TaskListMetrics
	err := row.Scan(&explorationID, &m.Tokens.InputTokens, &m.Tokens.OutputTokens, &m.Tokens.CacheReadTokens, &m.Tokens.CacheWriteTokens,
		&m.LastActivity, &m.Goals.Total, &m.Goals.Met, &m.RunningIntents, &m.Findings.Critical, &m.Findings.High, &m.Findings.Medium, &m.Findings.Low)
	return explorationID, m, err
}

// TaskListMetricsAll returns list aggregates for every live task in one query.
func (d *DB) TaskListMetricsAll() (map[int64]TaskListMetrics, error) {
	type row struct {
		eid int64
		m   TaskListMetrics
	}
	items, err := querySlice(d, func(r rowScanner) (row, error) {
		eid, m, err := scanTaskListMetrics(r)
		return row{eid, m}, err
	}, taskListMetricsQuery)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]TaskListMetrics, len(items))
	for _, it := range items {
		out[it.eid] = it.m
	}
	return out, nil
}

// TaskListMetrics returns list aggregates for the live task of expID.
func (d *DB) TaskListMetrics(expID int64) (TaskListMetrics, error) {
	_, metrics, err := scanTaskListMetrics(d.QueryRow(taskListMetricsQuery+` AND task.exploration_id=$1`, expID))
	if errors.Is(err, sql.ErrNoRows) {
		return TaskListMetrics{}, nil
	}
	return metrics, err
}

// GoalCountsAll returns goal totals per exploration id.
func (d *DB) GoalCountsAll() (map[int64]GoalCounts, error) {
	type row struct {
		eid int64
		gc  GoalCounts
	}
	items, err := querySlice(d, func(r rowScanner) (row, error) {
		var it row
		return it, r.Scan(&it.eid, &it.gc.Total, &it.gc.Met)
	}, `SELECT exploration_id, COUNT(*) AS total, COUNT(*) FILTER (WHERE state = 'met') AS met FROM exploration_nodes WHERE kind = 'goal' GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]GoalCounts, len(items))
	for _, it := range items {
		out[it.eid] = it.gc
	}
	return out, nil
}

// TokenStatsByWorker sums token usage per worker for this exploration.
func (s *ExplorationStore) TokenStatsByWorker() ([]TokenUsage, error) {
	out, err := querySlice(s.db, func(r rowScanner) (TokenUsage, error) {
		var u TokenUsage
		return u, r.Scan(&u.Worker, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens)
	}, `SELECT COALESCE(worker,''), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
		FROM activity WHERE exploration_id=$1 AND kind='result' GROUP BY worker ORDER BY worker`, s.expID)
	return nonNil(out), err
}

// TokenStatsBySession aggregates persisted completed runs per UI session key.
func (s *ExplorationStore) TokenStatsBySession() ([]SessionTokenUsage, error) {
	out, err := querySlice(s.db, func(r rowScanner) (SessionTokenUsage, error) {
		var u SessionTokenUsage
		return u, r.Scan(&u.Session, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens)
	}, `SELECT CASE
			WHEN COALESCE(a.worker,'')='mainagent' THEN 'main:' || COALESCE(a.main_seg,0)::text
			WHEN COALESCE(a.worker,'')='planner' THEN 'plan'
			WHEN n.id IS NOT NULL THEN 'intent:' || n.id::text
			ELSE ''
		END AS session_key,
		COALESCE(SUM(a.input_tokens),0), COALESCE(SUM(a.output_tokens),0), COALESCE(SUM(a.cache_read_tokens),0), COALESCE(SUM(a.cache_write_tokens),0)
		FROM activity a LEFT JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id AND n.kind='intent'
		WHERE a.exploration_id=$1 AND a.kind='result' AND (COALESCE(a.worker,'') IN ('mainagent','planner') OR n.id IS NOT NULL)
		GROUP BY session_key ORDER BY session_key`, s.expID)
	return nonNil(out), err
}

const (
	activityFullCols     = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg`
	activityTerminalCols = `a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''), a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens`
	traceCols            = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,'')`
	traceAliasCols       = `a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')`
)

func scanActivityFull(r rowScanner) (Activity, error) {
	var a Activity
	err := r.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.Metadata, &a.CreatedAt,
		&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens, &a.MainSeg)
	return a, err
}

func scanActivityTerminal(r rowScanner) (Activity, error) {
	var a Activity
	err := r.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
		&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens)
	return a, err
}

func scanActivityTrace(r rowScanner) (Activity, error) {
	var a Activity
	return a, r.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.IsError, &a.Summary)
}

func scanActivityDetail(r rowScanner) (Activity, error) {
	var a Activity
	return a, r.Scan(&a.ID, &a.NodeID, &a.Kind, &a.Tool, &a.IsError, &a.Detail)
}

func activityCursor(items []Activity, sinceID int64) int64 {
	cursor := sinceID
	for _, a := range items {
		if a.ID > cursor {
			cursor = a.ID
		}
	}
	return cursor
}

func reverseActivityPage(desc []Activity, limit int) ([]Activity, bool) {
	hasMore := len(desc) > limit
	if hasMore {
		desc = desc[:limit]
	}
	out := make([]Activity, len(desc))
	for i, a := range desc {
		out[len(desc)-1-i] = a
	}
	return out, hasMore
}

// ActivityList returns steps after sinceID, optionally filtered by nodeID.
func (s *ExplorationStore) ActivityList(nodeID *int64, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 300
	}
	var (
		out []Activity
		err error
	)
	if nodeID != nil {
		out, err = querySlice(s.db, scanActivityFull, `SELECT `+activityFullCols+` FROM activity WHERE exploration_id=$1 AND node_id=$2 AND id>$3 ORDER BY id LIMIT $4`, s.expID, *nodeID, sinceID, limit)
	} else {
		out, err = querySlice(s.db, scanActivityFull, `SELECT `+activityFullCols+` FROM activity WHERE exploration_id=$1 AND id>$2 ORDER BY id LIMIT $3`, s.expID, sinceID, limit)
	}
	if err != nil {
		return nil, sinceID, err
	}
	return nonNil(out), activityCursor(out, sinceID), nil
}

// ActivityListForTerminalIntent returns inherited activity rows only while the intent is terminal.
func (s *ExplorationStore) ActivityListForTerminalIntent(nodeID, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 300
	}
	out, err := querySlice(s.db, scanActivityTerminal, `SELECT `+activityTerminalCols+`
		FROM activity a JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND a.node_id=$2 AND a.id>$3
		  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped') AND a.kind NOT IN ('thinking','usage')
		ORDER BY a.id LIMIT $4`, s.expID, nodeID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	return nonNil(out), activityCursor(out, sinceID), nil
}

// ActivitySessionFilter selects one UI session within a task's activity stream.
type ActivitySessionFilter struct {
	Worker  string
	NodeID  *int64
	Main    bool
	MainSeg *int
	System  bool
}

func (f ActivitySessionFilter) cond(argStart int) (string, []any) {
	switch {
	case f.NodeID != nil:
		return fmt.Sprintf(" AND node_id=$%d", argStart), []any{*f.NodeID}
	case f.Main:
		seg := 0
		if f.MainSeg != nil {
			seg = *f.MainSeg
		}
		if seg == 0 {
			return " AND worker='mainagent' AND COALESCE(main_seg,0)=0", nil
		}
		return fmt.Sprintf(" AND worker='mainagent' AND main_seg=$%d", argStart), []any{seg}
	case f.System:
		return " AND (worker='system' OR kind IN ('llm_switch','llm_failover'))", nil
	case f.Worker != "":
		return fmt.Sprintf(" AND worker=$%d", argStart), []any{f.Worker}
	default:
		return "", nil
	}
}

// ActivityPage returns one reverse-paginated page in ascending id order.
func (s *ExplorationStore) ActivityPage(f ActivitySessionFilter, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	args := []any{s.expID}
	cond, cargs := f.cond(len(args) + 1)
	args = append(args, cargs...)
	beforeArg := len(args) + 1
	args = append(args, before, limit+1)
	q := fmt.Sprintf(`SELECT `+activityFullCols+` FROM activity WHERE exploration_id=$1%s AND ($%d <= 0 OR id < $%d) ORDER BY id DESC LIMIT $%d`, cond, beforeArg, beforeArg, beforeArg+1)
	desc, err := querySlice(s.db, scanActivityFull, q, args...)
	if err != nil {
		return nil, false, err
	}
	out, hasMore := reverseActivityPage(desc, limit)
	return out, hasMore, nil
}

// ActivityPageForTerminalIntent returns reverse-paginated inherited activity for a terminal intent.
func (s *ExplorationStore) ActivityPageForTerminalIntent(nodeID, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	desc, err := querySlice(s.db, scanActivityTerminal, `SELECT `+activityTerminalCols+`
		FROM activity a JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND a.node_id=$2
		  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
		  AND a.kind NOT IN ('thinking','usage') AND ($3 <= 0 OR a.id < $3)
		ORDER BY a.id DESC LIMIT $4`, s.expID, nodeID, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	out, hasMore := reverseActivityPage(desc, limit)
	return out, hasMore, nil
}

// ActivityMaxID returns the task's current maximum activity id (0 when empty).
func (s *ExplorationStore) ActivityMaxID() (int64, error) {
	max, err := queryScalar[sql.NullInt64](s.db, `SELECT MAX(id) FROM activity WHERE exploration_id=$1`, s.expID)
	return max.Int64, err
}

// MainSession is one resettable main-agent conversation segment of a task.
type MainSession struct {
	Seq       int       `json:"seq"`
	CreatedAt time.Time `json:"created_at"`
}

// CurrentMainSeg returns the highest main-session segment (0 when none created).
func (s *ExplorationStore) CurrentMainSeg() (int, error) {
	return queryScalar[int](s.db, `SELECT COALESCE(MAX(seq),0) FROM main_sessions WHERE exploration_id=$1`, s.expID)
}

// ListMainSessions returns main-session segments newest-first, including implicit segment 0.
func (s *ExplorationStore) ListMainSessions() ([]MainSession, error) {
	out, err := querySlice(s.db, func(r rowScanner) (MainSession, error) {
		var m MainSession
		return m, r.Scan(&m.Seq, &m.CreatedAt)
	}, `SELECT seq, created_at FROM main_sessions WHERE exploration_id=$1 ORDER BY seq DESC`, s.expID)
	if err != nil {
		return nil, err
	}
	return append(nonNil(out), MainSession{Seq: 0}), nil
}

// NewMainSession creates and returns the next main-session segment.
func (s *ExplorationStore) NewMainSession() (MainSession, error) {
	var m MainSession
	err := s.db.QueryRow(`INSERT INTO main_sessions(exploration_id, seq)
		VALUES ($1, COALESCE((SELECT MAX(seq) FROM main_sessions WHERE exploration_id=$1),0)+1)
		RETURNING seq, created_at`, s.expID).Scan(&m.Seq, &m.CreatedAt)
	return m, err
}

// ActivityDetail lazily returns the full detail blob for one step.
func (s *ExplorationStore) ActivityDetail(id int64) (string, error) {
	d, err := queryScalar[sql.NullString](s.db, `SELECT detail FROM activity WHERE id=$1 AND exploration_id=$2`, id, s.expID)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return d.String, err
}

// ActivityTrace lists one work's summary steps (excluding thinking/usage).
func (s *ExplorationStore) ActivityTrace(nodeID int64, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 500
	}
	out, err := querySlice(s.db, scanActivityTrace, `SELECT `+traceCols+` FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage') ORDER BY id LIMIT $3`, s.expID, nodeID, limit)
	return nonNil(out), err
}

// ActivityTraceForTerminalIntent returns one inherited work trace only while terminal.
func (s *ExplorationStore) ActivityTraceForTerminalIntent(nodeID int64, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 500
	}
	out, err := querySlice(s.db, scanActivityTrace, `SELECT `+traceAliasCols+`
		FROM activity a JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
		  AND n.state IN ('done','blocked','exhausted','stopped') AND a.kind NOT IN ('thinking','usage')
		ORDER BY a.id LIMIT $3`, s.expID, nodeID, limit)
	return nonNil(out), err
}

// WorkerOutputText returns the latest result (preferred) or text activity for one intent.
func (s *ExplorationStore) WorkerOutputText(nodeID int64) (string, error) {
	out, err := queryScalar[sql.NullString](s.db, `SELECT COALESCE(NULLIF(detail,''), summary) FROM activity
		WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('result','text') ORDER BY (kind='result') DESC, id DESC LIMIT 1`, s.expID, nodeID)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return out.String, err
}

// TerminalIntentResultSummaries maps terminal intent ids to their latest result/text summary.
func (s *ExplorationStore) TerminalIntentResultSummaries(nodeIDs []int64) (map[int64]string, error) {
	if len(nodeIDs) == 0 {
		return map[int64]string{}, nil
	}
	raw, err := queryMap[int64, sql.NullString](s.db, `SELECT DISTINCT ON (a.node_id) a.node_id, a.summary
		FROM activity a JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND a.node_id = ANY($2::bigint[])
		  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped') AND a.kind IN ('result','text')
		ORDER BY a.node_id, (a.kind='result') DESC, a.id DESC`, s.expID, nodeIDs)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]string, len(raw))
	for id, sum := range raw {
		out[id] = sum.String
	}
	return out, nil
}

// ActivityTraceSearch finds steps whose summary or detail matches q.
func (s *ExplorationStore) ActivityTraceSearch(nodeID *int64, q string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	like := "%" + q + "%"
	var (
		out []Activity
		err error
	)
	if nodeID != nil {
		out, err = querySlice(s.db, scanActivityTrace, `SELECT `+traceCols+` FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage') AND (summary ILIKE $3 OR detail ILIKE $3) ORDER BY id LIMIT $4`, s.expID, *nodeID, like, limit)
	} else {
		out, err = querySlice(s.db, scanActivityTrace, `SELECT `+traceCols+` FROM activity WHERE exploration_id=$1 AND node_id IS NOT NULL AND kind NOT IN ('thinking','usage') AND (summary ILIKE $2 OR detail ILIKE $2) ORDER BY id LIMIT $3`, s.expID, like, limit)
	}
	return nonNil(out), err
}

// ActivityTraceSearchForTerminalIntent searches inherited steps for one terminal intent.
func (s *ExplorationStore) ActivityTraceSearchForTerminalIntent(nodeID int64, q string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	out, err := querySlice(s.db, scanActivityTrace, `SELECT `+traceAliasCols+`
		FROM activity a JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
		  AND n.state IN ('done','blocked','exhausted','stopped') AND a.kind NOT IN ('thinking','usage')
		  AND (a.summary ILIKE $3 OR a.detail ILIKE $3) ORDER BY a.id LIMIT $4`, s.expID, nodeID, "%"+q+"%", limit)
	return nonNil(out), err
}

// ActivityTraceSearchTerminalIntents searches inherited worker history across terminal intents.
func (s *ExplorationStore) ActivityTraceSearchTerminalIntents(q string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	out, err := querySlice(s.db, scanActivityTrace, `SELECT `+traceAliasCols+`
		FROM activity a JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND n.kind='intent'
		  AND n.state IN ('done','blocked','exhausted','stopped') AND a.kind NOT IN ('thinking','usage')
		  AND (a.summary ILIKE $2 OR a.detail ILIKE $2) ORDER BY a.id LIMIT $3`, s.expID, "%"+q+"%", limit)
	return nonNil(out), err
}

// AssetRef is a compact exploration node referencing an asset via an anchor.
type AssetRef struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID int64  `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

// AssetRefs returns intents/facts/findings anchored to assetID in this exploration.
func (s *ExplorationStore) AssetRefs(assetID int64) ([]AssetRef, error) {
	if assetID <= 0 {
		return []AssetRef{}, nil
	}
	out, err := querySlice(s.db, func(row rowScanner) (AssetRef, error) {
		var r AssetRef
		var payload []byte
		if err := row.Scan(&r.ID, &r.Kind, &r.State, &payload); err != nil {
			return r, err
		}
		var p map[string]any
		_ = json.Unmarshal(payload, &p)
		for _, k := range []string{"summary", "text"} {
			if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
				r.Summary = v
				break
			}
		}
		return r, nil
	}, `SELECT en.id, en.kind, en.state, en.payload FROM exploration_anchors ea
		JOIN exploration_nodes en ON en.id = ea.node_id
		WHERE ea.asset_id = $1 AND en.exploration_id = $2 AND en.kind IN ('intent','fact','finding')
		ORDER BY en.id DESC`, assetID, s.expID)
	return nonNil(out), err
}

// ActivityTraceSearchExcluding searches all worker traces except excludeNodeID.
func (s *ExplorationStore) ActivityTraceSearchExcluding(excludeNodeID int64, q string, limit int) ([]Activity, error) {
	if excludeNodeID <= 0 {
		return s.ActivityTraceSearch(nil, q, limit)
	}
	if limit <= 0 {
		limit = 100
	}
	out, err := querySlice(s.db, scanActivityTrace, `SELECT `+traceCols+`
		FROM activity WHERE exploration_id=$1 AND node_id IS NOT NULL AND node_id <> $2
		  AND kind NOT IN ('thinking','usage') AND (summary ILIKE $3 OR detail ILIKE $3) ORDER BY id LIMIT $4`, s.expID, excludeNodeID, "%"+q+"%", limit)
	return nonNil(out), err
}

// ActivityByIDs loads full detail for specific non-thinking step ids.
func (s *ExplorationStore) ActivityByIDs(ids []int64) ([]Activity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	out, err := querySlice(s.db, scanActivityDetail, `SELECT id, node_id, COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(detail,'')
		FROM activity WHERE exploration_id=$1 AND kind<>'thinking' AND id = ANY($2::bigint[]) ORDER BY id`, s.expID, ids)
	return nonNil(out), err
}

// ActivityByIDsForTerminalIntents loads full detail for inherited steps of terminal intents.
func (s *ExplorationStore) ActivityByIDsForTerminalIntents(ids []int64) ([]Activity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	out, err := querySlice(s.db, scanActivityDetail, `SELECT a.id, a.node_id, COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.detail,'')
		FROM activity a JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND a.kind NOT IN ('thinking','usage') AND n.kind='intent'
		  AND n.state IN ('done','blocked','exhausted','stopped') AND a.id = ANY($2::bigint[]) ORDER BY a.id`, s.expID, ids)
	return nonNil(out), err
}

// AddStandaloneFinding writes a finding to the standalone findings table.
func (s *ExplorationStore) AddStandaloneFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	return s.db.AddFinding(taskID, nodeID, vulnclass, name, severity, summary, evidence, worker, assetIDs)
}

// KBToolCount aggregates secrag calls per tool name.
type KBToolCount struct {
	Tool  string `json:"tool"`
	Calls int    `json:"calls"`
}

// KBWorkerCount aggregates secrag calls per worker/role name.
type KBWorkerCount struct {
	Worker string `json:"worker"`
	Calls  int    `json:"calls"`
}

// KBSourceCount aggregates secrag source hits extracted from tool_result details.
type KBSourceCount struct {
	Source string `json:"source"`
	Hits   int    `json:"hits"`
}

// KBTelemetry is a read-only summary of secrag KB usage in one exploration.
type KBTelemetry struct {
	TotalCalls     int             `json:"total_calls"`
	ByTool         []KBToolCount   `json:"by_tool"`
	ByWorker       []KBWorkerCount `json:"by_worker"`
	TopSources     []KBSourceCount `json:"top_sources"`
	FindingsWithKB int             `json:"findings_with_kb"`
	TotalFindings  int             `json:"total_findings"`
}

var (
	kbSourceTagRE        = regexp.MustCompile("source: `([a-z0-9-]+)`")
	kbLookupHeadingSrcRE = regexp.MustCompile(`(?m)^### \[\d+\] \[([a-z0-9-]+)\] `)
)

// KBTelemetry aggregates mcp__secrag__* usage for this exploration from activity.
func (s *ExplorationStore) KBTelemetry() (*KBTelemetry, error) {
	out := &KBTelemetry{ByTool: []KBToolCount{}, ByWorker: []KBWorkerCount{}, TopSources: []KBSourceCount{}}
	type kbRow struct {
		kind, tool, worker, detail string
		nodeID                     int64
	}
	items, err := querySlice(s.db, func(r rowScanner) (kbRow, error) {
		var k kbRow
		return k, r.Scan(&k.kind, &k.tool, &k.worker, &k.nodeID, &k.detail)
	}, `SELECT COALESCE(kind,''), COALESCE(tool,''), COALESCE(worker,''), COALESCE(node_id,0),
		CASE WHEN kind = 'tool_result' THEN COALESCE(detail,'') ELSE '' END
		FROM activity WHERE exploration_id = $1 AND kind IN ('tool_use','tool_result') AND tool LIKE 'mcp__secrag__%'`, s.expID)
	if err != nil {
		return nil, err
	}
	byTool, byWorker, sourceHits := map[string]int{}, map[string]int{}, map[string]int{}
	kbNodeSet := map[int64]struct{}{}
	for _, it := range items {
		if it.kind == "tool_use" {
			out.TotalCalls++
			short := strings.TrimPrefix(it.tool, "mcp__secrag__")
			if short == "" {
				short = it.tool
			}
			byTool[short]++
			w := strings.TrimSpace(it.worker)
			if w == "" {
				w = "unknown"
			}
			byWorker[w]++
			if it.nodeID > 0 {
				kbNodeSet[it.nodeID] = struct{}{}
			}
		} else if it.kind == "tool_result" && it.detail != "" {
			matches := kbSourceTagRE.FindAllStringSubmatch(it.detail, -1)
			if len(matches) == 0 && it.tool == "mcp__secrag__kb_lookup_cve" {
				matches = kbLookupHeadingSrcRE.FindAllStringSubmatch(it.detail, -1)
			}
			for _, m := range matches {
				if len(m) >= 2 && m[1] != "" {
					sourceHits[m[1]]++
				}
			}
		}
	}
	for tool, count := range byTool {
		out.ByTool = append(out.ByTool, KBToolCount{Tool: tool, Calls: count})
	}
	sort.Slice(out.ByTool, func(i, j int) bool {
		if out.ByTool[i].Calls != out.ByTool[j].Calls {
			return out.ByTool[i].Calls > out.ByTool[j].Calls
		}
		return out.ByTool[i].Tool < out.ByTool[j].Tool
	})
	for worker, count := range byWorker {
		out.ByWorker = append(out.ByWorker, KBWorkerCount{Worker: worker, Calls: count})
	}
	sort.Slice(out.ByWorker, func(i, j int) bool {
		if out.ByWorker[i].Calls != out.ByWorker[j].Calls {
			return out.ByWorker[i].Calls > out.ByWorker[j].Calls
		}
		return out.ByWorker[i].Worker < out.ByWorker[j].Worker
	})
	for src, hits := range sourceHits {
		out.TopSources = append(out.TopSources, KBSourceCount{Source: src, Hits: hits})
	}
	sort.Slice(out.TopSources, func(i, j int) bool {
		if out.TopSources[i].Hits != out.TopSources[j].Hits {
			return out.TopSources[i].Hits > out.TopSources[j].Hits
		}
		return out.TopSources[i].Source < out.TopSources[j].Source
	})
	if len(out.TopSources) > 6 {
		out.TopSources = out.TopSources[:6]
	}
	if out.TotalCalls == 0 {
		return out, nil
	}
	if out.TotalFindings, err = queryScalar[int](s.db, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'finding' AND state != 'dismissed'`, s.expID); err != nil {
		return nil, err
	}
	if out.TotalFindings > 0 && len(kbNodeSet) > 0 {
		nodeIDs := make([]int64, 0, len(kbNodeSet))
		for nid := range kbNodeSet {
			nodeIDs = append(nodeIDs, nid)
		}
		if out.FindingsWithKB, err = queryScalar[int](s.db, `SELECT COUNT(DISTINCT e.dst_id)
			FROM exploration_edges e JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
			WHERE e.exploration_id = $1 AND e.rel = 'yields' AND n.kind = 'finding' AND n.state != 'dismissed' AND e.src_id = ANY($2::bigint[])`, s.expID, nodeIDs); err != nil {
			return nil, err
		}
	}
	return out, nil
}
