package db

import (
	"database/sql"
	"encoding/json"
	"slices"
)

// BumpRound advances this exploration's planner-round counter and returns the new value.
func (s *ExplorationStore) BumpRound() (int64, error) {
	// Bypass s.db.QueryRow so bookkeeping-only round increments do not bump graphVer.
	return queryScalar[int64](s.db.DB, `UPDATE explorations SET round_no = round_no + 1 WHERE id=$1 RETURNING round_no`, s.expID)
}

// RoundNo returns the current planner-round counter.
func (s *ExplorationStore) RoundNo() (int64, error) {
	return queryScalar[int64](s.db, `SELECT round_no FROM explorations WHERE id=$1`, s.expID)
}

// ColdStamps returns cold_since_round for every foldable node (intent/fact).
func (s *ExplorationStore) ColdStamps() (map[int64]*int64, error) {
	return queryMapBy(s.db, func(r rowScanner) (int64, *int64, error) {
		var id int64
		var cs sql.NullInt64
		err := r.Scan(&id, &cs)
		return id, nullPtrInt64(cs), err
	}, `SELECT id, cold_since_round FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('intent','fact')`, s.expID)
}

// StampOp is one cold_since_round change: Set stamps Round; !Set clears it.
type StampOp struct {
	ID    int64
	Set   bool
	Round int64
}

// ApplyStampOps writes a batch of cold_since_round changes in one transaction.
func (s *ExplorationStore) ApplyStampOps(ops []StampOp) error {
	if len(ops) == 0 {
		return nil
	}
	setByRound := map[int64][]int64{}
	var clears []int64
	for _, o := range ops {
		if o.Set {
			setByRound[o.Round] = append(setByRound[o.Round], o.ID)
		} else {
			clears = append(clears, o.ID)
		}
	}
	// Bookkeeping-only cold_since_round updates intentionally do not bump graphVer.
	return withTx(s.db, func(tx *sql.Tx) error {
		for round, ids := range setByRound {
			if err := execIgnore(tx, `UPDATE exploration_nodes SET cold_since_round=$1 WHERE exploration_id=$2 AND id = ANY($3::bigint[])`, round, s.expID, ids); err != nil {
				return err
			}
		}
		if len(clears) > 0 {
			return execIgnore(tx, `UPDATE exploration_nodes SET cold_since_round=NULL WHERE exploration_id=$1 AND id = ANY($2::bigint[])`, s.expID, clears)
		}
		return nil
	})
}

// ContentVersions returns id -> content_version for all nodes.
func (s *ExplorationStore) ContentVersions() (map[int64]int, error) {
	return queryMap[int64, int](s.db, `SELECT id, content_version FROM exploration_nodes WHERE exploration_id=$1`, s.expID)
}

// ActiveDigests returns the exploration's live digest nodes, oldest first.
func (s *ExplorationStore) ActiveDigests() ([]*Node, error) {
	return querySlice(s.db, scanNode, `SELECT `+nodeCols+` FROM exploration_nodes
		WHERE exploration_id=$1 AND kind=$2 AND state=$3 ORDER BY id`, s.expID, KindDigest, StateDigestActive)
}

// AddDigest writes one digest node and its covers edges in a single transaction.
func (s *ExplorationStore) AddDigest(payload map[string]any, memberIDs []int64) (int64, error) {
	raw, _ := json.Marshal(payload)
	var id int64
	if err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		if id, err = queryScalar[int64](tx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, $2, $3, 0, $4, 'compactor') RETURNING id`, s.expID, KindDigest, string(raw), StateDigestActive); err != nil {
			return err
		}
		for _, m := range memberIDs {
			if m == id {
				continue
			}
			if err := execIgnore(tx, `
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, id, RelCovers, m); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return 0, err
	}
	s.db.BumpGraphVersion()
	return id, nil
}

// CoveredMembers maps member id -> lowest active covering digest id.
func (s *ExplorationStore) CoveredMembers() (map[int64]int64, error) {
	pairs, err := querySlice(s.db, func(r rowScanner) ([2]int64, error) {
		var p [2]int64
		return p, r.Scan(&p[0], &p[1])
	}, `
SELECT e.dst_id, e.src_id FROM exploration_edges e
JOIN exploration_nodes d ON d.id=e.src_id AND d.exploration_id=e.exploration_id
WHERE e.exploration_id=$1 AND e.rel=$2 AND d.kind=$3 AND d.state=$4
ORDER BY e.src_id`, s.expID, RelCovers, KindDigest, StateDigestActive)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]int64, len(pairs))
	for _, p := range pairs {
		if _, seen := out[p[0]]; !seen {
			out[p[0]] = p[1]
		}
	}
	return out, nil
}

// DigestMembers returns the sorted member ids a digest covers.
func (s *ExplorationStore) DigestMembers(digestID int64) ([]int64, error) {
	ids, err := queryScalars[int64](s.db, `SELECT dst_id FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3`, s.expID, digestID, RelCovers)
	slices.Sort(ids)
	return ids, err
}

// SupersedeDigests atomically retires digest nodes and removes their covers edges.
func (s *ExplorationStore) SupersedeDigests(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	if err := withTx(s.db, func(tx *sql.Tx) error {
		if err := execIgnore(tx, `DELETE FROM exploration_edges WHERE exploration_id=$1 AND src_id=ANY($2::bigint[]) AND rel=$3`, s.expID, ids, RelCovers); err != nil {
			return err
		}
		return execIgnore(tx, `UPDATE exploration_nodes SET state=$1 WHERE id=ANY($2::bigint[]) AND exploration_id=$3 AND kind=$4`,
			StateDigestSuperseded, ids, s.expID, KindDigest)
	}); err != nil {
		return err
	}
	s.db.BumpGraphVersion()
	return nil
}

// NodeAssets maps each node id -> anchored asset ids.
func (s *ExplorationStore) NodeAssets(ids []int64) (map[int64][]int64, error) {
	out := map[int64][]int64{}
	if len(ids) == 0 {
		return out, nil
	}
	pairs, err := querySlice(s.db, func(r rowScanner) ([2]int64, error) {
		var p [2]int64
		return p, r.Scan(&p[0], &p[1])
	}, `SELECT a.node_id, a.asset_id FROM exploration_anchors a
JOIN exploration_nodes n ON n.id=a.node_id
WHERE n.exploration_id=$1 AND a.node_id=ANY($2::bigint[])`, s.expID, ids)
	if err != nil {
		return nil, err
	}
	for _, p := range pairs {
		out[p[0]] = append(out[p[0]], p[1])
	}
	return out, nil
}
