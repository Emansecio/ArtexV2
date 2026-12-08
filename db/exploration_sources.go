package db

import (
	"database/sql"
	"sort"
)

// DirectSourceStore binds one directly related task to its read-only exploration store.
type DirectSourceStore struct {
	Task  TaskSource
	Store *ExplorationStore
}

// DirectSourceStores resolves the live, direct task relations for this exploration.
func (s *ExplorationStore) DirectSourceStores() ([]DirectSourceStore, error) {
	out, err := querySlice(s.db, func(r rowScanner) (DirectSourceStore, error) {
		var src TaskSource
		err := r.Scan(&src.TaskID, &src.ExplorationID, &src.Description, &src.Goal, &src.Status)
		return DirectSourceStore{Task: src, Store: s.db.Exploration(src.ExplorationID)}, err
	}, `
SELECT source.id, source.exploration_id, source.description, source.goal, source.status
FROM tasks owner
JOIN task_relations relation ON relation.task_id=owner.id
JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
WHERE owner.exploration_id=$1 AND owner.deleted_at IS NULL
ORDER BY relation.created_at, source.id`, s.expID)
	return nonNil(out), err
}

// TaskID returns the live task bound to this exploration, or 0 if none.
func (s *ExplorationStore) TaskID() (int64, error) {
	id, err := queryScalar[int64](s.db, `SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL`, s.expID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

func markInheritedNode(n *Node, taskID int64) *Node {
	if n != nil {
		n.SourceTaskID, n.Inherited = taskID, true
	}
	return n
}

func markInheritedActivities(in []Activity, taskID int64) []Activity {
	for i := range in {
		in[i].SourceTaskID, in[i].Inherited = taskID, true
	}
	return in
}

func (s *ExplorationStore) findDirectSourceIntent(nodeID int64) (DirectSourceStore, bool, error) {
	sources, err := s.DirectSourceStores()
	if err != nil {
		return DirectSourceStore{}, false, err
	}
	for _, src := range sources {
		node, err := src.Store.GetNode(nodeID)
		if err != nil {
			return DirectSourceStore{}, false, err
		}
		if node != nil && node.Kind == KindIntent {
			return src, true, nil
		}
	}
	return DirectSourceStore{}, false, nil
}

// ListByKindWithSources returns local nodes followed by nodes from each direct source.
func (s *ExplorationStore) ListByKindWithSources(kind string, limit int) ([]*Node, error) {
	out, err := s.ListByKind(kind, limit)
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		nodes, err := src.Store.ListByKind(kind, limit)
		if err != nil {
			return nil, err
		}
		for _, node := range nodes {
			if kind == KindIntent && !isTerminalIntentState(node.State) {
				continue
			}
			out = append(out, markInheritedNode(node, src.Task.TaskID))
		}
	}
	return out, nil
}

// ListByKindPageWithSources returns a merged newest-first page across this store and direct sources.
func (s *ExplorationStore) ListByKindPageWithSources(kind string, before int64, limit int, q string) ([]*Node, bool, int, error) {
	if limit <= 0 {
		limit = 20
	}
	merged, err := s.listByKindPageFiltered(kind, before, limit, q)
	if err != nil {
		return nil, false, 0, err
	}
	total, err := s.countByKindFiltered(kind, q)
	if err != nil {
		return nil, false, 0, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, false, 0, err
	}
	for _, src := range sources {
		page, err := src.Store.listByKindPageFiltered(kind, before, limit, q)
		if err != nil {
			return nil, false, 0, err
		}
		for _, n := range page {
			merged = append(merged, markInheritedNode(n, src.Task.TaskID))
		}
		cnt, err := src.Store.countByKindFiltered(kind, q)
		if err != nil {
			return nil, false, 0, err
		}
		total += cnt
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].ID > merged[j].ID })
	hasMore := len(merged) > limit
	if hasMore {
		merged = merged[:limit]
	}
	return merged, hasMore, total, nil
}

// GetNodeWithSources reads a node from this exploration or a direct source.
func (s *ExplorationStore) GetNodeWithSources(id int64) (*Node, error) {
	if node, err := s.GetNode(id); err != nil || node != nil {
		return node, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		node, err := src.Store.GetNode(id)
		if err != nil {
			return nil, err
		}
		if node != nil && (node.Kind != KindIntent || isTerminalIntentState(node.State)) {
			return markInheritedNode(node, src.Task.TaskID), nil
		}
	}
	return nil, nil
}

// FindingIntentsWithSources combines finding lineage across this store and direct sources.
func (s *ExplorationStore) FindingIntentsWithSources() (map[int64]int64, error) {
	out, err := s.FindingIntents()
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		items, err := src.Store.FindingIntentsTerminal()
		if err != nil {
			return nil, err
		}
		for findingID, intentID := range items {
			out[findingID] = intentID
		}
	}
	return out, nil
}

// ActivityTraceWithSources returns a work trace for an intent in this store or a direct source.
func (s *ExplorationStore) ActivityTraceWithSources(nodeID int64, limit int) ([]Activity, error) {
	if acts, err := s.ActivityTrace(nodeID, limit); err != nil || len(acts) > 0 {
		return acts, err
	}
	src, ok, err := s.findDirectSourceIntent(nodeID)
	if err != nil || !ok {
		return []Activity{}, err
	}
	acts, err := src.Store.ActivityTraceForTerminalIntent(nodeID, limit)
	if err != nil {
		return nil, err
	}
	return markInheritedActivities(nonNil(acts), src.Task.TaskID), nil
}

// ActivityListWithSources returns worker activity for an intent in this store or a direct source.
func (s *ExplorationStore) ActivityListWithSources(nodeID, sinceID int64, limit int) ([]Activity, int64, error) {
	node, err := s.GetNode(nodeID)
	if err != nil {
		return nil, sinceID, err
	}
	if node != nil {
		return s.ActivityList(&nodeID, sinceID, limit)
	}
	src, ok, err := s.findDirectSourceIntent(nodeID)
	if err != nil || !ok {
		return []Activity{}, sinceID, err
	}
	acts, cursor, err := src.Store.ActivityListForTerminalIntent(nodeID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	return markInheritedActivities(acts, src.Task.TaskID), cursor, nil
}

// ActivityDetailWithSources loads local detail or inherited terminal-intent detail.
func (s *ExplorationStore) ActivityDetailWithSources(id int64) (string, error) {
	if detail, err := s.ActivityDetail(id); err != nil || detail != "" {
		return detail, err
	}
	acts, err := s.ActivityByIDsWithSources([]int64{id})
	if err != nil || len(acts) == 0 {
		return "", err
	}
	return acts[0].Detail, nil
}

// ActivityTraceSearchWithSources searches a worker trace in this store or a direct source.
func (s *ExplorationStore) ActivityTraceSearchWithSources(nodeID int64, q string, limit int) ([]Activity, error) {
	if acts, err := s.ActivityTraceSearch(&nodeID, q, limit); err != nil || len(acts) > 0 {
		return acts, err
	}
	src, ok, err := s.findDirectSourceIntent(nodeID)
	if err != nil || !ok {
		return []Activity{}, err
	}
	acts, err := src.Store.ActivityTraceSearchForTerminalIntent(nodeID, q, limit)
	if err != nil {
		return nil, err
	}
	return markInheritedActivities(nonNil(acts), src.Task.TaskID), nil
}

// ActivityTraceSearchAllWithSources searches local worker traces plus direct sources.
func (s *ExplorationStore) ActivityTraceSearchAllWithSources(excludeNodeID int64, q string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	out, err := s.ActivityTraceSearchExcluding(excludeNodeID, q, limit)
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		acts, err := src.Store.ActivityTraceSearchTerminalIntents(q, limit)
		if err != nil {
			return nil, err
		}
		out = append(out, markInheritedActivities(acts, src.Task.TaskID)...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ActivityByIDsWithSources loads local step details plus terminal-intent rows from direct sources.
func (s *ExplorationStore) ActivityByIDsWithSources(ids []int64) ([]Activity, error) {
	out, err := s.ActivityByIDs(ids)
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		acts, err := src.Store.ActivityByIDsForTerminalIntents(ids)
		if err != nil {
			return nil, err
		}
		out = append(out, markInheritedActivities(acts, src.Task.TaskID)...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// AssetRefsWithSources returns anchored nodes from this exploration and each direct source.
func (s *ExplorationStore) AssetRefsWithSources(assetID int64) ([]AssetRef, error) {
	out, err := s.AssetRefs(assetID)
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		refs, err := src.Store.AssetRefs(assetID)
		if err != nil {
			return nil, err
		}
		for i := range refs {
			if refs[i].Kind == KindIntent && !isTerminalIntentState(refs[i].State) {
				continue
			}
			refs[i].SourceTaskID, refs[i].Inherited = src.Task.TaskID, true
			out = append(out, refs[i])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}
