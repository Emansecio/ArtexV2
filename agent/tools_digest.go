package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) digestMemberEntry(store *db.ExplorationStore, id int64) map[string]any {
	n, _ := store.GetNode(id)
	return t.digestMemberNodeEntry(id, n)
}

func (t *ToolSet) digestMemberNodeEntry(id int64, n *db.Node) map[string]any {
	if n == nil {
		return map[string]any{"id": id, "missing": true}
	}
	m := compactNode(n)
	m["state"] = n.State
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if c, ok := p["confidence"].(string); ok && c != "" {
			m["confidence"] = c
		}
	}
	return m
}

func coldDigestsRecent(store *db.ExplorationStore, cap int, memberOf map[int64][]int64) (shown []map[string]any, moreIDs []int64) {
	ads, err := store.ActiveDigests()
	if err != nil || len(ads) == 0 {
		return nil, nil
	}
	type dg struct {
		id, freshness int64
		entry         map[string]any
	}
	items := make([]dg, 0, len(ads))
	for _, d := range ads {
		var p struct {
			Body string `json:"body"`
		}
		_ = json.Unmarshal(d.Payload, &p)
		ms, mok := memberOf[d.ID]
		if memberOf == nil || !mok {
			ms, _ = store.DigestMembers(d.ID)
		}
		slices.Sort(ms)
		var fresh int64
		if len(ms) > 0 {
			fresh = ms[len(ms)-1]
		}
		items = append(items, dg{d.ID, fresh, map[string]any{"id": d.ID, "body": p.Body, "member_count": len(ms)}})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].freshness > items[j].freshness })
	for i, it := range items {
		if i < cap {
			shown = append(shown, it.entry)
		} else {
			moreIDs = append(moreIDs, it.id)
		}
	}
	return shown, moreIDs
}

func hiddenMembersFor(store *db.ExplorationStore) func(int64) bool {
	covered, err := store.CoveredMembers()
	if err != nil || len(covered) == 0 {
		return func(int64) bool { return false }
	}
	var hot map[int64]bool
	if cg, _, err := loadColdGraph(store); err == nil {
		hot = cg.hotSet()
	}
	return func(id int64) bool { _, c := covered[id]; return c && !hot[id] }
}

func (t *ToolSet) resolveDigest(id int64) (*db.Node, *db.ExplorationStore, int64) {
	if n, _ := t.ts.GetNode(id); n != nil && n.Kind == db.KindDigest {
		return n, t.ts, 0
	}
	srcs, _ := t.ts.DirectSourceStores()
	for _, s := range srcs {
		if n, _ := s.Store.GetNode(id); n != nil && n.Kind == db.KindDigest {
			return n, s.Store, s.Task.TaskID
		}
	}
	return nil, nil, 0
}

func (t *ToolSet) expandDigest() actool.CoreTool {
	type in struct {
		ID int64 `json:"id"`
	}
	return t.readExpTool("expand_digest",
		"Expand a cold digest: returns the compact list of its folded members (id/summary/state/confidence), same shape as the overview's recent_facts/recent_done_intents. For a member's full detail/evidence use node_detail(member_id).",
		map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": idp("digest node id (from the overview's cold_digests)")},
			"required":   []any{"id"},
		},
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			n, store, srcTaskID := t.resolveDigest(a.ID)
			if n == nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("#%d is not a digest node (not found in this task or in directly related tasks)", a.ID)})
			}
			var p struct {
				Body string `json:"body"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			members, _ := store.DigestMembers(a.ID)
			memberNodes, _ := store.NodesByIDs(members)
			nodeByID := make(map[int64]*db.Node, len(memberNodes))
			for _, mn := range memberNodes {
				nodeByID[mn.ID] = mn
			}
			list := make([]map[string]any, 0, len(members))
			for _, m := range members {
				entry := t.digestMemberNodeEntry(m, nodeByID[m])
				if srcTaskID > 0 {
					inheritedMap(entry, srcTaskID)
				}
				list = append(list, entry)
			}
			out := map[string]any{"id": a.ID, "state": n.State, "body": p.Body, "members": list}
			if srcTaskID > 0 {
				inheritedMap(out, srcTaskID)
			}
			return jsonResult(out)
		}))
}
