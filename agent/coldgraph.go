package agent

// Pure graph algorithms for cold-node compression (no DB/LLM deps).
// Edge convention: From -> To is parent/upstream -> child/downstream.

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/Autumn-27/artex/db"
)

type cgNode struct {
	ID    int64
	Kind  string
	State string
}

type cgEdge struct {
	From int64
	Rel  string
	To   int64
}

type coldParams struct {
	R int // debounce rounds continuously inactive (default 6)
	K int // min block size to fold (default 2)
}

func defaultColdParams() coldParams { return coldParams{R: 6, K: 2} }

// coldGraph is an in-memory adjacency view over real exploration edges (excluding RelCovers).
type coldGraph struct {
	nodes    map[int64]cgNode
	children map[int64][]int64
	parents  map[int64][]int64
}

func newColdGraph(nodes []cgNode, edges []cgEdge) *coldGraph {
	g := &coldGraph{nodes: make(map[int64]cgNode, len(nodes)), children: map[int64][]int64{}, parents: map[int64][]int64{}}
	for _, n := range nodes {
		g.nodes[n.ID] = n
	}
	for _, e := range edges {
		if e.Rel == db.RelCovers {
			continue
		}
		if _, ok := g.nodes[e.From]; !ok {
			continue
		}
		if _, ok := g.nodes[e.To]; !ok {
			continue
		}
		g.children[e.From] = append(g.children[e.From], e.To)
		g.parents[e.To] = append(g.parents[e.To], e.From)
	}
	return g
}

func isLiveIntent(n cgNode) bool {
	return n.Kind == db.KindIntent && (n.State == "open" || n.State == "running" || n.State == "paused")
}

func foldableKind(k string) bool { return k == db.KindIntent || k == db.KindFact }

// hotSet returns live intents, all their upstream ancestors, and their direct children.
func (g *coldGraph) hotSet() map[int64]bool {
	hot := map[int64]bool{}
	var stack []int64
	for _, n := range g.nodes {
		if isLiveIntent(n) {
			stack = append(stack, n.ID)
		}
	}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !hot[id] {
			hot[id] = true
			stack = append(stack, g.parents[id]...)
		}
	}
	for _, n := range g.nodes {
		if isLiveIntent(n) {
			for _, c := range g.children[n.ID] {
				hot[c] = true
			}
		}
	}
	return hot
}

func (g *coldGraph) structuralCold(hot map[int64]bool) map[int64]bool {
	cold := map[int64]bool{}
	for id, n := range g.nodes {
		if foldableKind(n.Kind) && !hot[id] {
			cold[id] = true
		}
	}
	return cold
}

type stampOp struct {
	ID    int64
	Set   bool
	Round int64
}

// computeStampOps stamps newly cold nodes and clears stamps on revived nodes without re-stamping already-cold nodes.
func computeStampOps(structCold map[int64]bool, coldSince map[int64]*int64, roundNo int64) []stampOp {
	var ops []stampOp
	for id := range structCold {
		if coldSince[id] == nil {
			ops = append(ops, stampOp{ID: id, Set: true, Round: roundNo})
		}
	}
	for id, cs := range coldSince {
		if cs != nil && !structCold[id] {
			ops = append(ops, stampOp{ID: id})
		}
	}
	slices.SortFunc(ops, func(a, b stampOp) int { return cmp.Compare(a.ID, b.ID) })
	return ops
}

func (g *coldGraph) eligibleCold(structCold map[int64]bool, coldSince map[int64]*int64, roundNo int64, p coldParams) map[int64]bool {
	out := map[int64]bool{}
	for id := range structCold {
		if cs := coldSince[id]; cs != nil && roundNo-*cs >= int64(p.R) {
			out[id] = true
		}
	}
	return out
}

type block struct {
	Members []int64 // sorted; covered by digest
	Anchors []int64 // sorted; external non-digest parents for context only
}

// group partitions set into foldable blocks of size >= K via two union-find passes
// (cold-to-cold edges, then leftover singletons sharing a non-digest parent).
func (g *coldGraph) group(set map[int64]bool, p coldParams) []block {
	uf := newUnionFind(set)
	for from := range set {
		for _, to := range g.children[from] {
			if set[to] {
				uf.union(from, to)
			}
		}
	}
	byParent := map[int64][]int64{}
	for _, ids := range uf.components() {
		if len(ids) != 1 {
			continue
		}
		for _, par := range g.parents[ids[0]] {
			if g.nodes[par].Kind != db.KindDigest {
				byParent[par] = append(byParent[par], ids[0])
			}
		}
	}
	for _, sibs := range byParent {
		for i := 1; i < len(sibs); i++ {
			uf.union(sibs[0], sibs[i])
		}
	}
	var blocks []block
	for _, ids := range uf.components() {
		if len(ids) < p.K {
			continue
		}
		slices.Sort(ids)
		memberSet := make(map[int64]bool, len(ids))
		for _, m := range ids {
			memberSet[m] = true
		}
		anchorSet := map[int64]bool{}
		for _, m := range ids {
			for _, par := range g.parents[m] {
				if pn, ok := g.nodes[par]; ok && !memberSet[par] && pn.Kind != db.KindDigest {
					anchorSet[par] = true
				}
			}
		}
		anchors := make([]int64, 0, len(anchorSet))
		for a := range anchorSet {
			anchors = append(anchors, a)
		}
		slices.Sort(anchors)
		blocks = append(blocks, block{Members: ids, Anchors: anchors})
	}
	slices.SortFunc(blocks, func(a, b block) int { return cmp.Compare(a.Members[0], b.Members[0]) })
	return blocks
}

func blockSignature(b block, contentVer map[int64]int) string {
	h := sha256.New()
	for _, m := range b.Members {
		fmt.Fprintf(h, "m:%d:%d;", m, contentVer[m])
	}
	for _, a := range b.Anchors {
		fmt.Fprintf(h, "a:%d:%d;", a, contentVer[a])
	}
	return hex.EncodeToString(h.Sum(nil))
}

type unionFind struct{ parent map[int64]int64 }

func newUnionFind(set map[int64]bool) *unionFind {
	uf := &unionFind{parent: make(map[int64]int64, len(set))}
	for id := range set {
		uf.parent[id] = id
	}
	return uf
}

func (u *unionFind) find(x int64) int64 {
	for u.parent[x] != x {
		u.parent[x] = u.parent[u.parent[x]]
		x = u.parent[x]
	}
	return x
}

func (u *unionFind) union(a, b int64) {
	if ra, rb := u.find(a), u.find(b); ra != rb {
		u.parent[ra] = rb
	}
}

func (u *unionFind) components() map[int64][]int64 {
	out := map[int64][]int64{}
	for id := range u.parent {
		r := u.find(id)
		out[r] = append(out[r], id)
	}
	return out
}
