package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// Compactor performs background cold-node compaction across explorations.
type Compactor struct {
	prov     llm.Provider
	model    string
	params   coldParams
	n, m     int
	cooldown time.Duration
	maxDur   time.Duration
	mu       sync.Mutex
	running  map[int64]bool
	lastRun  map[int64]time.Time
}

func coldDigestThreshold(envKey string, def int) int {
	if raw := strings.TrimSpace(os.Getenv(envKey)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 2 {
			return n
		}
	}
	return def
}

func NewCompactor(prov llm.Provider, model string) *Compactor {
	return &Compactor{
		prov: prov, model: model, params: defaultColdParams(),
		n:        coldDigestThreshold("ARTEX_COLD_DIGEST_MIN_NODES", 12),
		m:        coldDigestThreshold("ARTEX_COLD_DIGEST_MAJOR_DIGESTS", 6),
		cooldown: 60 * time.Second, maxDur: 5 * time.Minute,
		running: map[int64]bool{}, lastRun: map[int64]time.Time{},
	}
}

func (c *Compactor) OnPlannerRound(ctx context.Context, ts *db.ExplorationStore) {
	if c == nil || c.prov == nil || ts == nil {
		return
	}
	_, uncompressed, activeDigests, err := c.maintain(ts)
	if err != nil {
		log.Printf("[compaction] maintain exp=%d: %v", ts.ID(), err)
		return
	}
	needMinor, needMajor := uncompressed >= c.n, activeDigests >= c.m
	if (!needMinor && !needMajor) || !c.tryStart(ts.ID()) {
		return
	}
	go func() {
		defer c.finish(ts.ID())
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.maxDur)
		defer cancel()
		bg = transcript.WithSessionID(bg, fmt.Sprintf("exp%d-compactor", ts.ID()))
		if needMajor {
			c.major(bg, ts)
		} else {
			c.minor(bg, ts)
		}
	}()
}

func (c *Compactor) maintain(ts *db.ExplorationStore) (round int64, uncompressed, activeDigests int, err error) {
	if round, err = ts.BumpRound(); err != nil {
		return
	}
	g, _, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	structCold := g.structuralCold(g.hotSet())
	ops := computeStampOps(structCold, stamps, round)
	if err = ts.ApplyStampOps(toDBStampOps(ops)); err != nil {
		return
	}
	applyStampsInPlace(stamps, ops)
	elig := g.eligibleCold(structCold, stamps, round, c.params)
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed++
		}
	}
	ad, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	return round, uncompressed, len(ad), nil
}

type compactionSnap struct {
	g        *coldGraph
	nodeByID map[int64]*db.Node
	cvers    map[int64]int
	elig     map[int64]bool
}

func (c *Compactor) loadCompactionSnap(ts *db.ExplorationStore) (*compactionSnap, error) {
	round, err := ts.RoundNo()
	if err != nil {
		return nil, err
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return nil, err
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return nil, err
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return nil, err
	}
	return &compactionSnap{g, nodeByID, cvers, g.eligibleCold(g.structuralCold(g.hotSet()), stamps, round, c.params)}, nil
}

func (c *Compactor) minor(ctx context.Context, ts *db.ExplorationStore) {
	snap, err := c.loadCompactionSnap(ts)
	if err != nil {
		return
	}
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	uncompressed := map[int64]bool{}
	for id := range snap.elig {
		if _, ok := covered[id]; !ok {
			uncompressed[id] = true
		}
	}
	blocks := snap.g.group(uncompressed, c.params)
	if len(blocks) == 0 {
		return
	}
	c.foldBlocksParallel(ctx, ts, snap.g, blocks, snap.nodeByID, snap.cvers, nil)
	if ad, e := ts.ActiveDigests(); e == nil && len(ad) >= c.m {
		c.major(ctx, ts)
	}
}

func (c *Compactor) major(ctx context.Context, ts *db.ExplorationStore) {
	snap, err := c.loadCompactionSnap(ts)
	if err != nil {
		return
	}
	active, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	blocks := snap.g.group(snap.elig, c.params)
	bySig := make(map[string]*db.Node, len(active))
	for _, d := range active {
		sig, _ := digestSigGen(d)
		bySig[sig] = d
	}
	desired := map[string]bool{}
	var toCreate []block
	for _, b := range blocks {
		sig := blockSignature(b, snap.cvers)
		desired[sig] = true
		if _, ok := bySig[sig]; !ok {
			toCreate = append(toCreate, b)
		}
	}
	var stale []int64
	for _, d := range active {
		if sig, _ := digestSigGen(d); !desired[sig] {
			stale = append(stale, d.ID)
		}
	}
	if err := ts.SupersedeDigests(stale); err != nil {
		log.Printf("[compaction] supersede exp=%d: %v", ts.ID(), err)
		return
	}
	c.foldBlocksParallel(ctx, ts, snap.g, toCreate, snap.nodeByID, snap.cvers, active)
}

func (c *Compactor) foldBlocksParallel(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, blocks []block, nodeByID map[int64]*db.Node, cvers map[int64]int, active []*db.Node) {
	if len(blocks) <= 1 {
		for _, b := range blocks {
			c.foldBlock(ctx, ts, g, b, nodeByID, cvers, c.generationFor(b, active))
		}
		return
	}
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	for _, b := range blocks {
		if ctx.Err() != nil {
			break
		}
		gen := c.generationFor(b, active)
		sem <- struct{}{}
		wg.Add(1)
		go func(b block, gen int) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() == nil {
				c.foldBlock(ctx, ts, g, b, nodeByID, cvers, gen)
			}
		}(b, gen)
	}
	wg.Wait()
}

func (c *Compactor) foldBlock(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int) {
	body, err := c.compress(ctx, ts.ID(), g, b, nodeByID)
	if err != nil {
		log.Printf("[compaction] compress exp=%d block=%v: %v", ts.ID(), b.Members, err)
		return
	}
	fresh, _, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	freshHot := fresh.hotSet()
	members := make([]int64, 0, len(b.Members))
	for _, mID := range b.Members {
		if !freshHot[mID] {
			members = append(members, mID)
		}
	}
	if len(members) < c.params.K {
		return
	}
	final := block{Members: members, Anchors: b.Anchors}
	if _, err := ts.AddDigest(digestPayload(body, final, nodeByID, generation, blockSignature(final, cvers)), members); err != nil {
		log.Printf("[compaction] add digest exp=%d: %v", ts.ID(), err)
	}
}

func (c *Compactor) generationFor(b block, active []*db.Node) int {
	if len(active) == 0 {
		return 1
	}
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	best := 0
	for _, d := range active {
		_, gen := digestSigGen(d)
		for _, m := range digestMemberIDs(d) {
			if memberSet[m] {
				best = max(best, gen)
				break
			}
		}
	}
	return best + 1
}

func (c *Compactor) tryStart(expID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[expID] {
		return false
	}
	if t, ok := c.lastRun[expID]; ok && time.Since(t) < c.cooldown {
		return false
	}
	c.running[expID] = true
	return true
}

func (c *Compactor) finish(expID int64) {
	c.mu.Lock()
	c.running[expID], c.lastRun[expID] = false, time.Now()
	c.mu.Unlock()
}

func loadColdGraph(ts *db.ExplorationStore) (*coldGraph, map[int64]*db.Node, error) {
	cg, byID, _, _, err := loadColdGraphWithRaw(ts)
	return cg, byID, err
}

func loadColdGraphWithRaw(ts *db.ExplorationStore) (*coldGraph, map[int64]*db.Node, []*db.Node, []db.Edge, error) {
	const allRows = 1 << 30
	nodes, err := ts.Nodes(allRows)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	edges, err := ts.Edges(allRows)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cgNodes := make([]cgNode, len(nodes))
	byID := make(map[int64]*db.Node, len(nodes))
	for i, n := range nodes {
		cgNodes[i] = cgNode{ID: n.ID, Kind: n.Kind, State: n.State}
		byID[n.ID] = n
	}
	cgEdges := make([]cgEdge, len(edges))
	for i, e := range edges {
		cgEdges[i] = cgEdge{From: e.From, Rel: e.Rel, To: e.To}
	}
	return newColdGraph(cgNodes, cgEdges), byID, nodes, edges, nil
}

func toDBStampOps(ops []stampOp) []db.StampOp {
	out := make([]db.StampOp, len(ops))
	for i, o := range ops {
		out[i] = db.StampOp{ID: o.ID, Set: o.Set, Round: o.Round}
	}
	return out
}

func applyStampsInPlace(stamps map[int64]*int64, ops []stampOp) {
	for _, o := range ops {
		if o.Set {
			r := o.Round
			stamps[o.ID] = &r
		} else {
			stamps[o.ID] = nil
		}
	}
}

func digestPayload(body string, b block, nodeByID map[int64]*db.Node, generation int, signature string) map[string]any {
	var facts, intents []int64
	for _, m := range b.Members {
		if n := nodeByID[m]; n != nil && n.Kind == db.KindIntent {
			intents = append(intents, m)
		} else {
			facts = append(facts, m)
		}
	}
	return map[string]any{
		"body": body, "member_ids": map[string]any{"facts": facts, "intents": intents},
		"anchor_ids": b.Anchors, "generation": generation, "signature": signature,
	}
}

func digestSigGen(n *db.Node) (string, int) {
	var p struct {
		Signature  string `json:"signature"`
		Generation int    `json:"generation"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Signature, p.Generation
}

func digestMemberIDs(n *db.Node) []int64 {
	var p struct {
		MemberIDs struct {
			Facts   []int64 `json:"facts"`
			Intents []int64 `json:"intents"`
		} `json:"member_ids"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return append(append([]int64{}, p.MemberIDs.Facts...), p.MemberIDs.Intents...)
}

func nodePayloadStr(n *db.Node, keys ...string) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) != nil {
		return ""
	}
	for _, k := range keys {
		if s, ok := p[k].(string); ok {
			return s
		}
	}
	return ""
}

func nodeSummary(n *db.Node) string    { return nodePayloadStr(n, "summary", "text") }
func nodeConfidence(n *db.Node) string { return nodePayloadStr(n, "confidence") }
func nodeSource(n *db.Node) string     { return nodePayloadStr(n, "source") }

func buildCompressionInput(g *coldGraph, b block, nodeByID map[int64]*db.Node) string {
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	var sb strings.Builder
	sb.WriteString("[Member nodes (to be compressed)]:\n")
	for _, m := range b.Members {
		n := nodeByID[m]
		kind, state := "fact", ""
		if n != nil {
			if n.Kind == db.KindIntent {
				kind = "intent"
			}
			state = n.State
		}
		fmt.Fprintf(&sb, "- #%d [%s/%s] %s", m, kind, state, nodeSummary(n))
		var attrs []string
		if conf := nodeConfidence(n); conf != "" {
			attrs = append(attrs, "confidence="+conf)
		}
		if src := nodeSource(n); src != "" {
			attrs = append(attrs, "source="+src)
		}
		if n != nil && n.Origin != "" {
			attrs = append(attrs, "origin="+n.Origin)
		}
		if len(attrs) > 0 {
			sb.WriteString(" (" + strings.Join(attrs, ", ") + ")")
		}
		sb.WriteByte('\n')
	}
	var edgeLines []string
	for _, m := range b.Members {
		for _, to := range g.children[m] {
			if memberSet[to] {
				edgeLines = append(edgeLines, fmt.Sprintf("- #%d yields/derives→ #%d", m, to))
			}
		}
	}
	if len(edgeLines) > 0 {
		sort.Strings(edgeLines)
		sb.WriteString("\n[Lineage edges between members (parent→child)]:\n" + strings.Join(edgeLines, "\n") + "\n")
	}
	if len(b.Anchors) > 0 {
		sb.WriteString("\n[Common parents / context anchors (not members; only used to understand which intent these results were explored from)]:\n")
		for _, a := range b.Anchors {
			state := ""
			if n := nodeByID[a]; n != nil {
				state = n.State
			}
			fmt.Fprintf(&sb, "- #%d [%s] %s\n", a, state, nodeSummary(nodeByID[a]))
		}
	}
	return sb.String()
}

func (c *Compactor) compress(ctx context.Context, expID int64, g *coldGraph, b block, nodeByID map[int64]*db.Node) (string, error) {
	msg, _, _, err := c.prov.Complete(ctx, llm.CompletionRequest{
		System: []string{compressionSystem}, Messages: []llm.Message{llm.UserText(buildCompressionInput(g, b, nodeByID))},
		MaxTokens: 1500, Thinking: "disabled", PromptCacheKey: fmt.Sprintf("artex-exp-%d-compactor", expID),
	})
	if err != nil {
		return "", err
	}
	if body := strings.TrimSpace(msg.Text()); body != "" {
		return body, nil
	}
	return "", fmt.Errorf("empty body from model")
}

const compressionSystem = compressionSystemPrompt + untrustedDataRules + compactorDataRule

const compressionSystemPrompt = `You are compressing a group of [interconnected] exploration nodes into one consolidated conclusion (body), so the planner can quickly grasp "what this area has already established".

The input is a connected sub-graph:
- Nodes: each line is the summary (one sentence) of an intent or a fact, with id, kind (intent/fact), state, and confidence (if any).
- Relations: lineage edges between nodes (A derived from B / A yields B), explaining how they chain together.
- If nodes share no direct lineage edge but belong to the same upstream intent (given separately as "common parent #p"), consolidate them as "what this intent (#p) explored" — common parents are only context anchors, not members to compress.

Write the body accordingly:
1. Synthesize, don't enumerate: follow the relations to chain the causality (which fact spawned which intent, which intent produced which conclusion), telling "what this area of exploration concluded" — do not copy each summary verbatim.
2. Preserve distinctions: state differing conclusions separately; don't blend them into one vague sentence.
3. Preserve evidence strength: mark conclusions carrying confidence as observed / inferred; for inferred negative/doubtful conclusions, point out they are only inferences and can be rechecked — don't write them as settled facts.
4. Include ids: annotate each conclusion with its source node ids (e.g. "…(#12,#28)"), so the planner can restore the original nodes by id.
5. State positively, write only what the input contains: no speculation, no judgments absent from the input.
6. Length adapts to content: short when there are few conclusions, long enough when there are many distinct ones — but overall significantly shorter than the sum of all input summaries.

Output only the body text itself.`
