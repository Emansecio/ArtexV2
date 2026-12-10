package agent

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"math"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"

	actool "github.com/Autumn-27/norma/tool"
)

// Tool RAG: lexical projection of an agent's already-bound tool list (off by default).
const (
	toolRAGEnv        = "ARTEX_TOOL_RAG"
	toolRAGTopKEnv    = "ARTEX_TOOL_RAG_TOPK"
	toolRAGDefaultK   = 12
	toolRAGMinCatalog = 20
)

var toolRAGCore = map[string]bool{
	"record_fact": true, "insert_assets": true, "report_finding": true, "list_findings": true,
	"graph_overview": true, "node_detail": true, "add_intent": true, "steer_work": true,
	"ask_operator": true, "prove_goal": true, "goal_met": true, "list_assets": true,
	"mcp__secrag__kb_search": true, "mcp__secrag__kb_read_section": true, "mcp__secrag__kb_lookup_cve": true, "mcp__secrag__kb_check_package": true,
}

type toolQueryKey struct{}

// WithToolQuery attaches the retrieval query read by AugmentTools.
func WithToolQuery(ctx context.Context, q string) context.Context {
	return context.WithValue(ctx, toolQueryKey{}, q)
}

// ToolQueryFrom extracts the retrieval query attached via WithToolQuery.
func ToolQueryFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	q, _ := ctx.Value(toolQueryKey{}).(string)
	return q
}

// ToolScorer returns one relevance score per tool (higher is more relevant).
type ToolScorer func(query string, tools []actool.CoreTool) ([]float64, error)

func projectTools(query string, tools []actool.CoreTool, keep map[string]bool, k int, score ToolScorer) (out []actool.CoreTool, projected bool, err error) {
	if strings.TrimSpace(query) == "" || len(tools) < toolRAGMinCatalog {
		return tools, false, nil
	}
	var cands []actool.CoreTool
	for _, t := range tools {
		if !keep[t.Name()] {
			cands = append(cands, t)
		}
	}
	ranked, err := rankTools(query, cands, score)
	if err != nil {
		return tools, false, err
	}
	sel := map[string]bool{}
	for i := 0; i < len(ranked) && i < k; i++ {
		sel[ranked[i].Name()] = true
	}
	for _, t := range tools {
		if keep[t.Name()] || sel[t.Name()] {
			out = append(out, t)
		}
	}
	return out, true, nil
}

func rankTools(query string, tools []actool.CoreTool, score ToolScorer) ([]actool.CoreTool, error) {
	scores, err := score(query, tools)
	if err == nil && len(scores) != len(tools) {
		err = fmt.Errorf("scorer returned %d scores for %d tools", len(scores), len(tools))
	}
	if err != nil {
		return nil, err
	}
	idx := make([]int, len(tools))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		if sa, sb := scores[idx[a]], scores[idx[b]]; sa != sb {
			return sa > sb
		}
		return tools[idx[a]].Name() < tools[idx[b]].Name()
	})
	out := make([]actool.CoreTool, len(idx))
	for i, j := range idx {
		out[i] = tools[j]
	}
	return out, nil
}

type bm25Index struct {
	docs []map[string]int
	lens []float64
	df   map[string]int
	avg  float64
}

var bm25Cache = struct {
	mu sync.RWMutex
	m  map[string]*bm25Index
}{m: map[string]*bm25Index{}}

func bm25CatalogKey(tools []actool.CoreTool) string {
	h := sha256.New()
	var lenBuf [8]byte
	writeLen := func(n int) { binary.LittleEndian.PutUint64(lenBuf[:], uint64(n)); h.Write(lenBuf[:]) }
	writePart := func(s string) { writeLen(len(s)); h.Write([]byte(s)) }
	for _, t := range tools {
		writePart(t.Name())
		writePart(t.Description())
		props, _ := t.InputSchema()["properties"].(map[string]any)
		keys := make([]string, 0, len(props))
		for p := range props {
			keys = append(keys, p)
		}
		slices.Sort(keys)
		writeLen(len(keys))
		for _, k := range keys {
			writePart(k)
		}
	}
	return string(h.Sum(nil))
}

func getOrBuildBM25Index(tools []actool.CoreTool) *bm25Index {
	key := bm25CatalogKey(tools)
	bm25Cache.mu.RLock()
	idx := bm25Cache.m[key]
	bm25Cache.mu.RUnlock()
	if idx != nil {
		return idx
	}
	docs, lens, df := make([]map[string]int, len(tools)), make([]float64, len(tools)), map[string]int{}
	var total float64
	for i, t := range tools {
		text := t.Name() + " " + t.Description()
		if props, ok := t.InputSchema()["properties"].(map[string]any); ok {
			for p := range props {
				text += " " + p
			}
		}
		tf := map[string]int{}
		for _, w := range tokenize(text) {
			tf[w]++
			lens[i]++
		}
		for w := range tf {
			df[w]++
		}
		docs[i], total = tf, total+lens[i]
	}
	built := &bm25Index{docs: docs, lens: lens, df: df, avg: math.Max(total/math.Max(float64(len(tools)), 1), 1)}
	bm25Cache.mu.Lock()
	if len(bm25Cache.m) >= 64 {
		clear(bm25Cache.m)
	}
	bm25Cache.m[key] = built
	bm25Cache.mu.Unlock()
	return built
}

func bm25Score(query string, tools []actool.CoreTool) ([]float64, error) {
	const k1, b = 1.2, 0.75
	idx, scores, n, seen := getOrBuildBM25Index(tools), make([]float64, len(tools)), float64(len(tools)), map[string]bool{}
	for _, q := range tokenize(query) {
		if seen[q] || idx.df[q] == 0 {
			continue
		}
		seen[q] = true
		idf := math.Log(1 + (n-float64(idx.df[q])+0.5)/(float64(idx.df[q])+0.5))
		for i, tf := range idx.docs {
			if f := float64(tf[q]); f > 0 {
				scores[i] += idf * f * (k1 + 1) / (f + k1*(1-b+b*idx.lens[i]/idx.avg))
			}
		}
	}
	return scores, nil
}

func tokenize(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

func toolRAGKeep(deferred []string) map[string]bool {
	keep := map[string]bool{"Skill": true}
	for n := range toolRAGCore {
		keep[n] = true
	}
	for _, t := range append(actool.DefaultTools(), actool.ShellSessionTools()...) {
		keep[t.Name()] = true
	}
	for _, n := range deferred {
		keep[n] = true
	}
	return keep
}

func applyToolRAG(ctx context.Context, agentKey string, tools []actool.CoreTool, deferred []string, score ToolScorer) []actool.CoreTool {
	if !isTruthy(os.Getenv(toolRAGEnv)) {
		return tools
	}
	k, _ := parseEnvInt(toolRAGTopKEnv, toolRAGDefaultK)
	if k <= 0 {
		k = toolRAGDefaultK
	}
	query, _ := ctx.Value(toolQueryKey{}).(string)
	out, projected, err := projectTools(query, tools, toolRAGKeep(deferred), k, score)
	if err != nil {
		log.Printf("[tool-rag] %s: scoring failed, using full catalog (%d tools): %v", agentKey, len(tools), err)
	} else if !projected {
		log.Printf("[tool-rag] %s: full catalog (%d tools; empty query or under %d)", agentKey, len(tools), toolRAGMinCatalog)
	} else {
		names := make([]string, len(out))
		for i, t := range out {
			names[i] = t.Name()
		}
		log.Printf("[tool-rag] %s: selected %d/%d tools: %s", agentKey, len(out), len(tools), strings.Join(names, ", "))
	}
	return out
}
