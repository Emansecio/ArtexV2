package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Autumn-27/norma/compaction"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	kbToolPrefix           = "mcp__secrag__"
	kbReadSectionToolName  = "mcp__secrag__kb_read_section"
	kbReadDefaultMaxChars  = 5500
	kbReadMinMaxChars      = 500
	kbReadMaxMaxChars      = 6800
	defaultWorkerKBBudget  = 24
	defaultPlannerKBBudget = 15
)

type kbReadKey struct {
	DocID     int64
	SectionID int64
	Offset    int
}

type kbReadRecord struct {
	MaxChars int
	Complete bool
}

// kbReadDedup tracks kb_read_section and repeated identical kb_search /
// kb_lookup_cve / kb_check_package calls within a single active session.
// It is never shared across parallel workers and is reset whenever compaction
// or Clean-Slate Checkpoint drops prior tool outputs from active context.
type kbReadDedup struct {
	mu          sync.Mutex
	seen        map[kbReadKey]kbReadRecord
	seenQueries map[string]struct{}
}

func newKBReadDedup() *kbReadDedup {
	return &kbReadDedup{
		seen:        make(map[kbReadKey]kbReadRecord),
		seenQueries: make(map[string]struct{}),
	}
}

func (d *kbReadDedup) Reset() {
	if d == nil {
		return
	}
	d.mu.Lock()
	clear(d.seen)
	clear(d.seenQueries)
	d.mu.Unlock()
}

func (d *kbReadDedup) hasQuery(key string) bool {
	if d == nil || key == "" {
		return false
	}
	d.mu.Lock()
	_, ok := d.seenQueries[key]
	d.mu.Unlock()
	return ok
}

func (d *kbReadDedup) markQuery(key string) {
	if d == nil || key == "" {
		return
	}
	d.mu.Lock()
	if d.seenQueries == nil {
		d.seenQueries = make(map[string]struct{})
	}
	d.seenQueries[key] = struct{}{}
	d.mu.Unlock()
}

func (d *kbReadDedup) covered(k kbReadKey, reqMaxChars int) bool {
	d.mu.Lock()
	rec, ok := d.seen[k]
	d.mu.Unlock()
	if !ok {
		return false
	}
	return rec.Complete || reqMaxChars <= rec.MaxChars
}

func (d *kbReadDedup) mark(k kbReadKey, reqMaxChars int, complete bool) {
	d.mu.Lock()
	rec := d.seen[k]
	if reqMaxChars > rec.MaxChars {
		rec.MaxChars = reqMaxChars
	}
	if complete {
		rec.Complete = true
	}
	d.seen[k] = rec
	d.mu.Unlock()
}

// attachKBCompactionResetWithBudget resets d on compaction and refunds up to
// a small portion of budget when compaction drops prior KB outputs so re-reading
// cleared sections does not double-charge the KB session budget.
func attachKBCompactionResetWithBudget(cfg *compaction.Config, d *kbReadDedup, budget *kbCallBudget) {
	if cfg == nil {
		return
	}
	prev := cfg.OnCompact
	cfg.OnCompact = func(kind string) {
		if d != nil {
			d.Reset()
		}
		if budget != nil {
			switch kind {
			case "auto", "reactive":
				budget.refundN(4)
			case "micro":
				budget.refundN(2)
			}
		}
		if prev != nil {
			prev(kind)
		}
	}
}

// attachKBCompactionReset resets d whenever MicroCompact or AutoCompact/Reactive
// removes prior tool results from the active API context, preserving any existing
// OnCompact callback.
func attachKBCompactionReset(cfg *compaction.Config, d *kbReadDedup) {
	attachKBCompactionResetWithBudget(cfg, d, nil)
}

// kbCallBudget caps non-deduplicated KB MCP calls within a single intent or
// planning round to prevent runaway KB read loops.
type kbCallBudget struct {
	max  int32
	used atomic.Int32
}

func resolveKBBudget(defaultMax int) int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_KB_MAX_CALLS_PER_SESSION"))
	if raw == "" {
		return defaultMax
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return defaultMax
	}
	if n <= 0 {
		return 0
	}
	return n
}

func newKBCallBudget(maxCalls int) *kbCallBudget {
	if maxCalls <= 0 {
		return nil
	}
	return &kbCallBudget{max: int32(maxCalls)}
}

func (b *kbCallBudget) tryAcquire() (int, bool) {
	if b == nil || b.max <= 0 {
		return 0, true
	}
	for {
		cur := b.used.Load()
		if cur >= b.max {
			return int(b.max), false
		}
		if b.used.CompareAndSwap(cur, cur+1) {
			return int(cur + 1), true
		}
	}
}

func (b *kbCallBudget) refund() {
	b.refundN(1)
}

func (b *kbCallBudget) refundN(n int) {
	if b == nil || b.max <= 0 || n <= 0 {
		return
	}
	delta := int32(n)
	for {
		cur := b.used.Load()
		if cur <= 0 {
			return
		}
		next := cur - delta
		if next < 0 {
			next = 0
		}
		if b.used.CompareAndSwap(cur, next) {
			return
		}
	}
}

var (
	kbRefPairRE   = regexp.MustCompile("`doc_id=(\\d+)`, `section_id=(\\d+)`")
	kbSectionIDRE = regexp.MustCompile("`section_id=(\\d+)`")
)

// kbRefRegistry tracks KB doc_id:section_id pairs observed in planner secrag
// tool outputs across a task so add_intent can reject hallucinated kb_refs.
type kbRefRegistry struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func newKBRefRegistry() *kbRefRegistry {
	return &kbRefRegistry{seen: make(map[string]struct{})}
}

func (r *kbRefRegistry) Observe(text string) {
	if r == nil || text == "" {
		return
	}
	matches := kbRefPairRE.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return
	}
	r.mu.Lock()
	for _, m := range matches {
		if len(m) >= 3 {
			r.seen[m[1]+":"+m[2]] = struct{}{}
			r.seen[m[1]+":0"] = struct{}{}
		}
	}
	r.mu.Unlock()
}

// Seed allowlists persisted doc_id:section_id pairs (e.g. after server restart).
func (r *kbRefRegistry) Seed(refs []string) {
	if r == nil || len(refs) == 0 {
		return
	}
	r.mu.Lock()
	for _, ref := range normalizeKBRefs(refs) {
		docStr, _, ok := strings.Cut(ref, ":")
		if ok {
			r.seen[ref] = struct{}{}
			r.seen[docStr+":0"] = struct{}{}
		}
	}
	r.mu.Unlock()
}

func (r *kbRefRegistry) ObserveDocSections(docID int64, text string) {
	if r == nil || docID <= 0 || text == "" {
		return
	}
	docPrefix := strconv.FormatInt(docID, 10) + ":"
	r.mu.Lock()
	r.seen[docPrefix+"0"] = struct{}{}
	for _, line := range strings.Split(text, "\n") {
		// Skip section_not_found diagnostic lines so missing section_ids are never allowlisted.
		if strings.HasPrefix(line, "- note:") && strings.Contains(line, "was not found in `doc_id=") {
			continue
		}
		for _, m := range kbSectionIDRE.FindAllStringSubmatch(line, -1) {
			if len(m) >= 2 {
				r.seen[docPrefix+m[1]] = struct{}{}
			}
		}
	}
	r.mu.Unlock()
}

func (r *kbRefRegistry) Allows(normRef string) bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	_, ok := r.seen[normRef]
	r.mu.Unlock()
	return ok
}

func wrapDedupKBRead(tools []actool.CoreTool, d *kbReadDedup) []actool.CoreTool {
	return wrapKBTools(tools, d, nil, nil)
}

func wrapKBTools(tools []actool.CoreTool, dedup *kbReadDedup, budget *kbCallBudget, refs *kbRefRegistry) []actool.CoreTool {
	if dedup == nil && budget == nil && refs == nil {
		return tools
	}
	out := slices.Clone(tools)
	for i, t := range out {
		if strings.HasPrefix(t.Name(), kbToolPrefix) {
			out[i] = &kbGuardTool{
				CoreTool: t,
				isRead:   t.Name() == kbReadSectionToolName,
				dedup:    dedup,
				budget:   budget,
				refs:     refs,
			}
		}
	}
	return out
}

type kbGuardTool struct {
	actool.CoreTool
	isRead bool
	dedup  *kbReadDedup
	budget *kbCallBudget
	refs   *kbRefRegistry
}

func parseJSONInt64(raw json.Number) (int64, bool) {
	s := string(raw)
	if s == "" {
		return 0, true
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v, true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f {
		return int64(f), true
	}
	return 0, false
}

func parseKBReadRequest(input json.RawMessage) (kbReadKey, int, bool) {
	var in struct {
		DocID     json.Number `json:"doc_id"`
		SectionID json.Number `json:"section_id"`
		Offset    json.Number `json:"offset"`
		MaxChars  json.Number `json:"max_chars"`
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil {
		return kbReadKey{}, 0, false
	}
	docID, ok := parseJSONInt64(in.DocID)
	if !ok || docID <= 0 {
		return kbReadKey{}, 0, false
	}
	secID, ok := parseJSONInt64(in.SectionID)
	if !ok {
		return kbReadKey{}, 0, false
	}
	off64, ok := parseJSONInt64(in.Offset)
	if !ok {
		return kbReadKey{}, 0, false
	}
	max64, ok := parseJSONInt64(in.MaxChars)
	if !ok {
		return kbReadKey{}, 0, false
	}
	if secID < 0 {
		secID = 0
	}
	if off64 < 0 {
		off64 = 0
	}
	maxChars := int(max64)
	if maxChars <= 0 {
		maxChars = kbReadDefaultMaxChars
	} else if maxChars < kbReadMinMaxChars {
		maxChars = kbReadMinMaxChars
	} else if maxChars > kbReadMaxMaxChars {
		maxChars = kbReadMaxMaxChars
	}
	return kbReadKey{
		DocID:     docID,
		SectionID: secID,
		Offset:    int(off64),
	}, maxChars, true
}

func kbResultText(res actool.Result) string {
	if len(res.Content) == 0 {
		return ""
	}
	if len(res.Content) == 1 {
		return res.Content[0].Text
	}
	var b strings.Builder
	for _, blk := range res.Content {
		if blk.Text != "" {
			b.WriteString(blk.Text)
		}
	}
	return b.String()
}

func isKBReadSoftMiss(text string) bool {
	return strings.HasPrefix(text, "Document/section not found (") ||
		strings.Contains(text, "was not found in `doc_id=") ||
		strings.Contains(text, "is at or past end of content (")
}

func isKBQuerySoftMiss(text string) bool {
	trimmed := strings.TrimSpace(text)
	return strings.HasPrefix(trimmed, "Invalid category ") ||
		strings.HasPrefix(trimmed, "Invalid source ") ||
		strings.HasPrefix(trimmed, "Invalid focus ") ||
		strings.HasPrefix(trimmed, "No knowledge-base matches found") ||
		strings.HasPrefix(trimmed, "No indexed records found") ||
		strings.HasPrefix(trimmed, "Please provide a ") ||
		strings.Contains(trimmed, "No indexed package advisories found")
}

func canonicalKBQueryKey(toolName string, input json.RawMessage) string {
	switch toolName {
	case "mcp__secrag__kb_search":
		var in struct {
			Query    string `json:"query"`
			Category string `json:"category"`
			Source   string `json:"source"`
			Focus    string `json:"focus"`
			TopK     int    `json:"top_k"`
		}
		if json.Unmarshal(input, &in) != nil {
			return ""
		}
		q := strings.ToLower(strings.Join(strings.Fields(in.Query), " "))
		if q == "" {
			return ""
		}
		topK := in.TopK
		if topK <= 0 {
			topK = 5
		}
		return fmt.Sprintf("search|%s|%s|%s|%s|%d",
			q,
			strings.ToLower(strings.TrimSpace(in.Category)),
			strings.ToLower(strings.TrimSpace(in.Source)),
			strings.ToLower(strings.TrimSpace(in.Focus)),
			topK,
		)
	case "mcp__secrag__kb_lookup_cve":
		var in struct {
			CVEID string `json:"cve_id"`
			Limit int    `json:"limit"`
		}
		if json.Unmarshal(input, &in) != nil {
			return ""
		}
		id := strings.ToUpper(strings.TrimSpace(in.CVEID))
		if id == "" {
			return ""
		}
		lim := in.Limit
		if lim <= 0 {
			lim = 6
		}
		return fmt.Sprintf("cve|%s|%d", id, lim)
	case "mcp__secrag__kb_check_package":
		var in struct {
			Package   string `json:"package"`
			Version   string `json:"version"`
			Ecosystem string `json:"ecosystem"`
			Limit     int    `json:"limit"`
		}
		if json.Unmarshal(input, &in) != nil {
			return ""
		}
		pkg := strings.ToLower(strings.TrimSpace(in.Package))
		ver := strings.TrimSpace(in.Version)
		if pkg == "" || ver == "" {
			return ""
		}
		lim := in.Limit
		if lim <= 0 {
			lim = 15
		}
		return fmt.Sprintf("pkg|%s|%s|%s|%d",
			pkg, ver, strings.ToLower(strings.TrimSpace(in.Ecosystem)), lim)
	default:
		return ""
	}
}

func isKBReadTruncated(text string) bool {
	return strings.Contains(text, "[Note: showing chars ") || strings.Contains(text, "[middle omitted")
}

func (t *kbGuardTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var (
		key         kbReadKey
		reqMaxChars int
		parsedOK    bool
		queryKey    string
	)
	if t.isRead {
		key, reqMaxChars, parsedOK = parseKBReadRequest(input)
		if parsedOK && t.dedup != nil && t.dedup.covered(key, reqMaxChars) {
			return actool.Text(fmt.Sprintf(
				"[Already read in this active session context: doc_id=%d, section_id=%d, offset=%d. Reuse the section text above, or pass a different section_id or offset.]",
				key.DocID, key.SectionID, key.Offset,
			)), nil
		}
	} else if t.dedup != nil {
		queryKey = canonicalKBQueryKey(t.Name(), input)
		if queryKey != "" && t.dedup.hasQuery(queryKey) {
			return actool.Text(fmt.Sprintf(
				"[Already executed identical %s in this active session context. Reuse the results above, narrow/broaden your query, or call kb_read_section on a returned doc_id.]",
				t.Name(),
			)), nil
		}
	}
	if t.budget != nil {
		if limit, ok := t.budget.tryAcquire(); !ok {
			return actool.Text(fmt.Sprintf(
				"[KB call budget reached (%d/%d in this run). Proceed with target verification or write findings/facts using what you already retrieved.]",
				limit, limit,
			)), nil
		}
	}
	res, err := t.CoreTool.Call(ctx, input, tc)
	if err != nil || res.IsError {
		if t.budget != nil {
			t.budget.refund()
		}
		return res, err
	}
	text := kbResultText(res)
	softMiss := (t.isRead && isKBReadSoftMiss(text)) || (!t.isRead && isKBQuerySoftMiss(text))
	if softMiss && t.budget != nil {
		t.budget.refund()
	}
	if t.isRead && parsedOK && t.dedup != nil && !softMiss {
		t.dedup.mark(key, reqMaxChars, !isKBReadTruncated(text))
	} else if !t.isRead && queryKey != "" && t.dedup != nil && !softMiss {
		t.dedup.markQuery(queryKey)
	}
	if t.refs != nil {
		if t.isRead && parsedOK && !strings.HasPrefix(text, "Document/section not found (") {
			t.refs.ObserveDocSections(key.DocID, text)
		} else {
			t.refs.Observe(text)
		}
	}
	return res, err
}
