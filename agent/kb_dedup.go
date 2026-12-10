package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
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
	kbReadDefaultMaxChars  = 4000
	kbReadMinMaxChars      = 500
	kbReadMaxMaxChars      = 6800
	defaultWorkerKBBudget  = 24
	defaultPlannerKBBudget = 15
	defaultChatKBBudget    = 24
)

type kbReadKey struct {
	DocID, SectionID int64
	Offset           int
}

type kbReadRecord struct {
	MaxChars int
	Complete bool
}

type kbReadDedup struct {
	mu          sync.Mutex
	seen        map[kbReadKey]kbReadRecord
	seenQueries map[string]struct{}
}

func newKBReadDedup() *kbReadDedup {
	return &kbReadDedup{seen: map[kbReadKey]kbReadRecord{}, seenQueries: map[string]struct{}{}}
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
		d.seenQueries = map[string]struct{}{}
	}
	d.seenQueries[key] = struct{}{}
	d.mu.Unlock()
}

func (d *kbReadDedup) covered(k kbReadKey, reqMaxChars int) bool {
	d.mu.Lock()
	rec, ok := d.seen[k]
	d.mu.Unlock()
	return ok && (rec.Complete || reqMaxChars <= rec.MaxChars)
}

func (d *kbReadDedup) mark(k kbReadKey, reqMaxChars int, complete bool) {
	d.mu.Lock()
	rec := d.seen[k]
	rec.MaxChars = max(rec.MaxChars, reqMaxChars)
	rec.Complete = rec.Complete || complete
	d.seen[k] = rec
	d.mu.Unlock()
}

func attachKBCompactionResetWithBudget(cfg *compaction.Config, d *kbReadDedup, budget *kbCallBudget) {
	if cfg == nil {
		return
	}
	prev := cfg.OnCompact
	cfg.OnCompact = func(kind string) {
		d.Reset()
		if budget != nil {
			switch kind {
			case "auto", "reactive", "noa_reactive", "noa_compress":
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

func attachKBCompactionReset(cfg *compaction.Config, d *kbReadDedup) {
	attachKBCompactionResetWithBudget(cfg, d, nil)
}

type kbCallBudget struct {
	max  int32
	used atomic.Int32
}

func resolveKBBudget(defaultMax int) int {
	n, ok := parseEnvInt("ARTEX_KB_MAX_CALLS_PER_SESSION", defaultMax)
	if ok && n <= 0 {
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

func (b *kbCallBudget) refund() { b.refundN(1) }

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
		if b.used.CompareAndSwap(cur, max(int32(0), cur-delta)) {
			return
		}
	}
}

var (
	kbRefPairRE   = regexp.MustCompile("`doc_id=(\\d+)`, `section_id=(\\d+)`")
	kbSectionIDRE = regexp.MustCompile("`section_id=(\\d+)`")
)

type kbRefRegistry struct {
	mu        sync.Mutex
	seen      map[string]struct{}
	invoked   map[string]struct{}
	onInvoked func(added []string)
}

func newKBRefRegistry() *kbRefRegistry {
	return &kbRefRegistry{seen: map[string]struct{}{}, invoked: map[string]struct{}{}}
}

func (r *kbRefRegistry) SetOnInvoked(fn func(added []string)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.onInvoked = fn
	r.mu.Unlock()
}

func (r *kbRefRegistry) recordInvoked(refs []string) {
	if r == nil || len(refs) == 0 {
		return
	}
	r.mu.Lock()
	if r.invoked == nil {
		r.invoked = map[string]struct{}{}
	}
	var added []string
	for _, raw := range refs {
		ref, ok := normalizeKBRef(raw)
		if !ok {
			continue
		}
		if _, exists := r.invoked[ref]; !exists {
			r.invoked[ref] = struct{}{}
			added = append(added, ref)
		}
	}
	cb := r.onInvoked
	r.mu.Unlock()
	if len(added) > 0 && cb != nil {
		cb(added)
	}
}

func (r *kbRefRegistry) InvokedRefs() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	out := make([]string, 0, len(r.invoked))
	for ref := range r.invoked {
		out = append(out, ref)
	}
	r.mu.Unlock()
	slices.Sort(out)
	return out
}

func (r *kbRefRegistry) Observe(text string) {
	if r == nil || text == "" {
		return
	}
	matches := kbRefPairRE.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return
	}
	inv := make([]string, 0, len(matches))
	r.mu.Lock()
	for _, m := range matches {
		if len(m) >= 3 {
			ref := m[1] + ":" + m[2]
			r.seen[ref], r.seen[m[1]+":0"] = struct{}{}, struct{}{}
			inv = append(inv, ref)
		}
	}
	r.mu.Unlock()
	r.recordInvoked(inv)
}

func (r *kbRefRegistry) Seed(refs []string) {
	if r == nil || len(refs) == 0 {
		return
	}
	r.mu.Lock()
	for _, ref := range normalizeKBRefs(refs) {
		if docStr, _, ok := strings.Cut(ref, ":"); ok {
			r.seen[ref], r.seen[docStr+":0"] = struct{}{}, struct{}{}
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
			out[i] = &kbGuardTool{CoreTool: t, isRead: t.Name() == kbReadSectionToolName, dedup: dedup, budget: budget, refs: refs}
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
	if dec.Decode(&in) != nil {
		return kbReadKey{}, 0, false
	}
	docID, ok1 := parseJSONInt64(in.DocID)
	secID, ok2 := parseJSONInt64(in.SectionID)
	off64, ok3 := parseJSONInt64(in.Offset)
	max64, ok4 := parseJSONInt64(in.MaxChars)
	if !ok1 || docID <= 0 || !ok2 || !ok3 || !ok4 {
		return kbReadKey{}, 0, false
	}
	maxChars := int(max64)
	if maxChars <= 0 {
		maxChars = kbReadDefaultMaxChars
	} else {
		maxChars = min(max(maxChars, kbReadMinMaxChars), kbReadMaxMaxChars)
	}
	return kbReadKey{docID, max(int64(0), secID), int(max(int64(0), off64))}, maxChars, true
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
		b.WriteString(blk.Text)
	}
	return b.String()
}

func isKBReadSoftMiss(text string) bool {
	return strings.HasPrefix(text, "Document/section not found (") ||
		strings.Contains(text, "was not found in `doc_id=") ||
		strings.Contains(text, "is at or past end of content (")
}

func isKBQuerySoftMiss(text string) bool {
	t := strings.TrimSpace(text)
	for _, p := range []string{"Invalid category ", "Invalid source ", "Invalid focus ", "No knowledge-base matches found", "No indexed records found", "Please provide a "} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return strings.Contains(t, "No indexed package advisories found")
}

// Mirrors CATEGORY_ALIASES and FOCUS_ALIASES in tools/secrag-mcp/secrag/server.py
// so semantically identical kb_search calls deduplicate consistently.
var kbCategoryAliases = map[string]string{
	"bounty":           "writeups",
	"bugbounty":        "writeups",
	"bug-bounty":       "writeups",
	"hackerone":        "writeups",
	"reports":          "writeups",
	"whitebox":         "detection",
	"code":             "detection",
	"sast":             "detection",
	"semgrep":          "detection",
	"sigma":            "detection",
	"k8s":              "cloud",
	"kubernetes":       "cloud",
	"aws":              "cloud",
	"gcp":              "cloud",
	"azure":            "cloud",
	"container":        "cloud",
	"active-directory": "ad",
	"kerberos":         "ad",
	"adcs":             "ad",
	"poc":              "exploits",
	"pocs":             "exploits",
	"exploit":          "exploits",
	"metasploit":       "exploits",
	"vulhub":           "exploits",
	"cves":             "cve",
	"advisory":         "cve",
	"advisories":       "cve",
	"ghsa":             "cve",
	"osv":              "cve",
	"package":          "cve",
	"oauth":            "api",
	"oidc":             "api",
	"graphql":          "api",
	"grpc":             "api",
	"waf":              "web",
	"bypass":           "web",
	"http":             "web",
	"llm":              "web",
	"ai":               "web",
	"ios":              "mobile",
	"android":          "mobile",
	"apk":              "mobile",
	"ipa":              "mobile",
	"deeplink":         "mobile",
}

var kbFocusAliases = map[string]string{
	"bugbounty":        "bounty",
	"bug-bounty":       "bounty",
	"bb":               "bounty",
	"writeup":          "bounty",
	"writeups":         "bounty",
	"code":             "whitebox",
	"sast":             "whitebox",
	"audit":            "whitebox",
	"source":           "whitebox",
	"semgrep":          "whitebox",
	"pentest":          "exploit",
	"redteam":          "exploit",
	"poc":              "exploit",
	"pocs":             "exploit",
	"rce":              "exploit",
	"k8s":              "cloud",
	"kubernetes":       "cloud",
	"aws":              "cloud",
	"gcp":              "cloud",
	"azure":            "cloud",
	"active-directory": "ad",
	"kerberos":         "ad",
	"android":          "mobile",
	"ios":              "mobile",
	"waf":              "bypass",
	"filter":           "bypass",
	"cves":             "cve",
	"advisory":         "cve",
	"advisories":       "cve",
	"all":              "",
	"any":              "",
	"general":          "",
}

func normalizeKBCategory(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if canon, ok := kbCategoryAliases[s]; ok {
		return canon
	}
	return s
}

func normalizeKBFocus(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if canon, ok := kbFocusAliases[s]; ok {
		return canon
	}
	return s
}

func canonicalKBQueryKey(toolName string, input json.RawMessage) string {
	switch toolName {
	case "mcp__secrag__kb_search":
		var in struct {
			Query, Category, Source, Focus string
			TopK                           int `json:"top_k"`
		}
		if json.Unmarshal(input, &in) != nil {
			return ""
		}
		q := strings.ToLower(strings.Join(strings.Fields(in.Query), " "))
		if q == "" {
			return ""
		}
		if in.TopK <= 0 {
			in.TopK = 5
		}
		return fmt.Sprintf("search|%s|%s|%s|%s|%d", q, normalizeKBCategory(in.Category),
			strings.ToLower(strings.TrimSpace(in.Source)), normalizeKBFocus(in.Focus), in.TopK)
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
		if in.Limit <= 0 {
			in.Limit = 6
		}
		return fmt.Sprintf("cve|%s|%d", id, in.Limit)
	case "mcp__secrag__kb_check_package":
		var in struct {
			Package, Version, Ecosystem string
			Limit                       int `json:"limit"`
		}
		if json.Unmarshal(input, &in) != nil {
			return ""
		}
		pkg, ver := strings.ToLower(strings.TrimSpace(in.Package)), strings.TrimSpace(in.Version)
		if pkg == "" || ver == "" {
			return ""
		}
		if in.Limit <= 0 {
			in.Limit = 15
		}
		return fmt.Sprintf("pkg|%s|%s|%s|%d", pkg, ver, strings.ToLower(strings.TrimSpace(in.Ecosystem)), in.Limit)
	}
	return ""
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
		if key, reqMaxChars, parsedOK = parseKBReadRequest(input); parsedOK && t.dedup != nil && t.dedup.covered(key, reqMaxChars) {
			return actool.Text(fmt.Sprintf("[Already read in this active session context: doc_id=%d, section_id=%d, offset=%d. Reuse the section text above, or pass a different section_id or offset.]", key.DocID, key.SectionID, key.Offset)), nil
		}
	} else if t.dedup != nil {
		if queryKey = canonicalKBQueryKey(t.Name(), input); queryKey != "" && t.dedup.hasQuery(queryKey) {
			return actool.Text(fmt.Sprintf("[Already executed identical %s in this active session context. Reuse the results above, narrow/broaden your query, or call kb_read_section on a returned doc_id.]", t.Name())), nil
		}
	}
	if t.budget != nil {
		if limit, ok := t.budget.tryAcquire(); !ok {
			return actool.Text(fmt.Sprintf("[KB call budget reached (%d/%d in this run). Proceed with target verification or write findings/facts using what you already retrieved.]", limit, limit)), nil
		}
	}
	res, err := t.CoreTool.Call(ctx, input, tc)
	if err != nil || res.IsError {
		t.budget.refund()
		return res, err
	}
	text := kbResultText(res)
	softMiss := (t.isRead && isKBReadSoftMiss(text)) || (!t.isRead && isKBQuerySoftMiss(text))
	if softMiss {
		t.budget.refund()
	} else if t.dedup != nil {
		if t.isRead && parsedOK {
			t.dedup.mark(key, reqMaxChars, !isKBReadTruncated(text))
		} else if !t.isRead && queryKey != "" {
			t.dedup.markQuery(queryKey)
		}
	}
	if t.refs != nil {
		if t.isRead && parsedOK && !strings.HasPrefix(text, "Document/section not found (") {
			t.refs.ObserveDocSections(key.DocID, text)
			t.refs.recordInvoked([]string{strconv.FormatInt(key.DocID, 10) + ":" + strconv.FormatInt(key.SectionID, 10)})
		} else {
			t.refs.Observe(text)
		}
	}
	return res, err
}
