package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func normalizeDirection(summary string) string {
	var b strings.Builder
	digit := false
	for _, r := range strings.ToLower(strings.Join(strings.Fields(summary), " ")) {
		if r >= '0' && r <= '9' {
			if !digit {
				b.WriteByte('#')
			}
			digit = true
			continue
		}
		digit = false
		b.WriteRune(r)
	}
	return b.String()
}

const stagnationMinRepeats = 3

func extractNodeAssetIDs(payload map[string]any, anchorIDs []int64) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || s == "<nil>" || s == "0" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, id := range anchorIDs {
		if id > 0 {
			add(strconv.FormatInt(id, 10))
		}
	}
	collectIDs := func(v any) {
		switch x := v.(type) {
		case []any:
			for _, item := range x {
				switch n := item.(type) {
				case float64:
					if n > 0 {
						add(fmt.Sprintf("%.0f", n))
					}
				case json.Number:
					if id, err := n.Int64(); err == nil && id > 0 {
						add(strconv.FormatInt(id, 10))
					}
				default:
					add(fmt.Sprint(item))
				}
			}
		case string:
			add(x)
		case float64:
			if x > 0 {
				add(fmt.Sprintf("%.0f", x))
			}
		}
	}
	if tg, ok := payload["asset_ids"]; ok && tg != nil {
		collectIDs(tg)
	} else if tg, ok := payload["target_ids"]; ok && tg != nil {
		collectIDs(tg)
	} else if tg, ok := payload["target_id"]; ok && tg != nil {
		collectIDs(tg)
	}
	return out
}

func extractVulnClasses(text string) []string {
	low := strings.ToLower(text)
	if strings.TrimSpace(low) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range stagnationVulnMarkers {
		if strings.Contains(low, m.needle) && !seen[m.canon] {
			seen[m.canon] = true
			out = append(out, m.canon)
		}
	}
	return out
}

func sharesAnyKey(a, b map[string]bool) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

func directionTokens(s string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Fields(strings.ToLower(s)) {
		tok := strings.Trim(f, ".,:;!?()[]{}\"'`")
		if len(tok) >= 4 {
			out[tok] = true
		}
	}
	return out
}

func detectStagnation(done, findings []*db.Node) []map[string]any {
	return detectStagnationScoped(done, findings, nil, nil)
}

func detectStagnationScoped(done, findings []*db.Node, nodeAssets map[int64][]int64, yields map[int64][]int64) []map[string]any {
	type dir struct {
		firstID     int64
		repeats     int
		summary     string
		intentIDs   map[int64]bool
		assetIDs    map[string]bool
		vulnClasses map[string]bool
		tokens      map[string]bool
	}
	dirs := map[string]*dir{}
	var order []string
	recordDir := func(fp, summary string, nodeID int64, assetIDs []string, vcs []string) {
		if fp == "" {
			return
		}
		d, ok := dirs[fp]
		if !ok {
			d = &dir{
				firstID:     nodeID,
				summary:     summary,
				intentIDs:   map[int64]bool{},
				assetIDs:    map[string]bool{},
				vulnClasses: map[string]bool{},
				tokens:      map[string]bool{},
			}
			dirs[fp] = d
			order = append(order, fp)
		}
		if nodeID < d.firstID {
			d.firstID, d.summary = nodeID, summary
		}
		d.repeats++
		d.intentIDs[nodeID] = true
		for _, aid := range assetIDs {
			d.assetIDs[aid] = true
		}
		for _, vc := range vcs {
			d.vulnClasses[vc] = true
		}
		for tok := range directionTokens(summary) {
			d.tokens[tok] = true
		}
	}
	for _, n := range done {
		var payload map[string]any
		_ = json.Unmarshal(n.Payload, &payload)
		summ, _ := payload["summary"].(string)
		text, _ := payload["text"].(string)
		assetIDs := extractNodeAssetIDs(payload, nodeAssets[n.ID])
		vcs := extractVulnClasses(summ + " " + text)
		if strings.TrimSpace(summ) != "" {
			if fp := normalizeDirection(summ); fp != "" {
				recordDir("text:"+fp, summ, n.ID, assetIDs, vcs)
			}
		}
		for _, sem := range extractIntentAssetVulnKeysWithAnchors(payload, summ, nodeAssets[n.ID]) {
			recordDir("sem:"+sem.key, sem.label, n.ID, []string{sem.assetID}, []string{sem.vc})
		}
	}
	type findingInfo struct {
		id       int64
		assetIDs map[string]bool
		vcs      map[string]bool
		tokens   map[string]bool
	}
	fInfos := make([]findingInfo, 0, len(findings))
	for _, f := range findings {
		if f == nil {
			continue
		}
		var fp map[string]any
		_ = json.Unmarshal(f.Payload, &fp)
		fSum, _ := fp["summary"].(string)
		fName, _ := fp["name"].(string)
		fVC, _ := fp["vulnclass"].(string)
		aSet := map[string]bool{}
		for _, aid := range extractNodeAssetIDs(fp, nodeAssets[f.ID]) {
			aSet[aid] = true
		}
		vcSet := map[string]bool{}
		for _, vc := range extractVulnClasses(fVC + " " + fName + " " + fSum) {
			vcSet[vc] = true
		}
		fInfos = append(fInfos, findingInfo{
			id:       f.ID,
			assetIDs: aSet,
			vcs:      vcSet,
			tokens:   directionTokens(fName + " " + fSum),
		})
	}
	directYielded := map[int64]map[int64]bool{}
	for srcID, dstIDs := range yields {
		m := map[int64]bool{}
		for _, dst := range dstIDs {
			m[dst] = true
		}
		directYielded[srcID] = m
	}

	var out []map[string]any
	seenLabels := map[string]bool{}
	for _, fp := range order {
		d := dirs[fp]
		if d.repeats < stagnationMinRepeats {
			continue
		}
		produced := false
		for _, fi := range fInfos {
			if fi.id <= d.firstID {
				continue
			}
			// Direct yield from an intent in this stagnated group always counts.
			yieldedByGroup := false
			for iid := range d.intentIDs {
				if directYielded[iid][fi.id] {
					yieldedByGroup = true
					break
				}
			}
			if yieldedByGroup {
				produced = true
				break
			}
			// Filter by asset_ids when both group and finding carry assets.
			if len(d.assetIDs) > 0 && len(fi.assetIDs) > 0 {
				if !sharesAnyKey(d.assetIDs, fi.assetIDs) {
					continue
				}
				if len(d.vulnClasses) > 0 && len(fi.vcs) > 0 && !sharesAnyKey(d.vulnClasses, fi.vcs) {
					continue
				}
				produced = true
				break
			}
			// Fallback: match by vuln class or shared direction tokens when unanchored.
			if len(d.vulnClasses) > 0 && len(fi.vcs) > 0 && sharesAnyKey(d.vulnClasses, fi.vcs) {
				if len(d.assetIDs) == 0 || sharesAnyKey(d.tokens, fi.tokens) {
					produced = true
					break
				}
				continue
			}
			if len(d.assetIDs) == 0 && sharesAnyKey(d.tokens, fi.tokens) {
				produced = true
				break
			}
		}
		if produced {
			continue
		}
		if seenLabels[d.summary] {
			continue
		}
		seenLabels[d.summary] = true
		out = append(out, map[string]any{"direction": d.summary, "repeats": d.repeats, "since": d.firstID})
		if len(out) >= 3 {
			break
		}
	}
	return out
}

type semanticStagnationKey struct {
	key     string
	label   string
	assetID string
	vc      string
}

var stagnationVulnMarkers = []struct {
	needle string
	canon  string
}{
	{"sqli", "sqli"}, {"sql injection", "sqli"},
	{"xss", "xss"}, {"cross-site scripting", "xss"},
	{"idor", "idor"}, {"bola", "idor"}, {"broken object", "idor"},
	{"bfla", "bfla"}, {"broken function", "bfla"},
	{"ssrf", "ssrf"}, {"ssti", "ssti"}, {"template injection", "ssti"},
	{"xxe", "xxe"}, {"csrf", "csrf"}, {"rce", "rce"}, {"command injection", "rce"},
	{"lfi", "lfi"}, {"path traversal", "lfi"},
	{"jwt", "jwt"}, {"graphql", "graphql"}, {"auth bypass", "auth_bypass"}, {"auth_bypass", "auth_bypass"},
	{"race condition", "race"}, {"toctou", "race"},
}

func extractIntentAssetVulnKeys(payload map[string]any, summary string) []semanticStagnationKey {
	return extractIntentAssetVulnKeysWithAnchors(payload, summary, nil)
}

func extractIntentAssetVulnKeysWithAnchors(payload map[string]any, summary string, anchorIDs []int64) []semanticStagnationKey {
	text, _ := payload["text"].(string)
	combined := strings.ToLower(summary + " " + text)
	if strings.TrimSpace(combined) == "" {
		return nil
	}
	vcs := extractVulnClasses(combined)
	if len(vcs) == 0 {
		return nil
	}
	assetIDs := extractNodeAssetIDs(payload, anchorIDs)
	if len(assetIDs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []semanticStagnationKey
	for _, aid := range assetIDs {
		for _, vc := range vcs {
			k := aid + ":" + vc
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, semanticStagnationKey{
				key:     k,
				label:   fmt.Sprintf("asset #%s (%s)", aid, vc),
				assetID: aid,
				vc:      vc,
			})
		}
	}
	return out
}

func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			inheritedMap(m, n.SourceTaskID)
		}
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys
		}
		if mode, ok := p["mode"].(string); ok {
			if norm := NormalizeIntentMode(mode); norm != "" {
				m["mode"] = norm
			}
		}
		out = append(out, m)
	}
	return out
}

func indexEdges(edges []db.Edge) (parentsOf, yieldsOf, coversOf map[int64][]int64, factFrom map[int64]int64) {
	parentsOf, yieldsOf, coversOf, factFrom = map[int64][]int64{}, map[int64][]int64{}, map[int64][]int64{}, map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns:
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields:
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		case db.RelCovers:
			coversOf[e.From] = append(coversOf[e.From], e.To)
		}
	}
	return parentsOf, yieldsOf, coversOf, factFrom
}

// TrafficSurfaceRoute summarizes a deduplicated endpoint template in captured task traffic.
type TrafficSurfaceRoute struct {
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	Statuses    []int  `json:"statuses,omitempty"`
	Hits        int    `json:"hits,omitempty"`
	SampleID    string `json:"sample_id,omitempty"`
}

// TrafficSurfaceSummary is the compact traffic surface snapshot exposed in graph_overview.
type TrafficSurfaceSummary struct {
	Hosts           []string              `json:"hosts,omitempty"`
	UniqueTemplates int                   `json:"unique_templates,omitempty"`
	Routes          []TrafficSurfaceRoute `json:"routes,omitempty"`
}

// TrafficSessionSummary is a secret-free summary of a task auth profile for graph_overview.
type TrafficSessionSummary struct {
	Name   string `json:"name"`
	Role   string `json:"role,omitempty"`
	Domain string `json:"domain,omitempty"`
	Status string `json:"status,omitempty"`
}

// TrafficOOBInteraction summarizes an unconsumed out-of-band callback for graph_overview.
type TrafficOOBInteraction struct {
	CorrID          string `json:"corr_id"`
	Protocol        string `json:"protocol,omitempty"`
	OriginTrafficID string `json:"origin_traffic_id,omitempty"`
	Param           string `json:"param,omitempty"`
	VulnClass       string `json:"vuln_class,omitempty"`
	Summary         string `json:"summary,omitempty"`
	ReceivedAt      string `json:"received_at,omitempty"`
}

// TrafficOOBOverview summarizes unconsumed OOB interactions in graph_overview.
type TrafficOOBOverview struct {
	UnconsumedCount int                     `json:"unconsumed_count"`
	Recent          []TrafficOOBInteraction `json:"recent,omitempty"`
}

// TrafficRewritesOverview summarizes active task-scoped rewrite rules and tamper hooks.
type TrafficRewritesOverview struct {
	Count       int      `json:"count"`
	Names       []string `json:"names,omitempty"`
	TripNotices []string `json:"trip_notices,omitempty"`
}

// ExploitChainCandidate summarizes a ranked pair of findings that share mutated
// state or compose primitives into a higher-impact exploit chain (secret-free metadata only).
type ExploitChainCandidate struct {
	FindingAID       int64    `json:"finding_a_id"`
	FindingBID       int64    `json:"finding_b_id"`
	FindingANodeID   int64    `json:"finding_a_node_id,omitempty"`
	FindingBNodeID   int64    `json:"finding_b_node_id,omitempty"`
	FindingAClass    string   `json:"finding_a_class,omitempty"`
	FindingBClass    string   `json:"finding_b_class,omitempty"`
	FindingASeverity string   `json:"finding_a_severity,omitempty"`
	FindingBSeverity string   `json:"finding_b_severity,omitempty"`
	FindingATitle    string   `json:"finding_a_title,omitempty"`
	FindingBTitle    string   `json:"finding_b_title,omitempty"`
	SharedState      []string `json:"shared_state,omitempty"`
	Composition      string   `json:"composition,omitempty"`
	Rationale        string   `json:"rationale,omitempty"`
	Score            int      `json:"score"`
}

// TrafficEgressHealth summarizes a degraded/throttled/quarantined host for graph_overview.
type TrafficEgressHealth struct {
	Host             string  `json:"host"`
	Status           string  `json:"status"` // "quarantined" | "throttled" | "backoff"
	WAFVendor        string  `json:"waf_vendor,omitempty"`
	CurLimit         int     `json:"cur_limit,omitempty"`
	MaxLimit         int     `json:"max_limit,omitempty"`
	Rate403          float64 `json:"rate_403,omitempty"`
	Rate429          float64 `json:"rate_429,omitempty"`
	CooldownSec      int     `json:"cooldown_sec,omitempty"`
	QuarantineReason string  `json:"quarantine_reason,omitempty"`
}

// SurfaceMemoryAdvisoryItem is one historical surface observation for a single company.
type SurfaceMemoryAdvisoryItem struct {
	Host       string `json:"host"`
	Endpoint   string `json:"endpoint"`
	Method     string `json:"method"`
	AuthRole   string `json:"auth_role"`
	Summary    string `json:"summary,omitempty"`
	LastSeenAt string `json:"last_seen_at"`
}

// SurfaceMemoryAdvisory carries read-only cross-task company surface memory into graph_overview.
// SuppressTests and MarksClean are always false: advisory memory never marks endpoints clean
// or suppresses security tests.
type SurfaceMemoryAdvisory struct {
	CompanyID     int64                       `json:"company_id"`
	ReadOnly      bool                        `json:"read_only"`
	AdvisoryOnly  bool                        `json:"advisory_only"`
	SuppressTests bool                        `json:"suppress_tests"`
	MarksClean    bool                        `json:"marks_clean"`
	Policy        string                      `json:"policy"`
	Notice        string                      `json:"notice"`
	TTLDays       int                         `json:"ttl_days"`
	Entries       []SurfaceMemoryAdvisoryItem `json:"entries"`
}

// TrafficAnalyzerStats summarizes passive analyzer throughput and drops for graph_overview.
type TrafficAnalyzerStats struct {
	Enqueued       int64 `json:"enqueued"`
	Analyzed       int64 `json:"analyzed"`
	SignalsEmitted int64 `json:"signals_emitted"`
	Dropped        int64 `json:"dropped,omitempty"`
	Timeouts       int64 `json:"timeouts,omitempty"`
	DedupHits      int64 `json:"dedup_hits,omitempty"`
}

// TrafficOverviewData carries optional runtime traffic suite summaries injected by server/.
// Empty/zero fields are omitted from graph_overview.
type TrafficOverviewData struct {
	SurfaceSummary       *TrafficSurfaceSummary   `json:"traffic_surface_summary,omitempty"`
	Sessions             []TrafficSessionSummary  `json:"traffic_sessions,omitempty"`
	OOB                  *TrafficOOBOverview      `json:"oob_interactions,omitempty"`
	ActiveRewrites       *TrafficRewritesOverview `json:"active_task_rewrites,omitempty"`
	ChainCandidates      []ExploitChainCandidate  `json:"chain_candidates,omitempty"`
	EgressHealth         []TrafficEgressHealth    `json:"egress_health,omitempty"`
	CompanySurfaceMemory *SurfaceMemoryAdvisory   `json:"company_surface_memory,omitempty"`
	AnalyzerStats        *TrafficAnalyzerStats    `json:"traffic_analyzer_stats,omitempty"`
	GuardAttributions    map[string]int           `json:"guard_attributions,omitempty"`
}

// TrafficOverviewProvider supplies live traffic suite summaries for a task without coupling agent/ to traffic/ or server/.
type TrafficOverviewProvider func(ctx context.Context, taskID int64) TrafficOverviewData

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
type ToolSet struct {
	findingRecorder     FindingRecorder
	as                  *db.AssetStore
	cs                  *db.CompanyStore
	ts                  *db.ExplorationStore
	worker              string
	taskID              int64
	coverageDisabled    bool
	workBase            string
	ownerNode           int64
	mu                  sync.Mutex
	GoalMet             bool
	Reason              string
	writes              WriteCounts
	plannerIntentsAdded int
	kbRefAllow          func(string) bool
	kbDisabled          bool
	killWork            func(intentID int64) error
	steerWork           func(intentID int64, msg string) error
	enrich              EnrichTrigger
	notify              func()
	notifyFinding       func(intentID int64, summary string)
	resumeTask          func()
	notifyGoal          func(texts []string)
	notifyHint          func(origin string, texts []string)
	onIntentCreated     func()
	trafficOverview     TrafficOverviewProvider
	stagnationKB        func(context.Context, string) []string
	bountyEligibleHost  func(string) bool
	onTechDiscovered    func(taskID, assetID int64, technologies []string)
}

func (t *ToolSet) SetOnIntentCreated(fn func())                          { t.onIntentCreated = fn }
func (t *ToolSet) SetTrafficOverviewProvider(fn TrafficOverviewProvider) { t.trafficOverview = fn }
func (t *ToolSet) SetStagnationKBProvider(fn func(context.Context, string) []string) {
	t.stagnationKB = fn
}
func (t *ToolSet) SetBountyEligibleHost(fn func(string) bool) { t.bountyEligibleHost = fn }
func (t *ToolSet) SetOnTechDiscovered(fn func(taskID, assetID int64, technologies []string)) {
	t.onTechDiscovered = fn
}
func (t *ToolSet) SetNotifyGoal(fn func([]string))         { t.notifyGoal = fn }
func (t *ToolSet) SetNotifyHint(fn func(string, []string)) { t.notifyHint = fn }
func (t *ToolSet) SetResumeTask(fn func())                 { t.resumeTask = fn }
func (t *ToolSet) SetNotify(fn func())                     { t.notify = fn }
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }
func (t *ToolSet) SetTaskID(id int64)                      { t.taskID = id }
func (t *ToolSet) SetCoverageEnabled(enabled bool)         { t.coverageDisabled = !enabled }
func (t *ToolSet) CoverageDisabled() bool                  { return t.coverageDisabled }
func (t *ToolSet) SetEnrich(e EnrichTrigger)               { t.enrich = e }
func (t *ToolSet) SetOwnerNode(id int64)                   { t.ownerNode = id }
func (t *ToolSet) SetWorkBase(base string)                 { t.workBase = base }
func (t *ToolSet) SetKBRefValidator(fn func(string) bool)  { t.kbRefAllow = fn }
func (t *ToolSet) SetKBEnabled(enabled bool)               { t.kbDisabled = !enabled }
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }
func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// EnrichTrigger is the enrichment engine seen from the tool layer.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(ctx context.Context, id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run by node kind.
type WriteCounts struct{ Facts, Assets, Findings, Coverage int }

func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings + w.Coverage }
func (w WriteCounts) String() string {
	return fmt.Sprintf("facts=%d assets=%d findings=%d coverage=%d", w.Facts, w.Assets, w.Findings, w.Coverage)
}

func (t *ToolSet) Writes() WriteCounts {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.writes
}

func (t *ToolSet) GoalStatus() (bool, string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.GoalMet, t.Reason
}

var coverageOnlyTools = map[string]bool{"list_untested_assets": true, "record_coverage": true}

// DropCoverageTools removes coverage-only tools when coverage is disabled.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if !coverageOnlyTools[tool.Name()] {
			out = append(out, tool)
		}
	}
	return out
}

func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	req := make([]string, 0, len(required))
	for _, r := range required {
		if strings.TrimSpace(r) != "" {
			req = append(req, r)
		}
	}
	if len(req) > 0 {
		m["required"] = req
	}
	return m
}
func str(desc string) map[string]any  { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any { return map[string]any{"type": "integer", "description": desc} }
func idp(desc string) map[string]any  { return map[string]any{"type": "integer", "description": desc} }
func arr(desc string, items map[string]any) map[string]any {
	return map[string]any{"type": "array", "description": desc, "items": items}
}
func intArr(desc string) map[string]any { return arr(desc, map[string]any{"type": "integer"}) }
func strArr(desc string) map[string]any { return arr(desc, map[string]any{"type": "string"}) }
func objArr(desc string) map[string]any { return arr(desc, map[string]any{"type": "object"}) }
func enumStr(desc string, vals ...string) map[string]any {
	return map[string]any{"type": "string", "enum": vals, "description": desc}
}

func jsonTool[In any](fn func(context.Context, In) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a In
		_ = json.Unmarshal(in, &a)
		return fn(ctx, a)
	}
}

func strictJSONTool[In any](prefix string, fn func(context.Context, In) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a In
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(prefix + err.Error()), nil
		}
		return fn(ctx, a)
	}
}

func batchOrSingle[T any](items []T, single T) ([]T, bool) {
	if len(items) > 0 {
		return items, true
	}
	return []T{single}, false
}

func batchIDResult(batch bool, ids []int64, errs map[string]string, singleFmt string) (actool.Result, error) {
	if !batch {
		if e, bad := errs["0"]; bad {
			return actool.Errorf(e), nil
		}
		return actool.Text(fmt.Sprintf(singleFmt, ids[0])), nil
	}
	out := map[string]any{"ids": ids}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	return jsonResult(out)
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return buildWriteTool(name, desc, schema, false, run)
}

func writeRawTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return buildWriteTool(name, desc, schema, true, run)
}

func buildWriteTool(name, desc string, schema map[string]any, raw bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema, RawInput: raw,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpToolRaw(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeRawTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " requires a task context (exploration graph): the current agent is not running inside a task, so the task's exploration graph is unavailable and this tool cannot be used. Use it inside a task, or switch to a cross-task read tool that takes a task_id (get_task_node_detail / list_task_findings / get_task_graph etc.)."), nil
		}
		return run(ctx, in)
	}
}

func (t *ToolSet) requireIntent(raw json.RawMessage, withSources bool) (int64, *db.Node, *actool.Result) {
	id := pid(raw)
	if id <= 0 {
		r := actool.Errorf("intent_id is required")
		return 0, nil, &r
	}
	var (
		n   *db.Node
		err error
	)
	if withSources {
		n, err = t.ts.GetNodeWithSources(id)
		if err != nil {
			r := actool.Errorf(err.Error())
			return 0, nil, &r
		}
		if n == nil || n.Kind != db.KindIntent {
			r := actool.Errorf("intent_id does not belong to this task or its directly related tasks")
			return 0, nil, &r
		}
	} else {
		n, err = t.ts.GetNode(id)
		if err != nil || n == nil || n.Kind != db.KindIntent {
			r := actool.Errorf("intent_id must be an intent of this task (related-task intents are read-only)")
			return 0, nil, &r
		}
	}
	return id, n, nil
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(Exploration graph) distilled situational summary: goals, frontier (open/running/recent_done intents), findings, facts, coverage, and hints (strategic hints from the human/main agent — must be incorporated when generating intents). Call it first when planning.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewDataCtx(ctx))
		})
}

type overviewCacheEntry struct {
	fp        string
	data      map[string]any
	createdAt time.Time
}

var overviewCache = struct {
	mu     sync.Mutex
	m      map[string]overviewCacheEntry
	flight flightGroup[map[string]any]
}{m: map[string]overviewCacheEntry{}}

func lookupOverviewCache(cacheKey, fp string) (map[string]any, bool) {
	overviewCache.mu.Lock()
	defer overviewCache.mu.Unlock()
	if ent, ok := overviewCache.m[cacheKey]; ok && ent.fp == fp && time.Since(ent.createdAt) < 15*time.Second {
		return maps.Clone(ent.data), true
	}
	return nil, false
}

func (t *ToolSet) graphOverviewData() map[string]any {
	return t.graphOverviewDataCtx(context.Background())
}

func (t *ToolSet) graphOverviewDataCtx(ctx context.Context) map[string]any {
	if ctx == nil {
		ctx = context.Background()
	}
	var cacheKey, fp string
	if t.ts != nil {
		srcs, serr := t.ts.DirectSourceStores()
		if serr == nil && len(srcs) == 0 {
			if gv := t.ts.GraphVersion(); gv > 0 {
				fp = fmt.Sprintf("gv:%d", gv)
				cacheKey = fmt.Sprintf("%d:%d:%v:%v:%v:%v:%v", t.ts.ID(), t.taskID, t.coverageDisabled, t.as != nil, t.kbDisabled, t.trafficOverview != nil, t.bountyEligibleHost != nil)
			}
		}
		if fp == "" {
			if sfp, ferr := t.ts.OverviewFingerprint(); ferr == nil && sfp != "" {
				fp = fmt.Sprintf("%s|gv:%d", sfp, t.ts.GraphVersion())
				var kb strings.Builder
				fmt.Fprintf(&kb, "%d:%d:%v:%v:%v:%v:%v", t.ts.ID(), t.taskID, t.coverageDisabled, t.as != nil, t.kbDisabled, t.trafficOverview != nil, t.bountyEligibleHost != nil)
				if serr == nil {
					for _, src := range srcs {
						sfp2, _ := src.Store.OverviewFingerprint()
						fmt.Fprintf(&kb, "|%d:%s", src.Task.TaskID, sfp2)
					}
				}
				cacheKey = kb.String()
			}
		}
		if cacheKey != "" {
			if cp, ok := lookupOverviewCache(cacheKey, fp); ok {
				return cp
			}
			res, _ := overviewCache.flight.Do(cacheKey+"@"+fp, func() (map[string]any, error) {
				if cp, ok := lookupOverviewCache(cacheKey, fp); ok {
					return cp, nil
				}
				return t.computeGraphOverviewDataCtx(ctx, cacheKey, fp), nil
			})
			return maps.Clone(res)
		}
	}
	return t.computeGraphOverviewDataCtx(ctx, "", "")
}

func (t *ToolSet) computeGraphOverviewData(cacheKey, fp string) map[string]any {
	return t.computeGraphOverviewDataCtx(context.Background(), cacheKey, fp)
}

func (t *ToolSet) computeGraphOverviewDataCtx(ctx context.Context, cacheKey, fp string) map[string]any {
	if ctx == nil {
		ctx = context.Background()
	}
	const openIntentsCap, coldDigestsCap = 30, 15
	var (
		goals, hints, fr, allIntents, vulnNodes, factNodes []*db.Node
		edges                                              []db.Edge
		covered                                            map[int64]int64
		hotAtRend                                          map[int64]bool
		doneTotal, openTotal                               int
		hasDoneTot, hasOpenTot, hasRoot, hasCov, hasHosts  bool
		cds, related, creds                                []map[string]any
		cdMore                                             []int64
		rootDesc, rootGoal                                 string
		covStats                                           *db.Coverage
		covLedger                                          *db.CoverageLedger
		hosts                                              []string
		passiveSig                                         []db.PassiveSignal
		techHints                                          []TechKBHint
		trafficData                                        TrafficOverviewData
		nodeAssets                                         map[int64][]int64
	)
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	run := func(fn func()) {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			fn()
		}()
	}
	if t.ts != nil {
		run(func() {
			cg, _, rawNodes, rawEdges, err := loadColdGraphWithRaw(t.ts)
			if err != nil {
				return
			}
			hotAtRend = cg.hotSet()
			if len(rawEdges) > 5000 {
				edges = rawEdges[:5000]
			} else {
				edges = rawEdges
			}
			_, _, memberOf, _ := indexEdges(rawEdges)
			cds, cdMore = coldDigestsRecent(t.ts, coldDigestsCap, memberOf)
			for i := len(rawNodes) - 1; i >= 0; i-- {
				n := rawNodes[i]
				switch n.Kind {
				case db.KindGoal:
					if len(goals) < 100 {
						goals = append(goals, n)
					}
				case db.KindHint:
					if len(hints) < 50 {
						hints = append(hints, n)
					}
				case db.KindIntent:
					if len(allIntents) < 300 {
						allIntents = append(allIntents, n)
					}
				case db.KindFinding:
					if len(vulnNodes) < 1000 {
						vulnNodes = append(vulnNodes, n)
					}
				case db.KindFact:
					if len(factNodes) < 1000 {
						factNodes = append(factNodes, n)
					}
				}
			}
		})
		run(func() { covered, _ = t.ts.CoveredMembers() })
		run(func() { fr, _ = t.ts.Frontier(openIntentsCap) })
		run(func() {
			if dt, err := t.ts.CountFinishedIntents(); err == nil {
				doneTotal, hasDoneTot = dt, true
			}
		})
		run(func() {
			if fo, err := t.ts.CountOpenIntents(); err == nil {
				openTotal, hasOpenTot = fo, true
			}
		})
		run(func() {
			if d, g, err := t.ts.Root(); err == nil {
				rootDesc, rootGoal, hasRoot = d, g, true
			}
		})
		run(func() { related = t.relatedTaskOverviews() })
	}
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		if !t.coverageDisabled {
			run(func() {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					covStats, hasCov = cov, true
				}
			})
			run(func() {
				if l, err := t.as.CoverageLedger(t.taskID); err == nil {
					covLedger = l
				}
			})
		}
		run(func() {
			if hs, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				hosts, hasHosts = hs, true
			}
		})
	}
	run(func() { creds = t.taskCredentialOverview() })
	if t.as != nil && t.taskID > 0 {
		run(func() { techHints = t.collectTaskTechKBHints() })
		if d := t.as.DB(); d != nil {
			run(func() {
				sigs, err := d.ListTaskPassiveSignals(t.taskID, "medium", 15)
				if err != nil {
					return
				}
				seenSig := make(map[int64]bool, len(sigs))
				for _, s := range sigs {
					seenSig[s.ID] = true
				}
				for _, cat := range []string{"stream", "graphql"} {
					lowSigs, lerr := d.ListTaskPassiveSignalsFiltered(t.taskID, "", cat, "low", 5)
					if lerr != nil {
						continue
					}
					for _, ls := range lowSigs {
						if seenSig[ls.ID] || !isActionableLowPassiveSignal(ls) {
							continue
						}
						seenSig[ls.ID] = true
						sigs = append(sigs, ls)
						if len(sigs) >= 20 {
							break
						}
					}
					if len(sigs) >= 20 {
						break
					}
				}
				passiveSig = sigs
			})
		}
	}
	if t.trafficOverview != nil && t.taskID > 0 {
		run(func() {
			ovCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			trafficData = t.trafficOverview(ovCtx, t.taskID)
		})
	}
	wg.Wait()
	if !t.kbDisabled && len(passiveSig) > 0 {
		techHints = mergeTechKBHintsFromPassiveSignals(techHints, passiveSig)
	}

	out := map[string]any{}
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": p["text"]})
	}
	out["goals"] = gsum

	hsum := make([]map[string]any, 0, len(hints))
	trafficBinding := findingTrafficBindingEnabled()
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"], "origin": h.Origin}
		if trafficBinding && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum

	parentsOf, yieldsOf, _, factFrom := indexEdges(edges)
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRend[id] }
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	var running, recentDone []*db.Node
	for _, n := range allIntents {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if !hidden(n.ID) {
				recentDone = append(recentDone, n)
			}
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	if hasDoneTot {
		out["done_intents_total"] = doneTotal
	}
	if hasOpenTot {
		out["frontier_open"] = openTotal
	} else {
		out["frontier_open"] = len(fr)
	}
	out["findings_total"], out["facts"] = len(vulnNodes), len(factNodes)
	if t.ts != nil && len(recentDone) > 0 && len(vulnNodes) > 0 {
		ids := make([]int64, 0, len(recentDone)+len(vulnNodes))
		for _, n := range recentDone {
			if n != nil && n.ID > 0 {
				ids = append(ids, n.ID)
			}
		}
		for _, n := range vulnNodes {
			if n != nil && n.ID > 0 {
				ids = append(ids, n.ID)
			}
		}
		nodeAssets, _ = t.ts.AnchorsByNodeIDs(ids)
	}
	if stale := detectStagnationScoped(recentDone, vulnNodes, nodeAssets, yieldsOf); len(stale) > 0 {
		warn := map[string]any{
			"directions":  stale,
			"instruction": "these directions were dispatched repeatedly with zero findings produced since their first attempt — do NOT re-dispatch the same approach again; open a materially different direction, or judge the goal on the existing evidence instead of grinding",
		}
		if t.stagnationKB != nil {
			var qParts []string
			for _, d := range stale {
				if s, _ := d["direction"].(string); s != "" {
					qParts = append(qParts, s)
				}
			}
			for i, h := range techHints {
				if i >= 2 {
					break
				}
				if h.Technology != "" {
					qParts = append(qParts, h.Technology)
				}
			}
			if refs := t.stagnationKB(ctx, strings.Join(qParts, " ")); len(refs) > 0 {
				warn["suggested_kb_refs"] = refs
			}
		}
		out["stagnation_warning"] = warn
	}
	const findingListCap, recentFactsCap, recentDoneCap = 10, 20, 12
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList

	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue
		}
		m := compactFact(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts

	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	if len(cds) > 0 {
		out["cold_digests"] = cds
		if len(cdMore) > 0 {
			out["cold_digests_more"] = cdMore
		}
	}
	if hasRoot {
		out["task"] = map[string]any{"description": rootDesc, "goal": rootGoal}
	}
	out["related_tasks"] = related
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		m := map[string]any{}
		if !t.coverageDisabled && hasCov && covStats != nil {
			m["denominator"], m["tested"], m["by_type"] = covStats.Denominator, covStats.Tested, covStats.ByType
			m["note"] = "coverage = asset test coverage (including endpoints and all kinds of related assets), a rough estimate for reference only: includes the current task's and directly related tasks' scopes and fact anchors; related scopes are read-only. Container-type assets/mass enumeration skew it low — don't take it as fully tested; use add_task_scope to extend this task's scope, list_untested_assets to see untested assets [usually no need to call list_untested_assets; just proceed with the task];"
			if covStats.Denominator == 0 {
				m["pct"], m["status"] = nil, "scope not anchored"
			} else {
				m["pct"] = covStats.Pct
			}
		}
		if hasHosts {
			m["host_count"] = len(hosts)
		}
		if len(m) > 0 {
			out["coverage"] = m
		}
	}
	if len(creds) > 0 {
		out["task_credentials"] = creds
		out["task_credentials_note"] = "test accounts for this task; use the matching entry for authenticated testing instead of registering a new account; entries with an empty password mean you must register that account first (strong unique password) and record it via save_task_credential; ALWAYS record accounts you register via save_task_credential"
	}
	if planted := t.plantedArtifactsOverview(); len(planted) > 0 {
		out["active_planted_artifacts"] = planted
		out["active_planted_artifacts_note"] = "Reuse active planted access handles before uploading duplicate web shells or creating duplicate accounts on the same host; record any newly planted artifacts via record_planted_artifact."
	}
	if len(passiveSig) > 0 {
		ps := make([]map[string]any, 0, len(passiveSig))
		for _, s := range passiveSig {
			item := map[string]any{
				"rule_id": s.RuleID, "severity": s.Severity, "category": s.Category, "host": s.Host,
				"method": s.Method, "url_template": s.URLTemplate, "title": s.Title, "hit_count": s.HitCount,
			}
			if s.EvidencePreview != "" {
				item["evidence_preview"] = s.EvidencePreview
			}
			if s.ExchangeID != "" {
				item["exchange_id"] = s.ExchangeID
			}
			ps = append(ps, item)
		}
		out["passive_signals"] = ps
	}
	if len(techHints) > 0 {
		out["tech_kb_hints"] = techHints
	}
	if s := trafficData.SurfaceSummary; s != nil && (len(s.Hosts) > 0 || s.UniqueTemplates > 0 || len(s.Routes) > 0) {
		if len(s.Hosts) > 30 {
			cp := *s
			cp.Hosts = append([]string(nil), s.Hosts[:30]...)
			s = &cp
		}
		out["traffic_surface_summary"] = s
	}
	if len(trafficData.Sessions) > 0 {
		out["traffic_sessions"] = trafficData.Sessions
	}
	if o := trafficData.OOB; o != nil && (o.UnconsumedCount > 0 || len(o.Recent) > 0) {
		out["oob_interactions"] = o
	}
	if r := trafficData.ActiveRewrites; r != nil && (r.Count > 0 || len(r.Names) > 0) {
		out["active_task_rewrites"] = r
	}
	if len(trafficData.ChainCandidates) > 0 {
		out["chain_candidates"] = trafficData.ChainCandidates
	}
	if len(trafficData.EgressHealth) > 0 {
		out["egress_health"] = trafficData.EgressHealth
	}
	if m := trafficData.CompanySurfaceMemory; m != nil && len(m.Entries) > 0 {
		out["company_surface_memory"] = m
	}
	if st := trafficData.AnalyzerStats; st != nil && !isEmptyOverviewValue(st) {
		out["traffic_analyzer_stats"] = st
	}
	if len(trafficData.GuardAttributions) > 0 {
		out["guard_attributions"] = trafficData.GuardAttributions
	}
	if hyps, cf := BuildFrontierFromOverview(out, covLedger, t.bountyEligibleHost); len(hyps) > 0 || cf != nil {
		if len(hyps) > 0 {
			out["hypothesis_queue"] = hyps
		}
		if cf != nil {
			out["coverage_frontier"] = cf
		}
	}
	if cacheKey != "" && len(related) == 0 {
		now := time.Now()
		overviewCache.mu.Lock()
		if len(overviewCache.m) >= 128 {
			for k, ent := range overviewCache.m {
				if now.Sub(ent.createdAt) >= 15*time.Second {
					delete(overviewCache.m, k)
				}
			}
			if len(overviewCache.m) >= 128 {
				clear(overviewCache.m)
			}
		}
		overviewCache.m[cacheKey] = overviewCacheEntry{fp: fp, data: maps.Clone(out), createdAt: now}
		overviewCache.mu.Unlock()
	}
	return out
}

func isActionableLowPassiveSignal(s db.PassiveSignal) bool {
	switch strings.ToLower(strings.TrimSpace(s.RuleID)) {
	case "stream_idor_surface", "graphql_field_suggestions", "graphql_idor_surface":
		return true
	}
	return false
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"], m["inherited"] = sourceTaskID, true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 12_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewTotalRunes() int {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_RELATED_TASKS_BUDGET_RUNES")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return relatedOverviewTotalTextRunes
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	return min(relatedOverviewTotalRunes()/min(sourceCount, db.MaxTaskSourceCount), relatedOverviewMaxTextPerSource)
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch v := value.(type) {
	case string:
		text = strings.TrimSpace(v)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(v))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes, limit := []rune(text), min(fieldLimit, b.remaining)
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	out := make([]*db.Node, 0, limit)
	for cursor := int64(0); len(out) < limit; {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, 300)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			if inheritedIntentSummaryState(intent.State) {
				out = append(out, intent)
				if len(out) >= limit {
					break
				}
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()
		edges, _ := ts.Edges(5000)
		parentsOf, yieldsOf, coversOf, factFrom := indexEdges(edges)

		summarizeNodes := func(nodes []*db.Node) []map[string]any {
			res := make([]map[string]any, 0, len(nodes))
			for _, n := range nodes {
				var payload map[string]any
				_ = json.Unmarshal(n.Payload, &payload)
				res = append(res, inheritedMap(map[string]any{"id": n.ID, "state": n.State, "text": budget.take(payload["text"], 400)}, source.Task.TaskID))
			}
			return res
		}
		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		item["goals"] = summarizeNodes(goals)
		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		item["hints"] = summarizeNodes(hints)

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"], item["findings"] = len(facts), len(findings)
		if statsErr == nil {
			item["facts"], item["findings"] = stats[db.KindFact], stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) || stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0]
		for _, intent := range recentDoneRaw {
			if !hidden(intent.ID) {
				intent.Inherited, intent.SourceTaskID = true, source.Task.TaskID
				recentDone = append(recentDone, intent)
			}
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		doneIDs := make([]int64, len(recentDone))
		for i, intent := range recentDone {
			doneIDs[i] = intent.ID
		}
		resultSummaries, _ := ts.TerminalIntentResultSummaries(doneIDs)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			if rs := resultSummaries[intent.ID]; rs != "" {
				intentResults[i]["result_summary"] = budget.take(rs, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource, coversOf); len(cds) > 0 {
			for _, cd := range cds {
				inheritedMap(cd, source.Task.TaskID)
				if body := budget.take(cd["body"], 600); body != "" {
					cd["body"] = body
				}
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}
		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"], item["asset_scope_count"] = scope, scopeCount
			}
			if cov, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{"denominator": cov.Denominator, "tested": cov.Tested, "pct": cov.Pct, "by_type": cov.ByType}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	}
	return false
}

func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Origin != "" {
		m["origin"] = n.Origin
	}
	if s, ok := p["source"].(string); ok && s != "" {
		m["source"] = s
	}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	for _, k := range []string{"vulnclass", "severity", "status"} {
		if v, ok := p[k]; ok && v != nil && v != "" {
			m[k] = v
		}
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "List the [confirmed findings] of this task and directly related tasks (compact: id+task_id+intent_id+vulnclass+severity+summary+state+status). Related-task entries carry source_task_id/inherited=true and are read-only. Only findings here; for ordinary exploration facts use list_facts, for details node_detail(id).",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources()
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

const (
	factsPageSize  = 20
	factSummaryMax = 160
)

func (t *ToolSet) listFacts() actool.CoreTool {
	type in struct {
		Limit  int    `json:"limit"`
		Before int64  `json:"before"`
		Q      string `json:"q"`
	}
	return t.readExpTool("list_facts", "Page through the [exploration facts/conclusions] of this task and directly related tasks, newest first (compact: id+summary+state+origin+source; origin is the writer, source the declared source of the content; overlong summaries are truncated — full text via node_detail(id)). All parameters optional: limit (default 20, max 100), before (cursor; pass the previous page's next_before for an older page; omit/0 = the newest page), q (filter by summary keyword). Returns {facts, total, has_more, next_before}: total is the filtered count; when has_more=true, keep paging with next_before. Related-task entries carry source_task_id/inherited=true and are read-only. For findings see list_findings.",
		obj(map[string]any{
			"limit":  intp("number of entries to return, default 20, max 100"),
			"before": intp("pagination cursor: return only older facts with id below this value; omit or 0 = the newest page"),
			"q":      str("filter facts by summary keyword (case-insensitive); omit = no filter"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			} else if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID
			}
			return jsonResult(res)
		}))
}

func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"], m["summary_truncated"] = string([]rune(s)[:factSummaryMax])+"…", true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	type in struct {
		ID json.RawMessage `json:"id"`
	}
	return t.readExpTool("node_detail", "Fetch the full content of an [exploration graph node] by id from this task or a directly related task. Inherited nodes carry source_task_id/inherited=true and are read-only. Only for exploration node ids returned by list_facts/list_findings/graph_overview; for assets use list_assets.",
		obj(map[string]any{"id": idp("exploration graph node id (not an asset id)")}, "id"),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id is required"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("exploration node %d not found. If you meant an asset, use list_assets (assets and exploration nodes are different id spaces; an asset id cannot be passed to node_detail).", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n)
		}))
}

// --- planner write tools ---

type intentItem struct {
	Summary   string            `json:"summary"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
	ParentIDs []json.RawMessage `json:"parent_ids"`
	Priority  int               `json:"priority"`
	Mode      string            `json:"mode,omitempty"`
	KBRefs    []string          `json:"kb_refs,omitempty"`
}

const maxIntentKBRefs = 3

func normalizeKBRef(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	docPart, secPart, hasColon := strings.Cut(s, ":")
	if hasColon && strings.Contains(secPart, ":") {
		return "", false
	}
	docID, err := strconv.ParseInt(docPart, 10, 64)
	if err != nil || docID <= 0 {
		return "", false
	}
	var secID int64
	if hasColon {
		if secID, err = strconv.ParseInt(secPart, 10, 64); err != nil || secID < 0 {
			return "", false
		}
	}
	return fmt.Sprintf("%d:%d", docID, secID), true
}

func normalizeKBRefs(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, maxIntentKBRefs)
	out := make([]string, 0, min(len(raw), maxIntentKBRefs))
	for _, s := range raw {
		norm, ok := normalizeKBRef(s)
		if !ok {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
		if len(out) >= maxIntentKBRefs {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func filterKBRefs(refs []string, allow func(string) bool) []string {
	kept, _ := filterKBRefsWithDropped(refs, allow)
	return kept
}

func filterKBRefsWithDropped(refs []string, allow func(string) bool) (kept, dropped []string) {
	if len(refs) == 0 || allow == nil {
		return refs, nil
	}
	for _, r := range refs {
		if allow(r) {
			kept = append(kept, r)
		} else {
			dropped = append(dropped, r)
		}
	}
	return kept, dropped
}

const plannerRoundIntentCap = 4

func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	id, _, _, err := t.addOneIntentDetailed(it)
	return id, err
}

func (t *ToolSet) addOneIntentWithWarnings(it intentItem) (int64, []string, error) {
	id, _, dropped, err := t.addOneIntentDetailed(it)
	return id, dropped, err
}

func (t *ToolSet) addOneIntentDetailed(it intentItem) (int64, bool, []string, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, false, nil, fmt.Errorf("summary must not be empty")
	}
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, false, nil, fmt.Errorf("parent_id %d does not exist in this task or directly related tasks: parent_ids must be ids of existing [fact/finding] nodes; leave parent_ids empty for a top-level brand-new direction", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, false, nil, fmt.Errorf("parent_id %d is a %q node and cannot anchor an intent: intents can only anchor on confirmed [fact/finding] nodes, not on intents/goals/hints; leave parent_ids empty for a top-level brand-new direction", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	mode := NormalizeIntentMode(it.Mode)
	if dupID, derr := t.ts.FindDuplicateActiveIntent(it.Summary, anchors, mode); derr != nil {
		return 0, false, nil, fmt.Errorf("active intent dedup check failed: %w", derr)
	} else if dupID > 0 {
		return dupID, true, nil, nil
	}
	if t.worker == "planner" {
		t.mu.Lock()
		if t.plannerIntentsAdded >= plannerRoundIntentCap {
			t.mu.Unlock()
			return 0, false, nil, fmt.Errorf("planner round cap of %d new intents reached; wait for existing intents to progress or prioritize top %d", plannerRoundIntentCap, plannerRoundIntentCap)
		}
		t.plannerIntentsAdded++
		t.mu.Unlock()
	}
	rollbackCap := func() {
		if t.worker == "planner" {
			t.mu.Lock()
			if t.plannerIntentsAdded > 0 {
				t.plannerIntentsAdded--
			}
			t.mu.Unlock()
		}
	}
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			rollbackCap()
			return 0, false, nil, fmt.Errorf("asset interception check failed: %w", err)
		}
		if len(hits) > 0 {
			rollbackCap()
			var b strings.Builder
			fmt.Fprintf(&b, "the assets bound to intent \"%s\" failed the test-scope check; stop testing the related assets:", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, false, nil, fmt.Errorf("%s", b.String())
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if mode != "" {
		payload["mode"] = mode
	}
	kbRefs, droppedKBRefs := filterKBRefsWithDropped(normalizeKBRefs(it.KBRefs), t.kbRefAllow)
	if len(kbRefs) > 0 {
		payload["kb_refs"] = kbRefs
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		rollbackCap()
		return 0, false, nil, err
	}
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, false, droppedKBRefs, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	type in struct {
		Intents []intentItem `json:"intents"`
		intentItem
	}
	return t.writeExpTool("add_intent", "Generate [exploration directions] into the frontier and link them into the exploration graph. An intent is an open exploration direction, not a fixed type — describe freely in one summary sentence what to explore, verify, or assess.\n"+
		"★Batch preferred: put multiple new directions filtered in one round into the intents array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as intents (failed items get id=0, details in errors). For a single intent, omit intents and pass the top-level summary.",
		obj(map[string]any{
			"intents":    objArr("[Prefer this] array of exploration directions to add, processed in order. Each element has the same fields as the top-level ones below (summary/asset_ids/parent_ids/priority/mode/kb_refs). The returned ids match this array in length and order."),
			"summary":    str("[single] one sentence describing this exploration direction: what to do + why. Just write the direction clearly; asset ids are not required."),
			"asset_ids":  intArr("the [target asset ids] this direction evaluates (**pass whenever possible**, 0/1/many; these are asset ids from list_assets, not exploration node ids): which assets (sites/endpoints/parameters/hosts etc.) this direction targets. Whenever the direction revolves around concrete assets, be sure to pass them — it is the structured marker of 'which targets this exploration hits', used for coverage dedup and linking the intent into the asset lineage. Leave empty only for pure global discovery with truly no concrete target assets."),
			"parent_ids": intArr("upstream anchor ids (optional, 0/1/many): which [confirmed fact/finding] nodes this direction is synthesized from. **Only existing fact/finding node ids may be passed — not intents/goals/hints** — an intent must anchor on confirmed knowledge, finding-driven rather than planned out of thin air. Pass several when multiple facts jointly produce one new intent; leave empty for a top-level brand-new discovery direction (it is automatically attached to the task's origin fact)."),
			"priority":   intp("priority 0-10, default 5"),
			"mode":       str("optional capability profile: static_analysis | passive_discovery | active_verification | reporting (omit for active_verification)"),
			"kb_refs":    strArr("optional list of up to 3 secrag KB references (\"doc_id:section_id\") already discovered by the planner so the worker can read them directly via kb_read_section"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			items, batch := batchOrSingle(a.Intents, a.intentItem)
			ids := make([]int64, len(items))
			errs, kbWarnings, dupWarnings := map[string]string{}, map[string]string{}, map[string]string{}
			createdAny := false
			for i, it := range items {
				id, isDup, droppedKBRefs, err := t.addOneIntentDetailed(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				if isDup {
					dupWarnings[strconv.Itoa(i)] = fmt.Sprintf("duplicate of existing open/running intent #%d; returning existing id", id)
					continue
				}
				createdAny = true
				if len(droppedKBRefs) > 0 {
					kbWarnings[strconv.Itoa(i)] = "ignored unobserved kb_refs: " + strings.Join(droppedKBRefs, ", ") + " (query secrag first so doc_id:section_id refs are observed)"
				}
			}
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}
			if createdAny && t.onIntentCreated != nil {
				t.onIntentCreated()
			}
			if !batch {
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				if dw := dupWarnings["0"]; dw != "" {
					return actool.Text(fmt.Sprintf("intent already active: %d (warning: %s)", ids[0], dw)), nil
				}
				if warn := kbWarnings["0"]; warn != "" {
					return actool.Text(fmt.Sprintf("intent created: %d (warning: %s)", ids[0], warn)), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			if len(dupWarnings) > 0 {
				out["warnings"] = dupWarnings
			}
			if len(kbWarnings) > 0 {
				out["kb_ref_warnings"] = kbWarnings
			}
			return jsonResult(out)
		}))
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "List this task's goal nodes and their states (open/met), for judging whether they are met.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	type in struct {
		GoalID     json.RawMessage `json:"goal_id"`
		EvidenceID json.RawMessage `json:"evidence_id"`
		Reason     string          `json:"reason"`
	}
	return t.writeExpTool("prove_goal", "Call when you judge that a finding/fact proves a goal met: links the evidence node to the goal node and marks the goal met. A fact counts as evidence only when its confidence is observed and its source is not target_response; any other fact is refused and the goal stays open.",
		obj(map[string]any{
			"goal_id":     idp("goal node id"),
			"evidence_id": idp("id of the finding/fact node that proves it"),
			"reason":      str("why this evidence satisfies the goal"),
		}, "goal_id", "evidence_id"),
		jsonTool(func(ctx context.Context, a in) (actool.Result, error) {
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id and evidence_id are required"), nil
			}
			if goalNode, err := t.ts.GetNode(goal); err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id must be a goal node of this task (related-task goals are read-only)"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id must be a fact/finding node of this task or a directly related task"), nil
			}
			if evidenceNode.Kind == db.KindFact {
				var fp map[string]any
				_ = json.Unmarshal(evidenceNode.Payload, &fp)
				confidence, _ := fp["confidence"].(string)
				if strings.ToLower(strings.TrimSpace(confidence)) != "observed" {
					if confidence == "" {
						confidence = "none"
					}
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d has confidence %q, and a fact proves a goal only when its confidence is \"observed\" (seen directly in tool output). Goal %d stays open: prove it with a finding or with an observed fact.", ev, confidence, goal)), nil
				}
				source, _ := fp["source"].(string)
				normSource := strings.ToLower(strings.TrimSpace(source))
				if normSource == factSourceTargetResponse {
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d has source \"target_response\" (its content comes from the target, which could have planted it), and such a fact never proves a goal. Goal %d stays open: prove it with a finding or with an observed fact from another source.", ev, goal)), nil
				}
				isOperatorFact := normSource == factSourceOperatorInput
				if isOperatorFact && !isVerifiedOperatorFact(evidenceNode) {
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d claims source %q with origin %q, which is not backed by server operator provenance. Goal %d stays open.", ev, factSourceOperatorInput, evidenceNode.Origin, goal)), nil
				}
				if evQuote, _ := fp["evidence"].(string); strings.TrimSpace(evQuote) != "" {
					evStore, yieldIntents := resolveFactEvidenceContext(t.ts, evidenceNode)
					if err := validateObservedEvidence(evStore, yieldIntents, evQuote); err != nil {
						return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d failed evidence provenance check (%v). Goal %d stays open.", ev, err, goal)), nil
					}
				}
				if !isOperatorFact && (t.trafficOverview != nil || t.findingRecorder != nil) {
					if !hasRecordedEvidenceActivity(t.ts, evidenceNode.Inherited) && !hasTrafficCapture(ctx, t.trafficOverview, t.taskID) {
						return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d claims observed evidence, but no recorded tool activity or captured traffic exists for this task. Goal %d stays open: run verification tools before proving the goal.", ev, goal)), nil
					}
				}
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			_ = t.ts.SetNodeState(goal, "met")
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.mu.Lock()
					t.GoalMet, t.Reason = true, fmt.Sprintf("all %d goals are met (last triggered by goal %d)", len(goals), goal)
					t.mu.Unlock()
					return actool.Text(fmt.Sprintf("goal %d marked met; all goals of this task are met — the task is automatically judged complete", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		}))
}

func (t *ToolSet) goalMet() actool.CoreTool {
	type in struct{ Reason string }
	return t.writeExpTool("goal_met", "[End the entire task immediately] — call only when you are sure [all of the task's goals are truly met and it is complete overall] (note: the task as a [whole]; having met just one goal / one flag / one finding [does not count] — in that case mark that goal with prove_goal). ⚠️ It is NOT for \"ending this planning round\": if there is no new intent to dispatch this round, or you're waiting on worker output, [just end the round — do NOT call this tool] (0 intents is a perfectly normal outcome). Prefer prove_goal to prove goals one by one; goal_met is only a means to skip per-goal proofs and complete the task globally.",
		obj(map[string]any{"reason": str("grounds for completion (must be evidence that the goals are truly met, not a round-ending reason like 'no new directions this round')")}, "reason"),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			goals, err := t.ts.ListByKind(db.KindGoal, 1000)
			if err != nil {
				return actool.Errorf("goal_met refused: the goals of this task could not be read (" + err.Error() + "); the task stays open"), nil
			}
			open := 0
			for _, g := range goals {
				if g.State != "met" {
					open++
				}
			}
			if open > 0 {
				return actool.Errorf(fmt.Sprintf("goal_met refused: %d of %d goals of this task are still open; the task stays open. Prove each one with prove_goal(goal_id, evidence_id, reason): the task completes automatically when its last goal is marked met.", open, len(goals))), nil
			}
			t.mu.Lock()
			t.GoalMet, t.Reason = true, a.Reason
			t.mu.Unlock()
			return actool.Text("acknowledged: goal marked met"), nil
		}))
}

// --- worker write tools ---

// FastOracleFeedback carries post-commit synchronous fast-path oracle output
// returned alongside report_finding JSON.
type FastOracleFeedback struct {
	Verdict string `json:"oracle_verdict,omitempty"`
	Note    string `json:"oracle_note,omitempty"`
}

type fastOracleFindingRecorder interface {
	RecordWithFastOracle(ctx context.Context, input db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, *FastOracleFeedback, error)
}

func (t *ToolSet) addFinding() actool.CoreTool {
	type in struct {
		VulnClass, Name, Severity, Summary, Evidence string
		Counterevidence                              string            `json:"counterevidence"`
		ConfidenceRationale                          string            `json:"confidence_rationale"`
		IntentID                                     json.RawMessage   `json:"intent_id"`
		AssetIDs                                     []json.RawMessage `json:"asset_ids"`
		TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
		EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
	}
	return writeTool("report_finding", "Record a confirmed finding, with evidence providing verifiable proof such as command output and logs. In a task context, pass the current intent_id. The returned finding_id is the standalone finding record ID; finding_node_id is the exploration node ID (the first line keeps that node number).", obj(map[string]any{
		"vulnclass": str("vulnerability class"), "name": str("vulnerability name"), "severity": str("critical|high|medium|low"), "summary": str("finding summary"),
		"intent_id": idp("the current task's intent id"), "asset_ids": intArr("affected asset ids"),
		"evidence":         str("evidence/PoC text"),
		"evidence_hint_id": idp("optional: the hint node ID in this task corresponding to this finding; automatically carries its structured traffic_refs; cannot reference an inherited hint or another finding's hint"),
		"traffic_refs": arr("optional; for HTTP/HTTPS findings, first search and verify entry by entry that the requests/responses actually support the finding's conclusion, then fill in real IDs in reproduction order. For TCP and other non-HTTP findings, or when nothing was captured or no exact record is found, omit or pass [] — it does not block reporting; explain why in evidence and provide other verifiable evidence. Don't guess IDs, infer association by domain/time, or re-probe just to pad the packet count. Roles: baseline = normal control / proof = vulnerability proof / verification = supplementary verification / supporting = auxiliary evidence.",
			obj(map[string]any{"traffic_id": str("a real traffic ID returned by traffic_search"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("how this traffic supports the finding's conclusion")}, "traffic_id")),
		"counterevidence":      str("optional: what you tested that did not work (variants, paths, or bypasses that were blocked or came back negative). Fill it when your confidence is not high; omitting it never blocks reporting."),
		"confidence_rationale": str("optional: why the conclusion holds (which observation rules out the benign explanation). Fill it when your confidence is not high; omitting it never blocks reporting."),
	}, "vulnclass", "severity", "summary"), strictJSONTool("", func(ctx context.Context, a in) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf("report_finding requires a task context; from a platform conversation, hand the finding to the corresponding task via add_task_hint with the existing traffic_refs in the hint, and let the task agent register it. Already-registered findings can be bound later via bind_finding_traffic."), nil
		}
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id must be a valid hint node ID; omit it when there is no handover hint"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if len(refs) == 0 && len(strings.TrimSpace(a.Evidence)) < 20 {
			return actool.Errorf("report_finding rejected: evidence must include concrete proof/reproducer (>= 20 chars) or non-empty traffic_refs"), nil
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs), Counterevidence: a.Counterevidence, ConfidenceRationale: a.ConfidenceRationale, InitialVerificationStatus: db.VerificationCandidate}
		var recorded *db.RecordedFinding
		var fastFB *FastOracleFeedback
		if t.findingRecorder != nil {
			if fastRec, ok := t.findingRecorder.(fastOracleFindingRecorder); ok {
				recorded, fastFB, err = fastRec.RecordWithFastOracle(ctx, input, refs)
			} else {
				recorded, err = t.findingRecorder.Record(ctx, input, refs)
			}
		} else if len(refs) > 0 {
			return actool.Errorf("traffic evidence store unavailable; the finding was NOT registered"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		t.mu.Lock()
		t.writes.Findings++
		t.mu.Unlock()
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
			OracleVerdict  string `json:"oracle_verdict,omitempty"`
			OracleNote     string `json:"oracle_note,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound"}
		if fastFB != nil {
			result.OracleVerdict = fastFB.Verdict
			result.OracleNote = fastFB.Note
		}
		if recorded.MergedIntoFindingID > 0 {
			result.EvidenceStatus = "merged"
			result.EvidenceNote = fmt.Sprintf("Duplicate finding merged into existing finding #%d (new evidence and traffic_refs attached). Do not report this vulnerability again.", recorded.MergedIntoFindingID)
		} else if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "Finding saved without bound traffic. TCP/no-packet cases can proceed normally; if you already have verified HTTP traffic, bind it via the available bind_finding_traffic or the findings page before finishing the evidence handover. Do not create the finding again."
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "Finding saved. Automatic agent traffic binding is off; you can link traffic manually on the page."
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	}))
}

type factItem struct {
	Summary        string            `json:"summary"`
	Detail         string            `json:"detail"`
	Evidence       string            `json:"evidence"`
	Confidence     string            `json:"confidence"`
	Source         string            `json:"source"`
	IntentID       json.RawMessage   `json:"intent_id"`
	AssetIDs       []json.RawMessage `json:"asset_ids"`
	TestedAssetIDs []json.RawMessage `json:"tested_asset_ids"`
}

const (
	factSourceTargetResponse  = "target_response"
	factSourceToolOutput      = "tool_output"
	factSourceThirdPartyIntel = "third_party_intel"
	factSourceOperatorInput   = "operator_input"
	factSourceInference       = "inference"
)

var factSources = []string{factSourceTargetResponse, factSourceToolOutput, factSourceThirdPartyIntel, factSourceOperatorInput, factSourceInference}

func normalizeFactSource(s string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "" {
		return factSourceInference, nil
	}
	for _, v := range factSources {
		if norm == v {
			return v, nil
		}
	}
	return "", fmt.Errorf("source %q is not valid: use one of %s (omit it for inference)", s, strings.Join(factSources, ", "))
}

func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty: every fact, including each batch item, requires its own one-sentence summary")
	}
	source, err := normalizeFactSource(it.Source)
	if err != nil {
		return 0, err
	}
	if source == factSourceOperatorInput {
		return 0, fmt.Errorf("source %q cannot be claimed by an agent tool call; operator_input provenance is reserved for server-recorded operator facts", factSourceOperatorInput)
	}
	anchors, err := it.factAssetAnchors()
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"summary": it.Summary, "source": source}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		if node, err := t.ts.GetNode(intent); err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id must be an intent of this task (related-task intents are read-only)")
		}
	}
	if strings.EqualFold(strings.TrimSpace(it.Confidence), "observed") {
		var intentIDs []int64
		if intent > 0 {
			intentIDs = []int64{intent}
		}
		if err := validateObservedEvidence(t.ts, intentIDs, it.Evidence); err != nil {
			return 0, err
		}
	}
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, anchors)
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id)
	}
	t.mu.Lock()
	t.writes.Facts++
	t.mu.Unlock()
	return id, nil
}

func isVerifiedOperatorFact(n *db.Node) bool {
	if n == nil || n.Inherited {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(n.Origin), "operator")
}

func normalizeEvidenceQuote(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func isEvidenceToolResult(a db.Activity) bool {
	if a.Kind != "tool_result" || a.IsError {
		return false
	}
	switch strings.TrimSpace(a.Tool) {
	case "record_fact", "add_intent", "set_goals", "set_constraints", "add_hint",
		"prove_goal", "goal_met", "add_task_scope", "add_company_scope",
		"graph_overview", "list_goals", "list_facts", "list_findings", "node_detail",
		"expand_digest", "list_worker_traces", "get_worker_output", "get_worker_trace", "search_all_worker_traces":
		return false
	}
	if strings.TrimSpace(a.Tool) == "" {
		return strings.TrimSpace(a.Detail) != "" || strings.TrimSpace(a.Summary) != ""
	}
	return true
}

func hasRecordedEvidenceActivity(ts *db.ExplorationStore, includeInherited bool) bool {
	if ts == nil {
		return false
	}
	var before int64
	for page := 0; page < 5; page++ {
		acts, more, err := ts.ActivityPage(db.ActivitySessionFilter{}, before, 200)
		if err != nil || len(acts) == 0 {
			break
		}
		for _, a := range acts {
			if isEvidenceToolResult(a) {
				return true
			}
		}
		if !more {
			break
		}
		before = acts[0].ID
	}
	if includeInherited {
		if srcs, err := ts.DirectSourceStores(); err == nil {
			for _, src := range srcs {
				intents, ierr := src.Store.ListByKind(db.KindIntent, 200)
				if ierr != nil {
					continue
				}
				for _, in := range intents {
					if !inheritedIntentSummaryState(in.State) {
						continue
					}
					trace, terr := src.Store.ActivityTraceForTerminalIntent(in.ID, 200)
					if terr != nil {
						continue
					}
					for _, a := range trace {
						if isEvidenceToolResult(a) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func hasTrafficCapture(ctx context.Context, provider TrafficOverviewProvider, taskID int64) bool {
	if provider == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	data := provider(ctx, taskID)
	if data.SurfaceSummary != nil && (len(data.SurfaceSummary.Routes) > 0 || len(data.SurfaceSummary.Hosts) > 0 || data.SurfaceSummary.UniqueTemplates > 0) {
		return true
	}
	if data.OOB != nil && (data.OOB.UnconsumedCount > 0 || len(data.OOB.Recent) > 0) {
		return true
	}
	return false
}

func resolveFactEvidenceContext(ts *db.ExplorationStore, fact *db.Node) (*db.ExplorationStore, []int64) {
	if ts == nil || fact == nil {
		return ts, nil
	}
	targetStore := ts
	if fact.Inherited && fact.SourceTaskID > 0 {
		if srcs, err := ts.DirectSourceStores(); err == nil {
			for _, src := range srcs {
				if src.Task.TaskID == fact.SourceTaskID {
					targetStore = src.Store
					break
				}
			}
		}
	}
	var intentIDs []int64
	if edges, err := targetStore.EdgesTouching([]int64{fact.ID}); err == nil {
		for _, e := range edges {
			if e.Rel == db.RelYields && e.To == fact.ID && e.From > 0 {
				intentIDs = append(intentIDs, e.From)
			}
		}
	}
	return targetStore, intentIDs
}

func validateObservedEvidence(ts *db.ExplorationStore, intentIDs []int64, rawEvidence string) error {
	normEv := normalizeEvidenceQuote(rawEvidence)
	if normEv == "" || ts == nil {
		return nil
	}
	var toolOutputs, agentTexts []string
	if intents, err := ts.ListByKind(db.KindIntent, 200); err == nil {
		for _, n := range intents {
			var p map[string]any
			if json.Unmarshal(n.Payload, &p) != nil {
				continue
			}
			for _, k := range []string{"summary", "description", "detail", "text", "reason"} {
				if v, ok := p[k].(string); ok {
					if norm := normalizeEvidenceQuote(v); norm != "" {
						agentTexts = append(agentTexts, norm)
					}
				}
			}
		}
	}
	var actList []db.Activity
	for _, intentID := range intentIDs {
		if intentID > 0 {
			if trace, err := ts.ActivityTrace(intentID, 500); err == nil {
				actList = append(actList, trace...)
			}
		}
	}
	if recent, _, err := ts.ActivityPage(db.ActivitySessionFilter{}, 0, 200); err == nil {
		actList = append(actList, recent...)
	}
	if len(actList) > 0 {
		seenID := make(map[int64]struct{}, len(actList))
		detailIDs := make([]int64, 0, len(actList))
		byID := make(map[int64]db.Activity, len(actList))
		for _, a := range actList {
			if _, ok := seenID[a.ID]; ok {
				continue
			}
			seenID[a.ID] = struct{}{}
			byID[a.ID] = a
			if a.ID > 0 {
				detailIDs = append(detailIDs, a.ID)
			}
		}
		if len(detailIDs) > 0 {
			if detailed, err := ts.ActivityByIDs(detailIDs); err == nil {
				for _, d := range detailed {
					if a, ok := byID[d.ID]; ok {
						a.Detail = d.Detail
						byID[d.ID] = a
					}
				}
			}
		}
		for _, a := range byID {
			combined := normalizeEvidenceQuote(a.Summary + " " + a.Detail)
			if combined == "" {
				continue
			}
			if isEvidenceToolResult(a) {
				toolOutputs = append(toolOutputs, combined)
			} else if a.Kind == "tool_use" || a.Kind == "text" || a.Kind == "result" {
				agentTexts = append(agentTexts, combined)
			}
		}
	}
	inToolOutput := func(q string) bool {
		if q == "" {
			return false
		}
		for _, out := range toolOutputs {
			if strings.Contains(out, q) {
				return true
			}
		}
		return false
	}
	if inToolOutput(normEv) {
		return nil
	}
	const (
		minEchoLen      = 8
		minAgentEchoLen = 12
	)
	for _, at := range agentTexts {
		if at == "" {
			continue
		}
		if normEv == at || (len(normEv) >= minEchoLen && strings.Contains(at, normEv)) {
			return fmt.Errorf("record_fact rejected: observed fact evidence echoes agent-authored text rather than recorded tool output; quote actual tool output or mark confidence as inferred")
		}
		if len(at) >= minAgentEchoLen && strings.Contains(normEv, at) {
			residual := strings.TrimSpace(strings.ReplaceAll(normEv, at, " "))
			residual = strings.Trim(residual, " -:;,.'\"()[]{}=>→")
			if residual == "" || !inToolOutput(residual) {
				return fmt.Errorf("record_fact rejected: observed fact evidence echoes agent-authored text rather than recorded tool output; quote actual tool output or mark confidence as inferred")
			}
		}
	}
	return nil
}

func (t *ToolSet) runningIntent() int64 {
	if t.ts == nil || t.ownerNode <= 0 {
		return 0
	}
	if node, err := t.ts.GetNode(t.ownerNode); err == nil && node != nil && node.Kind == db.KindIntent {
		return node.ID
	}
	return 0
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpToolRaw("record_fact", "Write an exploration [fact/conclusion] into the exploration graph, linked to the intent that produced it (intent_id). Used to record exploration results — both [positive conclusions] like fingerprinting/enumeration, and [negative conclusions] like 'port closed'/'parameter not injectable'/'no login entry found'.\n"+
		"⚠️Multiple observations from one exploration must be [consolidated into ONE fact], not split into many; whenever they can be merged into one fact, use one: summary = a one-sentence summary of this conclusion, detail = the related details (may contain multiple concrete items). Example: a fingerprinting intent → one fact {summary:'identified the tech stack and response characteristics of site X', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}, rather than one fact each for status code, fingerprint, and title. One intent usually produces exactly one fact; splitting too finely bloats the graph endlessly.\n"+
		"★facts is the only parameter: facts:[{...}] with one item per [mutually distinct] conclusion, usually exactly one item. Returns an ids array, same length and order as facts. An item without intent_id is linked to the intent you are running.\n"+
		"⚠️Write only conclusions you [actually saw] in tool output — don't extrapolate. evidence and confidence keep inaccurate conclusions from polluting the graph:\n"+
		"  · evidence = [one line] of key evidence supporting this conclusion (the command + the one or two most proving output lines), **keep it brief** — details belong in detail; don't paste large output blocks here.\n"+
		"  · confidence = observed (seen directly in output) | inferred (inferred from phenomena).\n"+
		"  · source = where the content came from: target_response (content the target itself returned: page bodies, headers, error messages, banners, even when a tool fetched it) | tool_output (a tool's own result about the target: port states, scanner verdicts, status codes, timings) | third_party_intel (OSINT, CVE databases, public reports) | operator_input (given by the human operator) | inference (your own reasoning; the default when omitted). Any other value is refused.\n"+
		"  · **Negative conclusions** (not injectable / port closed / no entry found, etc.) state only \"observation + tentative reading\" — state what you actually saw; whether to abandon the direction is for the planner to decide globally; always provide evidence, mark inferred when the means weren't exhausted or the evidence is weak (including probed only once, looks-like), and mark observed only when truly exhausted and directly seen."+
		recordFactContractNote,
		recordFactSchema(),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			a, batch, err := decodeRecordFactInput(in)
			if err != nil {
				return actool.Errorf("invalid record_fact input: " + err.Error() + "; no facts were written"), nil
			}
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID)
			if defaultIntent <= 0 {
				defaultIntent = t.runningIntent()
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch {
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
				out["retry_instruction"] = "Retry only failed indices with complete facts, including summary. Successful indices were already saved; do not retry them."
			}
			result, err := jsonResult(out)
			result.IsError = len(errs) > 0
			return result, err
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("automatic agent traffic binding is off; the hint carrying traffic_refs was not saved — enable it in system settings, or hand over text only")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	return t.ts.AddNode(db.KindHint, payload, 0, "active", t.worker, pidList(it.AssetIDs))
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id)
	}
	return id, nil
}

func (t *ToolSet) setGoals() actool.CoreTool {
	type in struct {
		Goals []goalItem `json:"goals"`
		goalItem
	}
	return writeTool("set_goals",
		"Add exploration goals (goals) to [this task]. A goal = a final deliverable/verifiable result, not an individual test step or discovery action.\n"+
			"★Batch preferred: put multiple goals in the goals array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single goal, omit goals and pass the top-level text.\n"+
			"vulnclass is optional: the corresponding vulnerability class (e.g. SQLi/IDOR); leave empty for business-logic goals. Whether a goal is met is judged and marked met by the system; this tool only adds.",
		obj(map[string]any{
			"goals":     objArr("[Prefer this] array of goals to add, processed in order. Each element: text (required, an independently verifiable final goal) + vulnclass (optional). The returned ids match this array in length and order."),
			"text":      str("[single] one independently verifiable final goal"),
			"vulnclass": str("[single] the corresponding vulnerability class (if clear), e.g. SQLi/IDOR; may be empty for business-logic goals"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals is not enabled: ExplorationStore is not initialized"), nil
			}
			items, batch := batchOrSingle(a.Goals, a.goalItem)
			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				if t.notifyGoal != nil {
					t.notifyGoal(addedTexts)
				} else if t.notify != nil {
					t.notify()
				}
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}
			return batchIDResult(batch, ids, errs, "goal added: %d")
		}))
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"`
}

func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny"
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type must be allow or deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

func (t *ToolSet) setConstraints() actool.CoreTool {
	type in struct {
		Constraints []constraintItem `json:"constraints"`
		constraintItem
	}
	return writeTool("set_constraints",
		"Add operation constraints to [this task] to bound exploration: type=allow (operations permitted) or deny (operations forbidden).\n"+
			"A constraint = a rule about 'which operations may/may not be performed' (e.g. 'inspect only port 443, do not scan other ports' / 'no write operations on the production database' / 'read-only checks only') — not a goal, not an individual test step.\n"+
			"★Batch preferred: put multiple constraints in the constraints array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single constraint, omit constraints and pass the top-level text/type.\n"+
			"Register only constraints [explicitly stated] in the task goal/description — don't invent any; when unsure about the type, use deny (more conservative).",
		obj(map[string]any{
			"constraints": objArr("[Prefer this] array of constraints to add, processed in order. Each element: text (required, one constraint) + type (allow|deny). The returned ids match this array in length and order."),
			"text":        str("[single] the content of one operation constraint"),
			"type":        str("[single] allow or deny; defaults to deny when omitted"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints is not enabled: ExplorationStore is not initialized"), nil
			}
			items, batch := batchOrSingle(a.Constraints, a.constraintItem)
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			return batchIDResult(batch, ids, errs, "constraint added: %d")
		}))
}

func (t *ToolSet) addHint() actool.CoreTool {
	type in struct {
		Hints []hintItem `json:"hints"`
		hintItem
	}
	return t.writeExpTool("add_hint", "Attach a strategic hint to the exploration graph; the planner reads it the next time it generates intents. The hint is stored with the calling agent as its origin (human for the main-agent chat, orchestrator for cross-task orchestration, otherwise the agent's name).\n"+
		"★Batch preferred: put multiple hints in the hints array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as hints (failed items get id=0, details in errors). For a single hint, omit hints and pass the top-level text.",
		obj(map[string]any{
			"hints":        arr("[Prefer this] array of hints to add, processed in order. Each element has the same fields as the top-level ones below (text/asset_ids/traffic_refs). The returned ids match this array in length and order.", obj(map[string]any{"text": str("hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})),
			"text":         str("[single] hint content, e.g. 'focus on post-auth endpoints'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    intArr("asset ids to anchor (optional, 0/1/many)"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			items, batch := batchOrSingle(a.Hints, a.hintItem)
			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				if t.notifyHint != nil {
					t.notifyHint(t.worker, addedTexts)
				} else if t.notify != nil {
					t.notify()
				}
			}
			return batchIDResult(batch, ids, errs, "hint added: %d")
		}))
}

func (t *ToolSet) killWorkTool() actool.CoreTool {
	type in struct {
		IntentID json.RawMessage `json:"intent_id"`
	}
	return t.writeExpTool("kill_work", "Terminate a running intent (work). Used to stop off-track/meaningless exploration; the terminated intent is marked stopped and won't be re-claimed automatically. Check what it's doing with get_worker_output before deciding.",
		obj(map[string]any{"intent_id": idp("the id of the intent to terminate (= the work handle)")}, "intent_id"),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work is currently unavailable"), nil
			}
			id, _, errRes := t.requireIntent(a.IntentID, false)
			if errRes != nil {
				return *errRes, nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("termination signal sent to the work of intent %d", id)), nil
		}))
}

func (t *ToolSet) steerWorkTool() actool.CoreTool {
	type in struct {
		IntentID json.RawMessage `json:"intent_id"`
		Message  string          `json:"message"`
	}
	return t.writeExpTool("steer_work", "Inject a course-correction instruction into a running intent (work) in real time, without interrupting it or losing progress: the worker receives your instruction before its next action and adjusts accordingly. For [in-intent] corrections like 'stop doing X, focus on Y'; if the whole direction is wrong, use kill_work and dispatch a new intent instead. Check what it's doing with get_worker_output first.",
		obj(map[string]any{
			"intent_id": idp("the id of the intent to steer (= the work handle)"),
			"message":   str("the course-correction instruction for the worker — state clearly what to stop and what to turn to"),
		}, "intent_id", "message"),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work is currently unavailable"), nil
			}
			id, _, errRes := t.requireIntent(a.IntentID, false)
			if errRes != nil {
				return *errRes, nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message is required"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("course-correction instruction injected into the work of intent %d (takes effect at its next step)", id)), nil
		}))
}

func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	type in struct {
		IntentID json.RawMessage `json:"intent_id"`
	}
	return t.readExpTool("get_worker_output", "Fetch the final output conclusion of an intent (work) in this task or a directly related task. Related-task results carry source_task_id/inherited=true and are read-only. A normally finished work returns its summary; a terminated (stopped)/failed work returns its last output as of abort.",
		obj(map[string]any{"intent_id": idp("intent id (= the work handle)")}, "intent_id"),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			id, intentNode, errRes := t.requireIntent(a.IntentID, true)
			if errRes != nil {
				return *errRes, nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen, fallback = &acts[i], &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{"intent_id": id, "final_text": "(this work has no output yet)"}, intentNode.SourceTaskID))
				}
				return actool.Text("(this work has no output yet)"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{"intent_id": id, "final_text": detail, "summary": pick.Summary, "is_error": pick.IsError}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		}))
}

func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	type in struct {
		IntentID json.RawMessage   `json:"intent_id"`
		Q        string            `json:"q"`
		StepIDs  []json.RawMessage `json:"step_ids"`
		Limit    int               `json:"limit"`
	}
	return t.readExpTool("get_worker_trace",
		"View an intent (work)'s [execution process] (unlike get_worker_output, which gives only the final conclusion). Three usages:\n"+
			"① intent_id only → returns a summary stream of the work's steps (summary≤100 chars, with step_id; just an action outline, no full output);\n"+
			"② intent_id + q → returns only the summaries of steps matching the keyword (searches both summaries and full output; still gives only summary — use ③ for content);\n"+
			"③ intent_id + step_ids → returns the full content (detail) of those steps; at most 5 per call — extras are dropped after the first 5 and reported in notice/omitted_step_ids.\n"+
			"Typical flow: locate suspicious steps' step_ids with ①/②, then fetch their full output with ③. Thinking steps are excluded. Historical traces of directly related tasks are supported; their results carry source_task_id/inherited=true and are read-only.",
		obj(map[string]any{
			"intent_id": idp("intent id (= the work handle)"),
			"q":         str("keyword: return only steps whose summary/full output matches it (optional; mutually exclusive with step_ids)"),
			"step_ids":  intArr("step_ids to fetch full content for (from ①/② returns; at most 5 per call — extras beyond the first 5 are listed in omitted_step_ids)"),
			"limit":     intp("return cap for the summary stream/search (optional)"),
		}, "intent_id"),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			id, intentNode, errRes := t.requireIntent(a.IntentID, true)
			if errRes != nil {
				return *errRes, nil
			}
			if len(a.StepIDs) > 0 {
				const maxStepIDs = 5
				var ids, omitted []int64
				seen := map[int64]bool{}
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				if len(ids) > maxStepIDs {
					omitted, ids = append(omitted, ids[maxStepIDs:]...), ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"At most %d steps' full content per call; this call returned the first %d (%v); the %d not fetched are %v."+
							"If these are enough to locate the issue, no need to fetch the rest; if you really need to continue, call again with those step_ids.",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			var (
				acts []db.Activity
				err  error
			)
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		}))
}

func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	type in struct {
		Q     string `json:"q"`
		Limit int    `json:"limit"`
	}
	return t.readExpTool("search_all_worker_traces",
		"[Usually not recommended — the system already provides most of the information] Keyword-search (q) across [the execution processes of this task's other works] — to recover something a worker saw but never wrote into a fact (a path/token/error etc.)."+
			"Your own intent's steps are automatically excluded (those are already in your context)."+
			"Returns only the matching steps' summaries (summary≤100 chars), each with its intent_id; then fetch full content via get_worker_trace(intent_id, step_ids=[...]).",
		obj(map[string]any{
			"q":     str("keyword (searched in all work steps' summaries + full output)"),
			"limit": intp("return cap, default 100 (optional)"),
		}, "q"),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q is required"), nil
			}
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		}))
}

func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	type in struct {
		Q     string `json:"q"`
		Limit int    `json:"limit"`
	}
	return t.readExpTool("list_worker_traces",
		"List the index of [works (intents) that have run] in this task: intent_id + one-line direction (summary) + state. "+
			"Use it to discover which works are worth reviewing — then view their steps with get_worker_trace(intent_id) and fetch details with get_worker_trace(intent_id, step_ids=[...]). "+
			"Only executed ones are listed (running/done/exhausted/blocked/stopped), not the not-yet-run open ones.",
		obj(map[string]any{
			"q":     str("filter by summary keyword (optional)"),
			"limit": intp("return cap, default 50 (optional)"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if (n.Inherited && n.State == "running") || (n.State != "running" && !inheritedIntentSummaryState(n.State)) {
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		}))
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(), t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(), t.addFinding(),
		t.listCompanies(), t.listAssets(), t.addCompanyScope(), t.addTaskScope(), t.listUntestedAssets(),
		t.listTaskCredentials(), t.listPlantedArtifacts(),
	}
}
