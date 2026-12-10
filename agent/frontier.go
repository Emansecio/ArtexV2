package agent

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	maxHypothesisQueue       = 8
	maxCoverageFrontierItems = 16
	maxFollowUpSurfaces      = 8
	bountyPriorityBonus      = 15
)

// HypothesisCandidate is a prioritized, deterministic investigation lead synthesized
// from captured traffic surface, auth sessions, passive signals, tech hints, and
// coverage gaps. It is untrusted derived data rendered inside [[ARTEX_DATA ...]]
// for the planner LLM to filter against operator goals, scope, and constraints.
type HypothesisCandidate struct {
	ID             string   `json:"id"`
	RiskClass      string   `json:"risk_class"`
	Host           string   `json:"host,omitempty"`
	Method         string   `json:"method,omitempty"`
	Surface        string   `json:"surface"`
	Score          int      `json:"score"`
	BountyEligible bool     `json:"bounty_eligible,omitempty"`
	SuggestedTool  string   `json:"suggested_tool,omitempty"`
	Sources        []string `json:"sources,omitempty"`
	Rationale      string   `json:"rationale"`
}

// CoverageFrontier is a compact summary of unexamined mandatory risk classes,
// follow-up surfaces, and already-covered classes for the planner.
type CoverageFrontier struct {
	TotalEntries     int      `json:"total_entries"`
	TotalGaps        int      `json:"total_gaps"`
	Unexamined       []string `json:"unexamined,omitempty"`
	FollowUpSurfaces []string `json:"follow_up_surfaces,omitempty"`
	CoveredClasses   []string `json:"covered_classes,omitempty"`
}

// FrontierInput aggregates the runtime overview signals used by BuildFrontier.
type FrontierInput struct {
	Surface            *TrafficSurfaceSummary
	Sessions           []TrafficSessionSummary
	PassiveSignals     []map[string]any
	TechHints          []TechKBHint
	Ledger             *db.CoverageLedger
	OpenIntentText     []string
	BountyEligibleHost func(host string) bool
	BountyEligibleMap  map[string]bool
}

type frontierAccum struct {
	cand      HypothesisCandidate
	sourceSet map[string]bool
}

// BuildFrontier deterministically synthesizes the top-8 hypothesis_queue and
// compact coverage_frontier by crossing traffic surface, auth sessions, passive
// signals, tech hints, and the coverage ledger.
func BuildFrontier(in FrontierInput) ([]HypothesisCandidate, *CoverageFrontier) {
	cf := buildCoverageFrontier(in.Ledger)

	closedPairs := map[string]bool{}
	unexaminedSet := map[string]bool{}
	if in.Ledger != nil {
		for _, u := range in.Ledger.Unexamined {
			if norm := normFrontierRisk(u); norm != "" {
				unexaminedSet[norm] = true
			}
		}
		for _, e := range in.Ledger.Entries {
			if isClosedLedgerEntry(e) {
				closedPairs[closedLedgerKey(e.Surface, e.RiskArea)] = true
			}
		}
	}

	validSessions := 0
	roles := map[string]bool{}
	for _, s := range in.Sessions {
		if strings.EqualFold(strings.TrimSpace(s.Status), "failed") {
			continue
		}
		validSessions++
		if r := strings.ToLower(strings.TrimSpace(s.Role)); r != "" {
			roles[r] = true
		}
	}
	multiRole := len(roles) >= 2 || validSessions >= 2

	primaryHost := ""
	if in.Surface != nil && len(in.Surface.Hosts) > 0 {
		primaryHost = normalizeFrontierHost(in.Surface.Hosts[0])
	}

	accums := map[string]*frontierAccum{}
	addCandidate := func(riskClass, host, method, surface string, score int, suggestedTool, source, rationale string) {
		rc := normFrontierRisk(riskClass)
		if rc == "" {
			return
		}
		host = normalizeFrontierHost(host)
		method = strings.ToUpper(strings.TrimSpace(method))
		surface = strings.TrimSpace(surface)
		if surface == "" {
			if host != "" {
				surface = host
			} else {
				surface = "task_surface"
			}
		}
		if closedPairs[closedLedgerKey(surface, rc)] {
			return
		}
		key := rc + "\x00" + host + "\x00" + method + "\x00" + strings.ToLower(surface)
		cur, exists := accums[key]
		if !exists {
			cur = &frontierAccum{
				cand: HypothesisCandidate{
					RiskClass:     rc,
					Host:          host,
					Method:        method,
					Surface:       surface,
					Score:         score,
					SuggestedTool: suggestedTool,
					Rationale:     strings.TrimSpace(rationale),
				},
				sourceSet: map[string]bool{},
			}
			accums[key] = cur
		} else {
			if score > cur.cand.Score {
				cur.cand.Score = score
			}
			if cur.cand.SuggestedTool == "" && suggestedTool != "" {
				cur.cand.SuggestedTool = suggestedTool
			}
			if rationale != "" && !strings.Contains(cur.cand.Rationale, rationale) && len(cur.cand.Rationale) < 220 {
				if cur.cand.Rationale != "" {
					cur.cand.Rationale += "; "
				}
				cur.cand.Rationale += strings.TrimSpace(rationale)
			}
		}
		if source != "" && !cur.sourceSet[source] {
			cur.sourceSet[source] = true
			cur.cand.Sources = append(cur.cand.Sources, source)
		}
	}

	// 1. Passive signals -> high-confidence leads.
	for _, sig := range in.PassiveSignals {
		ruleID := strings.TrimSpace(stringVal(sig["rule_id"]))
		cat := strings.TrimSpace(stringVal(sig["category"]))
		sev := strings.ToLower(strings.TrimSpace(stringVal(sig["severity"])))
		host := strings.TrimSpace(stringVal(sig["host"]))
		method := strings.TrimSpace(stringVal(sig["method"]))
		tmpl := strings.TrimSpace(stringVal(sig["url_template"]))
		title := strings.TrimSpace(stringVal(sig["title"]))
		rc, tool := mapPassiveSignalToRisk(cat, ruleID, title)
		if rc == "" {
			continue
		}
		if strings.EqualFold(method, "SSE_EVENT") && tool == "traffic_ws_send" {
			tool = "traffic_messages"
		}
		score := 40
		switch sev {
		case "critical":
			score = 92
		case "high":
			score = 84
		case "medium":
			score = 66
		case "low":
			score = 48
		}
		surface := tmpl
		if surface == "" || surface == "*" {
			surface = host
		}
		rationale := title
		if rationale == "" {
			rationale = fmt.Sprintf("Passive signal %s (%s)", ruleID, sev)
		}
		addCandidate(rc, host, method, surface, score, tool, "passive_signal", rationale)
	}

	// 2. Traffic surface routes crossed with auth sessions.
	if in.Surface != nil {
		for _, r := range in.Surface.Routes {
			host := normalizeFrontierHost(r.Host)
			method := strings.ToUpper(strings.TrimSpace(r.Method))
			tmpl := strings.TrimSpace(r.URLTemplate)
			low := strings.ToLower(tmpl)
			if low == "" {
				continue
			}
			if strings.Contains(low, "graphql") || strings.Contains(low, "/gql") {
				score := 74
				tool := "traffic_replay"
				rat := "GraphQL endpoint discovered; test resolver authorization, batching, and schema disclosure"
				if validSessions > 0 {
					score += 10
					tool = "traffic_auth_matrix"
					rat = "GraphQL endpoint with active auth session; test cross-role resolver authorization (BOLA/BFLA)"
				}
				addCandidate("graphql_authz", host, method, tmpl, score, tool, "traffic_surface", rat)
			}
			if looksLikeIDRoute(low) && (validSessions > 0 || looksLikeAuthRoute(low)) {
				score := 68
				tool := "traffic_replay"
				src := "traffic_surface"
				rat := "Parameterized resource route; test horizontal object access control (IDOR/BOLA)"
				if multiRole {
					score = 84
					tool = "traffic_auth_matrix"
					src = "traffic_surface+sessions"
					rat = "Multi-role sessions available on object-ID route; run cross-role traffic_auth_matrix for IDOR/BOLA"
				} else if validSessions > 0 {
					score = 76
					tool = "traffic_auth_matrix"
					src = "traffic_surface+sessions"
				}
				addCandidate("idor", host, method, tmpl, score, tool, src, rat)
				if looksLikePrivilegedRoute(low) {
					bScore := score + 2
					addCandidate("bfla", host, method, tmpl, bScore, tool, src, "Privileged/admin-shaped route; verify function-level authorization across roles")
				}
			}
			if isMutatingMethod(method) && looksLikeRaceRoute(low) {
				score := 72
				if validSessions > 0 {
					score += 6
				}
				addCandidate("race_toctou", host, method, tmpl, score, "traffic_race", "traffic_surface", "State-changing transactional endpoint; test single-packet race/TOCTOU")
			}
			if looksLikeUploadOrFileRoute(low) {
				addCandidate("lfi", host, method, tmpl, 68, "traffic_fuzz", "traffic_surface", "File/path/export route; test path traversal and local file read")
				if strings.Contains(low, "upload") || strings.Contains(low, "import") || strings.Contains(low, "plugin") {
					addCandidate("rce", host, method, tmpl, 74, "traffic_replay", "traffic_surface", "Upload/import route; verify file validation, storage path, and execution controls")
				}
			}
			if looksLikeRedirectRoute(low) {
				addCandidate("open_redirect", host, method, tmpl, 62, "traffic_replay", "traffic_surface", "Redirect/OAuth callback route; test untrusted destination validation")
			}
			if looksLikeSSRFRoute(low) {
				addCandidate("ssrf", host, method, tmpl, 74, "traffic_oob", "traffic_surface", "URL-fetch/webhook/proxy route; test outbound SSRF with OOB canary")
			}
		}
	}

	// 3. Coverage ledger follow-ups and unexamined mandatory risk classes.
	if in.Ledger != nil {
		for _, g := range in.Ledger.Gaps {
			if g.Kind == db.GapNeedsFollowUp {
				addCandidate(g.RiskArea, extractHostFromSurface(g.Surface, primaryHost), "", g.Surface, 78, "", "coverage_follow_up", "Coverage ledger marked needs_follow_up; complete verification and record outcome")
			}
		}
	}
	coveredByCandidate := map[string]bool{}
	for _, a := range accums {
		coveredByCandidate[a.cand.RiskClass] = true
		if unexaminedSet[a.cand.RiskClass] {
			a.cand.Score += 12
			if !a.sourceSet["unexamined_class"] {
				a.sourceSet["unexamined_class"] = true
				a.cand.Sources = append(a.cand.Sources, "unexamined_class")
			}
		}
	}
	if in.Ledger != nil {
		for _, u := range in.Ledger.Unexamined {
			rc := normFrontierRisk(u)
			if rc == "" || coveredByCandidate[rc] {
				continue
			}
			surf, host, method := bestSurfaceForClass(rc, in.Surface, primaryHost)
			addCandidate(rc, host, method, surf, 58, suggestedToolForClass(rc, validSessions > 0), "unexamined_class", fmt.Sprintf("Mandatory risk class %q has zero coverage entries yet", rc))
		}
	}

	// 4. Tech hints cross-boost and stack-specific leads.
	for _, h := range in.TechHints {
		rc, tool := mapTechHintToRisk(h.Technology)
		if rc == "" {
			continue
		}
		matchedExisting := false
		for _, a := range accums {
			if a.cand.RiskClass == rc {
				a.cand.Score += 8
				src := "tech_hint:" + h.Technology
				if !a.sourceSet[src] {
					a.sourceSet[src] = true
					a.cand.Sources = append(a.cand.Sources, src)
				}
				matchedExisting = true
			}
		}
		if !matchedExisting {
			rat := stripKBToolInstructions(h.Rationale)
			if rat == "" {
				rat = fmt.Sprintf("Detected %s; test stack-specific %s attack surface", h.Technology, rc)
			}
			surf, host, method := bestSurfaceForClass(rc, in.Surface, primaryHost)
			score := 56
			if h.Version != "" {
				score = 68
			}
			addCandidate(rc, host, method, surf, score, tool, "tech_hint:"+h.Technology, rat)
		}
	}

	if len(accums) == 0 {
		return nil, cf
	}

	// 5. Final scoring: cross-signal reinforcement, bounty priority bonus (U23 hook),
	// and deprioritization of directions already covered by open/running intents.
	isBounty := func(host string) bool {
		nh := normalizeFrontierHost(host)
		if nh == "" {
			return false
		}
		if in.BountyEligibleHost != nil && in.BountyEligibleHost(nh) {
			return true
		}
		if len(in.BountyEligibleMap) > 0 {
			if in.BountyEligibleMap[nh] {
				return true
			}
			for k, v := range in.BountyEligibleMap {
				if v && normalizeFrontierHost(k) == nh {
					return true
				}
			}
		}
		return false
	}

	lowIntents := make([]string, 0, len(in.OpenIntentText))
	for _, s := range in.OpenIntentText {
		if ls := strings.ToLower(strings.TrimSpace(s)); ls != "" {
			lowIntents = append(lowIntents, ls)
		}
	}

	list := make([]HypothesisCandidate, 0, len(accums))
	for _, a := range accums {
		sort.Strings(a.cand.Sources)
		if len(a.cand.Sources) > 1 {
			bonus := (len(a.cand.Sources) - 1) * 5
			if bonus > 15 {
				bonus = 15
			}
			a.cand.Score += bonus
		}
		if isBounty(a.cand.Host) {
			a.cand.BountyEligible = true
			a.cand.Score += bountyPriorityBonus
		}
		if intentCoversHypothesis(lowIntents, a.cand) {
			a.cand.Score -= 25
		}
		list = append(list, a.cand)
	}

	sort.Slice(list, func(i, j int) bool {
		if list[i].Score != list[j].Score {
			return list[i].Score > list[j].Score
		}
		if list[i].BountyEligible != list[j].BountyEligible {
			return list[i].BountyEligible
		}
		if list[i].RiskClass != list[j].RiskClass {
			return list[i].RiskClass < list[j].RiskClass
		}
		if list[i].Host != list[j].Host {
			return list[i].Host < list[j].Host
		}
		if list[i].Surface != list[j].Surface {
			return list[i].Surface < list[j].Surface
		}
		return list[i].Method < list[j].Method
	})

	if len(list) > maxHypothesisQueue {
		list = list[:maxHypothesisQueue]
	}
	for i := range list {
		list[i].ID = fmt.Sprintf("hyp-%d", i+1)
	}
	return list, cf
}

// BuildFrontierFromOverview extracts frontier inputs from a graph_overview map
// and coverage ledger without mutating data.
func BuildFrontierFromOverview(data map[string]any, ledger *db.CoverageLedger, bountyEligibleHost func(string) bool) ([]HypothesisCandidate, *CoverageFrontier) {
	if data == nil && ledger == nil {
		return nil, nil
	}
	in := FrontierInput{
		Ledger:             ledger,
		BountyEligibleHost: bountyEligibleHost,
	}
	if data != nil {
		switch s := data["traffic_surface_summary"].(type) {
		case *TrafficSurfaceSummary:
			in.Surface = s
		case TrafficSurfaceSummary:
			cp := s
			in.Surface = &cp
		}
		if sess, ok := data["traffic_sessions"].([]TrafficSessionSummary); ok {
			in.Sessions = sess
		}
		if ps, ok := data["passive_signals"].([]map[string]any); ok {
			in.PassiveSignals = ps
		}
		if th, ok := data["tech_kb_hints"].([]TechKBHint); ok {
			in.TechHints = th
		}
		for _, key := range []string{"open_intents", "running_intents"} {
			if items, ok := data[key].([]map[string]any); ok {
				for _, m := range items {
					if sm, ok := m["summary"].(string); ok && strings.TrimSpace(sm) != "" {
						in.OpenIntentText = append(in.OpenIntentText, sm)
					}
				}
			}
		}
	}
	return BuildFrontier(in)
}

func buildCoverageFrontier(l *db.CoverageLedger) *CoverageFrontier {
	if l == nil {
		return nil
	}
	if len(l.Entries) == 0 && len(l.Gaps) == 0 && len(l.Unexamined) == 0 {
		return nil
	}
	cf := &CoverageFrontier{
		TotalEntries: len(l.Entries),
		TotalGaps:    len(l.Gaps),
	}
	if len(l.Unexamined) > 0 {
		u := append([]string(nil), l.Unexamined...)
		sort.Strings(u)
		if len(u) > maxCoverageFrontierItems {
			u = u[:maxCoverageFrontierItems]
		}
		cf.Unexamined = u
	}
	followSeen := map[string]bool{}
	var followUps []string
	for _, g := range l.Gaps {
		if g.Kind != db.GapNeedsFollowUp {
			continue
		}
		label := strings.TrimSpace(g.Surface)
		if g.RiskArea != "" {
			if label != "" {
				label += " (" + g.RiskArea + ")"
			} else {
				label = g.RiskArea
			}
		}
		if label != "" && !followSeen[label] {
			followSeen[label] = true
			followUps = append(followUps, label)
		}
	}
	sort.Strings(followUps)
	if len(followUps) > maxFollowUpSurfaces {
		followUps = followUps[:maxFollowUpSurfaces]
	}
	cf.FollowUpSurfaces = followUps

	covSeen := map[string]bool{}
	var covered []string
	for _, e := range l.Entries {
		if !isClosedLedgerEntry(e) {
			continue
		}
		rc := normFrontierRisk(e.RiskArea)
		if rc != "" && !covSeen[rc] {
			covSeen[rc] = true
			covered = append(covered, rc)
		}
	}
	sort.Strings(covered)
	if len(covered) > maxCoverageFrontierItems {
		covered = covered[:maxCoverageFrontierItems]
	}
	cf.CoveredClasses = covered
	return cf
}

func isClosedLedgerEntry(e db.CoverageEntry) bool {
	switch e.Outcome {
	case db.OutcomeReported:
		return true
	case db.OutcomeNoIssueFound:
		return strings.TrimSpace(e.Evidence) != ""
	case db.OutcomeRuledOut, db.OutcomeNotApplicable:
		return strings.TrimSpace(e.Reason) != ""
	default:
		return false
	}
}

func closedLedgerKey(surface, riskArea string) string {
	return strings.ToLower(strings.TrimSpace(surface)) + "\x00" + normFrontierRisk(riskArea)
}

func normFrontierRisk(s string) string {
	return strings.ToLower(db.NormalizeCoverageField(s))
}

func normalizeFrontierHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.TrimSuffix(s, ".")
}

func extractHostFromSurface(surface, fallback string) string {
	s := strings.TrimSpace(surface)
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		rest := strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			rest = rest[:idx]
		}
		if h := normalizeFrontierHost(rest); h != "" {
			return h
		}
	}
	return fallback
}

func mapPassiveSignalToRisk(cat, ruleID, title string) (riskClass, suggestedTool string) {
	c := strings.ToLower(cat + " " + ruleID + " " + title)
	switch {
	case strings.Contains(c, "stream_secret_leak"):
		return "info_disclosure", "traffic_messages"
	case strings.Contains(c, "stream_privileged_op"):
		return "bfla", "traffic_ws_send"
	case strings.Contains(c, "stream_idor_surface"):
		return "idor", "traffic_ws_send"
	case strings.Contains(c, "cors"):
		return "cors", "traffic_replay"
	case strings.Contains(c, "graphql"):
		return "graphql_authz", "traffic_auth_matrix"
	case strings.Contains(c, "idor") || strings.Contains(c, "bola"):
		return "idor", "traffic_auth_matrix"
	case strings.Contains(c, "bfla") || strings.Contains(c, "authz") || strings.Contains(c, "privilege"):
		return "bfla", "traffic_auth_matrix"
	case strings.Contains(c, "sqli") || strings.Contains(c, "sql_error") || strings.Contains(c, "dbms"):
		return "sqli", "traffic_fuzz"
	case strings.Contains(c, "ssti"):
		return "ssti", "traffic_fuzz"
	case strings.Contains(c, "xss") || strings.Contains(c, "dom_sink"):
		return "xss", "traffic_fuzz"
	case strings.Contains(c, "ssrf"):
		return "ssrf", "traffic_oob"
	case strings.Contains(c, "lfi") || strings.Contains(c, "traversal") || strings.Contains(c, "file_upload"):
		return "lfi", "traffic_fuzz"
	case strings.Contains(c, "rce") || strings.Contains(c, "command_injection") || strings.Contains(c, "deserial"):
		return "rce", "traffic_replay"
	case strings.Contains(c, "redirect") || strings.Contains(c, "oauth"):
		return "open_redirect", "traffic_replay"
	case strings.Contains(c, "csrf"):
		return "csrf", "traffic_replay"
	case strings.Contains(c, "jwt"):
		return "jwt", "traffic_replay"
	case strings.Contains(c, "race") || strings.Contains(c, "toctou"):
		return "race_toctou", "traffic_race"
	case strings.Contains(c, "secret") || strings.Contains(c, "token") || strings.Contains(c, "debug") || strings.Contains(c, "traceback") || strings.Contains(c, "leak"):
		return "info_disclosure", "traffic_get"
	default:
		if norm := normFrontierRisk(cat); norm != "" && norm != "info" && norm != "waf" {
			return norm, "traffic_replay"
		}
		return "", ""
	}
}

func mapTechHintToRisk(tech string) (riskClass, suggestedTool string) {
	low := strings.ToLower(strings.TrimSpace(tech))
	switch {
	case strings.Contains(low, "graphql"):
		return "graphql_authz", "traffic_auth_matrix"
	case strings.Contains(low, "oauth") || strings.Contains(low, "oidc") || strings.Contains(low, "saml"):
		return "open_redirect", "traffic_replay"
	case strings.Contains(low, "next.js"):
		return "auth_bypass", "traffic_replay"
	case strings.Contains(low, "solr") || strings.Contains(low, "weblogic") || strings.Contains(low, "coldfusion") || strings.Contains(low, "jenkins") || strings.Contains(low, "struts") || strings.Contains(low, "log4j"):
		return "rce", "traffic_replay"
	case strings.Contains(low, "spring") || strings.Contains(low, "flask") || strings.Contains(low, "laravel") || strings.Contains(low, "rails"):
		return "ssti", "traffic_fuzz"
	case strings.Contains(low, "php") || strings.Contains(low, "nginx") || strings.Contains(low, "apache") || strings.Contains(low, "iis"):
		return "lfi", "traffic_fuzz"
	case strings.Contains(low, "django") || strings.Contains(low, "strapi") || strings.Contains(low, "directus"):
		return "idor", "traffic_auth_matrix"
	default:
		return "", ""
	}
}

func suggestedToolForClass(rc string, hasSessions bool) string {
	switch rc {
	case "idor", "bfla", "bola", "graphql_authz":
		if hasSessions {
			return "traffic_auth_matrix"
		}
		return "traffic_replay"
	case "race_toctou":
		return "traffic_race"
	case "ssrf":
		return "traffic_oob"
	case "sqli", "xss", "lfi", "ssti":
		return "traffic_fuzz"
	default:
		return "traffic_replay"
	}
}

func bestSurfaceForClass(rc string, surf *TrafficSurfaceSummary, primaryHost string) (surface, host, method string) {
	if surf != nil {
		for _, r := range surf.Routes {
			low := strings.ToLower(r.URLTemplate)
			match := false
			switch rc {
			case "graphql_authz":
				match = strings.Contains(low, "graphql") || strings.Contains(low, "/gql")
			case "idor", "bfla", "bola":
				match = looksLikeIDRoute(low) || looksLikeAuthRoute(low)
			case "lfi", "rce":
				match = looksLikeUploadOrFileRoute(low)
			case "open_redirect":
				match = looksLikeRedirectRoute(low)
			case "ssrf":
				match = looksLikeSSRFRoute(low)
			case "race_toctou":
				match = isMutatingMethod(r.Method) && looksLikeRaceRoute(low)
			}
			if match {
				return r.URLTemplate, normalizeFrontierHost(r.Host), strings.ToUpper(r.Method)
			}
		}
		if len(surf.Routes) > 0 {
			r := surf.Routes[0]
			return r.URLTemplate, normalizeFrontierHost(r.Host), strings.ToUpper(r.Method)
		}
	}
	if primaryHost != "" {
		return primaryHost, primaryHost, ""
	}
	return "task_surface", "", ""
}

func intentCoversHypothesis(lowIntents []string, c HypothesisCandidate) bool {
	if len(lowIntents) == 0 {
		return false
	}
	surf := strings.ToLower(strings.TrimSpace(c.Surface))
	rc := strings.ToLower(strings.TrimSpace(c.RiskClass))
	for _, txt := range lowIntents {
		if rc == "" || !strings.Contains(txt, rc) {
			continue
		}
		if c.Host != "" {
			if !strings.Contains(txt, c.Host) {
				continue
			}
			if surf == "" || surf == "task_surface" || surf == c.Host || strings.Contains(txt, surf) {
				return true
			}
			continue
		}
		if surf == "" || surf == "task_surface" || strings.Contains(txt, surf) {
			return true
		}
	}
	return false
}

func looksLikeIDRoute(low string) bool {
	for _, pat := range []string{"{id}", "{uuid}", "{user_id}", "{account_id}", "{order_id}", ":id", "/users/", "/accounts/", "/orders/", "/invoices/", "/profiles/", "/tenants/", "/orgs/", "/members/", "/projects/"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func looksLikeAuthRoute(low string) bool {
	for _, pat := range []string{"/api/", "/admin", "/account", "/profile", "/dashboard", "/internal", "/manage", "/me"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func looksLikePrivilegedRoute(low string) bool {
	for _, pat := range []string{"/admin", "/internal", "/manage", "/role", "/permission", "/tenant", "/org", "/settings", "/billing", "/staff"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func looksLikeUploadOrFileRoute(low string) bool {
	for _, pat := range []string{"/upload", "/import", "/export", "/download", "/file", "/files", "/attachment", "/avatar", "/media", "/template", "/include", "/form"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func looksLikeRedirectRoute(low string) bool {
	for _, pat := range []string{"/redirect", "/redir", "/goto", "/forward", "/oauth", "/authorize", "/callback", "redirect_uri", "return_to", "next="} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func looksLikeSSRFRoute(low string) bool {
	for _, pat := range []string{"/webhook", "/proxy", "/fetch", "/preview", "/_next/image", "/import-url", "/render", "/pdf", "/screenshot"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func looksLikeRaceRoute(low string) bool {
	for _, pat := range []string{"checkout", "coupon", "transfer", "redeem", "credit", "wallet", "withdraw", "pay", "order", "vote", "claim", "voucher", "refund"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func isMutatingMethod(m string) bool {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}
