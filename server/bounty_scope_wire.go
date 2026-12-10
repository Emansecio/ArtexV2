package server

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/bountyscope"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	bountyTargetsSubdir         = "bounty-targets"
	maxExtraBountyOOSBlockRules = 64
)

type bountyScopeRuntime struct {
	mu     sync.RWMutex
	idx    *bountyscope.Index
	syncer *bountyscope.Syncer
}

func (m *Manager) initBountyScope() {
	if m == nil {
		return
	}
	idx := bountyscope.NewIndex()
	dir := ""
	if strings.TrimSpace(m.dir) != "" {
		dir = filepath.Join(m.dir, bountyTargetsSubdir)
		_ = idx.LoadDir(dir)
	}
	rt := &bountyScopeRuntime{idx: idx}
	if dir != "" && shouldStartBountyBackgroundSync() {
		syncer := bountyscope.NewSyncer(idx, bountyscope.SyncConfig{
			Dir:      dir,
			Interval: bountyscope.DefaultSyncInterval,
		})
		syncer.Start(context.Background())
		rt.syncer = syncer
	}
	m.bountyScope = rt
	if m.enrich != nil {
		m.enrich.SetScopeEvaluator(m.bountyScopeEvaluator())
	}
}

func (m *Manager) closeBountyScope() {
	if m == nil {
		return
	}
	if m.enrich != nil {
		m.enrich.SetScopeEvaluator(nil)
	}
	rt := m.bountyScope
	if rt == nil {
		return
	}
	rt.mu.Lock()
	syncer := rt.syncer
	rt.syncer = nil
	rt.mu.Unlock()
	if syncer != nil {
		syncer.Close()
	}
}

// BountyScope returns the Manager's thread-safe bug bounty scope index (nil if uninitialized).
func (m *Manager) BountyScope() *bountyscope.Index {
	if m == nil || m.bountyScope == nil {
		return nil
	}
	m.bountyScope.mu.RLock()
	idx := m.bountyScope.idx
	m.bountyScope.mu.RUnlock()
	return idx
}

// SetBountyScope replaces the Manager's bug bounty scope index (primarily for tests)
// and refreshes the pre-recon scope evaluator hook.
func (m *Manager) SetBountyScope(idx *bountyscope.Index) {
	if m == nil {
		return
	}
	if m.bountyScope == nil {
		m.bountyScope = &bountyScopeRuntime{idx: idx}
	} else {
		m.bountyScope.mu.Lock()
		m.bountyScope.idx = idx
		m.bountyScope.mu.Unlock()
	}
	if m.enrich != nil {
		if idx == nil {
			m.enrich.SetScopeEvaluator(nil)
		} else {
			m.enrich.SetScopeEvaluator(m.bountyScopeEvaluator())
		}
	}
}

func (m *Manager) evaluateBountyScopeWithCharter(charter db.EngagementCharter, hostOrURL string) enrich.ScopeDecision {
	idx := m.BountyScope()
	if idx == nil || idx.ProgramCount() == 0 {
		return enrich.ScopeDecision{}
	}
	if !charter.IsEmpty() && hasConflictingOperatorCharter(charter) {
		return enrich.ScopeDecision{}
	}
	match := idx.EvaluateHost(hostOrURL)
	if !match.Matched {
		return enrich.ScopeDecision{}
	}
	if !charter.IsEmpty() && strings.TrimSpace(charter.Program) != "" && match.Program != nil && !programNameMatches(charter.Program, match.Program) {
		return enrich.ScopeDecision{}
	}
	oos := match.Status == bountyscope.StatusOutOfScope
	if oos && !charter.IsEmpty() && (operatorInScopeConflicts(charter.InScope, hostOrURL) || (match.MatchedPattern != "" && operatorInScopeConflicts(charter.InScope, match.MatchedPattern))) {
		oos = false
	}
	return enrich.ScopeDecision{
		OutOfScope:        oos,
		EligibleForBounty: match.EligibleForBounty,
		Priority:          match.PriorityScore,
	}
}

// IsBountyEligibleHostForTask reports whether hostOrURL matches an in-scope
// bounty-paying asset for t while respecting operator charter precedence.
func (m *Manager) IsBountyEligibleHostForTask(t *Task, hostOrURL string) bool {
	if m == nil {
		return false
	}
	var charter db.EngagementCharter
	if t != nil {
		charter = t.EngagementCharter()
	}
	dec := m.evaluateBountyScopeWithCharter(charter, hostOrURL)
	return dec.EligibleForBounty && !dec.OutOfScope
}

func (m *Manager) bountyScopeEvaluator() enrich.ScopeEvaluator {
	return func(taskID int64, hostOrURL string) enrich.ScopeDecision {
		var charter db.EngagementCharter
		if taskID > 0 {
			if t, ok := m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil {
				charter = t.EngagementCharter()
			}
		}
		return m.evaluateBountyScopeWithCharter(charter, hostOrURL)
	}
}

func shouldStartBountyBackgroundSync() bool {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_BOUNTY_SYNC")); raw != "" {
		return parseEnvBoolFlag(raw)
	}
	// Never make unrequested external GitHub calls during `go test`.
	return !testing.Testing()
}

// appendBountyScopeTools registers the deferred read-only bounty_program_lookup host tool.
func appendBountyScopeTools(m *Manager, ht []actool.CoreTool, deferred map[string][]string) ([]actool.CoreTool, map[string][]string) {
	if deferred == nil {
		deferred = map[string][]string{}
	}
	has := false
	for _, t := range ht {
		if t.Name() == bountyProgramLookupName {
			has = true
			break
		}
	}
	if !has {
		ht = append(ht, m.toolBountyProgramLookup())
	}
	deferred[bountyProgramLookupName] = bountyProgramLookupDefaultAgents
	return ht, deferred
}

func (s *Server) hydrateCharterFromBountyScope(taskID int64, t *Task, charter db.EngagementCharter) db.EngagementCharter {
	if s == nil || s.m == nil {
		return charter
	}
	return s.m.HydrateCharterFromBountyScope(taskID, t, charter)
}

// HydrateCharterFromBountyScope enriches a task's EngagementCharter from the local
// public bug bounty catalog while strictly honoring non-interference, minimal-scope,
// and operator-precedence invariants.
func (m *Manager) HydrateCharterFromBountyScope(taskID int64, t *Task, charter db.EngagementCharter) db.EngagementCharter {
	if m == nil || t == nil {
		return charter
	}
	idx := m.BountyScope()
	if idx == nil || idx.ProgramCount() == 0 {
		return charter
	}
	base := charter
	if base.IsEmpty() {
		if existing := t.EngagementCharter(); !existing.IsEmpty() {
			base = existing
		}
	}
	if hasConflictingOperatorCharter(base) {
		return charter
	}

	seeds := m.collectTaskBountySeeds(taskID)
	rawText := strings.TrimSpace(t.Goal + "\n" + t.Description)
	res := idx.ResolveSeeds(seeds, rawText)
	if !res.Matched || res.Program == nil {
		return charter
	}
	if strings.TrimSpace(base.Program) != "" && !programNameMatches(base.Program, res.Program) {
		return charter
	}

	merged := base
	if strings.TrimSpace(merged.Program) == "" {
		merged.Program = res.ProgramLabel
	}
	if strings.TrimSpace(merged.AuthorizationBasis) == "" {
		merged.AuthorizationBasis = res.AuthorizationBasis
	}
	// Minimal-scope & operator precedence:
	// - Never widen InScope if operator explicitly declared InScope.
	// - Never widen InScope for single subdomain seeds (res.WidenInScope == false).
	if len(merged.InScope) == 0 && res.WidenInScope && len(res.InScope) > 0 {
		merged.InScope = append(merged.InScope, res.InScope...)
	}
	// Always merge program OutOfScope exclusions, skipping any rule that conflicts
	// with an explicit operator-declared InScope target.
	for _, oos := range res.OutOfScope {
		if operatorInScopeConflicts(base.InScope, oos) {
			continue
		}
		merged.OutOfScope = append(merged.OutOfScope, oos)
	}
	return merged.Normalize()
}

func (m *Manager) collectTaskBountySeeds(taskID int64) []bountyscope.SeedInput {
	if m == nil || m.assets == nil || taskID <= 0 {
		return nil
	}
	var seeds []bountyscope.SeedInput
	if scopes, err := m.assets.ListTaskScope(taskID); err == nil {
		for _, sc := range scopes {
			switch strings.ToLower(strings.TrimSpace(sc.Kind)) {
			case "root_domain":
				val := strings.TrimSpace(sc.Domain)
				if val == "" {
					val = strings.TrimSpace(sc.Value)
				}
				if val != "" {
					seeds = append(seeds, bountyscope.SeedInput{Kind: bountyscope.SeedKindRootDomain, Value: val})
				}
			case "subdomain":
				val := strings.TrimSpace(sc.Domain)
				if val == "" {
					val = strings.TrimSpace(sc.Value)
				}
				if val != "" {
					seeds = append(seeds, bountyscope.SeedInput{Kind: bountyscope.SeedKindSubdomain, Value: val})
				}
			case "ip", "cidr":
				val := strings.TrimSpace(sc.Net)
				if val == "" {
					val = strings.TrimSpace(sc.Value)
				}
				if val != "" {
					seeds = append(seeds, bountyscope.SeedInput{Kind: strings.ToLower(sc.Kind), Value: val})
				}
			}
		}
	}
	if assets, err := m.assets.QueryByTask(taskID, "", 64, 0); err == nil {
		for _, a := range assets {
			if a.URL != "" {
				seeds = append(seeds, bountyscope.SeedInput{Kind: "url", Value: a.URL})
				continue
			}
			switch strings.ToLower(strings.TrimSpace(a.Type)) {
			case "root_domain":
				if a.Domain != "" {
					seeds = append(seeds, bountyscope.SeedInput{Kind: bountyscope.SeedKindRootDomain, Value: a.Domain})
				}
			case "subdomain":
				if a.Domain != "" {
					seeds = append(seeds, bountyscope.SeedInput{Kind: bountyscope.SeedKindSubdomain, Value: a.Domain})
				}
			case "ip":
				if a.IP != "" {
					seeds = append(seeds, bountyscope.SeedInput{Kind: bountyscope.SeedKindIP, Value: a.IP})
				}
			default:
				if a.Domain != "" {
					seeds = append(seeds, bountyscope.SeedInput{Kind: bountyscope.SeedKindSubdomain, Value: a.Domain})
				} else if a.IP != "" {
					seeds = append(seeds, bountyscope.SeedInput{Kind: bountyscope.SeedKindIP, Value: a.IP})
				}
			}
		}
	}
	return seeds
}

func (m *Manager) extraBountyOutOfScope(t *Task, norm db.EngagementCharter) []string {
	if m == nil || t == nil || norm.IsEmpty() || hasConflictingOperatorCharter(norm) {
		return nil
	}
	idx := m.BountyScope()
	if idx == nil || idx.ProgramCount() == 0 {
		return nil
	}
	// Only pull overflow OutOfScope rules when this charter was annotated as a public bounty/VDP program.
	lowAuth := strings.ToLower(norm.AuthorizationBasis)
	if !strings.Contains(lowAuth, "bounty") && !strings.Contains(lowAuth, "vdp") {
		return nil
	}
	var prog *bountyscope.Program
	if norm.Program != "" {
		clean := norm.Program
		wantPlatform := ""
		if i := strings.LastIndex(clean, "("); i > 0 && strings.HasSuffix(clean, ")") {
			wantPlatform = strings.ToLower(strings.TrimSpace(clean[i+1 : len(clean)-1]))
			clean = strings.TrimSpace(clean[:i])
		}
		if progs := idx.LookupProgram(clean); len(progs) > 0 {
			if wantPlatform != "" {
				for _, p := range progs {
					if strings.EqualFold(p.Platform, wantPlatform) {
						prog = p
						break
					}
				}
			}
			if prog == nil {
				prog = progs[0]
			}
		}
	}
	if prog == nil {
		return nil
	}
	allOOS := bountyscope.OutOfScopePatterns(prog, "")
	if len(allOOS) <= len(norm.OutOfScope) {
		return nil
	}
	out := make([]string, 0, min(len(allOOS), maxExtraBountyOOSBlockRules))
	for _, oos := range allOOS {
		if operatorInScopeConflicts(norm.InScope, oos) {
			continue
		}
		out = append(out, oos)
		if len(out) >= maxExtraBountyOOSBlockRules {
			break
		}
	}
	return out
}

func hasConflictingOperatorCharter(c db.EngagementCharter) bool {
	if c.AllowInternalPivoting || len(c.AllowedSubnets) > 0 {
		return true
	}
	lowAuth := strings.ToLower(strings.TrimSpace(c.AuthorizationBasis))
	if lowAuth == "" {
		return false
	}
	mentionsPublicBounty := strings.Contains(lowAuth, "bounty") ||
		strings.Contains(lowAuth, "vdp") ||
		strings.Contains(lowAuth, "hackerone") ||
		strings.Contains(lowAuth, "bugcrowd") ||
		strings.Contains(lowAuth, "intigriti") ||
		strings.Contains(lowAuth, "yeswehack") ||
		strings.Contains(lowAuth, "hackenproof")
	if mentionsPublicBounty {
		return false
	}
	for _, marker := range []string{"pentest", "penetration test", "red team", "internal", "private", "contract", "sow", "msa", "statement of work", "authorized assessment"} {
		if strings.Contains(lowAuth, marker) {
			return true
		}
	}
	return false
}

func programNameMatches(declared string, prog *bountyscope.Program) bool {
	if prog == nil {
		return false
	}
	d := strings.ToLower(strings.TrimSpace(declared))
	if d == "" {
		return true
	}
	h := strings.ToLower(strings.TrimSpace(prog.Handle))
	n := strings.ToLower(strings.TrimSpace(prog.Name))
	if (h != "" && (d == h || strings.Contains(d, h))) || (n != "" && (d == n || strings.Contains(d, n))) {
		return true
	}
	return false
}

func operatorInScopeConflicts(operatorInScope []string, oosEntry string) bool {
	if len(operatorInScope) == 0 {
		return false
	}
	trimmedOOS := strings.TrimSpace(oosEntry)
	if strings.HasPrefix(trimmedOOS, "*.") {
		// Path-scoped wildcard OOS (e.g. *.acme.com/blog) does not block whole hosts.
		if slash := strings.IndexByte(trimmedOOS, '/'); slash >= 0 {
			pathPart := trimmedOOS[slash:]
			if pathPart != "/" && pathPart != "/*" {
				return false
			}
			trimmedOOS = trimmedOOS[:slash]
		}
	}
	oosHost := strings.ToLower(strings.TrimPrefix(trimmedOOS, "*."))
	for _, inEntry := range operatorInScope {
		cleanIn := strings.ToLower(strings.TrimSpace(inEntry))
		if cleanIn == "" || strings.HasPrefix(cleanIn, "*.") {
			// A broad operator wildcard (e.g. *.acme.com) should still honor specific program exclusions.
			continue
		}
		if charterHostMatches(oosHost, cleanIn) {
			return true
		}
		inHost := cleanIn
		if strings.Contains(inHost, "://") {
			if idx := strings.Index(inHost, "://"); idx > 0 {
				inHost = inHost[idx+3:]
				if slash := strings.IndexByte(inHost, '/'); slash >= 0 {
					inHost = inHost[:slash]
				}
			}
		}
		if charterHostMatches(inHost, trimmedOOS) {
			return true
		}
	}
	return false
}
