package bountyscope

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

const (
	StatusUnknown              = "unknown"
	StatusInScope              = "in_scope"
	StatusOutOfScope           = "out_of_scope"
	StatusUnlistedUnderProgram = "unlisted_under_program"
	StatusNonPublic            = "non_public"

	SeedKindSubdomain  = "subdomain"
	SeedKindRootDomain = "root_domain"
	SeedKindProgram    = "program"
	SeedKindIP         = "ip"
	SeedKindCIDR       = "cidr"
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	localSuffixes = []string{
		".local",
		".test",
		".internal",
		".localhost",
		".localdomain",
		".home.arpa",
		".lan",
	}

	reTextURL       = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>` + "`" + `)\]]+`)
	reTextIPOrCIDR  = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}|:\d{1,5})?\b`)
	reTextHostToken = regexp.MustCompile(`(?i)\b(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?\b`)
	reProgramCue    = regexp.MustCompile(`(?i)\b(?:bug\s*bounty\s+program|bounty\s+program|program|bounty|hackerone\.com/|bugcrowd\.com/(?:engagements/)?|intigriti\.com/programs/[^/\s]+/|yeswehack\.com/programs/|hackenproof\.com/programs/)\s*([a-z0-9][a-z0-9._-]{1,63})`)
	reLocalhostWord = regexp.MustCompile(`(?i)\blocalhost(?::\d{1,5})?\b`)
)

// NormalizeSeverity maps platform severity labels to critical|high|medium|low|none.
func NormalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit", "p1", "tier 1":
		return "critical"
	case "high", "p2", "tier 2":
		return "high"
	case "medium", "med", "moderate", "p3", "tier 3":
		return "medium"
	case "low", "p4", "tier 4":
		return "low"
	case "none", "informational", "info", "p5":
		return "none"
	default:
		return extractSeverityFromText(raw)
	}
}

// SeverityRank returns an ordinal priority rank (critical=4 .. low=1, none/empty=0).
func SeverityRank(sev string) int {
	switch NormalizeSeverity(sev) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// PriorityScore ranks in-scope assets so paid critical/high assets always come before VDP/low assets.
func PriorityScore(inScope, eligibleForBounty bool, maxSeverity string) int {
	if !inScope {
		return 0
	}
	rank := SeverityRank(maxSeverity)
	if eligibleForBounty {
		return 100 + rank*10
	}
	return 20 + rank*5
}

func isPrivateAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsValid() ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip)
}

func isPrivatePrefix(pfx netip.Prefix) bool {
	if !pfx.IsValid() {
		return true
	}
	return isPrivateAddr(pfx.Addr())
}

// IsPrivateOrLocal reports whether raw names a loopback, RFC1918/ULA private,
// link-local, CGNAT, localhost, *.local, *.test, *.internal, or single-label host.
func IsPrivateOrLocal(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return true
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return isPrivatePrefix(pfx)
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return isPrivateAddr(addr)
	}
	host := extractQueryHost(s)
	if host == "" {
		return true
	}
	if pfx, err := netip.ParsePrefix(host); err == nil {
		return isPrivatePrefix(pfx)
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return isPrivateAddr(addr)
	}
	host = strings.TrimPrefix(host, "*.")
	if host == "localhost" || !strings.Contains(host, ".") {
		return true
	}
	for _, sfx := range localSuffixes {
		if strings.HasSuffix(host, sfx) {
			return true
		}
	}
	_, icann := publicsuffix.PublicSuffix(host)
	return !icann
}

// IsPublicTarget reports whether raw is a routable public internet domain, URL, IP, or CIDR.
func IsPublicTarget(raw string) bool {
	return !IsPrivateOrLocal(raw)
}

// HostMatch describes how a host or URL matches the local bug bounty catalog.
type HostMatch struct {
	Matched           bool         `json:"matched"`
	Status            string       `json:"status"`
	Host              string       `json:"host,omitempty"`
	RootDomain        string       `json:"root_domain,omitempty"`
	MatchedPattern    string       `json:"matched_pattern,omitempty"`
	EligibleForBounty bool         `json:"eligible_for_bounty"`
	MaxSeverity       string       `json:"max_severity,omitempty"`
	PriorityScore     int          `json:"priority_score"`
	Program           *Program     `json:"program,omitempty"`
	Target            *TargetEntry `json:"target,omitempty"`
}

// EvaluateHost checks a single hostname, URL, or IP against the in-memory index.
// Private/local targets always return Matched=false with Status=StatusNonPublic.
func (idx *Index) EvaluateHost(raw string) HostMatch {
	raw = strings.TrimSpace(raw)
	if raw == "" || IsPrivateOrLocal(raw) {
		return HostMatch{Status: StatusNonPublic}
	}
	if idx == nil {
		return HostMatch{Status: StatusUnknown}
	}
	snap := idx.snap.Load()
	if snap == nil || len(snap.programs) == 0 {
		return HostMatch{Status: StatusUnknown}
	}

	host, path := extractQueryHostAndPath(raw)
	if host == "" || IsPrivateOrLocal(host) {
		return HostMatch{Status: StatusNonPublic}
	}

	// IP / CIDR evaluation.
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if isPrivateAddr(addr) {
			return HostMatch{Status: StatusNonPublic}
		}
		var bestIn *targetBinding
		for _, b := range snap.byExactHost[addr.String()] {
			if !pathMatchesEntry(path, b.entry) {
				continue
			}
			if !b.entry.InScope {
				e := b.entry
				return HostMatch{
					Matched: true, Status: StatusOutOfScope, Host: addr.String(),
					MatchedPattern: e.Pattern, Program: b.program, Target: &e,
				}
			}
			if bestIn == nil || betterInScopeBinding(b, *bestIn) {
				cp := b
				bestIn = &cp
			}
		}
		for _, cb := range snap.cidrs {
			if !cb.prefix.Contains(addr) {
				continue
			}
			if !cb.entry.InScope {
				e := cb.entry
				return HostMatch{
					Matched: true, Status: StatusOutOfScope, Host: addr.String(),
					MatchedPattern: e.Pattern, Program: cb.program, Target: &e,
				}
			}
			b := targetBinding{program: cb.program, entry: cb.entry}
			if bestIn == nil || betterInScopeBinding(b, *bestIn) {
				cp := b
				bestIn = &cp
			}
		}
		if bestIn != nil {
			e := bestIn.entry
			return HostMatch{
				Matched:           true,
				Status:            StatusInScope,
				Host:              addr.String(),
				MatchedPattern:    e.Pattern,
				EligibleForBounty: e.EligibleForBounty,
				MaxSeverity:       e.MaxSeverity,
				PriorityScore:     PriorityScore(true, e.EligibleForBounty, e.MaxSeverity),
				Program:           bestIn.program,
				Target:            &e,
			}
		}
		return HostMatch{Status: StatusUnknown, Host: addr.String()}
	}

	root, ok := EffectiveRootDomain(host)
	if !ok {
		return HostMatch{Status: StatusNonPublic}
	}

	var outMatch *targetBinding
	var bestIn *targetBinding

	checkBinding := func(b targetBinding) {
		if !hostMatchesEntry(host, path, b.entry) {
			return
		}
		if !b.entry.InScope {
			// Safety-first: any matching out_of_scope rule wins over in_scope wildcards.
			if outMatch == nil || (!b.entry.Wildcard && outMatch.entry.Wildcard) {
				cp := b
				outMatch = &cp
			}
			return
		}
		if bestIn == nil || betterInScopeBinding(b, *bestIn) {
			cp := b
			bestIn = &cp
		}
	}

	for _, b := range snap.byExactHost[host] {
		checkBinding(b)
	}
	for _, b := range snap.wildcardsByRoot[root] {
		checkBinding(b)
	}

	if outMatch != nil {
		e := outMatch.entry
		return HostMatch{
			Matched:        true,
			Status:         StatusOutOfScope,
			Host:           host,
			RootDomain:     root,
			MatchedPattern: e.Pattern,
			Program:        outMatch.program,
			Target:         &e,
		}
	}
	if bestIn != nil {
		e := bestIn.entry
		return HostMatch{
			Matched:           true,
			Status:            StatusInScope,
			Host:              host,
			RootDomain:        root,
			MatchedPattern:    e.Pattern,
			EligibleForBounty: e.EligibleForBounty,
			MaxSeverity:       e.MaxSeverity,
			PriorityScore:     PriorityScore(true, e.EligibleForBounty, e.MaxSeverity),
			Program:           bestIn.program,
			Target:            &e,
		}
	}
	if progs := snap.byRootDomain[root]; len(progs) > 0 {
		prog := pickPrimaryProgram(progs)
		return HostMatch{
			Matched:    true,
			Status:     StatusUnlistedUnderProgram,
			Host:       host,
			RootDomain: root,
			Program:    prog,
		}
	}
	return HostMatch{Status: StatusUnknown, Host: host, RootDomain: root}
}

// LookupProgram finds programs matching a handle, normalized name, or root domain.
func (idx *Index) LookupProgram(query string) []*Program {
	if idx == nil {
		return nil
	}
	snap := idx.snap.Load()
	if snap == nil || len(snap.programs) == 0 {
		return nil
	}
	q := strings.TrimSpace(query)
	if q == "" {
		return nil
	}
	key := normalizeProgramKey(q)
	if progs := snap.byHandle[key]; len(progs) > 0 {
		return sortProgramsByPriority(progs)
	}
	if !IsPrivateOrLocal(q) {
		host := extractQueryHost(q)
		if root, ok := EffectiveRootDomain(host); ok {
			if progs := snap.byRootDomain[root]; len(progs) > 0 {
				return sortProgramsByPriority(progs)
			}
		}
	}
	// Substring fallback on handle/name when query is at least 3 chars.
	if len(key) >= 3 {
		var found []*Program
		seen := make(map[*Program]bool)
		for _, p := range snap.programs {
			if seen[p] {
				continue
			}
			hk := normalizeProgramKey(p.Handle)
			nk := normalizeProgramKey(p.Name)
			if strings.Contains(hk, key) || strings.Contains(nk, key) {
				seen[p] = true
				found = append(found, p)
				if len(found) >= 10 {
					break
				}
			}
		}
		return sortProgramsByPriority(found)
	}
	return nil
}

// SeedInput describes one task scope/asset seed for minimal-scope resolution.
type SeedInput struct {
	Kind  string
	Value string
}

// ScopeResolution is the minimal-scope bug bounty resolution for a task's seeds.
type ScopeResolution struct {
	Matched            bool          `json:"matched"`
	SeedKind           string        `json:"seed_kind,omitempty"`
	WidenInScope       bool          `json:"widen_in_scope"`
	Program            *Program      `json:"program,omitempty"`
	ProgramLabel       string        `json:"program_label,omitempty"`
	AuthorizationBasis string        `json:"authorization_basis,omitempty"`
	EligibleForBounty  bool          `json:"eligible_for_bounty"`
	MaxSeverity        string        `json:"max_severity,omitempty"`
	SeedStatus         string        `json:"seed_status,omitempty"`
	InScope            []string      `json:"in_scope,omitempty"`
	RankedInScope      []TargetEntry `json:"ranked_in_scope,omitempty"`
	OutOfScope         []string      `json:"out_of_scope,omitempty"`
}

// ResolveSeeds resolves task seeds and optional goal/description text against the
// local index while strictly preserving minimal-scope and non-interference rules:
//   - Any private/local seed or target immediately disables resolution (Matched=false).
//   - Subdomain seeds NEVER widen InScope; they only annotate program, authorization_basis,
//     eligibility (paid vs VDP), and return OutOfScope exclusions.
//   - Root domain or explicit program seeds hydrate prioritized InScope wildcards/hosts
//     (eligible_for_bounty=true & critical/high first) alongside OutOfScope exclusions.
func (idx *Index) ResolveSeeds(seeds []SeedInput, rawText string) ScopeResolution {
	if idx == nil || idx.ProgramCount() == 0 {
		return ScopeResolution{}
	}

	// Non-interference guard across explicit seeds; only inspect rawText for private
	// targets when seeds are inferred from rawText (so public-seed goals mentioning
	// "SSRF to localhost" still get public bounty OOS protection).
	hasExplicitSeed := false
	for _, s := range seeds {
		v := strings.TrimSpace(s.Value)
		if v == "" {
			continue
		}
		hasExplicitSeed = true
		if strings.EqualFold(strings.TrimSpace(s.Kind), SeedKindProgram) {
			continue
		}
		if IsPrivateOrLocal(v) {
			return ScopeResolution{}
		}
	}
	var textTokens []string
	if !hasExplicitSeed {
		var hasPrivateInText bool
		textTokens, hasPrivateInText = extractNetworkTokensFromText(rawText)
		if hasPrivateInText {
			return ScopeResolution{}
		}
	}

	type classifiedSeed struct {
		kind  string
		value string
		host  string
		root  string
	}
	var hostSeeds []classifiedSeed
	var explicitPrograms []string
	seenSeed := make(map[string]bool)

	addClassified := func(kind, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		k := strings.ToLower(strings.TrimSpace(kind))
		if k == SeedKindProgram {
			explicitPrograms = append(explicitPrograms, val)
			return
		}
		if IsPrivateOrLocal(val) {
			return
		}
		host, path := extractQueryHostAndPath(val)
		if host == "" {
			return
		}
		root, _ := EffectiveRootDomain(host)
		dedup := k + "\x00" + strings.ToLower(val)
		if seenSeed[dedup] {
			return
		}
		seenSeed[dedup] = true

		effectiveKind := k
		switch effectiveKind {
		case SeedKindRootDomain:
			if root != "" && host != root {
				effectiveKind = SeedKindSubdomain
			}
		case SeedKindSubdomain:
			// Keep explicit subdomain narrowing.
		case SeedKindIP, SeedKindCIDR:
			// Keep IP/CIDR.
		default:
			if strings.HasPrefix(strings.ToLower(val), "*.") {
				effectiveKind = SeedKindRootDomain
			} else if root != "" && host == root && (path == "" || path == "/") {
				effectiveKind = SeedKindRootDomain
			} else if _, err := netip.ParseAddr(host); err == nil {
				effectiveKind = SeedKindIP
			} else {
				effectiveKind = SeedKindSubdomain
			}
		}
		hostSeeds = append(hostSeeds, classifiedSeed{
			kind:  effectiveKind,
			value: val,
			host:  host,
			root:  root,
		})
	}

	for _, s := range seeds {
		addClassified(s.Kind, s.Value)
	}
	if len(hostSeeds) == 0 {
		for _, tok := range textTokens {
			addClassified("", tok)
		}
	}

	// Host/domain seed resolution.
	if len(hostSeeds) > 0 {
		var bestMatch HostMatch
		widen := false
		for _, hs := range hostSeeds {
			m := idx.EvaluateHost(hs.value)
			if !m.Matched || m.Program == nil {
				continue
			}
			if hs.kind == SeedKindRootDomain {
				widen = true
			}
			if !bestMatch.Matched || m.PriorityScore > bestMatch.PriorityScore || (m.Status == StatusInScope && bestMatch.Status != StatusInScope) {
				bestMatch = m
			}
		}
		if !bestMatch.Matched || bestMatch.Program == nil {
			return ScopeResolution{}
		}
		seedKind := SeedKindSubdomain
		if widen {
			seedKind = SeedKindRootDomain
		}
		return buildScopeResolution(bestMatch.Program, seedKind, widen, bestMatch)
	}

	// Program-name seed resolution (only when no host/IP seeds were given).
	for _, pName := range explicitPrograms {
		if progs := idx.LookupProgram(pName); len(progs) > 0 {
			return buildScopeResolution(progs[0], SeedKindProgram, true, HostMatch{})
		}
	}
	for _, cand := range extractProgramCuesFromText(rawText) {
		key := normalizeProgramKey(cand)
		if len(key) < 3 {
			continue
		}
		snap := idx.snap.Load()
		if snap == nil {
			continue
		}
		if progs := snap.byHandle[key]; len(progs) > 0 {
			return buildScopeResolution(pickPrimaryProgram(progs), SeedKindProgram, true, HostMatch{})
		}
	}
	return ScopeResolution{}
}

func buildScopeResolution(prog *Program, seedKind string, widen bool, hm HostMatch) ScopeResolution {
	ranked := RankedInScopeEntries(prog)
	oos := OutOfScopePatterns(prog, hm.RootDomain)

	elig := prog.OffersBounties
	maxSev := programMaxSeverity(prog)
	seedStatus := hm.Status
	if !widen && hm.Matched {
		elig = hm.EligibleForBounty
		if hm.MaxSeverity != "" {
			maxSev = hm.MaxSeverity
		}
	}

	label := prog.Name
	if label == "" {
		label = prog.Handle
	}
	if prog.Platform != "" {
		label = fmt.Sprintf("%s (%s)", label, prog.Platform)
	}

	kindLabel := "Public VDP (no bounty)"
	if elig {
		kindLabel = "Public bug bounty program (eligible_for_bounty=true)"
	}
	var authParts []string
	authParts = append(authParts, kindLabel)
	if prog.Platform != "" {
		authParts = append(authParts, "platform="+prog.Platform)
	}
	if prog.URL != "" {
		authParts = append(authParts, prog.URL)
	}
	if maxSev != "" {
		authParts = append(authParts, "max_severity="+maxSev)
	}
	if !widen && seedStatus == StatusOutOfScope {
		authParts = append(authParts, "WARNING: seed host listed out_of_scope")
	}

	res := ScopeResolution{
		Matched:            true,
		SeedKind:           seedKind,
		WidenInScope:       widen,
		Program:            prog,
		ProgramLabel:       label,
		AuthorizationBasis: strings.Join(authParts, "; "),
		EligibleForBounty:  elig,
		MaxSeverity:        maxSev,
		SeedStatus:         seedStatus,
		RankedInScope:      ranked,
		OutOfScope:         oos,
	}
	if widen {
		seen := make(map[string]bool, len(ranked))
		for _, e := range ranked {
			p := strings.TrimSpace(e.Pattern)
			if p == "" {
				continue
			}
			k := strings.ToLower(p)
			if seen[k] {
				continue
			}
			seen[k] = true
			res.InScope = append(res.InScope, p)
		}
	}
	return res
}

// RankedInScopeEntries returns a program's in-scope targets sorted by bounty eligibility
// and severity descending (eligible_for_bounty=true & critical/high first).
func RankedInScopeEntries(prog *Program) []TargetEntry {
	if prog == nil || len(prog.InScope) == 0 {
		return nil
	}
	out := make([]TargetEntry, len(prog.InScope))
	copy(out, prog.InScope)
	sort.SliceStable(out, func(i, j int) bool {
		pi := PriorityScore(true, out[i].EligibleForBounty, out[i].MaxSeverity)
		pj := PriorityScore(true, out[j].EligibleForBounty, out[j].MaxSeverity)
		if pi != pj {
			return pi > pj
		}
		if out[i].Wildcard != out[j].Wildcard {
			return out[i].Wildcard
		}
		return out[i].Pattern < out[j].Pattern
	})
	return out
}

// OutOfScopePatterns returns deduplicated normalized out_of_scope patterns for prog,
// prioritizing patterns matching preferredRootDomain first.
func OutOfScopePatterns(prog *Program, preferredRootDomain string) []string {
	if prog == nil || len(prog.OutOfScope) == 0 {
		return nil
	}
	entries := make([]TargetEntry, len(prog.OutOfScope))
	copy(entries, prog.OutOfScope)
	pref := strings.ToLower(strings.TrimSpace(preferredRootDomain))
	sort.SliceStable(entries, func(i, j int) bool {
		if pref != "" {
			mi := entries[i].RootDomain == pref
			mj := entries[j].RootDomain == pref
			if mi != mj {
				return mi
			}
		}
		if entries[i].Wildcard != entries[j].Wildcard {
			return entries[i].Wildcard
		}
		return entries[i].Pattern < entries[j].Pattern
	})
	seen := make(map[string]bool, len(entries))
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		p := strings.TrimSpace(e.Pattern)
		if p == "" {
			continue
		}
		k := strings.ToLower(p)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, p)
	}
	return out
}

func hostMatchesEntry(host, path string, e TargetEntry) bool {
	if !pathMatchesEntry(path, e) {
		return false
	}
	if !e.Wildcard {
		return host == e.Host
	}
	hostPat := e.Pattern
	if slash := strings.IndexByte(hostPat, '/'); slash >= 0 {
		hostPat = hostPat[:slash]
	}
	if strings.HasPrefix(hostPat, "*.") {
		base := strings.TrimPrefix(hostPat, "*.")
		return base != "" && (host == base || strings.HasSuffix(host, "."+base))
	}
	return matchHostGlob(host, hostPat)
}

func pathMatchesEntry(queryPath string, e TargetEntry) bool {
	if e.PathPrefix == "" || e.PathPrefix == "/" {
		return true
	}
	if queryPath == "" || queryPath == "/" {
		// A path-scoped rule (e.g. https://example.com/blog) should not exclude or
		// match the entire bare host unless the queried path actually falls under it.
		return false
	}
	qp := strings.ToLower(queryPath)
	pp := strings.ToLower(e.PathPrefix)
	return qp == pp || strings.HasPrefix(qp, strings.TrimSuffix(pp, "/")+"/")
}

func matchHostGlob(host, pattern string) bool {
	// Simple, linear-time '*' wildcard matcher for patterns like api-*.example.com.
	parts := strings.Split(strings.ToLower(pattern), "*")
	if len(parts) == 1 {
		return host == pattern
	}
	if !strings.HasPrefix(host, parts[0]) || !strings.HasSuffix(host, parts[len(parts)-1]) {
		return false
	}
	pos := len(parts[0])
	end := len(host) - len(parts[len(parts)-1])
	if pos > end {
		return false
	}
	for _, mid := range parts[1 : len(parts)-1] {
		idx := strings.Index(host[pos:end], mid)
		if idx < 0 {
			return false
		}
		pos += idx + len(mid)
	}
	return true
}

func betterInScopeBinding(cand, cur targetBinding) bool {
	// Prefer exact host over wildcard; among wildcards prefer longer (more specific) pattern.
	if cand.entry.Wildcard != cur.entry.Wildcard {
		return !cand.entry.Wildcard
	}
	if cand.entry.Wildcard && len(cand.entry.Pattern) != len(cur.entry.Pattern) {
		return len(cand.entry.Pattern) > len(cur.entry.Pattern)
	}
	pc := PriorityScore(true, cand.entry.EligibleForBounty, cand.entry.MaxSeverity)
	pu := PriorityScore(true, cur.entry.EligibleForBounty, cur.entry.MaxSeverity)
	if pc != pu {
		return pc > pu
	}
	return cand.program.OffersBounties && !cur.program.OffersBounties
}

func pickPrimaryProgram(progs []*Program) *Program {
	if len(progs) == 0 {
		return nil
	}
	sorted := sortProgramsByPriority(progs)
	return sorted[0]
}

func sortProgramsByPriority(progs []*Program) []*Program {
	out := make([]*Program, len(progs))
	copy(out, progs)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].OffersBounties != out[j].OffersBounties {
			return out[i].OffersBounties
		}
		si, sj := SeverityRank(programMaxSeverity(out[i])), SeverityRank(programMaxSeverity(out[j]))
		if si != sj {
			return si > sj
		}
		if len(out[i].InScope) != len(out[j].InScope) {
			return len(out[i].InScope) > len(out[j].InScope)
		}
		return out[i].Handle < out[j].Handle
	})
	return out
}

func programMaxSeverity(p *Program) string {
	if p == nil {
		return ""
	}
	best := ""
	bestRank := -1
	for _, e := range p.InScope {
		if r := SeverityRank(e.MaxSeverity); r > bestRank {
			bestRank = r
			best = e.MaxSeverity
		}
	}
	return best
}

func extractQueryHost(raw string) string {
	h, _ := extractQueryHostAndPath(raw)
	return h
}

func extractQueryHostAndPath(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), u.Path
		}
	}
	path := ""
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		path = s[idx:]
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), ".[]"))
	return s, path
}

func extractNetworkTokensFromText(text string) (publicTokens []string, hasPrivate bool) {
	if strings.TrimSpace(text) == "" {
		return nil, false
	}
	if reLocalhostWord.MatchString(text) {
		return nil, true
	}
	seen := make(map[string]bool)
	remaining := text

	// 1. Extract URLs first and blank them so inner hosts are not double-counted.
	for _, m := range reTextURL.FindAllString(remaining, 32) {
		tok := strings.TrimRight(m, ".,;:")
		if IsPrivateOrLocal(tok) {
			return nil, true
		}
		// Skip bug bounty platform URLs (e.g. https://hackerone.com/acme) as host seeds;
		// they are handled by extractProgramCuesFromText.
		if isBountyPlatformURL(tok) {
			remaining = strings.ReplaceAll(remaining, m, " ")
			continue
		}
		k := strings.ToLower(tok)
		if !seen[k] {
			seen[k] = true
			publicTokens = append(publicTokens, tok)
		}
		remaining = strings.ReplaceAll(remaining, m, " ")
	}

	// 2. Check IP/CIDR tokens.
	for _, m := range reTextIPOrCIDR.FindAllString(remaining, 32) {
		if _, err := netip.ParsePrefix(m); err == nil {
			if IsPrivateOrLocal(m) {
				return nil, true
			}
		} else if h, _, err := net.SplitHostPort(m); err == nil {
			if _, aerr := netip.ParseAddr(h); aerr == nil && IsPrivateOrLocal(h) {
				return nil, true
			}
		} else if _, err := netip.ParseAddr(m); err == nil {
			if IsPrivateOrLocal(m) {
				return nil, true
			}
		} else {
			continue
		}
		k := strings.ToLower(m)
		if !seen[k] {
			seen[k] = true
			publicTokens = append(publicTokens, m)
		}
		remaining = strings.ReplaceAll(remaining, m, " ")
	}

	// 3. Extract bare hostnames / wildcards.
	for _, m := range reTextHostToken.FindAllString(remaining, 32) {
		tok := strings.ToLower(strings.Trim(m, "."))
		if tok == "" {
			continue
		}
		// Detect explicit private suffixes (*.local, *.test, *.internal, *.localhost).
		for _, sfx := range localSuffixes {
			if strings.HasSuffix(tok, sfx) {
				return nil, true
			}
		}
		// Skip common file extensions / code tokens (e.g., main.go, app.js, index.html, config.yaml).
		if looksLikeFilename(tok) {
			continue
		}
		if IsPrivateOrLocal(tok) {
			continue
		}
		if !seen[tok] {
			seen[tok] = true
			publicTokens = append(publicTokens, tok)
		}
	}
	return publicTokens, false
}

func isBountyPlatformURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	switch h {
	case "hackerone.com", "www.hackerone.com",
		"bugcrowd.com", "www.bugcrowd.com",
		"app.intigriti.com", "intigriti.com",
		"yeswehack.com", "www.yeswehack.com",
		"hackenproof.com", "www.hackenproof.com":
		return true
	}
	return false
}

func looksLikeFilename(tok string) bool {
	if strings.Contains(tok, ":") {
		return false
	}
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return false
	}
	switch parts[len(parts)-1] {
	case "go", "js", "ts", "tsx", "jsx", "py", "rb", "rs", "java", "php", "html", "htm",
		"css", "scss", "json", "yaml", "yml", "toml", "xml", "md", "txt", "sql", "sh",
		"env", "log", "pdf", "png", "jpg", "jpeg", "svg", "zip", "tar", "gz", "exe", "apk", "ipa":
		return true
	}
	return false
}

func extractProgramCuesFromText(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, m := range reProgramCue.FindAllStringSubmatch(text, 8) {
		if len(m) < 2 {
			continue
		}
		cand := strings.Trim(strings.ToLower(strings.TrimSpace(m[1])), ".,;:!?\"'")
		if cand == "" || seen[cand] {
			continue
		}
		seen[cand] = true
		out = append(out, cand)
	}
	return out
}
