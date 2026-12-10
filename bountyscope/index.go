package bountyscope

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	PlatformHackerOne   = "hackerone"
	PlatformBugcrowd    = "bugcrowd"
	PlatformIntigriti   = "intigriti"
	PlatformYesWeHack   = "yeswehack"
	PlatformHackenProof = "hackenproof"
)

// PlatformFiles maps canonical platform names to arkadiyt/bounty-targets-data filenames.
var PlatformFiles = map[string]string{
	PlatformHackerOne:   "hackerone_data.json",
	PlatformBugcrowd:    "bugcrowd_data.json",
	PlatformIntigriti:   "intigriti_data.json",
	PlatformYesWeHack:   "yeswehack_data.json",
	PlatformHackenProof: "hackenproof_data.json",
}

// TargetEntry represents a normalized scope rule from a public bug bounty dump.
type TargetEntry struct {
	Raw               string `json:"raw"`
	Pattern           string `json:"pattern"`
	Host              string `json:"host,omitempty"`
	RootDomain        string `json:"root_domain,omitempty"`
	Wildcard          bool   `json:"wildcard,omitempty"`
	PathPrefix        string `json:"path_prefix,omitempty"`
	CIDR              string `json:"cidr,omitempty"`
	AssetType         string `json:"asset_type,omitempty"`
	EligibleForBounty bool   `json:"eligible_for_bounty"`
	MaxSeverity       string `json:"max_severity,omitempty"`
	InScope           bool   `json:"in_scope"`
}

// Program represents a normalized public bug bounty or VDP program.
type Program struct {
	Platform       string        `json:"platform"`
	Handle         string        `json:"handle"`
	Name           string        `json:"name"`
	URL            string        `json:"url"`
	OffersBounties bool          `json:"offers_bounties"`
	InScope        []TargetEntry `json:"in_scope,omitempty"`
	OutOfScope     []TargetEntry `json:"out_of_scope,omitempty"`
}

// Stats summarizes the loaded in-memory index.
type Stats struct {
	ProgramCount    int            `json:"program_count"`
	InScopeCount    int            `json:"in_scope_count"`
	OutOfScopeCount int            `json:"out_of_scope_count"`
	RootDomainCount int            `json:"root_domain_count"`
	UpdatedAt       time.Time      `json:"updated_at,omitempty"`
	Platforms       map[string]int `json:"platforms,omitempty"`
}

type targetBinding struct {
	program *Program
	entry   TargetEntry
}

type indexSnapshot struct {
	programs        []*Program
	byHandle        map[string][]*Program
	byRootDomain    map[string][]*Program
	byExactHost     map[string][]targetBinding
	wildcardsByRoot map[string][]targetBinding
	cidrs           []cidrBinding
	inScopeCount    int
	outOfScopeCount int
	platforms       map[string]int
	updatedAt       time.Time
}

type cidrBinding struct {
	prefix  netip.Prefix
	program *Program
	entry   TargetEntry
}

// Index is a thread-safe in-memory index of public bug bounty programs.
type Index struct {
	mu         sync.Mutex
	byPlatform map[string][]*Program
	snap       atomic.Pointer[indexSnapshot]
}

// NewIndex returns an empty thread-safe Index.
func NewIndex() *Index {
	idx := &Index{
		byPlatform: make(map[string][]*Program),
	}
	idx.snap.Store(buildSnapshot(nil))
	return idx
}

// ProgramCount returns the number of indexed programs.
func (idx *Index) ProgramCount() int {
	if idx == nil {
		return 0
	}
	if s := idx.snap.Load(); s != nil {
		return len(s.programs)
	}
	return 0
}

// Stats returns a snapshot of index counts and metadata.
func (idx *Index) Stats() Stats {
	if idx == nil {
		return Stats{}
	}
	s := idx.snap.Load()
	if s == nil {
		return Stats{}
	}
	plats := make(map[string]int, len(s.platforms))
	for k, v := range s.platforms {
		plats[k] = v
	}
	return Stats{
		ProgramCount:    len(s.programs),
		InScopeCount:    s.inScopeCount,
		OutOfScopeCount: s.outOfScopeCount,
		RootDomainCount: len(s.byRootDomain),
		UpdatedAt:       s.updatedAt,
		Platforms:       plats,
	}
}

// LoadDir loads all available platform JSON files from dir into the index.
// Missing files are ignored; valid files are still indexed even if another file fails.
func (idx *Index) LoadDir(dir string) error {
	if idx == nil || strings.TrimSpace(dir) == "" {
		return nil
	}
	var errs []error
	loaded := make(map[string][]*Program)
	for platform, filename := range PlatformFiles {
		path := filepath.Join(dir, filename)
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			errs = append(errs, fmt.Errorf("read %s: %w", filename, err))
			continue
		}
		if len(strings.TrimSpace(string(data))) == 0 {
			continue
		}
		progs, err := ParsePlatformJSON(platform, data)
		if err != nil {
			errs = append(errs, fmt.Errorf("parse %s: %w", filename, err))
			continue
		}
		loaded[platform] = progs
	}
	if len(loaded) > 0 {
		idx.mu.Lock()
		for plat, progs := range loaded {
			idx.byPlatform[plat] = progs
		}
		idx.rebuildLocked()
		idx.mu.Unlock()
	}
	return errors.Join(errs...)
}

// LoadJSON parses one platform JSON dump and replaces that platform's entries in the index.
func (idx *Index) LoadJSON(platform string, data []byte) error {
	if idx == nil {
		return nil
	}
	progs, err := ParsePlatformJSON(platform, data)
	if err != nil {
		return err
	}
	plat := strings.ToLower(strings.TrimSpace(platform))
	idx.mu.Lock()
	idx.byPlatform[plat] = progs
	idx.rebuildLocked()
	idx.mu.Unlock()
	return nil
}

// LoadPrograms replaces the index with the supplied programs (useful for tests).
func (idx *Index) LoadPrograms(programs []*Program) {
	if idx == nil {
		return
	}
	idx.mu.Lock()
	idx.byPlatform = make(map[string][]*Program)
	for _, p := range programs {
		if p == nil {
			continue
		}
		cp := normalizeProgramCopy(p)
		if cp == nil {
			continue
		}
		idx.byPlatform[cp.Platform] = append(idx.byPlatform[cp.Platform], cp)
	}
	idx.rebuildLocked()
	idx.mu.Unlock()
}

func (idx *Index) rebuildLocked() {
	var all []*Program
	platforms := make([]string, 0, len(idx.byPlatform))
	for p := range idx.byPlatform {
		platforms = append(platforms, p)
	}
	sort.Strings(platforms)
	for _, plat := range platforms {
		all = append(all, idx.byPlatform[plat]...)
	}
	idx.snap.Store(buildSnapshot(all))
}

func buildSnapshot(programs []*Program) *indexSnapshot {
	s := &indexSnapshot{
		programs:        programs,
		byHandle:        make(map[string][]*Program),
		byRootDomain:    make(map[string][]*Program),
		byExactHost:     make(map[string][]targetBinding),
		wildcardsByRoot: make(map[string][]targetBinding),
		platforms:       make(map[string]int),
		updatedAt:       time.Now().UTC(),
	}
	for _, p := range programs {
		if p == nil {
			continue
		}
		s.platforms[p.Platform]++
		addProgramKey := func(k string) {
			k = normalizeProgramKey(k)
			if k == "" {
				return
			}
			for _, existing := range s.byHandle[k] {
				if existing == p {
					return
				}
			}
			s.byHandle[k] = append(s.byHandle[k], p)
		}
		addProgramKey(p.Handle)
		addProgramKey(p.Name)

		seenRoots := make(map[string]bool)
		addRoot := func(root string) {
			if root == "" || seenRoots[root] {
				return
			}
			seenRoots[root] = true
			s.byRootDomain[root] = append(s.byRootDomain[root], p)
		}

		indexEntries := func(entries []TargetEntry) {
			for _, e := range entries {
				if e.InScope {
					s.inScopeCount++
				} else {
					s.outOfScopeCount++
				}
				if e.CIDR != "" {
					if pfx, err := netip.ParsePrefix(e.CIDR); err == nil && !isPrivatePrefix(pfx) {
						s.cidrs = append(s.cidrs, cidrBinding{prefix: pfx.Masked(), program: p, entry: e})
					}
					continue
				}
				if e.RootDomain != "" {
					addRoot(e.RootDomain)
				}
				b := targetBinding{program: p, entry: e}
				if e.Wildcard {
					if e.RootDomain != "" {
						s.wildcardsByRoot[e.RootDomain] = append(s.wildcardsByRoot[e.RootDomain], b)
					}
				} else if e.Host != "" {
					s.byExactHost[e.Host] = append(s.byExactHost[e.Host], b)
				}
			}
		}
		indexEntries(p.InScope)
		indexEntries(p.OutOfScope)
	}
	return s
}

func normalizeProgramCopy(p *Program) *Program {
	if p == nil {
		return nil
	}
	cp := &Program{
		Platform:       strings.ToLower(strings.TrimSpace(p.Platform)),
		Handle:         strings.TrimSpace(p.Handle),
		Name:           strings.TrimSpace(p.Name),
		URL:            strings.TrimSpace(p.URL),
		OffersBounties: p.OffersBounties,
	}
	if cp.Platform == "" {
		cp.Platform = PlatformHackerOne
	}
	if cp.Handle == "" {
		cp.Handle = deriveHandleFromURLOrName(cp.URL, cp.Name)
	}
	if cp.Name == "" {
		cp.Name = cp.Handle
	}
	for _, e := range p.InScope {
		raw := e.Raw
		if raw == "" {
			raw = e.Pattern
		}
		if raw == "" {
			raw = e.Host
		}
		if norm, ok := normalizeTargetEntry(raw, e.AssetType, true, e.EligibleForBounty, e.MaxSeverity); ok {
			cp.InScope = append(cp.InScope, norm)
		}
	}
	for _, e := range p.OutOfScope {
		raw := e.Raw
		if raw == "" {
			raw = e.Pattern
		}
		if raw == "" {
			raw = e.Host
		}
		if norm, ok := normalizeTargetEntry(raw, e.AssetType, false, false, e.MaxSeverity); ok {
			cp.OutOfScope = append(cp.OutOfScope, norm)
		}
	}
	return cp
}

// ParsePlatformJSON parses a JSON dump from arkadiyt/bounty-targets-data for one platform.
func ParsePlatformJSON(platform string, data []byte) ([]*Program, error) {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case PlatformHackerOne:
		return parseHackerOne(data)
	case PlatformBugcrowd:
		return parseBugcrowd(data)
	case PlatformIntigriti:
		return parseIntigriti(data)
	case PlatformYesWeHack:
		return parseYesWeHack(data)
	case PlatformHackenProof:
		return parseHackenProof(data)
	default:
		return nil, fmt.Errorf("unsupported platform %q", platform)
	}
}

func parseHackerOne(data []byte) ([]*Program, error) {
	var raw []struct {
		Name           string `json:"name"`
		Handle         string `json:"handle"`
		URL            string `json:"url"`
		OffersBounties bool   `json:"offers_bounties"`
		Targets        struct {
			InScope    []h1Target `json:"in_scope"`
			OutOfScope []h1Target `json:"out_of_scope"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := make([]*Program, 0, len(raw))
	for _, item := range raw {
		p := &Program{
			Platform:       PlatformHackerOne,
			Handle:         strings.TrimSpace(item.Handle),
			Name:           strings.TrimSpace(item.Name),
			URL:            strings.TrimSpace(item.URL),
			OffersBounties: item.OffersBounties,
		}
		if p.Handle == "" {
			p.Handle = deriveHandleFromURLOrName(p.URL, p.Name)
		}
		if p.URL == "" && p.Handle != "" {
			p.URL = "https://hackerone.com/" + p.Handle
		}
		for _, t := range item.Targets.InScope {
			if t.EligibleForSubmission != nil && !*t.EligibleForSubmission {
				if e, ok := normalizeTargetEntry(t.AssetIdentifier, t.AssetType, false, false, t.MaxSeverity); ok {
					p.OutOfScope = append(p.OutOfScope, e)
				}
				continue
			}
			elig := t.EligibleForBounty
			if e, ok := normalizeTargetEntry(t.AssetIdentifier, t.AssetType, true, elig, t.MaxSeverity); ok {
				p.InScope = append(p.InScope, e)
				if elig {
					p.OffersBounties = true
				}
			}
		}
		for _, t := range item.Targets.OutOfScope {
			if e, ok := normalizeTargetEntry(t.AssetIdentifier, t.AssetType, false, false, t.MaxSeverity); ok {
				p.OutOfScope = append(p.OutOfScope, e)
			}
		}
		if len(p.InScope) > 0 || len(p.OutOfScope) > 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

type h1Target struct {
	AssetIdentifier       string `json:"asset_identifier"`
	AssetType             string `json:"asset_type"`
	EligibleForBounty     bool   `json:"eligible_for_bounty"`
	EligibleForSubmission *bool  `json:"eligible_for_submission"`
	MaxSeverity           string `json:"max_severity"`
}

func parseBugcrowd(data []byte) ([]*Program, error) {
	var raw []struct {
		Name         string   `json:"name"`
		URL          string   `json:"url"`
		MaxPayout    *float64 `json:"max_payout"`
		AllowsBounty *bool    `json:"allows_bounty"`
		Targets      struct {
			InScope    []bcTarget `json:"in_scope"`
			OutOfScope []bcTarget `json:"out_of_scope"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := make([]*Program, 0, len(raw))
	for _, item := range raw {
		offers := (item.MaxPayout != nil && *item.MaxPayout > 0) || (item.AllowsBounty != nil && *item.AllowsBounty)
		p := &Program{
			Platform:       PlatformBugcrowd,
			Handle:         deriveHandleFromURLOrName(item.URL, item.Name),
			Name:           strings.TrimSpace(item.Name),
			URL:            strings.TrimSpace(item.URL),
			OffersBounties: offers,
		}
		for _, t := range item.Targets.InScope {
			ident := firstNonEmpty(t.URI, t.Target, t.IPAddress, t.Name)
			elig := offers
			if t.EligibleForBounty != nil {
				elig = *t.EligibleForBounty
			}
			if e, ok := normalizeTargetEntry(ident, t.Type, true, elig, t.MaxSeverity); ok {
				p.InScope = append(p.InScope, e)
			}
		}
		for _, t := range item.Targets.OutOfScope {
			ident := firstNonEmpty(t.URI, t.Target, t.IPAddress, t.Name)
			if e, ok := normalizeTargetEntry(ident, t.Type, false, false, t.MaxSeverity); ok {
				p.OutOfScope = append(p.OutOfScope, e)
			}
		}
		if len(p.InScope) > 0 || len(p.OutOfScope) > 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

type bcTarget struct {
	Target            string `json:"target"`
	URI               string `json:"uri"`
	IPAddress         string `json:"ipAddress"`
	Name              string `json:"name"`
	Type              string `json:"type"`
	MaxSeverity       string `json:"max_severity"`
	EligibleForBounty *bool  `json:"eligible_for_bounty"`
}

func parseIntigriti(data []byte) ([]*Program, error) {
	var raw []struct {
		Name          string `json:"name"`
		Handle        string `json:"handle"`
		CompanyHandle string `json:"company_handle"`
		URL           string `json:"url"`
		MaxBounty     struct {
			Value float64 `json:"value"`
		} `json:"max_bounty"`
		Targets struct {
			InScope    []intigritiTarget `json:"in_scope"`
			OutOfScope []intigritiTarget `json:"out_of_scope"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := make([]*Program, 0, len(raw))
	for _, item := range raw {
		offers := item.MaxBounty.Value > 0
		handle := firstNonEmpty(item.Handle, item.CompanyHandle, deriveHandleFromURLOrName(item.URL, item.Name))
		p := &Program{
			Platform:       PlatformIntigriti,
			Handle:         handle,
			Name:           strings.TrimSpace(item.Name),
			URL:            strings.TrimSpace(item.URL),
			OffersBounties: offers,
		}
		for _, t := range item.Targets.InScope {
			sev := extractSeverityFromText(firstNonEmpty(t.MaxSeverity, t.Impact))
			elig := offers && !strings.Contains(strings.ToLower(t.Impact), "no bounty")
			if t.EligibleForBounty != nil {
				elig = *t.EligibleForBounty
			}
			if e, ok := normalizeTargetEntry(t.Endpoint, t.Type, true, elig, sev); ok {
				p.InScope = append(p.InScope, e)
			}
		}
		for _, t := range item.Targets.OutOfScope {
			if e, ok := normalizeTargetEntry(t.Endpoint, t.Type, false, false, ""); ok {
				p.OutOfScope = append(p.OutOfScope, e)
			}
		}
		if len(p.InScope) > 0 || len(p.OutOfScope) > 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

type intigritiTarget struct {
	Endpoint          string `json:"endpoint"`
	Type              string `json:"type"`
	Impact            string `json:"impact"`
	MaxSeverity       string `json:"max_severity"`
	EligibleForBounty *bool  `json:"eligible_for_bounty"`
}

func parseYesWeHack(data []byte) ([]*Program, error) {
	var raw []struct {
		ID        string   `json:"id"`
		Slug      string   `json:"slug"`
		Name      string   `json:"name"`
		URL       string   `json:"url"`
		Bounty    *bool    `json:"bounty"`
		MaxBounty *float64 `json:"max_bounty"`
		Targets   struct {
			InScope    []json.RawMessage `json:"in_scope"`
			OutOfScope []json.RawMessage `json:"out_of_scope"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := make([]*Program, 0, len(raw))
	for _, item := range raw {
		offers := (item.Bounty != nil && *item.Bounty) || (item.MaxBounty != nil && *item.MaxBounty > 0)
		handle := firstNonEmpty(item.Slug, item.ID, deriveHandleFromURLOrName(item.URL, item.Name))
		progURL := strings.TrimSpace(item.URL)
		if progURL == "" && handle != "" {
			progURL = "https://yeswehack.com/programs/" + handle
		}
		p := &Program{
			Platform:       PlatformYesWeHack,
			Handle:         handle,
			Name:           strings.TrimSpace(item.Name),
			URL:            progURL,
			OffersBounties: offers,
		}
		for _, rm := range item.Targets.InScope {
			ident, typ, sev, eligPtr := decodeFlexibleTarget(rm)
			elig := offers
			if eligPtr != nil {
				elig = *eligPtr
			}
			if e, ok := normalizeTargetEntry(ident, typ, true, elig, sev); ok {
				p.InScope = append(p.InScope, e)
			}
		}
		for _, rm := range item.Targets.OutOfScope {
			ident, typ, sev, _ := decodeFlexibleTarget(rm)
			if e, ok := normalizeTargetEntry(ident, typ, false, false, sev); ok {
				p.OutOfScope = append(p.OutOfScope, e)
			}
		}
		if len(p.InScope) > 0 || len(p.OutOfScope) > 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

func parseHackenProof(data []byte) ([]*Program, error) {
	var raw []struct {
		ID        string   `json:"id"`
		Slug      string   `json:"slug"`
		Name      string   `json:"name"`
		URL       string   `json:"url"`
		Bounty    *bool    `json:"bounty"`
		MaxBounty *float64 `json:"max_bounty"`
		Targets   struct {
			InScope    []hpTarget        `json:"in_scope"`
			OutOfScope []json.RawMessage `json:"out_of_scope"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := make([]*Program, 0, len(raw))
	for _, item := range raw {
		defaultOffers := (item.Bounty != nil && *item.Bounty) || (item.MaxBounty != nil && *item.MaxBounty > 0)
		handle := firstNonEmpty(item.Slug, item.ID, deriveHandleFromURLOrName(item.URL, item.Name))
		progURL := strings.TrimSpace(item.URL)
		if progURL == "" && handle != "" {
			progURL = "https://hackenproof.com/programs/" + handle
		}
		p := &Program{
			Platform:       PlatformHackenProof,
			Handle:         handle,
			Name:           strings.TrimSpace(item.Name),
			URL:            progURL,
			OffersBounties: defaultOffers,
		}
		for _, t := range item.Targets.InScope {
			rt := strings.ToLower(strings.TrimSpace(t.RewardType))
			elig := defaultOffers
			if t.EligibleForBounty != nil {
				elig = *t.EligibleForBounty
			} else if rt != "" {
				elig = strings.Contains(rt, "bounty") && !strings.Contains(rt, "no bounty")
			}
			sev := firstNonEmpty(t.MaxSeverity, t.Severity)
			if e, ok := normalizeTargetEntry(t.Target, t.Type, true, elig, sev); ok {
				p.InScope = append(p.InScope, e)
				if elig {
					p.OffersBounties = true
				}
			}
		}
		for _, rm := range item.Targets.OutOfScope {
			ident, typ, sev, _ := decodeFlexibleTarget(rm)
			if e, ok := normalizeTargetEntry(ident, typ, false, false, sev); ok {
				p.OutOfScope = append(p.OutOfScope, e)
			}
		}
		if len(p.InScope) > 0 || len(p.OutOfScope) > 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

type hpTarget struct {
	Target            string `json:"target"`
	Type              string `json:"type"`
	Severity          string `json:"severity"`
	MaxSeverity       string `json:"max_severity"`
	RewardType        string `json:"reward_type"`
	EligibleForBounty *bool  `json:"eligible_for_bounty"`
}

func decodeFlexibleTarget(raw json.RawMessage) (ident, typ, sev string, elig *bool) {
	var asStr string
	if json.Unmarshal(raw, &asStr) == nil {
		return asStr, "", "", nil
	}
	var obj struct {
		Target            string `json:"target"`
		Endpoint          string `json:"endpoint"`
		AssetIdentifier   string `json:"asset_identifier"`
		URI               string `json:"uri"`
		Type              string `json:"type"`
		Severity          string `json:"severity"`
		MaxSeverity       string `json:"max_severity"`
		EligibleForBounty *bool  `json:"eligible_for_bounty"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return firstNonEmpty(obj.Target, obj.Endpoint, obj.AssetIdentifier, obj.URI),
			obj.Type,
			firstNonEmpty(obj.MaxSeverity, obj.Severity),
			obj.EligibleForBounty
	}
	return "", "", "", nil
}

func isNonNetworkAssetType(assetType string) bool {
	switch strings.ToUpper(strings.TrimSpace(assetType)) {
	case "GOOGLE_PLAY_APP_ID", "APPLE_STORE_APP_ID", "WINDOWS_APP_STORE_APP_ID",
		"OTHER_APK", "OTHER_IPA", "ANDROID", "IOS", "MOBILE", "HARDWARE",
		"SMART_CONTRACT", "BLOCKCHAIN", "SOURCE_CODE", "DOWNLOADABLE_EXECUTABLES",
		"EXECUTABLE":
		return true
	}
	return false
}

// normalizeTargetEntry parses one raw bug bounty scope identifier into a clean network TargetEntry.
func normalizeTargetEntry(raw, assetType string, inScope, eligible bool, maxSev string) (TargetEntry, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return TargetEntry{}, false
	}
	if isNonNetworkAssetType(assetType) && !strings.Contains(s, "://") && !strings.HasPrefix(s, "*.") {
		return TargetEntry{}, false
	}
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		return TargetEntry{}, false
	}

	sev := NormalizeSeverity(maxSev)
	entry := TargetEntry{
		Raw:               s,
		AssetType:         strings.TrimSpace(assetType),
		EligibleForBounty: inScope && eligible,
		MaxSeverity:       sev,
		InScope:           inScope,
	}

	// Check CIDR or bare IP first.
	if pfx, err := netip.ParsePrefix(s); err == nil {
		if isPrivatePrefix(pfx) {
			return TargetEntry{}, false
		}
		entry.CIDR = pfx.Masked().String()
		entry.Pattern = entry.CIDR
		return entry, true
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		addr = addr.Unmap()
		if isPrivateAddr(addr) {
			return TargetEntry{}, false
		}
		entry.Host = addr.String()
		entry.Pattern = addr.String()
		return entry, true
	}

	// Parse URL or wildcard URL/domain.
	work := s
	hasScheme := strings.Contains(work, "://")
	scheme := ""
	pathPrefix := ""
	if hasScheme {
		// Handle wildcard hosts inside URLs like https://*.example.com/path
		if idx := strings.Index(work, "://"); idx > 0 {
			scheme = strings.ToLower(work[:idx])
			rest := work[idx+3:]
			if scheme != "http" && scheme != "https" {
				return TargetEntry{}, false
			}
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				pathPart := rest[slash:]
				rest = rest[:slash]
				pathPart = strings.TrimRight(pathPart, "*")
				if pathPart != "" && pathPart != "/" {
					pathPrefix = pathPart
				}
			}
			work = rest
		}
	} else if slash := strings.IndexByte(work, '/'); slash >= 0 {
		pathPart := strings.TrimRight(work[slash:], "*")
		if pathPart != "" && pathPart != "/" {
			pathPrefix = pathPart
		}
		work = work[:slash]
	}

	// Strip userinfo or port from host.
	if at := strings.LastIndexByte(work, '@'); at >= 0 {
		work = work[at+1:]
	}
	if colon := strings.LastIndexByte(work, ':'); colon >= 0 && !strings.Contains(work, "]") {
		work = work[:colon]
	}
	work = strings.ToLower(strings.Trim(strings.TrimSpace(work), "."))
	if work == "" {
		return TargetEntry{}, false
	}

	if addr, err := netip.ParseAddr(strings.Trim(work, "[]")); err == nil {
		addr = addr.Unmap()
		if isPrivateAddr(addr) {
			return TargetEntry{}, false
		}
		entry.Host = addr.String()
		entry.PathPrefix = pathPrefix
		if pathPrefix != "" && scheme != "" {
			entry.Pattern = scheme + "://" + addr.String() + pathPrefix
		} else {
			entry.Pattern = addr.String()
		}
		return entry, true
	}

	wildcard := false
	host := work
	if strings.HasPrefix(host, "*.") {
		wildcard = true
		host = strings.TrimPrefix(host, "*.")
	} else if strings.Contains(host, "*") {
		// Embedded wildcard (e.g. api-*.example.com): keep pattern if suffix is a valid public domain.
		wildcard = true
		parts := strings.Split(host, ".")
		var tail []string
		for i := len(parts) - 1; i >= 0; i-- {
			if strings.Contains(parts[i], "*") {
				break
			}
			tail = append([]string{parts[i]}, tail...)
		}
		if len(tail) < 2 {
			return TargetEntry{}, false
		}
		base := strings.Join(tail, ".")
		root, ok := EffectiveRootDomain(base)
		if !ok || IsPrivateOrLocal(base) {
			return TargetEntry{}, false
		}
		entry.Wildcard = true
		entry.Host = base
		entry.RootDomain = root
		entry.Pattern = work + pathPrefix
		entry.PathPrefix = pathPrefix
		return entry, true
	}

	if !isValidPublicHostSyntax(host) || IsPrivateOrLocal(host) {
		return TargetEntry{}, false
	}
	root, ok := EffectiveRootDomain(host)
	if !ok {
		return TargetEntry{}, false
	}

	entry.Wildcard = wildcard
	entry.Host = host
	entry.RootDomain = root
	entry.PathPrefix = pathPrefix
	switch {
	case wildcard && pathPrefix != "":
		entry.Pattern = "*." + host + pathPrefix
	case wildcard:
		entry.Pattern = "*." + host
	case pathPrefix != "":
		if scheme == "" {
			scheme = "https"
		}
		entry.Pattern = scheme + "://" + host + pathPrefix
	default:
		entry.Pattern = host
	}
	return entry, true
}

func isValidPublicHostSyntax(host string) bool {
	if host == "" || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// EffectiveRootDomain returns the ICANN eTLD+1 root domain for host.
func EffectiveRootDomain(host string) (string, bool) {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if h == "" || !strings.Contains(h, ".") {
		return "", false
	}
	_, icann := publicsuffix.PublicSuffix(h)
	if !icann {
		return "", false
	}
	root, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil || root == "" {
		return "", false
	}
	return root, true
}

func deriveHandleFromURLOrName(rawURL, name string) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Path != "" {
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		for i := len(segs) - 1; i >= 0; i-- {
			seg := strings.TrimSpace(segs[i])
			if seg == "" || seg == "detail" || seg == "engagements" || seg == "programs" {
				continue
			}
			return strings.ToLower(seg)
		}
	}
	return normalizeProgramKey(name)
}

func normalizeProgramKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func extractSeverityFromText(s string) string {
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "critical"):
		return "critical"
	case strings.Contains(low, "high"):
		return "high"
	case strings.Contains(low, "medium"):
		return "medium"
	case strings.Contains(low, "low"):
		return "low"
	case strings.Contains(low, "none") || strings.Contains(low, "informational"):
		return "none"
	default:
		return ""
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
