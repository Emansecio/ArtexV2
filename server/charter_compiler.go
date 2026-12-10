package server

import (
	"encoding/json"
	"log"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
)

const charterAutoRuleNote = "auto-compiled from engagement charter out_of_scope"

var (
	authCapPatternA = regexp.MustCompile(`(?i)(?:cap(?:ped)?\s+at|max(?:imum)?|limit(?:ed)?\s+to|no\s+more\s+than)\s+(\d{1,2})\s+(?:failed\s+)?(?:password|login|auth(?:entication)?|guess(?:es|ing)?|attempt)s?`)
	authCapPatternB = regexp.MustCompile(`(?i)(\d{1,2})\s+(?:failed\s+)?(?:password|login|auth(?:entication)?|guess(?:es|ing)?)\s+attempts?\s+(?:per|in|every)`)
)

// extractMaxAuthAttemptsFromText extracts an explicit conservative auth-attempt
// cap from engagement rules text (0 if none is explicitly stated).
func extractMaxAuthAttemptsFromText(texts ...string) int {
	best := 0
	for _, raw := range texts {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		for _, re := range []*regexp.Regexp{authCapPatternA, authCapPatternB} {
			for _, m := range re.FindAllStringSubmatch(raw, -1) {
				if len(m) < 2 {
					continue
				}
				n, err := strconv.Atoi(m[1])
				if err != nil || n <= 0 || n > 100 {
					continue
				}
				if best == 0 || n < best {
					best = n
				}
			}
		}
	}
	return best
}

// CompileCharterPolicies translates a task's EngagementCharter into deterministic
// runtime guardrails: task_constraints, task asset block rules for out_of_scope
// targets, and per-task egress auth-attempt caps. Idempotent across restarts and
// reconciles stale charter-derived policies on updates.
func (s *Server) CompileCharterPolicies(taskID int64, t *Task, charter db.EngagementCharter) {
	if s == nil {
		return
	}
	s.m.CompileCharterPolicies(taskID, t, charter)
}

// CompileCharterPolicies reconciles charter-derived task_constraints,
// task_intercept_rules, and per-task egress auth caps for a task.
func (m *Manager) CompileCharterPolicies(taskID int64, t *Task, charter db.EngagementCharter) {
	if t == nil {
		return
	}
	norm := charter.Normalize()

	// 1. Reconcile TestingBounds, OutOfScope, and DeniedIdentities into task_constraints.
	if t.Store != nil {
		type desiredConstraint struct {
			kind string
			text string
		}
		desired := map[string]desiredConstraint{}
		var desiredOrder []string
		addDesired := func(kind, text string) {
			text = strings.TrimSpace(text)
			if text == "" {
				return
			}
			key := kind + "\x00" + strings.ToLower(text)
			if _, ok := desired[key]; !ok {
				desired[key] = desiredConstraint{kind: kind, text: text}
				desiredOrder = append(desiredOrder, key)
			}
		}
		for _, bound := range norm.TestingBounds {
			kind := "deny"
			low := strings.ToLower(bound)
			if strings.HasPrefix(low, "allow ") || strings.HasPrefix(low, "only ") || strings.HasPrefix(low, "permitted:") {
				kind = "allow"
			}
			addDesired(kind, bound)
		}
		for _, oos := range norm.OutOfScope {
			addDesired("deny", "Out of scope (do not touch): "+oos)
		}
		for _, ident := range norm.DeniedIdentities {
			addDesired("deny", "Off-limits identity/resource (stop condition): "+ident)
		}

		existing := map[string]bool{}
		if rows, err := t.Store.ListConstraints(); err == nil {
			for _, r := range rows {
				key := strings.ToLower(strings.TrimSpace(r.Kind)) + "\x00" + strings.ToLower(strings.TrimSpace(r.Text))
				if r.Origin == "charter" {
					if _, keep := desired[key]; !keep {
						if err := t.Store.DeleteConstraint(r.ID); err != nil {
							log.Printf("[charter] task %s remove stale constraint #%d failed: %v", t.ID, r.ID, err)
						}
						continue
					}
				}
				existing[key] = true
			}
		}
		for _, key := range desiredOrder {
			if existing[key] {
				continue
			}
			dc := desired[key]
			if _, err := t.Store.AddConstraint(dc.kind, dc.text, "charter"); err != nil {
				log.Printf("[charter] task %s add constraint failed: %v", t.ID, err)
				continue
			}
			existing[key] = true
		}
	}

	// 2. Reconcile OutOfScope host/domain/IP/CIDR/URL entries into task block rules.
	if m != nil && m.assets != nil && taskID > 0 {
		type desiredRule struct {
			kind    string
			pattern string
		}
		desired := map[string]desiredRule{}
		var desiredOrder []string
		addBlockRule := func(oos string) {
			kind, pattern := classifyCharterBlockRule(oos)
			if kind == "" || pattern == "" {
				return
			}
			key := strings.ToLower(kind) + "\x00" + strings.ToLower(pattern)
			if _, ok := desired[key]; !ok {
				desired[key] = desiredRule{kind: kind, pattern: pattern}
				desiredOrder = append(desiredOrder, key)
			}
		}
		for _, oos := range norm.OutOfScope {
			addBlockRule(oos)
		}
		for _, oos := range m.extraBountyOutOfScope(t, norm) {
			addBlockRule(oos)
		}
		existingRules := map[string]bool{}
		if blockRules, _, err := m.assets.TaskInterceptRulesSplit(taskID); err == nil {
			for _, r := range blockRules {
				key := strings.ToLower(r.Kind) + "\x00" + strings.ToLower(strings.TrimSpace(r.Pattern))
				if r.Note == charterAutoRuleNote {
					if _, keep := desired[key]; !keep {
						if _, err := m.assets.DeleteTaskInterceptRule(taskID, r.ID); err != nil {
							log.Printf("[charter] task %s remove stale out_of_scope block rule #%d failed: %v", t.ID, r.ID, err)
						}
						continue
					}
				}
				existingRules[key] = true
			}
		}
		for _, key := range desiredOrder {
			if existingRules[key] {
				continue
			}
			dr := desired[key]
			if _, err := m.assets.CreateTaskInterceptRule(taskID, "block", dr.kind, dr.pattern, charterAutoRuleNote, true); err != nil {
				log.Printf("[charter] task %s add out_of_scope block rule (%s %q) failed: %v", t.ID, dr.kind, dr.pattern, err)
				continue
			}
			existingRules[key] = true
		}
	}

	// 3. Apply (or clear when 0) per-task auth-attempt cap on the egress governor.
	if taskID > 0 {
		maxAuth := norm.MaxAuthAttempts
		if maxAuth <= 0 {
			texts := append([]string{t.Goal, t.Description}, norm.TestingBounds...)
			maxAuth = extractMaxAuthAttemptsFromText(texts...)
		}
		egress.Current().SetTaskAuthMaxAttempts(taskID, maxAuth)
	}
}

func classifyCharterBlockRule(raw string) (kind, pattern string) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\n\r") {
		return "", ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			if u.Path != "" && u.Path != "/" {
				return "fuzzy_url", s
			}
			return "exact_domain", strings.ToLower(u.Hostname())
		}
		return "", ""
	}
	if strings.HasPrefix(s, "*.") {
		dom := strings.ToLower(strings.TrimPrefix(s, "*."))
		if slash := strings.IndexByte(dom, '/'); slash >= 0 {
			pathPart := dom[slash:]
			if pathPart != "/" && pathPart != "/*" {
				// Non-root path-scoped wildcard (e.g. *.acme.com/blog) must not
				// compile into a whole-domain fuzzy_domain block rule.
				return "", ""
			}
			dom = dom[:slash]
		}
		if dom != "" && strings.Contains(dom, ".") {
			return "fuzzy_domain", dom
		}
		return "", ""
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return "cidr", pfx.String()
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return "exact_ip", ip.String()
	}
	if tgt, ok := intercept.NormalizeTarget(s); ok {
		switch tgt.Kind {
		case intercept.TargetCIDR:
			return "cidr", tgt.Host
		case intercept.TargetIP:
			return "exact_ip", tgt.Host
		case intercept.TargetDomain:
			if strings.Contains(tgt.Host, ".") {
				return "exact_domain", tgt.Host
			}
		}
	}
	return "", ""
}

// taskCharterAllowFunc evaluates whether an unpinned target (already cleared by
// BlockRules) is explicitly covered by the task's EngagementCharter for
// automatic pinning in unattended mode.
func taskCharterAllowFunc(t *Task) func(intercept.Target, []string) (bool, string) {
	return func(tgt intercept.Target, resolvedIPs []string) (bool, string) {
		if t == nil {
			return false, ""
		}
		c := t.EngagementCharter()
		if c.IsEmpty() {
			return false, ""
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(tgt.Host), "."))
		// 1. Explicit InScope domain/host/wildcard match.
		for _, entry := range c.InScope {
			if charterHostMatches(host, entry) {
				return true, "in_scope:" + entry
			}
		}
		// 2. Explicit AllowedSubnets CIDR match (every resolved IP must match).
		if len(c.AllowedSubnets) > 0 && len(resolvedIPs) > 0 {
			prefixes := parseCharterPrefixes(c.AllowedSubnets)
			if len(prefixes) > 0 && allIPsInPrefixes(resolvedIPs, prefixes) {
				return true, "allowed_subnets"
			}
		}
		// 3. Explicit internal pivoting authorization (strictly RFC1918/ULA private IPs, never loopback or public).
		if c.AllowInternalPivoting && len(resolvedIPs) > 0 && allIPsPrivateRFC1918(resolvedIPs) {
			return true, "internal_pivoting_private_ip"
		}
		return false, ""
	}
}

// taskCharterCheckFunc enforces deterministic pre-execution stop-conditions
// against Charter.DeniedIdentities (e.g., break-glass admins, security subscriptions).
func taskCharterCheckFunc(t *Task) func(toolName string, input []byte) (bool, string) {
	return func(_ string, input []byte) (bool, string) {
		if t == nil || len(input) == 0 {
			return false, ""
		}
		c := t.EngagementCharter()
		if len(c.DeniedIdentities) == 0 {
			return false, ""
		}
		lowInput := strings.ToLower(string(input))
		candidates := []string{lowInput}
		if strings.Contains(lowInput, "\\") {
			var parsed any
			if json.Unmarshal(input, &parsed) == nil {
				var sb strings.Builder
				collectJSONStrings(parsed, &sb)
				if unescaped := strings.ToLower(sb.String()); unescaped != "" {
					candidates = append(candidates, unescaped)
				}
			}
		}
		for _, base := range append([]string(nil), candidates...) {
			if strings.Contains(base, "%") {
				if decoded := lenientPercentDecode(base); decoded != base {
					candidates = append(candidates, decoded)
				}
			}
		}
		for _, ident := range c.DeniedIdentities {
			needle := strings.ToLower(strings.TrimSpace(ident))
			if len(needle) < 3 {
				continue
			}
			for _, cand := range candidates {
				if containsTokenBoundary(cand, needle) {
					return true, "action references off-limits identity/resource declared in engagement charter: " + ident
				}
			}
		}
		return false, ""
	}
}

func lenientPercentDecode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHexChar(s[i+1])
			lo, ok2 := fromHexChar(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func fromHexChar(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func collectJSONStrings(v any, sb *strings.Builder) {
	switch x := v.(type) {
	case string:
		if sb.Len() > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(x)
	case []any:
		for _, elem := range x {
			collectJSONStrings(elem, sb)
		}
	case map[string]any:
		for _, val := range x {
			collectJSONStrings(val, sb)
		}
	}
}

func containsTokenBoundary(haystack, needle string) bool {
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], needle)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(needle)
		leftOK := true
		if start > 0 {
			r, _ := utf8.DecodeLastRuneInString(haystack[:start])
			leftOK = !isIdentChar(r)
		}
		rightOK := true
		if end < len(haystack) {
			r, _ := utf8.DecodeRuneInString(haystack[end:])
			rightOK = !isIdentChar(r)
		}
		if leftOK && rightOK {
			return true
		}
		_, step := utf8.DecodeRuneInString(haystack[start:])
		offset = start + max(step, 1)
		if offset >= len(haystack) {
			return false
		}
	}
}

func isIdentChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '.'
}

func charterHostMatches(host, entry string) bool {
	if host == "" {
		return false
	}
	e := strings.ToLower(strings.TrimSpace(entry))
	if e == "" {
		return false
	}
	if strings.Contains(e, "://") {
		if u, err := url.Parse(e); err == nil && u.Hostname() != "" {
			e = strings.ToLower(u.Hostname())
		}
	}
	e = strings.TrimSuffix(e, ".")
	if strings.HasPrefix(e, "*.") {
		base := strings.TrimPrefix(e, "*.")
		return base != "" && (host == base || strings.HasSuffix(host, "."+base))
	}
	if host == e {
		return true
	}
	if pfx, err := netip.ParsePrefix(e); err == nil {
		if ip, ierr := netip.ParseAddr(host); ierr == nil {
			return pfx.Contains(ip)
		}
	}
	return false
}

func parseCharterPrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func allIPsInPrefixes(ips []string, prefixes []netip.Prefix) bool {
	for _, raw := range ips {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			if pfx, perr := netip.ParsePrefix(strings.TrimSpace(raw)); perr == nil {
				ip = pfx.Addr()
			} else {
				return false
			}
		}
		matched := false
		for _, p := range prefixes {
			if p.Contains(ip) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func allIPsPrivateRFC1918(ips []string) bool {
	for _, raw := range ips {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			if pfx, perr := netip.ParsePrefix(strings.TrimSpace(raw)); perr == nil {
				ip = pfx.Addr()
			} else {
				return false
			}
		}
		ip = ip.Unmap()
		if !ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return false
		}
	}
	return true
}
