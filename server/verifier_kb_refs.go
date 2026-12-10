package server

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/agent"
)

const (
	maxBlindVerifierKBRefs  = 2
	maxReporterSnippetRunes = 400
	verifierKBQueryTimeout  = 2500 * time.Millisecond
)

// BlindVerifierKBRef is a concise KB reference pointer derived strictly from a
// canonical vulnerability class and allowlisted asset technology rules (zero
// worker chain-of-thought or free-form evidence leakage).
type BlindVerifierKBRef struct {
	DocRef    string `json:"doc_ref,omitempty"`
	Topic     string `json:"topic"`
	Query     string `json:"query"`
	Focus     string `json:"focus,omitempty"`
	Rationale string `json:"rationale"`
}

// SanitizedKBSnippet is a server-side preloaded and sanitized KB reference
// excerpt safe to pass to the reporter without granting direct MCP access or
// risking prompt/secret leakage.
type SanitizedKBSnippet struct {
	DocRef  string `json:"doc_ref,omitempty"`
	Topic   string `json:"topic"`
	Excerpt string `json:"excerpt"`
}

type vulnClassKBSpec struct {
	canonical string
	topic     string
	query     string
	focus     string
	rationale string
}

var (
	strictVulnClassTokenRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	snippetInjectionRE     = regexp.MustCompile(`(?i)\[\[(?:END_)?ARTEX_DATA[^\]]*\]\]|</?system>|</?instructions?>|mcp__secrag__[a-z0-9_]+(?:\([^)]*\))?`)
	snippetSecretRE        = regexp.MustCompile(`(?i)(?:bearer\s+[a-z0-9._~+/-]{12,}=*|eyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{6,}\.[a-z0-9_-]*|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{16,}|(?:authorization|cookie|set-cookie|x-api-key|api[_-]?key|token|password)\s*[:=]\s*[^\s,;]{6,})`)
)

var vulnClassKBSpectrum = map[string]vulnClassKBSpec{
	"sqli":                  {"sqli", "SQL Injection verification", "SQL injection differential boolean error timing verification false positive", "bounty", "Verify with paired true/false controls and DBMS-specific differential behavior."},
	"sql_injection":         {"sqli", "SQL Injection verification", "SQL injection differential boolean error timing verification false positive", "bounty", "Verify with paired true/false controls and DBMS-specific differential behavior."},
	"xss":                   {"xss", "XSS verification", "XSS reflected stored DOM execution context Content-Type CSP verification", "bounty", "Verify executable context, Content-Type, and live sink execution rather than raw reflection."},
	"idor":                  {"idor", "IDOR / BOLA verification", "IDOR BOLA cross-account object authorization differential verification", "bounty", "Verify cross-tenant/cross-user read or write with distinct auth profiles and negative control."},
	"bola":                  {"idor", "IDOR / BOLA verification", "IDOR BOLA cross-account object authorization differential verification", "bounty", "Verify cross-tenant/cross-user read or write with distinct auth profiles and negative control."},
	"bfla":                  {"bfla", "BFLA verification", "BFLA broken function level authorization role matrix verification", "bounty", "Verify low-privileged role executes privileged action while unauthenticated/baseline control differs."},
	"ssrf":                  {"ssrf", "SSRF verification", "SSRF blind OOB callback internal metadata redirect verification", "bounty", "Verify server-side outbound request via controlled OOB callback or internal response proof."},
	"lfi":                   {"lfi", "LFI / Path Traversal verification", "LFI local file inclusion path traversal dotdot encoding verification", "bounty", "Verify deterministic file content disclosure with benign vs traversal differential controls."},
	"path_traversal":        {"lfi", "LFI / Path Traversal verification", "LFI local file inclusion path traversal dotdot encoding verification", "bounty", "Verify deterministic file content disclosure with benign vs traversal differential controls."},
	"rce":                   {"rce", "RCE verification", "RCE command injection code execution blind OOB marker verification", "exploit", "Verify deterministic non-destructive execution marker or OOB callback without relying on error text alone."},
	"command_injection":     {"rce", "RCE verification", "RCE command injection code execution blind OOB marker verification", "exploit", "Verify deterministic non-destructive execution marker or OOB callback without relying on error text alone."},
	"ssti":                  {"ssti", "SSTI verification", "SSTI server-side template injection arithmetic canary verification", "bounty", "Verify template evaluation using distinct randomized arithmetic canaries and non-evaluated control."},
	"csrf":                  {"csrf", "CSRF verification", "CSRF token validation SameSite origin check state-change verification", "bounty", "Verify cross-site state mutation succeeds without valid CSRF token and check SameSite/Origin enforcement."},
	"cors":                  {"cors", "CORS verification", "CORS Access-Control-Allow-Credentials reflected origin null verification", "bounty", "Verify untrusted Origin reflection paired with Access-Control-Allow-Credentials: true on sensitive response."},
	"open_redirect":         {"open_redirect", "Open Redirect verification", "Open redirect Location header host validation parser bypass verification", "bounty", "Verify external Location host control with benign vs attacker-controlled destination controls."},
	"graphql_authz":         {"graphql_authz", "GraphQL Authorization verification", "GraphQL resolver authorization BOLA BFLA data vs errors verification", "bounty", "Verify unauthorized data subgraph return across auth roles and discard HTTP 200 error-only responses."},
	"jwt":                   {"jwt", "JWT verification", "JWT alg none signature bypass expired exp kid JWKS verification", "bounty", "Verify server accepts tampered/unsigned/expired JWT on protected endpoint compared to invalid-token control."},
	"jwt_advanced":          {"jwt", "JWT verification", "JWT alg none signature bypass expired exp kid JWKS verification", "bounty", "Verify server accepts tampered/unsigned/expired JWT on protected endpoint compared to invalid-token control."},
	"race_toctou":           {"race_toctou", "Race Condition / TOCTOU verification", "Race condition TOCTOU single-packet concurrent state mutation verification", "bounty", "Verify concurrent burst breaks single-use/balance invariant on isolated test state."},
	"mass_assignment":       {"mass_assignment", "Mass Assignment verification", "Mass assignment hidden privilege field persistence verification", "bounty", "Verify injected protected field persists in subsequent GET compared to clean baseline request."},
	"xxe":                   {"xxe", "XXE verification", "XXE XML external entity file read OOB DTD verification", "bounty", "Verify entity expansion via deterministic local file disclosure or OOB DTD callback."},
	"deserialization":       {"deserialization", "Deserialization verification", "Insecure deserialization gadget verification Java PHP .NET", "exploit", "Verify deterministic non-destructive gadget side effect or OOB proof."},
	"crlf":                  {"crlf", "CRLF Injection verification", "CRLF HTTP response splitting header injection verification", "bounty", "Verify injected response header appears as a separate HTTP header line rather than encoded body text."},
	"auth_bypass":           {"auth_bypass", "Auth Bypass verification", "Authentication middleware path normalization header bypass verification", "bounty", "Verify protected resource access without valid credentials against baseline 401/403 control."},
	"host_header_injection": {"host_header_injection", "Host Header Injection verification", "Host header injection password reset poisoning cache canary verification", "bounty", "Verify untrusted Host/X-Forwarded-Host canary propagates into generated links or cache key."},
	"info_disclosure":       {"info_disclosure", "Sensitive Exposure verification", "Sensitive file exposure .git .env debug actuator verification", "bounty", "Verify authentic sensitive file/config markers rather than soft-404 SPA fallback HTML."},
}

// BuildBlindVerifierKBRefs derives up to 2 concise KB reference pointers solely
// from vulnClass and assetTechs (zero worker CoT or free-form evidence).
// Returns nil when secragEnabled is false or when neither input matches safe
// canonical tokens.
func BuildBlindVerifierKBRefs(vulnClass string, assetTechs []string, secragEnabled bool) []BlindVerifierKBRef {
	if !secragEnabled {
		return nil
	}
	normClass := normalizeBlindVulnClass(vulnClass)
	matchedTechs := agent.MatchTechKBHints(assetTechs)

	var refs []BlindVerifierKBRef
	seenQueries := map[string]bool{}
	addRef := func(ref BlindVerifierKBRef) {
		q := strings.TrimSpace(ref.Query)
		if q == "" || len(refs) >= maxBlindVerifierKBRefs {
			return
		}
		key := strings.ToLower(q)
		if seenQueries[key] {
			return
		}
		seenQueries[key] = true
		refs = append(refs, ref)
	}

	primaryTech := ""
	if len(matchedTechs) > 0 {
		primaryTech = matchedTechs[0].Technology
	}

	if spec, ok := vulnClassKBSpectrum[normClass]; ok {
		q := spec.query
		topic := spec.topic
		if primaryTech != "" && !strings.Contains(strings.ToLower(q), strings.ToLower(primaryTech)) {
			q += " " + primaryTech
			topic += " (" + primaryTech + ")"
		}
		addRef(BlindVerifierKBRef{
			Topic:     topic,
			Query:     q,
			Focus:     spec.focus,
			Rationale: spec.rationale,
		})
	} else if normClass != "" && strictVulnClassTokenRE.MatchString(normClass) {
		q := normClass + " verification false positive controls"
		topic := normClass + " verification"
		if primaryTech != "" {
			q += " " + primaryTech
			topic += " (" + primaryTech + ")"
		}
		addRef(BlindVerifierKBRef{
			Topic:     topic,
			Query:     q,
			Focus:     "bounty",
			Rationale: "Verify with paired positive/negative controls and concrete target evidence.",
		})
	}

	for _, th := range matchedTechs {
		if len(refs) >= maxBlindVerifierKBRefs {
			break
		}
		if th.Query == "" {
			continue
		}
		addRef(BlindVerifierKBRef{
			Topic:     th.Technology + " stack playbook",
			Query:     th.Query,
			Focus:     th.Focus,
			Rationale: th.Rationale,
		})
	}

	if len(refs) == 0 {
		return nil
	}
	return refs
}

func normalizeBlindVulnClass(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > 64 {
		return ""
	}
	// Reject multi-word prose/CoT outright unless it matches a known short alias.
	repl := strings.NewReplacer(" ", "_", "-", "_", "/", "_")
	collapsed := repl.Replace(s)
	if _, ok := vulnClassKBSpectrum[collapsed]; ok {
		return collapsed
	}
	if strings.ContainsAny(s, " \t\r\n:;()[]{}'\"`") {
		return ""
	}
	if strictVulnClassTokenRE.MatchString(s) {
		return s
	}
	return ""
}

// FormatBlindVerifierKBRefsNote renders retester KB reference pointers for
// inclusion in buildBlindVerificationNotes when secrag is enabled.
func FormatBlindVerifierKBRefsNote(refs []BlindVerifierKBRef) string {
	if len(refs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("- Blind KB references (derived only from vuln_class + asset stack; optional verification lookup via mcp__secrag__kb_search / mcp__secrag__kb_read_section):\n")
	for _, r := range refs {
		if r.DocRef != "" {
			fmt.Fprintf(&b, "  * [%s] ref=%s query=%q focus=%s — %s\n", r.Topic, r.DocRef, r.Query, r.Focus, r.Rationale)
		} else {
			fmt.Fprintf(&b, "  * [%s] query=%q focus=%s — %s\n", r.Topic, r.Query, r.Focus, r.Rationale)
		}
	}
	return b.String()
}

func isKBSearchMiss(low string) bool {
	if low == "" || low == "not found" || low == "not found." {
		return true
	}
	for _, prefix := range []string{
		"document/section not found",
		"document not found",
		"section not found",
		"cve not found",
		"no results",
		"0 results",
		"0 matches",
		"found 0 match",
		"no matching ",
		"no known vulnerabilit",
	} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

// SanitizeReporterKBSnippet strips prompt-injection delimiters, MCP tool
// instructions, control chars, and secret-shaped tokens from a preloaded KB
// excerpt before presenting it to the reporter.
func SanitizeReporterKBSnippet(topic, docRef, raw string) (SanitizedKBSnippet, bool) {
	low := strings.ToLower(strings.TrimSpace(raw))
	if isKBSearchMiss(low) {
		return SanitizedKBSnippet{}, false
	}
	s := snippetInjectionRE.ReplaceAllString(raw, " ")
	s = snippetSecretRE.ReplaceAllString(s, "<redacted>")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return SanitizedKBSnippet{}, false
	}
	runes := []rune(s)
	if len(runes) > maxReporterSnippetRunes {
		s = strings.TrimSpace(string(runes[:maxReporterSnippetRunes])) + "…"
	}
	return SanitizedKBSnippet{
		DocRef:  strings.TrimSpace(docRef),
		Topic:   strings.TrimSpace(topic),
		Excerpt: s,
	}, true
}

// FormatReporterKBSnippetsNote renders server-side preloaded KB snippets for
// the reporter with an explicit evidence-discipline guardrail (promptcatalog.go:125).
func FormatReporterKBSnippetsNote(snippets []SanitizedKBSnippet) string {
	if len(snippets) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("- Preloaded KB remediation/root-cause references (server-side sanitized reference context only; NEVER cite as target-observed evidence and NEVER fabricate target responses or CVEs from these excerpts):\n")
	for _, sn := range snippets {
		if sn.DocRef != "" {
			fmt.Fprintf(&b, "  * [%s] (%s): %s\n", sn.Topic, sn.DocRef, sn.Excerpt)
		} else {
			fmt.Fprintf(&b, "  * [%s]: %s\n", sn.Topic, sn.Excerpt)
		}
	}
	return b.String()
}

// PreloadReporterKBSnippets fetches and sanitizes up to 2 concise KB snippets
// server-side for reporter use when SecRAG is enabled, without giving reporter
// direct MCP access or leaking worker CoT.
func (s *Server) PreloadReporterKBSnippets(ctx context.Context, vulnClass string, assetTechs []string) []SanitizedKBSnippet {
	if s == nil || !s.isSecragEnabled() {
		return nil
	}
	refs := BuildBlindVerifierKBRefs(vulnClass, assetTechs, true)
	if len(refs) == 0 {
		return nil
	}
	return preloadReporterKBSnippetsWith(ctx, refs, func(qCtx context.Context, ref BlindVerifierKBRef) (string, bool) {
		args := map[string]any{
			"query": ref.Query,
			"limit": 1,
		}
		if ref.Focus != "" {
			args["focus"] = ref.Focus
		}
		return s.callSecragMCPTool(qCtx, "mcp__secrag__kb_search", args)
	})
}

func preloadReporterKBSnippetsWith(ctx context.Context, refs []BlindVerifierKBRef, fetch func(context.Context, BlindVerifierKBRef) (string, bool)) []SanitizedKBSnippet {
	if len(refs) == 0 || fetch == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	out := make([]SanitizedKBSnippet, 0, min(len(refs), maxBlindVerifierKBRefs))
	for _, ref := range refs {
		if len(out) >= maxBlindVerifierKBRefs {
			break
		}
		qCtx, cancel := context.WithTimeout(ctx, verifierKBQueryTimeout)
		raw, ok := fetch(qCtx, ref)
		cancel()
		if !ok {
			continue
		}
		docRef := ref.DocRef
		if docRef == "" {
			if parsed := parseSecragDocRefs(raw, 1); len(parsed) > 0 {
				docRef = parsed[0]
			}
		}
		if sn, valid := SanitizeReporterKBSnippet(ref.Topic, docRef, raw); valid {
			out = append(out, sn)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) isSecragEnabled() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	mcps, err := s.m.pg.ListMCP()
	if err != nil {
		return false
	}
	for _, m := range mcps {
		if m != nil && m.Name == "secrag" && m.Enabled {
			return true
		}
	}
	return false
}
