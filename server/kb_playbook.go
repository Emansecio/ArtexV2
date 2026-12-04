package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// ErrPlaybookSanitizationFailed is returned when deterministic sanitization
// cannot guarantee that all target identifiers and secrets were stripped.
var ErrPlaybookSanitizationFailed = errors.New("playbook sanitization failed: residual target or secret indicator detected")

// SanitizedPlaybook holds a target-free Markdown playbook ready for secrag indexing.
type SanitizedPlaybook struct {
	Title    string
	Category string
	RelPath  string
	Markdown string
	Tags     []string
}

var (
	pbURLRE          = regexp.MustCompile(`https?://[^\s"'<>)\]]+`)
	pbIPv4RE         = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	pbIPv6CandRE     = regexp.MustCompile(`[0-9A-Fa-f:.]{2,45}`)
	pbEmailRE        = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	pbJWTRE          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	pbBearerRE        = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	pbAuthHeaderRE    = regexp.MustCompile(`(?im)^([\s>*-]*(?:authorization|cookie|set-cookie|x-api-key|x-auth-token))\s*:\s*.+$`)
	pbInlineAuthHdrDQRE = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)"(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)|(?:(?:-b|--cookie)(?:\s+|=)"))([^"\r\n]+)"`)
	pbInlineAuthHdrSQRE = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)'(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)|(?:(?:-b|--cookie)(?:\s+|=)'))([^'\r\n]+)'`)
	pbInlineAuthHdrUQRE = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)|(?:(?:-b|--cookie)(?:\s+|=)))([^\s'"\r\n]+)`)
	pbKVSecretDQRE      = regexp.MustCompile(`(?i)(['"\x60]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['"\x60]?[ \t]*[:=][ \t]*")([^"\r\n]{6,})"`)
	pbKVSecretSQRE      = regexp.MustCompile(`(?i)(['"\x60]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['"\x60]?[ \t]*[:=][ \t]*')([^'\r\n]{6,})'`)
	pbKVSecretBQRE      = regexp.MustCompile(`(?i)(['"\x60]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['"\x60]?[ \t]*[:=][ \t]*` + "`" + `)([^` + "`" + `\r\n]{6,})` + "`")
	pbKVSecretUQRE      = regexp.MustCompile(`(?i)(['"\x60]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['"\x60]?[ \t]*[:=][ \t]*)([^\s'"\x60\r\n]{6,})`)
	pbAWSKeyRE        = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	pbProviderTokRE  = regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	pbPrivKeyRE      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	pbPrivKeyHdrRE   = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	pbLongHexRE      = regexp.MustCompile(`\b[0-9a-fA-F]{28,}\b`)
	pbLongOpaqueRE   = regexp.MustCompile(`[A-Za-z0-9_+/-]{30,}={0,2}`)
	pbPlaceholderRE  = regexp.MustCompile(`<target-host>|<target-app>|<target-ip>|<email>|<ip>|<redacted>`)
	pbRawHTTPLineRE  = regexp.MustCompile(`(?i)^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/\S*\s+HTTP/[12](?:\.\d)?|^\s*HTTP/[12](?:\.\d)?\s+\d{3}\b`)
)

func inferPlaybookCategory(vulnClass string) string {
	low := strings.ToLower(vulnClass)
	switch {
	case strings.Contains(low, "mobile"), strings.Contains(low, "ios"), strings.Contains(low, "android"), strings.Contains(low, "deeplink"), strings.Contains(low, "webview"):
		return "mobile"
	case strings.Contains(low, "cloud"), strings.Contains(low, "aws"), strings.Contains(low, "s3"), strings.Contains(low, "iam"), strings.Contains(low, "k8s"), strings.Contains(low, "kubernetes"), strings.Contains(low, "cdn"):
		return "cloud"
	case strings.Contains(low, "api"), strings.Contains(low, "graphql"), strings.Contains(low, "bola"), strings.Contains(low, "bfla"), strings.Contains(low, "idor"):
		return "api"
	default:
		return "writeups"
	}
}

func isRawEvidenceHeading(heading string) bool {
	low := strings.ToLower(strings.TrimSpace(heading))
	for _, kw := range []string{
		"evidence", "raw traffic", "http request", "http response",
		"captured", "reproduction request", "request/response", "proof of concept",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isRawHTTPBlock(block string) bool {
	for _, line := range strings.Split(block, "\n") {
		if pbRawHTTPLineRE.MatchString(line) || pbAuthHeaderRE.MatchString(line) {
			return true
		}
	}
	return false
}

// extractSafeMethodology strips raw evidence sections and raw HTTP code blocks
// from a finding's Markdown report before redaction.
func extractSafeMethodology(report string) string {
	if strings.TrimSpace(report) == "" {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(report, "\r\n", "\n"), "\n")
	var out []string
	skipSection := false
	skipLevel := 0
	inFence := false
	var fenceLines []string

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			if !inFence {
				inFence = true
				fenceLines = []string{line}
				continue
			}
			fenceLines = append(fenceLines, line)
			inFence = false
			if !skipSection && !isRawHTTPBlock(strings.Join(fenceLines, "\n")) {
				out = append(out, fenceLines...)
			}
			fenceLines = nil
			continue
		}
		if inFence {
			fenceLines = append(fenceLines, line)
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			lvl := 0
			for lvl < len(trimmed) && trimmed[lvl] == '#' {
				lvl++
			}
			heading := strings.TrimSpace(trimmed[lvl:])
			if skipSection && lvl <= skipLevel {
				skipSection = false
			}
			if isRawEvidenceHeading(heading) {
				skipSection = true
				skipLevel = lvl
				continue
			}
		}
		if !skipSection {
			out = append(out, line)
		}
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

var pbGenericDomainLabels = map[string]bool{
	"api": true, "www": true, "app": true, "dev": true, "test": true, "prod": true,
	"staging": true, "auth": true, "mail": true, "cloud": true, "admin": true,
	"portal": true, "static": true, "cdn": true, "docs": true, "blog": true,
	"shop": true, "store": true, "internal": true, "local": true, "localhost": true,
	"example": true, "invalid": true, "corp": true, "web": true,
	"target": true, "host": true, "redacted": true, "email": true, "https": true, "http": true, "playbook": true,
}

var pbReservedTemplateWords = map[string]bool{
	"target": true, "host": true, "redacted": true, "email": true, "https": true, "http": true,
	"vulnerability": true, "pattern": true, "class": true, "typical": true, "severity": true,
	"verification": true, "methodology": true, "detection": true, "false": true, "positive": true,
	"notes": true, "counterevidence": true, "negative": true, "checks": true, "playbook": true,
	"artex": true, "critical": true, "high": true, "medium": true, "low": true, "info": true,
}

var pbValidCategories = map[string]bool{
	"web": true, "api": true, "cloud": true, "ad": true, "privesc": true,
	"mobile": true, "network": true, "binary": true, "cve": true, "mitre": true,
	"detection": true, "exploits": true, "writeups": true, "threat-intel": true, "general": true,
}

var pbSecondLevelTLDs = map[string]bool{
	"co": true, "com": true, "org": true, "net": true, "gov": true, "edu": true,
}

func extractDomainBrandStem(host string) string {
	h := strings.TrimSpace(strings.TrimPrefix(host, "*."))
	if net.ParseIP(h) != nil || !strings.Contains(h, ".") || strings.ContainsAny(h, " \t/") {
		return ""
	}
	parts := strings.Split(strings.ToLower(h), ".")
	if len(parts) < 2 {
		return ""
	}
	idx := len(parts) - 2
	if len(parts) >= 3 && pbSecondLevelTLDs[parts[len(parts)-2]] && len(parts[len(parts)-1]) == 2 {
		idx = len(parts) - 3
	}
	stem := parts[idx]
	if len(stem) < 4 || pbGenericDomainLabels[stem] {
		return ""
	}
	return stem
}

func normalizeTargetTerms(terms []string) []string {
	seen := make(map[string]struct{}, len(terms))
	clean := make([]string, 0, len(terms))
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		s = strings.TrimPrefix(s, "*.")
		s = strings.Trim(s, `"'`+"`()[]{}.,;:/")
		if len(s) < 4 {
			return
		}
		low := strings.ToLower(s)
		if !strings.ContainsAny(low, " \t./:-") && pbReservedTemplateWords[low] {
			return
		}
		if _, ok := seen[low]; ok {
			return
		}
		seen[low] = struct{}{}
		clean = append(clean, s)
	}
	for _, t := range terms {
		add(t)
		if strings.Contains(t, "://") {
			if u, err := url.Parse(strings.TrimSpace(t)); err == nil && u.Hostname() != "" {
				add(u.Hostname())
				if stem := extractDomainBrandStem(u.Hostname()); stem != "" {
					add(stem)
				}
			}
		} else if stem := extractDomainBrandStem(t); stem != "" {
			add(stem)
		}
	}
	sort.Slice(clean, func(i, j int) bool {
		if len(clean[i]) != len(clean[j]) {
			return len(clean[i]) > len(clean[j])
		}
		return strings.ToLower(clean[i]) < strings.ToLower(clean[j])
	})
	return clean
}

func placeholderForTargetTerm(term string) string {
	if net.ParseIP(term) != nil {
		return "<target-ip>"
	}
	if strings.Contains(term, ".") && !strings.ContainsAny(term, " \t") {
		return "<target-host>"
	}
	return "<target-app>"
}

func redactOpaqueBlob(token string) string {
	if len(token) < 32 || strings.HasPrefix(token, "<") || strings.HasPrefix(token, "/") {
		return token
	}
	slashes := strings.Count(token, "/")
	if slashes > 3 {
		return token
	}
	hasUpper, hasLower, hasDigit := false, false, false
	for _, r := range token {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	if slashes > 0 {
		if len(token) >= 32 && hasUpper && hasLower && hasDigit {
			return "<redacted>"
		}
		return token
	}
	if (hasUpper || hasLower) && hasDigit {
		return "<redacted>"
	}
	return token
}

type compiledTargetTerm struct {
	re          *regexp.Regexp
	placeholder string
}

func compileTargetTerms(terms []string) []compiledTargetTerm {
	out := make([]compiledTargetTerm, 0, len(terms))
	for _, term := range terms {
		out = append(out, compiledTargetTerm{
			re:          regexp.MustCompile("(?i)" + regexp.QuoteMeta(term)),
			placeholder: placeholderForTargetTerm(term),
		})
	}
	return out
}

func redactPlaybookText(text string, compiled []compiledTargetTerm) string {
	s := text
	// 1. Strip private keys and credentials first.
	s = pbPrivKeyRE.ReplaceAllString(s, "<redacted>")
	s = pbJWTRE.ReplaceAllString(s, "<redacted>")
	s = pbAuthHeaderRE.ReplaceAllString(s, "$1: <redacted>")
	s = pbInlineAuthHdrDQRE.ReplaceAllString(s, `${1}<redacted>"`)
	s = pbInlineAuthHdrSQRE.ReplaceAllString(s, `${1}<redacted>'`)
	s = pbInlineAuthHdrUQRE.ReplaceAllString(s, `${1}<redacted>`)
	s = pbBearerRE.ReplaceAllString(s, "Bearer <redacted>")
	s = pbKVSecretDQRE.ReplaceAllString(s, `${1}<redacted>"`)
	s = pbKVSecretSQRE.ReplaceAllString(s, `${1}<redacted>'`)
	s = pbKVSecretBQRE.ReplaceAllString(s, "${1}<redacted>`")
	s = pbKVSecretUQRE.ReplaceAllString(s, `${1}<redacted>`)
	s = pbAWSKeyRE.ReplaceAllString(s, "<redacted>")
	s = pbProviderTokRE.ReplaceAllString(s, "<redacted>")

	// 2. Normalize URLs: replace host with <target-host> and drop query/fragment.
	s = pbURLRE.ReplaceAllStringFunc(s, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return "https://<target-host>"
		}
		p := u.EscapedPath()
		if p == "" || p == "/" {
			return "https://<target-host>"
		}
		return "https://<target-host>" + p
	})

	// 3. Protect redaction placeholders before target-term substitution so terms
	// like "target" or "email" cannot corrupt <target-host> / <email>.
	var savedPlaceholders []string
	s = pbPlaceholderRE.ReplaceAllStringFunc(s, func(ph string) string {
		token := fmt.Sprintf("\x01PBPH_%d\x01", len(savedPlaceholders))
		savedPlaceholders = append(savedPlaceholders, ph)
		return token
	})
	for _, ct := range compiled {
		s = ct.re.ReplaceAllString(s, ct.placeholder)
	}
	if len(savedPlaceholders) > 0 {
		for i, ph := range savedPlaceholders {
			s = strings.ReplaceAll(s, fmt.Sprintf("\x01PBPH_%d\x01", i), ph)
		}
	}

	// 4. Replace remaining emails, literal IPs, and long opaque tokens.
	s = pbEmailRE.ReplaceAllString(s, "<email>")
	s = pbIPv4RE.ReplaceAllString(s, "<ip>")
	s = redactIPv6Tokens(s)
	s = pbLongHexRE.ReplaceAllString(s, "<redacted>")
	s = pbLongOpaqueRE.ReplaceAllStringFunc(s, redactOpaqueBlob)
	return strings.TrimSpace(s)
}

func isLiteralIPv6(tok string) bool {
	if strings.Count(tok, ":") < 2 {
		return false
	}
	if strings.Contains(tok, "::") && !strings.ContainsAny(tok, "0123456789") {
		return false
	}
	ip := net.ParseIP(tok)
	return ip != nil && ip.To4() == nil
}

func redactIPv6Tokens(s string) string {
	locs := pbIPv6CandRE.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start > 0 && isTokenChar(s[start-1]) {
			continue
		}
		if end < len(s) && isTokenChar(s[end]) {
			continue
		}
		cand := strings.TrimRight(s[start:end], ".")
		if !isLiteralIPv6(cand) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString("<ip>")
		b.WriteString(s[start+len(cand) : end])
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func isTokenChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == ':'
}

func containsLiteralIPv6(s string) bool {
	for _, loc := range pbIPv6CandRE.FindAllStringIndex(s, -1) {
		start, end := loc[0], loc[1]
		if start > 0 && isTokenChar(s[start-1]) {
			continue
		}
		if end < len(s) && isTokenChar(s[end]) {
			continue
		}
		cand := strings.TrimRight(s[start:end], ".")
		if isLiteralIPv6(cand) {
			return true
		}
	}
	return false
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "..."
}

func verifySanitizedPlaybook(markdown string, targetTerms []string) error {
	return verifySanitizedPlaybookContent(markdown, targetTerms, true)
}

func verifySanitizedPlaybookContent(markdown string, targetTerms []string, requireMinLen bool) error {
	trimmed := strings.TrimSpace(markdown)
	if requireMinLen && len(trimmed) < 40 {
		return fmt.Errorf("%w: sanitized playbook is too short", ErrPlaybookSanitizationFailed)
	}
	stripped := pbPlaceholderRE.ReplaceAllString(trimmed, " ")
	low := strings.ToLower(stripped)
	for _, term := range targetTerms {
		if len(term) < 4 {
			continue
		}
		if strings.Contains(low, strings.ToLower(term)) {
			return fmt.Errorf("%w: target term still present", ErrPlaybookSanitizationFailed)
		}
	}
	checks := []struct {
		name string
		re   *regexp.Regexp
	}{
		{"jwt", pbJWTRE},
		{"aws_key", pbAWSKeyRE},
		{"provider_token", pbProviderTokRE},
		{"private_key", pbPrivKeyHdrRE},
		{"ipv4", pbIPv4RE},
		{"email", pbEmailRE},
	}
	for _, c := range checks {
		if c.re.MatchString(trimmed) {
			return fmt.Errorf("%w: %s detected", ErrPlaybookSanitizationFailed, c.name)
		}
	}
	if containsLiteralIPv6(trimmed) {
		return fmt.Errorf("%w: ipv6 detected", ErrPlaybookSanitizationFailed)
	}
	if hasRawBearer(trimmed) || hasRawAuthHeader(trimmed) || hasRawInlineAuthHeader(trimmed) || hasRawKVSecret(trimmed) {
		return fmt.Errorf("%w: auth credential detected", ErrPlaybookSanitizationFailed)
	}
	return nil
}

func hasRawBearer(s string) bool {
	for _, m := range pbBearerRE.FindAllString(s, -1) {
		parts := strings.Fields(m)
		if len(parts) >= 2 && parts[1] != "<redacted>" {
			return true
		}
	}
	return false
}

func hasRawAuthHeader(s string) bool {
	for _, m := range pbAuthHeaderRE.FindAllString(s, -1) {
		_, val, ok := strings.Cut(m, ":")
		if !ok {
			continue
		}
		v := strings.TrimSpace(val)
		if v != "<redacted>" && !strings.EqualFold(v, "Bearer <redacted>") {
			return true
		}
	}
	return false
}

func hasRawInlineAuthHeader(s string) bool {
	for _, re := range []*regexp.Regexp{pbInlineAuthHdrDQRE, pbInlineAuthHdrSQRE, pbInlineAuthHdrUQRE} {
		for _, sub := range re.FindAllStringSubmatch(s, -1) {
			val := strings.TrimSpace(sub[2])
			if val != "" && val != "<redacted>" && !strings.EqualFold(val, "Bearer <redacted>") {
				return true
			}
		}
	}
	return false
}

func hasRawKVSecret(s string) bool {
	for _, re := range []*regexp.Regexp{pbKVSecretDQRE, pbKVSecretSQRE, pbKVSecretBQRE} {
		for _, sub := range re.FindAllStringSubmatch(s, -1) {
			val := sub[2]
			if val != "" && val != "<redacted>" {
				return true
			}
		}
	}
	for _, sub := range pbKVSecretUQRE.FindAllStringSubmatch(s, -1) {
		val := strings.TrimRight(sub[2], ".,;])}")
		if val != "" && val != "<redacted>" {
			return true
		}
	}
	return false
}

// sanitizeFindingToPlaybook converts a DBFinding into a target-free, opsec-verified
// Markdown playbook suitable for indexing into secrag's artex-playbooks source.
func sanitizeFindingToPlaybook(f *db.DBFinding, targetTerms []string) (SanitizedPlaybook, error) {
	if f == nil {
		return SanitizedPlaybook{}, fmt.Errorf("%w: nil finding", ErrPlaybookSanitizationFailed)
	}
	terms := normalizeTargetTerms(targetTerms)
	compiled := compileTargetTerms(terms)

	rawTitle := strings.TrimSpace(f.Name)
	if rawTitle == "" {
		rawTitle = strings.TrimSpace(f.VulnClass)
	}
	if rawTitle == "" {
		rawTitle = fmt.Sprintf("Finding Playbook %d", f.ID)
	}
	title := redactPlaybookText(rawTitle, compiled)
	summary := redactPlaybookText(strings.TrimSpace(f.Summary), compiled)
	methodology := redactPlaybookText(extractSafeMethodology(f.Report), compiled)
	rationale := redactPlaybookText(strings.TrimSpace(f.ConfidenceRationale), compiled)
	counter := redactPlaybookText(strings.TrimSpace(f.Counterevidence), compiled)

	vulnClass := redactPlaybookText(strings.TrimSpace(f.VulnClass), compiled)
	sev := strings.ToLower(strings.TrimSpace(f.Severity))
	if sev == "" {
		sev = "medium"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	b.WriteString("## Vulnerability Pattern\n")
	if vulnClass != "" {
		fmt.Fprintf(&b, "- Class: %s\n", vulnClass)
	}
	fmt.Fprintf(&b, "- Typical severity: %s\n\n", sev)
	if summary != "" {
		b.WriteString(summary)
		b.WriteString("\n\n")
	}
	if methodology != "" {
		b.WriteString("## Verification Methodology\n\n")
		b.WriteString(methodology)
		b.WriteString("\n\n")
	}
	if rationale != "" || counter != "" {
		b.WriteString("## Detection & False-Positive Notes\n\n")
		if rationale != "" {
			b.WriteString(rationale)
			b.WriteString("\n\n")
		}
		if counter != "" {
			b.WriteString("Counterevidence / negative checks:\n")
			b.WriteString(counter)
			b.WriteString("\n\n")
		}
	}

	md := strings.TrimSpace(b.String())
	if err := verifySanitizedPlaybook(md, terms); err != nil {
		return SanitizedPlaybook{}, err
	}

	tags := []string{"playbook", "artex", sev}
	if vulnClass != "" {
		slug := strings.ToLower(strings.ReplaceAll(vulnClass, " ", "-"))
		if len(slug) <= 40 && !strings.Contains(slug, "<") {
			tags = append(tags, slug)
		}
	}
	relPath := fmt.Sprintf("finding-%d.md", f.ID)
	return SanitizedPlaybook{
		Title:    title,
		Category: inferPlaybookCategory(f.VulnClass),
		RelPath:  relPath,
		Markdown: md,
		Tags:     tags,
	}, nil
}

func (s *Server) collectFindingTargetTerms(f *db.DBFinding) []string {
	return s.collectFindingTargetTermsWithCache(f, nil)
}

func (s *Server) collectFindingTargetTermsWithCache(f *db.DBFinding, taskCache map[int64][]string) []string {
	var terms []string
	as := s.m.Assets()
	if as != nil && len(f.AssetIDs) > 0 {
		if assets, err := as.GetByIDs(f.AssetIDs); err == nil {
			for _, a := range assets {
				terms = append(terms, a.Domain, a.RootDomain, a.IP, a.AppName, a.BundleID, a.URL)
				terms = append(terms, a.BoundDomains...)
			}
		}
	}
	if f.TaskID != nil && *f.TaskID > 0 {
		tid := *f.TaskID
		if taskCache != nil {
			if cached, ok := taskCache[tid]; ok {
				return append(terms, cached...)
			}
		}
		var taskTerms []string
		if as != nil {
			if hosts, err := as.HostsByTask(tid); err == nil {
				taskTerms = append(taskTerms, hosts...)
			}
		}
		if task, err := s.m.pg.GetTask(tid); err == nil && task != nil {
			if task.Name != "" {
				taskTerms = append(taskTerms, task.Name)
			}
			for _, cid := range task.CompanyIDs {
				if c, err := s.m.pg.Companies().GetCompany(cid); err == nil && c != nil && c.Name != "" {
					taskTerms = append(taskTerms, c.Name)
				}
				if scope, err := s.m.pg.Companies().GetScope(cid); err == nil {
					for _, sc := range scope {
						taskTerms = append(taskTerms, sc.Value)
					}
				}
			}
		}
		if taskCache != nil {
			taskCache[tid] = taskTerms
		}
		terms = append(terms, taskTerms...)
	}
	return terms
}

func (s *Server) playbookExecBaseCtx() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

func (s *Server) resolveSecragIngestBin() (string, error) {
	if s.secragIngestBin != "" {
		return s.secragIngestBin, nil
	}
	if p, err := exec.LookPath("secrag-ingest"); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".local", "bin", "secrag-ingest")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, nil
		}
	}
	cand := filepath.Join("tools", "secrag-mcp", "secrag-ingest")
	if st, err := os.Stat(cand); err == nil && !st.IsDir() {
		return cand, nil
	}
	return "", errors.New("secrag-ingest CLI not found on host")
}

func (s *Server) resolveSecragDataDir() string {
	if envDir := strings.TrimSpace(os.Getenv("SECRAG_DATA_DIR")); envDir != "" {
		_ = os.MkdirAll(envDir, 0o755)
		return envDir
	}
	if strings.TrimSpace(s.dataDir) == "" {
		return ""
	}
	secDir := filepath.Join(s.dataDir, "secrag")
	_ = os.MkdirAll(secDir, 0o755)
	return secDir
}

func writeTempPlaybookFile(dir, pattern, content string) (string, error) {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func playbookContentHash(pb SanitizedPlaybook) string {
	return sha256Hex("playbook:v1\x00" + pb.Title + "\x00" + pb.Category + "\x00" + strings.Join(pb.Tags, " ") + "\x00" + pb.Markdown)
}

type exportPlaybookReq struct {
	DryRun   bool     `json:"dry_run"`
	Title    string   `json:"title"`
	Category string   `json:"category"`
	Tags     []string `json:"tags"`
	Markdown string   `json:"markdown"`
	Force    bool     `json:"force"`
}

func applyPlaybookOverrides(pb *SanitizedPlaybook, req exportPlaybookReq, terms []string) error {
	edited := false
	if t := strings.TrimSpace(req.Title); t != "" && t != pb.Title {
		pb.Title = t
		edited = true
	}
	if c := strings.ToLower(strings.TrimSpace(req.Category)); c != "" {
		if !pbValidCategories[c] {
			return fmt.Errorf("%w: invalid category %q", ErrPlaybookSanitizationFailed, c)
		}
		if c != pb.Category {
			pb.Category = c
			edited = true
		}
	}
	if len(req.Tags) > 0 {
		rawJoined := strings.Join(req.Tags, " ")
		if err := verifySanitizedPlaybookContent(rawJoined, normalizeTargetTerms(terms), false); err != nil {
			return err
		}
		seen := make(map[string]struct{}, len(req.Tags))
		tags := make([]string, 0, len(req.Tags))
		for _, tg := range req.Tags {
			clean := strings.ToLower(strings.TrimSpace(tg))
			if clean == "" {
				continue
			}
			if _, ok := seen[clean]; ok {
				continue
			}
			seen[clean] = struct{}{}
			tags = append(tags, clean)
		}
		if len(tags) > 0 {
			pb.Tags = tags
			edited = true
		}
	}
	if m := strings.TrimSpace(req.Markdown); m != "" && m != pb.Markdown {
		pb.Markdown = m
		edited = true
	}
	if edited {
		normTerms := normalizeTargetTerms(terms)
		if err := verifySanitizedPlaybook(pb.Markdown, normTerms); err != nil {
			return err
		}
		if err := verifySanitizedPlaybookContent(pb.Title+"\n"+strings.Join(pb.Tags, " "), normTerms, false); err != nil {
			return err
		}
	}
	return nil
}

// exportFindingPlaybook sanitizes a finding and indexes it into secrag's
// artex-playbooks source strictly on explicit operator request.
func (s *Server) exportFindingPlaybook(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req exportPlaybookReq
	if r.Body != nil {
		rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, 512<<10))
		if readErr != nil {
			writeErr(w, 400, "failed to read request body")
			return
		}
		if len(bytes.TrimSpace(rawBody)) > 0 {
			if err := json.Unmarshal(rawBody, &req); err != nil {
				writeErr(w, 400, "invalid JSON request body")
				return
			}
		}
	}

	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if f.Status != db.FindingConfirmed && !req.DryRun && !req.Force {
		writeErr(w, 409, "only confirmed findings can be exported unless force=true")
		return
	}

	targetTerms := s.collectFindingTargetTerms(f)
	pb, err := sanitizeFindingToPlaybook(f, targetTerms)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	if err := applyPlaybookOverrides(&pb, req, targetTerms); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	contentHash := playbookContentHash(pb)

	if req.DryRun {
		var warnings []string
		if f.Status != db.FindingConfirmed {
			warnings = append(warnings, fmt.Sprintf("Finding status is %q (not confirmed); confirm triage or force export to index.", f.Status))
		}
		writeJSON(w, 200, map[string]any{
			"ok":                    true,
			"dry_run":               true,
			"title":                 pb.Title,
			"category":              pb.Category,
			"tags":                  pb.Tags,
			"markdown":              pb.Markdown,
			"warnings":              warnings,
			"already_exported":      f.PlaybookDocID != nil,
			"playbook_doc_id":       f.PlaybookDocID,
			"playbook_content_hash": contentHash,
		})
		return
	}

	bin, err := s.resolveSecragIngestBin()
	if err != nil {
		writeErr(w, 503, "Knowledge Base indexer unavailable: "+err.Error())
		return
	}

	tmpPath, err := writeTempPlaybookFile("", "artex-playbook-*.md", pb.Markdown)
	if err != nil {
		writeErr(w, 500, "failed to prepare temp playbook file")
		return
	}
	defer os.Remove(tmpPath)

	s.kbPlaybookMu.Lock()
	defer s.kbPlaybookMu.Unlock()

	cmdCtx, cancel := context.WithTimeout(s.playbookExecBaseCtx(), 60*time.Second)
	defer cancel()
	args := []string{
		"--lock-timeout", "5",
		"--add-playbook", tmpPath,
		"--playbook-title", pb.Title,
		"--playbook-category", pb.Category,
		"--playbook-rel-path", pb.RelPath,
		"--playbook-tags", strings.Join(pb.Tags, ","),
	}
	if secDir := s.resolveSecragDataDir(); secDir != "" {
		args = append([]string{"--data-dir", secDir}, args...)
	}
	cmd := exec.CommandContext(cmdCtx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			switch exitErr.ExitCode() {
			case 2:
				msg := parsePlaybookCLIError(stderr.Bytes())
				if msg == "" {
					msg = ErrPlaybookSanitizationFailed.Error()
				}
				writeErr(w, 422, msg)
				return
			case 3:
				msg := parsePlaybookCLIError(stderr.Bytes())
				if msg == "" {
					msg = "Knowledge Base indexer is busy; retry shortly"
				}
				writeErr(w, 409, msg)
				return
			}
		}
		writeErr(w, 500, "secrag-ingest failed: "+parsePlaybookCLIError(stderr.Bytes()))
		return
	}

	var res struct {
		OK        bool   `json:"ok"`
		DocID     int64  `json:"doc_id"`
		Title     string `json:"title"`
		Category  string `json:"category"`
		RelPath   string `json:"rel_path"`
		Chunks    int    `json:"chunks"`
		Unchanged bool   `json:"unchanged"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil || !res.OK {
		writeErr(w, 500, "unexpected secrag-ingest output")
		return
	}
	exportedAt := time.Now().UTC()
	if err := s.m.pg.SetFindingPlaybookState(id, res.DocID, exportedAt, contentHash); err != nil {
		writeErr(w, 500, "playbook indexed but failed to persist finding state: "+err.Error())
		return
	}
	preview := truncateUTF8(pb.Markdown, 500)
	writeJSON(w, 200, map[string]any{
		"ok":                    true,
		"doc_id":                res.DocID,
		"title":                 res.Title,
		"category":              res.Category,
		"chunks":                res.Chunks,
		"unchanged":             res.Unchanged,
		"sanitized_preview":     preview,
		"playbook_exported_at":  rfc3339(exportedAt),
		"playbook_content_hash": contentHash,
	})
}

// deleteFindingPlaybook removes a previously exported finding playbook from secrag
// and clears its tracking metadata in PostgreSQL.
func (s *Server) deleteFindingPlaybook(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	bin, err := s.resolveSecragIngestBin()
	if err != nil {
		writeErr(w, 503, "Knowledge Base indexer unavailable: "+err.Error())
		return
	}

	s.kbPlaybookMu.Lock()
	defer s.kbPlaybookMu.Unlock()

	cmdCtx, cancel := context.WithTimeout(s.playbookExecBaseCtx(), 60*time.Second)
	defer cancel()
	args := []string{"--lock-timeout", "5", "--delete-playbook", fmt.Sprintf("finding-%d.md", id)}
	if secDir := s.resolveSecragDataDir(); secDir != "" {
		args = append([]string{"--data-dir", secDir}, args...)
	}
	cmd := exec.CommandContext(cmdCtx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 3 {
			msg := parsePlaybookCLIError(stderr.Bytes())
			if msg == "" {
				msg = "Knowledge Base indexer is busy; retry shortly"
			}
			writeErr(w, 409, msg)
			return
		}
		writeErr(w, 500, "secrag-ingest delete failed: "+parsePlaybookCLIError(stderr.Bytes()))
		return
	}
	var res struct {
		OK      bool   `json:"ok"`
		Deleted bool   `json:"deleted"`
		DocID   *int64 `json:"doc_id"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil || !res.OK {
		writeErr(w, 500, "unexpected secrag-ingest output")
		return
	}
	if err := s.m.pg.ClearFindingPlaybookState(id); err != nil {
		writeErr(w, 500, "failed to clear finding playbook state: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"deleted": res.Deleted,
		"doc_id":  res.DocID,
	})
}

// bulkExportFindingPlaybooks sanitizes a batch of findings and indexes eligible
// items into artex-playbooks in a single CLI / USearch save pass.
func (s *Server) bulkExportFindingPlaybooks(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs   []int64 `json:"ids"`
		Force bool    `json:"force"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON request body")
		return
	}
	seenIDs := make(map[int64]struct{}, len(body.IDs))
	ids := make([]int64, 0, len(body.IDs))
	for _, id := range body.IDs {
		if id <= 0 {
			continue
		}
		if _, ok := seenIDs[id]; ok {
			continue
		}
		seenIDs[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) == 0 || len(ids) > 100 {
		writeErr(w, 400, "ids must contain 1 to 100 finding ids")
		return
	}

	type bulkItemResult struct {
		ID        int64  `json:"id"`
		OK        bool   `json:"ok"`
		Status    string `json:"status"` // exported | unchanged | skipped | error | missing
		DocID     int64  `json:"doc_id,omitempty"`
		Unchanged bool   `json:"unchanged,omitempty"`
		Error     string `json:"error,omitempty"`
	}
	type preparedItem struct {
		findingID   int64
		relPath     string
		contentHash string
		manifestEnt map[string]any
	}

	tmpDir, err := os.MkdirTemp("", "artex-playbooks-batch-*")
	if err != nil {
		writeErr(w, 500, "failed to create batch temp directory")
		return
	}
	defer os.RemoveAll(tmpDir)

	resultsByID := make(map[int64]bulkItemResult, len(ids))
	prepared := make([]preparedItem, 0, len(ids))
	manifest := make([]map[string]any, 0, len(ids))

	fetchedFindings, err := s.m.pg.ListFindingsForExport(db.FindingFilter{}, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	findingsByID := make(map[int64]*db.DBFinding, len(fetchedFindings))
	for _, f := range fetchedFindings {
		if f != nil {
			findingsByID[f.ID] = f
		}
	}
	taskTermsCache := make(map[int64][]string)

	for _, id := range ids {
		f := findingsByID[id]
		if f == nil {
			resultsByID[id] = bulkItemResult{ID: id, Status: "missing", Error: "finding not found"}
			continue
		}
		if f.Status != db.FindingConfirmed && !body.Force {
			resultsByID[id] = bulkItemResult{ID: id, Status: "skipped", Error: "finding not confirmed"}
			continue
		}
		terms := s.collectFindingTargetTermsWithCache(f, taskTermsCache)
		pb, err := sanitizeFindingToPlaybook(f, terms)
		if err != nil {
			resultsByID[id] = bulkItemResult{ID: id, Status: "error", Error: err.Error()}
			continue
		}
		fpath, err := writeTempPlaybookFile(tmpDir, fmt.Sprintf("finding-%d-*.md", id), pb.Markdown)
		if err != nil {
			resultsByID[id] = bulkItemResult{ID: id, Status: "error", Error: err.Error()}
			continue
		}
		entry := map[string]any{
			"path":     fpath,
			"title":    pb.Title,
			"category": pb.Category,
			"rel_path": pb.RelPath,
			"tags":     pb.Tags,
		}
		manifest = append(manifest, entry)
		prepared = append(prepared, preparedItem{
			findingID:   id,
			relPath:     pb.RelPath,
			contentHash: playbookContentHash(pb),
			manifestEnt: entry,
		})
	}

	if len(prepared) > 0 {
		bin, err := s.resolveSecragIngestBin()
		if err != nil {
			writeErr(w, 503, "Knowledge Base indexer unavailable: "+err.Error())
			return
		}
		manifestBytes, _ := json.Marshal(manifest)
		manifestPath, err := writeTempPlaybookFile(tmpDir, "manifest-*.json", string(manifestBytes))
		if err != nil {
			writeErr(w, 500, "failed to write batch manifest")
			return
		}

		var cliOut struct {
			OK      bool `json:"ok"`
			Results []struct {
				OK        bool   `json:"ok"`
				DocID     int64  `json:"doc_id"`
				RelPath   string `json:"rel_path"`
				Unchanged bool   `json:"unchanged"`
				Error     string `json:"error"`
			} `json:"results"`
		}

		// Hold kbPlaybookMu across both CLI execution and DB state persistence so
		// concurrent DELETE requests cannot interleave between SQLite commit and Postgres update.
		var cliHTTPStatus int
		var cliErrMsg string
		func() {
			s.kbPlaybookMu.Lock()
			defer s.kbPlaybookMu.Unlock()

			cmdCtx, cancel := context.WithTimeout(s.playbookExecBaseCtx(), 180*time.Second)
			defer cancel()
			args := []string{"--lock-timeout", "5", "--add-playbooks-batch", manifestPath}
			if secDir := s.resolveSecragDataDir(); secDir != "" {
				args = append([]string{"--data-dir", secDir}, args...)
			}
			cmd := exec.CommandContext(cmdCtx, bin, args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if runErr := cmd.Run(); runErr != nil {
				var exitErr *exec.ExitError
				if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 3 {
					cliHTTPStatus = 409
					cliErrMsg = parsePlaybookCLIError(stderr.Bytes())
					if cliErrMsg == "" {
						cliErrMsg = "Knowledge Base indexer is busy; retry shortly"
					}
					return
				}
				cliHTTPStatus = 500
				cliErrMsg = "secrag-ingest batch failed: " + parsePlaybookCLIError(stderr.Bytes())
				return
			}
			if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &cliOut); err != nil || !cliOut.OK {
				cliHTTPStatus = 500
				cliErrMsg = "unexpected secrag-ingest batch output"
				return
			}
			byRel := make(map[string]preparedItem, len(prepared))
			for _, p := range prepared {
				byRel[p.relPath] = p
			}
			now := time.Now().UTC()
			for _, rItem := range cliOut.Results {
				p, ok := byRel[rItem.RelPath]
				if !ok {
					continue
				}
				if !rItem.OK {
					resultsByID[p.findingID] = bulkItemResult{ID: p.findingID, Status: "error", Error: rItem.Error}
					continue
				}
				if err := s.m.pg.SetFindingPlaybookState(p.findingID, rItem.DocID, now, p.contentHash); err != nil {
					resultsByID[p.findingID] = bulkItemResult{ID: p.findingID, Status: "error", Error: err.Error()}
					continue
				}
				st := "exported"
				if rItem.Unchanged {
					st = "unchanged"
				}
				resultsByID[p.findingID] = bulkItemResult{
					ID:        p.findingID,
					OK:        true,
					Status:    st,
					DocID:     rItem.DocID,
					Unchanged: rItem.Unchanged,
				}
			}
		}()
		if cliHTTPStatus != 0 {
			writeErr(w, cliHTTPStatus, cliErrMsg)
			return
		}
	}

	var exported, unchanged, skipped, failed int
	ordered := make([]bulkItemResult, 0, len(ids))
	for _, id := range ids {
		rItem, ok := resultsByID[id]
		if !ok {
			rItem = bulkItemResult{ID: id, Status: "error", Error: "missing from indexer output"}
		}
		ordered = append(ordered, rItem)
		switch rItem.Status {
		case "exported":
			exported++
		case "unchanged":
			unchanged++
		case "skipped":
			skipped++
		default:
			failed++
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":        true,
		"exported":  exported,
		"unchanged": unchanged,
		"skipped":   skipped,
		"failed":    failed,
		"results":   ordered,
	})
}

func parsePlaybookCLIError(stderr []byte) string {
	raw := strings.TrimSpace(string(stderr))
	if raw == "" {
		return ""
	}
	var payload struct {
		Error string `json:"error"`
	}
	lines := strings.Split(raw, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] != '{' {
			continue
		}
		if err := json.Unmarshal([]byte(line), &payload); err == nil && strings.TrimSpace(payload.Error) != "" {
			return strings.TrimSpace(payload.Error)
		}
	}
	return truncateUTF8(raw, 400)
}
