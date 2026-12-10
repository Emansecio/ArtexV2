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
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

var ErrPlaybookSanitizationFailed = errors.New("playbook sanitization failed: residual target or secret indicator detected")

type SanitizedPlaybook struct {
	Title, Category, RelPath, Markdown string
	Tags                               []string
}

var (
	pbIPv4RE            = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	pbEmailRE           = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	pbJWTRE             = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	pbBearerRE          = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	pbAuthHeaderRE      = regexp.MustCompile(`(?im)^([\s>*-]*(?:authorization|cookie|set-cookie|x-api-key|x-auth-token))\s*:\s*.+$`)
	pbInlineAuthHdrDQRE = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)"(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)|(?:(?:-b|--cookie)(?:\s+|=)"))([^"\r\n]+)"`)
	pbInlineAuthHdrSQRE = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)'(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)|(?:(?:-b|--cookie)(?:\s+|=)'))([^'\r\n]+)'`)
	pbInlineAuthHdrUQRE = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)|(?:(?:-b|--cookie)(?:\s+|=)))([^\s'"\r\n]+)`)
	pbKVSecretDQRE      = regexp.MustCompile(`(?i)(['"\x60]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['"\x60]?[ \t]*[:=][ \t]*")([^"\r\n]{6,})"`)
	pbKVSecretSQRE      = regexp.MustCompile(`(?i)(['"\x60]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['"\x60]?[ \t]*[:=][ \t]*')([^'\r\n]{6,})'`)
	pbKVSecretBQRE      = regexp.MustCompile(`(?i)(['"\x60]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['"\x60]?[ \t]*[:=][ \t]*` + "`" + `)([^` + "`" + `\r\n]{6,})` + "`")
	pbKVSecretUQRE      = regexp.MustCompile(`(?i)(['"\x60]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['"\x60]?[ \t]*[:=][ \t]*)([^\s'"\x60\r\n]{6,})`)
	pbAWSKeyRE          = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	pbProviderTokRE     = regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	pbPrivKeyRE         = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	pbPrivKeyHdrRE      = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	pbPlaceholderRE     = regexp.MustCompile(`<target-host>|<target-app>|<target-ip>|<email>|<ip>|<redacted>`)
	pbRawHTTPLineRE     = regexp.MustCompile(`(?i)^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/\S*\s+HTTP/[12](?:\.\d)?|^\s*HTTP/[12](?:\.\d)?\s+\d{3}\b`)
	pbPlaceholders      = [...]string{"<target-host>", "<target-app>", "<target-ip>", "<email>", "<ip>", "<redacted>"}

	pbGenericDomainLabels = map[string]bool{
		"api": true, "www": true, "app": true, "dev": true, "test": true, "prod": true, "staging": true, "auth": true,
		"mail": true, "cloud": true, "admin": true, "portal": true, "static": true, "cdn": true, "docs": true, "blog": true,
		"shop": true, "store": true, "internal": true, "local": true, "localhost": true, "example": true, "invalid": true,
		"corp": true, "web": true, "target": true, "host": true, "redacted": true, "email": true, "https": true, "http": true, "playbook": true,
	}
	pbReservedTemplateWords = map[string]bool{
		"target": true, "host": true, "redacted": true, "email": true, "https": true, "http": true, "vulnerability": true,
		"pattern": true, "class": true, "typical": true, "severity": true, "verification": true, "methodology": true,
		"detection": true, "false": true, "positive": true, "notes": true, "counterevidence": true, "negative": true,
		"checks": true, "playbook": true, "artex": true, "critical": true, "high": true, "medium": true, "low": true, "info": true,
	}
	pbValidCategories = map[string]bool{
		"web": true, "api": true, "cloud": true, "ad": true, "privesc": true, "mobile": true, "network": true,
		"binary": true, "cve": true, "mitre": true, "detection": true, "exploits": true, "writeups": true, "threat-intel": true, "general": true,
	}
	pbSecondLevelTLDs = map[string]bool{"co": true, "com": true, "org": true, "net": true, "gov": true, "edu": true}
)

func inferPlaybookCategory(vulnClass string) string {
	low := strings.ToLower(vulnClass)
	switch {
	case oracleContainsAny(low, "mobile", "ios", "android", "deeplink", "webview"):
		return "mobile"
	case oracleContainsAny(low, "cloud", "aws", "s3", "iam", "k8s", "kubernetes", "cdn"):
		return "cloud"
	case oracleContainsAny(low, "api", "graphql", "bola", "bfla", "idor"):
		return "api"
	default:
		return "writeups"
	}
}

func isRawHTTPBlock(block string) bool {
	for _, line := range strings.Split(block, "\n") {
		if pbRawHTTPLineRE.MatchString(line) || pbAuthHeaderRE.MatchString(line) {
			return true
		}
	}
	return false
}

// extractSafeMethodology strips raw evidence sections and raw HTTP code blocks before redaction.
func extractSafeMethodology(report string) string {
	if strings.TrimSpace(report) == "" {
		return ""
	}
	var out, fence []string
	skipSection, skipLevel, inFence := false, 0, false
	for _, line := range strings.Split(strings.ReplaceAll(report, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			if !inFence {
				inFence, fence = true, []string{line}
			} else {
				fence, inFence = append(fence, line), false
				if !skipSection && !isRawHTTPBlock(strings.Join(fence, "\n")) {
					out = append(out, fence...)
				}
				fence = nil
			}
			continue
		}
		if inFence {
			fence = append(fence, line)
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			lvl := len(trimmed) - len(strings.TrimLeft(trimmed, "#"))
			if skipSection && lvl <= skipLevel {
				skipSection = false
			}
			if oracleContainsAny(strings.ToLower(strings.TrimSpace(trimmed[lvl:])), "evidence", "raw traffic", "http request", "http response", "captured", "reproduction request", "request/response", "proof of concept") {
				skipSection, skipLevel = true, lvl
				continue
			}
		}
		if !skipSection {
			out = append(out, line)
		}
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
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
	if len(parts) >= 3 && pbSecondLevelTLDs[parts[idx]] && len(parts[len(parts)-1]) == 2 {
		idx = len(parts) - 3
	}
	if stem := parts[idx]; len(stem) >= 4 && !pbGenericDomainLabels[stem] {
		return stem
	}
	return ""
}

func normalizeTargetTerms(terms []string) []string {
	seen, clean := make(map[string]struct{}, len(terms)), make([]string, 0, len(terms))
	add := func(raw string) {
		s := strings.Trim(strings.TrimPrefix(strings.TrimSpace(raw), "*."), `"'`+"`()[]{}.,;:/")
		low := strings.ToLower(s)
		if len(s) < 4 || (!strings.ContainsAny(low, " \t./:-") && pbReservedTemplateWords[low]) {
			return
		}
		if _, ok := seen[low]; !ok {
			seen[low] = struct{}{}
			clean = append(clean, s)
		}
	}
	for _, t := range terms {
		add(t)
		if strings.Contains(t, "://") {
			if u, err := url.Parse(strings.TrimSpace(t)); err == nil && u.Hostname() != "" {
				add(u.Hostname())
				add(extractDomainBrandStem(u.Hostname()))
			}
		} else {
			add(extractDomainBrandStem(t))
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
	var hasUpper, hasLower, hasDigit bool
	for _, r := range token {
		hasUpper = hasUpper || unicode.IsUpper(r)
		hasLower = hasLower || unicode.IsLower(r)
		hasDigit = hasDigit || unicode.IsDigit(r)
	}
	if (slashes > 0 && hasUpper && hasLower && hasDigit) || (slashes == 0 && (hasUpper || hasLower) && hasDigit) {
		return "<redacted>"
	}
	return token
}

type targetTermEntry struct {
	lower, placeholder string
	asciiOnly          bool
	re                 *regexp.Regexp
}
type compiledTargetTerm struct {
	re          *regexp.Regexp
	placeholder string
	// buckets/fallback live on element 0 for O(N) single-pass ASCII matching.
	buckets  *[256][]targetTermEntry
	fallback []targetTermEntry
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}
func hasPrefixFoldASCII(s string, pos int, lowerNeedle string) bool {
	if pos+len(lowerNeedle) > len(s) {
		return false
	}
	for i := 0; i < len(lowerNeedle); i++ {
		if asciiLowerByte(s[pos+i]) != lowerNeedle[i] {
			return false
		}
	}
	return true
}

func compileTargetTerms(terms []string) []compiledTargetTerm {
	if len(terms) == 0 {
		return nil
	}
	out := make([]compiledTargetTerm, 0, len(terms))
	var buckets [256][]targetTermEntry
	var fallback []targetTermEntry
	for _, term := range terms {
		if term == "" {
			continue
		}
		ph := placeholderForTargetTerm(term)
		if isASCIIString(term) {
			low := strings.ToLower(term)
			buckets[low[0]] = append(buckets[low[0]], targetTermEntry{lower: low, placeholder: ph, asciiOnly: true})
			out = append(out, compiledTargetTerm{placeholder: ph})
		} else {
			re := regexp.MustCompile("(?i)" + regexp.QuoteMeta(term))
			fallback = append(fallback, targetTermEntry{placeholder: ph, re: re})
			out = append(out, compiledTargetTerm{re: re, placeholder: ph})
		}
	}
	if len(out) > 0 {
		out[0].buckets, out[0].fallback = &buckets, fallback
	}
	return out
}

func replaceCompiledTargetTerms(s string, compiled []compiledTargetTerm) string {
	if len(compiled) == 0 || s == "" {
		return s
	}
	if buckets := compiled[0].buckets; buckets != nil {
		var b strings.Builder
		last := 0
		for i := 0; i < len(s); {
			matched := false
			for _, e := range buckets[asciiLowerByte(s[i])] {
				if hasPrefixFoldASCII(s, i, e.lower) {
					if last == 0 {
						b.Grow(len(s))
					}
					b.WriteString(s[last:i])
					b.WriteString(e.placeholder)
					i += len(e.lower)
					last, matched = i, true
					break
				}
			}
			if !matched {
				i++
			}
		}
		if last > 0 {
			b.WriteString(s[last:])
			s = b.String()
		}
		for _, fb := range compiled[0].fallback {
			s = fb.re.ReplaceAllString(s, fb.placeholder)
		}
		return s
	}
	for _, ct := range compiled {
		if ct.re != nil {
			s = ct.re.ReplaceAllString(s, ct.placeholder)
		}
	}
	return s
}

func protectAndReplaceTargetTerms(s string, compiled []compiledTargetTerm) string {
	if len(compiled) == 0 || s == "" {
		return s
	}
	if !strings.Contains(s, "<") {
		return replaceCompiledTargetTerms(s, compiled)
	}
	var saved []string
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		rel := strings.IndexByte(s[i:], '<')
		if rel < 0 {
			break
		}
		pos, matched := i+rel, ""
		for _, ph := range pbPlaceholders {
			if strings.HasPrefix(s[pos:], ph) {
				matched = ph
				break
			}
		}
		if matched == "" {
			i = pos + 1
			continue
		}
		if last == 0 {
			b.Grow(len(s) + 64)
		}
		b.WriteString(s[last:pos])
		b.WriteString("\x01PBPH_")
		b.WriteString(strconv.Itoa(len(saved)))
		b.WriteByte('\x01')
		saved = append(saved, matched)
		i, last = pos+len(matched), pos+len(matched)
	}
	if last > 0 {
		b.WriteString(s[last:])
		s = b.String()
	}
	s = replaceCompiledTargetTerms(s, compiled)
	if len(saved) == 0 {
		return s
	}
	var rb strings.Builder
	rb.Grow(len(s) + 64)
	rLast := 0
	for i := 0; i < len(s); {
		rel := strings.IndexByte(s[i:], '\x01')
		if rel < 0 {
			break
		}
		pos := i + rel
		if strings.HasPrefix(s[pos:], "\x01PBPH_") {
			if endRel := strings.IndexByte(s[pos+6:], '\x01'); endRel > 0 {
				if idx, err := strconv.Atoi(s[pos+6 : pos+6+endRel]); err == nil && idx >= 0 && idx < len(saved) {
					rb.WriteString(s[rLast:pos])
					rb.WriteString(saved[idx])
					i, rLast = pos+7+endRel, pos+7+endRel
					continue
				}
			}
		}
		i = pos + 1
	}
	if rLast == 0 {
		return s
	}
	rb.WriteString(s[rLast:])
	return rb.String()
}

func isWordByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}
func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
func isOpaqueByte(c byte) bool { return isWordByte(c) || c == '+' || c == '/' || c == '-' }
func isURLStopByte(c byte) bool {
	return c <= ' ' || c == '"' || c == '\'' || c == '<' || c == '>' || c == ')' || c == ']'
}
func isIPv6CandByte(c byte) bool { return isHexByte(c) || c == ':' || c == '.' }
func isTokenChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == ':'
}

func redactLongHexAndOpaque(s string) string {
	var b1 strings.Builder
	last, n := 0, len(s)
	for i := 0; i < n; {
		if !isHexByte(s[i]) {
			i++
			continue
		}
		start := i
		for i < n && isHexByte(s[i]) {
			i++
		}
		if i-start >= 28 && (start == 0 || !isWordByte(s[start-1])) && (i == n || !isWordByte(s[i])) {
			if last == 0 {
				b1.Grow(n)
			}
			b1.WriteString(s[last:start])
			b1.WriteString("<redacted>")
			last = i
		}
	}
	if last > 0 {
		b1.WriteString(s[last:])
		s = b1.String()
	}
	var b2 strings.Builder
	last, n = 0, len(s)
	for i := 0; i < n; {
		if !isOpaqueByte(s[i]) {
			i++
			continue
		}
		start := i
		for i < n && isOpaqueByte(s[i]) {
			i++
		}
		if i-start >= 30 {
			for eq := 0; eq < 2 && i < n && s[i] == '='; eq++ {
				i++
			}
			if tok := s[start:i]; redactOpaqueBlob(tok) != tok {
				if last == 0 {
					b2.Grow(n)
				}
				b2.WriteString(s[last:start])
				b2.WriteString("<redacted>")
				last = i
			}
		}
	}
	if last > 0 {
		b2.WriteString(s[last:])
		return b2.String()
	}
	return s
}

func redactURLsLinear(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	var b strings.Builder
	last, n := 0, len(s)
	for i := 0; i < n; {
		rel := strings.Index(s[i:], "://")
		if rel < 0 {
			break
		}
		sep, start := i+rel, -1
		if sep >= 5 && s[sep-5:sep] == "https" {
			start = sep - 5
		} else if sep >= 4 && s[sep-4:sep] == "http" {
			start = sep - 4
		}
		if start < 0 {
			i = sep + 3
			continue
		}
		end := sep + 3
		for end < n && !isURLStopByte(s[end]) {
			end++
		}
		if end == sep+3 {
			i = end
			continue
		}
		if last == 0 {
			b.Grow(n)
		}
		b.WriteString(s[last:start])
		b.WriteString("https://<target-host>")
		if slash := strings.IndexByte(s[sep+3:end], '/'); slash >= 0 {
			pathPart := s[sep+3+slash : end]
			if q := strings.IndexAny(pathPart, "?#"); q >= 0 {
				pathPart = pathPart[:q]
			}
			if pathPart != "" && pathPart != "/" {
				if strings.IndexByte(pathPart, '%') < 0 && isASCIIString(pathPart) {
					b.WriteString(pathPart)
				} else if u, err := url.Parse(s[start:end]); err == nil {
					if ep := u.EscapedPath(); ep != "" && ep != "/" {
						b.WriteString(ep)
					}
				}
			}
		}
		last, i = end, end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func parseIPv4Octet(s string, pos int) (int, bool) {
	if pos >= len(s) || s[pos] < '0' || s[pos] > '9' {
		return 0, false
	}
	val, digits := 0, 0
	for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
		if digits == 3 {
			return 0, false
		}
		val, pos, digits = val*10+int(s[pos]-'0'), pos+1, digits+1
	}
	return pos, val <= 255
}

func redactIPv4Linear(s string) string {
	if !strings.Contains(s, ".") {
		return s
	}
	var b strings.Builder
	last, n := 0, len(s)
	for i := 0; i < n; {
		rel := strings.IndexByte(s[i:], '.')
		if rel < 0 {
			break
		}
		dot := i + rel
		start := dot
		for start > 0 && dot-start < 3 && s[start-1] >= '0' && s[start-1] <= '9' {
			start--
		}
		if start == dot || (start > 0 && isWordByte(s[start-1])) {
			i = dot + 1
			continue
		}
		p, ok := parseIPv4Octet(s, start)
		if !ok || p != dot {
			i = dot + 1
			continue
		}
		for oct := 0; oct < 3; oct++ {
			if p >= n || s[p] != '.' {
				ok = false
				break
			}
			if p, ok = parseIPv4Octet(s, p+1); !ok {
				break
			}
		}
		if !ok || (p < n && isWordByte(s[p])) {
			i = dot + 1
			continue
		}
		if last == 0 {
			b.Grow(n)
		}
		b.WriteString(s[last:start])
		b.WriteString("<ip>")
		last, i = p, p
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// scanCredentialHints scans s once to gate expensive credential regexes.
func scanCredentialHints(s string) (hasPrivKey, hasJWT, hasAWS, hasProvTok, hasAuth, hasBearer, hasKV bool) {
	for i, n := 0, len(s); i < n; i++ {
		switch c := s[i]; c {
		case '-':
			hasPrivKey = hasPrivKey || (i+10 < n && s[i:i+11] == "-----BEGIN ")
			hasAuth = hasAuth || (i+2 < n && (s[i+1] == 'b' || s[i+1] == 'B' || (s[i+1] == '-' && hasPrefixFoldASCII(s, i, "--cookie"))))
		case 'e':
			hasJWT = hasJWT || (i+2 < n && s[i+1] == 'y' && s[i+2] == 'J')
		case 'a', 'A':
			hasAWS = hasAWS || (c == 'A' && i+3 < n && (s[i:i+4] == "AKIA" || s[i:i+4] == "ASIA"))
			hasAuth = hasAuth || hasPrefixFoldASCII(s, i, "authorization")
			hasKV = hasKV || hasPrefixFoldASCII(s, i, "api_key") || hasPrefixFoldASCII(s, i, "access_token")
		case 'g':
			hasProvTok = hasProvTok || (i+3 < n && (s[i:i+4] == "ghp_" || s[i:i+4] == "gho_"))
		case 's', 'S':
			hasProvTok = hasProvTok || (c == 's' && i+2 < n && s[i+1] == 'k' && s[i+2] == '-')
			hasKV = hasKV || hasPrefixFoldASCII(s, i, "session_token") || hasPrefixFoldASCII(s, i, "secret_key")
		case 'x', 'X':
			hasProvTok = hasProvTok || (c == 'x' && i+2 < n && s[i+1] == 'o' && s[i+2] == 'x')
			hasAuth = hasAuth || hasPrefixFoldASCII(s, i, "x-api-key") || hasPrefixFoldASCII(s, i, "x-auth-token")
		case 'b', 'B':
			hasBearer = hasBearer || hasPrefixFoldASCII(s, i, "bearer")
		case 'c', 'C':
			hasAuth = hasAuth || hasPrefixFoldASCII(s, i, "cookie")
			hasKV = hasKV || hasPrefixFoldASCII(s, i, "client_secret")
		case 'p', 'P':
			hasKV = hasKV || hasPrefixFoldASCII(s, i, "password") || hasPrefixFoldASCII(s, i, "passwd")
		case 'r', 'R':
			hasKV = hasKV || hasPrefixFoldASCII(s, i, "refresh_token")
		}
	}
	return
}

func redactPlaybookText(text string, compiled []compiledTargetTerm) string {
	s := text
	hasPrivKey, hasJWT, hasAWS, hasProvTok, hasAuth, hasBearer, hasKV := scanCredentialHints(s)
	if hasPrivKey {
		s = pbPrivKeyRE.ReplaceAllString(s, "<redacted>")
	}
	if hasJWT {
		s = pbJWTRE.ReplaceAllString(s, "<redacted>")
	}
	if hasAuth {
		s = pbAuthHeaderRE.ReplaceAllString(s, "$1: <redacted>")
		if strings.Contains(s, "-") {
			s = pbInlineAuthHdrDQRE.ReplaceAllString(s, `${1}<redacted>"`)
			s = pbInlineAuthHdrSQRE.ReplaceAllString(s, `${1}<redacted>'`)
			s = pbInlineAuthHdrUQRE.ReplaceAllString(s, `${1}<redacted>`)
		}
	}
	if hasBearer {
		s = pbBearerRE.ReplaceAllString(s, "Bearer <redacted>")
	}
	if hasKV {
		s = pbKVSecretDQRE.ReplaceAllString(s, `${1}<redacted>"`)
		s = pbKVSecretSQRE.ReplaceAllString(s, `${1}<redacted>'`)
		s = pbKVSecretBQRE.ReplaceAllString(s, "${1}<redacted>`")
		s = pbKVSecretUQRE.ReplaceAllString(s, `${1}<redacted>`)
	}
	if hasAWS {
		s = pbAWSKeyRE.ReplaceAllString(s, "<redacted>")
	}
	if hasProvTok {
		s = pbProviderTokRE.ReplaceAllString(s, "<redacted>")
	}
	s = redactURLsLinear(s)
	if strings.Contains(s, "@") {
		s = pbEmailRE.ReplaceAllString(s, "<email>")
	}
	s = protectAndReplaceTargetTerms(s, compiled)
	s = redactIPv4Linear(s)
	s = redactIPv6Tokens(s)
	return strings.TrimSpace(redactLongHexAndOpaque(s))
}

func isLiteralIPv6(tok string) bool {
	if strings.Count(tok, ":") < 2 || (strings.Contains(tok, "::") && !strings.ContainsAny(tok, "0123456789")) {
		return false
	}
	ip := net.ParseIP(tok)
	return ip != nil && ip.To4() == nil
}

func nextLiteralIPv6(s string, from int) (start, end, candLen int, ok bool) {
	for i, n := from, len(s); i < n; {
		rel := strings.IndexByte(s[i:], ':')
		if rel < 0 {
			return 0, 0, 0, false
		}
		pos := i + rel
		start = pos
		for start > 0 && isIPv6CandByte(s[start-1]) {
			start--
		}
		end, colons := pos+1, 1
		for end < n && isIPv6CandByte(s[end]) {
			if s[end] == ':' {
				colons++
			}
			end++
		}
		i = end
		if colons < 2 || end-start > 45 || (start > 0 && isTokenChar(s[start-1])) || (end < n && isTokenChar(s[end])) {
			continue
		}
		if cand := strings.TrimRight(s[start:end], "."); isLiteralIPv6(cand) {
			return start, end, len(cand), true
		}
	}
	return 0, 0, 0, false
}

func redactIPv6Tokens(s string) string {
	if !strings.Contains(s, ":") {
		return s
	}
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		start, end, candLen, ok := nextLiteralIPv6(s, i)
		if !ok {
			break
		}
		if last == 0 {
			b.Grow(len(s))
		}
		b.WriteString(s[last:start])
		b.WriteString("<ip>")
		b.WriteString(s[start+candLen : end])
		last, i = end, end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func containsLiteralIPv6(s string) bool {
	if !strings.Contains(s, ":") {
		return false
	}
	_, _, _, ok := nextLiteralIPv6(s, 0)
	return ok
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
	low := strings.ToLower(pbPlaceholderRE.ReplaceAllString(trimmed, " "))
	for _, term := range targetTerms {
		if len(term) >= 4 && strings.Contains(low, strings.ToLower(term)) {
			return fmt.Errorf("%w: target term still present", ErrPlaybookSanitizationFailed)
		}
	}
	for _, c := range []struct {
		name string
		re   *regexp.Regexp
	}{{"jwt", pbJWTRE}, {"aws_key", pbAWSKeyRE}, {"provider_token", pbProviderTokRE}, {"private_key", pbPrivKeyHdrRE}, {"ipv4", pbIPv4RE}, {"email", pbEmailRE}} {
		if c.re.MatchString(trimmed) {
			return fmt.Errorf("%w: %s detected", ErrPlaybookSanitizationFailed, c.name)
		}
	}
	if containsLiteralIPv6(trimmed) {
		return fmt.Errorf("%w: ipv6 detected", ErrPlaybookSanitizationFailed)
	}
	if hasRawCredential(trimmed) {
		return fmt.Errorf("%w: auth credential detected", ErrPlaybookSanitizationFailed)
	}
	return nil
}

func hasRawCredential(s string) bool {
	for _, m := range pbBearerRE.FindAllString(s, -1) {
		if parts := strings.Fields(m); len(parts) >= 2 && parts[1] != "<redacted>" {
			return true
		}
	}
	for _, m := range pbAuthHeaderRE.FindAllString(s, -1) {
		if _, val, ok := strings.Cut(m, ":"); ok {
			if v := strings.TrimSpace(val); v != "<redacted>" && !strings.EqualFold(v, "Bearer <redacted>") {
				return true
			}
		}
	}
	for _, re := range []*regexp.Regexp{pbInlineAuthHdrDQRE, pbInlineAuthHdrSQRE, pbInlineAuthHdrUQRE} {
		for _, sub := range re.FindAllStringSubmatch(s, -1) {
			if v := strings.TrimSpace(sub[2]); v != "" && v != "<redacted>" && !strings.EqualFold(v, "Bearer <redacted>") {
				return true
			}
		}
	}
	for _, re := range []*regexp.Regexp{pbKVSecretDQRE, pbKVSecretSQRE, pbKVSecretBQRE, pbKVSecretUQRE} {
		for _, sub := range re.FindAllStringSubmatch(s, -1) {
			v := sub[2]
			if re == pbKVSecretUQRE {
				v = strings.TrimRight(v, ".,;])}")
			}
			if v != "" && v != "<redacted>" {
				return true
			}
		}
	}
	return false
}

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
	title, summary := redactPlaybookText(rawTitle, compiled), redactPlaybookText(strings.TrimSpace(f.Summary), compiled)
	methodology := redactPlaybookText(extractSafeMethodology(f.Report), compiled)
	rationale, counter := redactPlaybookText(strings.TrimSpace(f.ConfidenceRationale), compiled), redactPlaybookText(strings.TrimSpace(f.Counterevidence), compiled)
	vulnClass, sev := redactPlaybookText(strings.TrimSpace(f.VulnClass), compiled), strings.ToLower(strings.TrimSpace(f.Severity))
	if sev == "" {
		sev = "medium"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n## Vulnerability Pattern\n", title)
	if vulnClass != "" {
		fmt.Fprintf(&b, "- Class: %s\n", vulnClass)
	}
	fmt.Fprintf(&b, "- Typical severity: %s\n\n", sev)
	if summary != "" {
		b.WriteString(summary + "\n\n")
	}
	if methodology != "" {
		b.WriteString("## Verification Methodology\n\n" + methodology + "\n\n")
	}
	if rationale != "" || counter != "" {
		b.WriteString("## Detection & False-Positive Notes\n\n")
		if rationale != "" {
			b.WriteString(rationale + "\n\n")
		}
		if counter != "" {
			b.WriteString("Counterevidence / negative checks:\n" + counter + "\n\n")
		}
	}
	md := strings.TrimSpace(b.String())
	if err := verifySanitizedPlaybook(md, terms); err != nil {
		return SanitizedPlaybook{}, err
	}
	tags := []string{"playbook", "artex", sev}
	if vulnClass != "" {
		if slug := strings.ToLower(strings.ReplaceAll(vulnClass, " ", "-")); len(slug) <= 40 && !strings.Contains(slug, "<") {
			tags = append(tags, slug)
		}
	}
	return SanitizedPlaybook{Title: title, Category: inferPlaybookCategory(f.VulnClass), RelPath: fmt.Sprintf("finding-%d.md", f.ID), Markdown: md, Tags: tags}, nil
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
	if f.TaskID == nil || *f.TaskID <= 0 {
		return terms
	}
	tid := *f.TaskID
	if cached, ok := taskCache[tid]; ok {
		return append(terms, cached...)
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
	return append(terms, taskTerms...)
}

func (s *Server) resolveSecragIngestBin() (string, error) {
	if s.secragIngestBin != "" {
		return s.secragIngestBin, nil
	}
	if p, err := exec.LookPath("secrag-ingest"); err == nil {
		return p, nil
	}
	cands := []string{filepath.Join("tools", "secrag-mcp", "secrag-ingest")}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cands = append([]string{filepath.Join(home, ".local", "bin", "secrag-ingest")}, cands...)
	}
	for _, cand := range cands {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, nil
		}
	}
	return "", errors.New("secrag-ingest CLI not found on host")
}

func (s *Server) resolveSecragDataDir() string {
	dir := strings.TrimSpace(os.Getenv("SECRAG_DATA_DIR"))
	if dir == "" {
		if strings.TrimSpace(s.dataDir) == "" {
			return ""
		}
		dir = filepath.Join(s.dataDir, "secrag")
	}
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

func writeTempPlaybookFile(dir, pattern, content string) (string, error) {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	p := tmp.Name()
	if err = tmp.Chmod(0o600); err == nil {
		_, err = tmp.WriteString(content)
	}
	if cErr := tmp.Close(); err == nil {
		err = cErr
	}
	if err != nil {
		_ = os.Remove(p)
		return "", err
	}
	return p, nil
}

func playbookContentHash(pb SanitizedPlaybook) string {
	sum := sha256.Sum256([]byte("playbook:v1\x00" + pb.Title + "\x00" + pb.Category + "\x00" + strings.Join(pb.Tags, " ") + "\x00" + pb.Markdown))
	return hex.EncodeToString(sum[:])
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
		pb.Title, edited = t, true
	}
	if c := strings.ToLower(strings.TrimSpace(req.Category)); c != "" {
		if !pbValidCategories[c] {
			return fmt.Errorf("%w: invalid category %q", ErrPlaybookSanitizationFailed, c)
		}
		if c != pb.Category {
			pb.Category, edited = c, true
		}
	}
	if len(req.Tags) > 0 {
		if err := verifySanitizedPlaybookContent(strings.Join(req.Tags, " "), normalizeTargetTerms(terms), false); err != nil {
			return err
		}
		seen, tags := make(map[string]struct{}, len(req.Tags)), make([]string, 0, len(req.Tags))
		for _, tg := range req.Tags {
			if clean := strings.ToLower(strings.TrimSpace(tg)); clean != "" {
				if _, ok := seen[clean]; !ok {
					seen[clean] = struct{}{}
					tags = append(tags, clean)
				}
			}
		}
		if len(tags) > 0 {
			pb.Tags, edited = tags, true
		}
	}
	if m := strings.TrimSpace(req.Markdown); m != "" && m != pb.Markdown {
		pb.Markdown, edited = m, true
	}
	if edited {
		normTerms := normalizeTargetTerms(terms)
		if err := verifySanitizedPlaybook(pb.Markdown, normTerms); err != nil {
			return err
		}
		return verifySanitizedPlaybookContent(pb.Title+"\n"+strings.Join(pb.Tags, " "), normTerms, false)
	}
	return nil
}

// execSecragCLI runs secrag-ingest (caller holds s.kbPlaybookMu) and decodes its JSON stdout.
func (s *Server) execSecragCLI(bin string, timeout time.Duration, extraArgs []string, out any, mapExit2 bool, errPrefix string) (int, string) {
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	cmdCtx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()
	args := append([]string{"--lock-timeout", "5"}, extraArgs...)
	if secDir := s.resolveSecragDataDir(); secDir != "" {
		args = append([]string{"--data-dir", secDir}, args...)
	}
	cmd := exec.CommandContext(cmdCtx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if runErr := cmd.Run(); runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			msg := parsePlaybookCLIError(stderr.Bytes())
			if mapExit2 && exitErr.ExitCode() == 2 {
				if msg == "" {
					msg = ErrPlaybookSanitizationFailed.Error()
				}
				return 422, msg
			}
			if exitErr.ExitCode() == 3 {
				if msg == "" {
					msg = "Knowledge Base indexer is busy; retry shortly"
				}
				return 409, msg
			}
		}
		return 500, errPrefix + ": " + parsePlaybookCLIError(stderr.Bytes())
	}
	if json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), out) != nil {
		return 500, "unexpected secrag-ingest output"
	}
	return 0, ""
}

func (s *Server) loadPlaybookFinding(w http.ResponseWriter, r *http.Request) (*db.DBFinding, bool) {
	id, ok := requirePathID(w, r, "id", "finding id")
	if !ok {
		return nil, false
	}
	f, err := s.m.pg.GetFinding(id)
	if checkErr(w, err) {
		return nil, false
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return nil, false
	}
	return f, true
}

// autoExportVerifiedFindingPlaybook runs the fail-closed sanitizer and indexes
// a finalized verified finding report into artex-playbooks via secrag-ingest
// in the background. Any sanitization failure (host/secret leak) or missing
// indexer aborts silently without affecting the finding report.
func (s *Server) autoExportVerifiedFindingPlaybook(findingID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		return
	}
	if f.VerificationStatus != db.VerificationVerified || strings.TrimSpace(f.Report) == "" {
		return
	}
	if f.Status == db.FindingFalsePositive || f.Status == db.FindingDuplicate || f.Status == db.FindingIgnored {
		return
	}
	targetTerms := s.collectFindingTargetTermsWithCache(f, nil)
	pb, err := sanitizeFindingToPlaybook(f, targetTerms)
	if err != nil {
		log.Printf("[playbook-auto] finding #%d failed fail-closed sanitization (skipped): %v", f.ID, err)
		return
	}
	contentHash := playbookContentHash(pb)
	if f.PlaybookContentHash != "" && f.PlaybookContentHash == contentHash {
		return
	}
	bin, err := s.resolveSecragIngestBin()
	if err != nil {
		return
	}
	tmpPath, err := writeTempPlaybookFile("", "artex-auto-playbook-*.md", pb.Markdown)
	if err != nil {
		return
	}
	defer os.Remove(tmpPath)

	s.kbPlaybookMu.Lock()
	defer s.kbPlaybookMu.Unlock()
	var res struct {
		OK        bool  `json:"ok"`
		DocID     int64 `json:"doc_id"`
		Unchanged bool  `json:"unchanged"`
	}
	args := []string{
		"--add-playbook", tmpPath,
		"--playbook-title", pb.Title,
		"--playbook-category", pb.Category,
		"--playbook-rel-path", pb.RelPath,
		"--playbook-tags", strings.Join(pb.Tags, ","),
	}
	if code, msg := s.execSecragCLI(bin, 60*time.Second, args, &res, true, "secrag-ingest auto-export failed"); code != 0 || !res.OK {
		log.Printf("[playbook-auto] finding #%d secrag-ingest skipped/failed (code=%d): %s", f.ID, code, msg)
		return
	}
	if err := s.m.pg.SetFindingPlaybookState(f.ID, res.DocID, time.Now().UTC(), contentHash); err != nil {
		log.Printf("[playbook-auto] finding #%d persist playbook state failed: %v", f.ID, err)
		return
	}
	log.Printf("[playbook-auto] finding #%d auto-exported to artex-playbooks (doc_id=%d unchanged=%v)", f.ID, res.DocID, res.Unchanged)
}

func (s *Server) exportFindingPlaybook(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadPlaybookFinding(w, r)
	if !ok {
		return
	}
	var req exportPlaybookReq
	if r.Body != nil {
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 512<<10))
		if err != nil {
			writeErr(w, 400, "failed to read request body")
			return
		}
		if len(bytes.TrimSpace(rawBody)) > 0 && json.Unmarshal(rawBody, &req) != nil {
			writeErr(w, 400, "invalid JSON request body")
			return
		}
	}
	if f.Status != db.FindingConfirmed && !req.DryRun && !req.Force {
		writeErr(w, 409, "only confirmed findings can be exported unless force=true")
		return
	}
	targetTerms := s.collectFindingTargetTermsWithCache(f, nil)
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
		writeJSON(w, 200, map[string]any{"ok": true, "dry_run": true, "title": pb.Title, "category": pb.Category, "tags": pb.Tags, "markdown": pb.Markdown, "warnings": warnings, "already_exported": f.PlaybookDocID != nil, "playbook_doc_id": f.PlaybookDocID, "playbook_content_hash": contentHash})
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
	var res struct {
		OK        bool   `json:"ok"`
		DocID     int64  `json:"doc_id"`
		Title     string `json:"title"`
		Category  string `json:"category"`
		RelPath   string `json:"rel_path"`
		Chunks    int    `json:"chunks"`
		Unchanged bool   `json:"unchanged"`
	}
	args := []string{"--add-playbook", tmpPath, "--playbook-title", pb.Title, "--playbook-category", pb.Category, "--playbook-rel-path", pb.RelPath, "--playbook-tags", strings.Join(pb.Tags, ",")}
	if code, msg := s.execSecragCLI(bin, 60*time.Second, args, &res, true, "secrag-ingest failed"); code != 0 {
		writeErr(w, code, msg)
		return
	}
	if !res.OK {
		writeErr(w, 500, "unexpected secrag-ingest output")
		return
	}
	exportedAt := time.Now().UTC()
	if err := s.m.pg.SetFindingPlaybookState(f.ID, res.DocID, exportedAt, contentHash); err != nil {
		writeErr(w, 500, "playbook indexed but failed to persist finding state: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "doc_id": res.DocID, "title": res.Title, "category": res.Category, "chunks": res.Chunks, "unchanged": res.Unchanged, "sanitized_preview": truncateUTF8(pb.Markdown, 500), "playbook_exported_at": rfc3339(exportedAt), "playbook_content_hash": contentHash})
}

func (s *Server) deleteFindingPlaybook(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadPlaybookFinding(w, r)
	if !ok {
		return
	}
	bin, err := s.resolveSecragIngestBin()
	if err != nil {
		writeErr(w, 503, "Knowledge Base indexer unavailable: "+err.Error())
		return
	}
	s.kbPlaybookMu.Lock()
	defer s.kbPlaybookMu.Unlock()
	var res struct {
		OK      bool   `json:"ok"`
		Deleted bool   `json:"deleted"`
		DocID   *int64 `json:"doc_id"`
	}
	if code, msg := s.execSecragCLI(bin, 60*time.Second, []string{"--delete-playbook", fmt.Sprintf("finding-%d.md", f.ID)}, &res, false, "secrag-ingest delete failed"); code != 0 {
		writeErr(w, code, msg)
		return
	}
	if !res.OK {
		writeErr(w, 500, "unexpected secrag-ingest output")
		return
	}
	if err := s.m.pg.ClearFindingPlaybookState(f.ID); err != nil {
		writeErr(w, 500, "failed to clear finding playbook state: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": res.Deleted, "doc_id": res.DocID})
}

func (s *Server) bulkExportFindingPlaybooks(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs   []int64 `json:"ids"`
		Force bool    `json:"force"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&body) != nil {
		writeErr(w, 400, "invalid JSON request body")
		return
	}
	seenIDs, ids := make(map[int64]struct{}, len(body.IDs)), make([]int64, 0, len(body.IDs))
	for _, id := range body.IDs {
		if _, ok := seenIDs[id]; id > 0 && !ok {
			seenIDs[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 || len(ids) > 100 {
		writeErr(w, 400, "ids must contain 1 to 100 finding ids")
		return
	}
	type bulkItemResult struct {
		ID        int64  `json:"id"`
		OK        bool   `json:"ok"`
		Status    string `json:"status"`
		DocID     int64  `json:"doc_id,omitempty"`
		Unchanged bool   `json:"unchanged,omitempty"`
		Error     string `json:"error,omitempty"`
	}
	type preparedItem struct {
		findingID            int64
		relPath, contentHash string
	}
	tmpDir, err := os.MkdirTemp("", "artex-playbooks-batch-*")
	if err != nil {
		writeErr(w, 500, "failed to create batch temp directory")
		return
	}
	defer os.RemoveAll(tmpDir)
	fetched, err := s.m.pg.ListFindingsForExport(db.FindingFilter{}, ids)
	if checkErr(w, err) {
		return
	}
	findingsByID := make(map[int64]*db.DBFinding, len(fetched))
	for _, f := range fetched {
		if f != nil {
			findingsByID[f.ID] = f
		}
	}
	resultsByID, taskCache := make(map[int64]bulkItemResult, len(ids)), make(map[int64][]string)
	prepared, manifest := make([]preparedItem, 0, len(ids)), make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		f := findingsByID[id]
		if f == nil {
			resultsByID[id] = bulkItemResult{ID: id, Status: "missing", Error: "finding not found"}
		} else if f.Status != db.FindingConfirmed && !body.Force {
			resultsByID[id] = bulkItemResult{ID: id, Status: "skipped", Error: "finding not confirmed"}
		} else if pb, err := sanitizeFindingToPlaybook(f, s.collectFindingTargetTermsWithCache(f, taskCache)); err != nil {
			resultsByID[id] = bulkItemResult{ID: id, Status: "error", Error: err.Error()}
		} else if fpath, err := writeTempPlaybookFile(tmpDir, fmt.Sprintf("finding-%d-*.md", id), pb.Markdown); err != nil {
			resultsByID[id] = bulkItemResult{ID: id, Status: "error", Error: err.Error()}
		} else {
			manifest = append(manifest, map[string]any{"path": fpath, "title": pb.Title, "category": pb.Category, "rel_path": pb.RelPath, "tags": pb.Tags})
			prepared = append(prepared, preparedItem{id, pb.RelPath, playbookContentHash(pb)})
		}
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
		// Hold kbPlaybookMu across CLI + DB update so concurrent DELETE cannot interleave.
		s.kbPlaybookMu.Lock()
		code, msg := s.execSecragCLI(bin, 180*time.Second, []string{"--add-playbooks-batch", manifestPath}, &cliOut, false, "secrag-ingest batch failed")
		if code == 0 && !cliOut.OK {
			code, msg = 500, "unexpected secrag-ingest batch output"
		}
		if code == 0 {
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
				} else if err := s.m.pg.SetFindingPlaybookState(p.findingID, rItem.DocID, now, p.contentHash); err != nil {
					resultsByID[p.findingID] = bulkItemResult{ID: p.findingID, Status: "error", Error: err.Error()}
				} else {
					st := "exported"
					if rItem.Unchanged {
						st = "unchanged"
					}
					resultsByID[p.findingID] = bulkItemResult{ID: p.findingID, OK: true, Status: st, DocID: rItem.DocID, Unchanged: rItem.Unchanged}
				}
			}
		}
		s.kbPlaybookMu.Unlock()
		if code != 0 {
			writeErr(w, code, msg)
			return
		}
	}
	counts, ordered := map[string]int{}, make([]bulkItemResult, 0, len(ids))
	for _, id := range ids {
		rItem, ok := resultsByID[id]
		if !ok {
			rItem = bulkItemResult{ID: id, Status: "error", Error: "missing from indexer output"}
		}
		ordered = append(ordered, rItem)
		counts[rItem.Status]++
	}
	failed := len(ordered) - counts["exported"] - counts["unchanged"] - counts["skipped"]
	writeJSON(w, 200, map[string]any{"ok": true, "exported": counts["exported"], "unchanged": counts["unchanged"], "skipped": counts["skipped"], "failed": failed, "results": ordered})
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
		if line := strings.TrimSpace(lines[i]); len(line) > 0 && line[0] == '{' {
			if json.Unmarshal([]byte(line), &payload) == nil && strings.TrimSpace(payload.Error) != "" {
				return strings.TrimSpace(payload.Error)
			}
		}
	}
	return truncateUTF8(raw, 400)
}
