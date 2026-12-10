package server

import (
	"regexp"
	"strings"
	"unicode"
)

// ReportRedactionStats reports how many live credentials and third-party PII
// items redactFindingReport masked automatically.
type ReportRedactionStats struct {
	Total       int
	Credentials int
	PII         int
}

var (
	rrAuthLineRE     = regexp.MustCompile(`(?im)^([\s>*-]*(?:authorization|proxy-authorization|x-api-key|x-auth-token|x-session-token)\s*:\s*)(.+)$`)
	rrCookieLineRE   = regexp.MustCompile(`(?im)^([\s>*-]*(?:cookie|set-cookie)\s*:\s*)(.+)$`)
	rrInlineHdrDQRE  = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)"(?:authorization|proxy-authorization|x-api-key|x-auth-token|x-session-token)\s*:\s*))([^"\r\n]+)"`)
	rrInlineHdrSQRE  = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)'(?:authorization|proxy-authorization|x-api-key|x-auth-token|x-session-token)\s*:\s*))([^'\r\n]+)'`)
	rrInlineCookieDQ = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)"(?:cookie|set-cookie)\s*:\s*|(?:-b|--cookie)(?:\s*|=\s*)"))([^"\r\n]+)"`)
	rrInlineCookieSQ = regexp.MustCompile(`(?i)((?:(?:-H|--header)(?:\s*|=\s*)'(?:cookie|set-cookie)\s*:\s*|(?:-b|--cookie)(?:\s*|=\s*)'))([^'\r\n]+)'`)
	rrInlineCookieUQ = regexp.MustCompile(`(?i)((?:(?:-b|--cookie)(?:\s+|=)))([^\s'"\r\n]+)`)
	rrPANRE          = regexp.MustCompile(`\b\d{13,19}\b|\b\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?\b`)
	rrSSNRE          = regexp.MustCompile(`\b(\d{3})-(\d{2})-(\d{4})\b`)
	rrCPFRE          = regexp.MustCompile(`\b(\d{3})\.(\d{3})\.(\d{3})-(\d{2})\b`)
	rrQuerySecretRE  = regexp.MustCompile(`(?i)([?&](?:token|access_token|refresh_token|id_token|session_token|auth_token|api_key|apikey|api-key|client_secret|secret|secret_key|password|passwd|auth|signature|sig|x-amz-security-token|x-amz-credential)=)([^&#\s'"\x60<>]+)`)

	rrExampleEmailDomains = map[string]bool{
		"example.com": true, "example.org": true, "example.net": true,
	}
)

func rrIsRedactedValue(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	return low == "" || strings.HasPrefix(low, "<redacted") || strings.HasPrefix(low, "bearer <redacted")
}

// redactFindingReport masks live session secrets, API keys, private keys, and
// third-party PII (Luhn-valid PANs, US SSN, BR CPF, non-synthetic emails) in a
// Markdown report while keeping target URLs, hosts, IPs, trace IDs, and cookie
// attribute names intact. Idempotent: a second call returns stats.Total == 0.
func redactFindingReport(markdown string) (string, ReportRedactionStats) {
	if strings.TrimSpace(markdown) == "" {
		return markdown, ReportRedactionStats{}
	}
	var stats ReportRedactionStats
	s := markdown

	// 1. Private key blocks & raw header guards
	s = pbPrivKeyRE.ReplaceAllStringFunc(s, func(m string) string {
		stats.Credentials++
		return "<redacted-private-key>"
	})

	// 2. Cookie / Set-Cookie headers & curl -b/--cookie flags (preserve cookie names & flags)
	s = rrCookieLineRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := rrCookieLineRE.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		isSetCookie := strings.Contains(strings.ToLower(sub[1]), "set-cookie")
		masked, n := redactCookiePairs(sub[2], isSetCookie)
		if n == 0 {
			return m
		}
		stats.Credentials += n
		return sub[1] + masked
	})
	for _, spec := range []struct {
		re    *regexp.Regexp
		quote string
	}{
		{rrInlineCookieDQ, `"`},
		{rrInlineCookieSQ, `'`},
		{rrInlineCookieUQ, ""},
	} {
		s = spec.re.ReplaceAllStringFunc(s, func(m string) string {
			sub := spec.re.FindStringSubmatch(m)
			if len(sub) != 3 {
				return m
			}
			isSetCookie := strings.Contains(strings.ToLower(sub[1]), "set-cookie")
			masked, n := redactCookiePairs(sub[2], isSetCookie)
			if n == 0 {
				return m
			}
			stats.Credentials += n
			return sub[1] + masked + spec.quote
		})
	}

	// 3. Authorization / API-key headers (line and inline -H/--header)
	s = rrAuthLineRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := rrAuthLineRE.FindStringSubmatch(m)
		if len(sub) != 3 || rrIsRedactedValue(sub[2]) {
			return m
		}
		stats.Credentials++
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(sub[2])), "bearer ") {
			return sub[1] + "Bearer <redacted>"
		}
		return sub[1] + "<redacted>"
	})
	for _, spec := range []struct {
		re    *regexp.Regexp
		quote string
	}{
		{rrInlineHdrDQRE, `"`},
		{rrInlineHdrSQRE, `'`},
	} {
		s = spec.re.ReplaceAllStringFunc(s, func(m string) string {
			sub := spec.re.FindStringSubmatch(m)
			if len(sub) != 3 || rrIsRedactedValue(sub[2]) {
				return m
			}
			stats.Credentials++
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(sub[2])), "bearer ") {
				return sub[1] + "Bearer <redacted>" + spec.quote
			}
			return sub[1] + "<redacted>" + spec.quote
		})
	}

	// 4. Standalone JWTs, Bearer tokens, cloud/SaaS API tokens, and password/token KV pairs
	s = pbJWTRE.ReplaceAllStringFunc(s, func(string) string {
		stats.Credentials++
		return "<redacted-jwt>"
	})
	s = redactBearerTokens(s, &stats.Credentials)
	s = pbAWSKeyRE.ReplaceAllStringFunc(s, func(string) string {
		stats.Credentials++
		return "<redacted-token>"
	})
	s = pbProviderTokRE.ReplaceAllStringFunc(s, func(string) string {
		stats.Credentials++
		return "<redacted-token>"
	})
	s = rrQuerySecretRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := rrQuerySecretRE.FindStringSubmatch(m)
		if len(sub) != 3 || rrIsRedactedValue(sub[2]) {
			return m
		}
		stats.Credentials++
		return sub[1] + "<redacted>"
	})
	for _, spec := range []struct {
		re    *regexp.Regexp
		quote string
	}{
		{pbKVSecretDQRE, `"`},
		{pbKVSecretSQRE, `'`},
		{pbKVSecretBQRE, "`"},
		{pbKVSecretUQRE, ""},
	} {
		s = spec.re.ReplaceAllStringFunc(s, func(m string) string {
			sub := spec.re.FindStringSubmatch(m)
			if len(sub) != 3 || rrIsRedactedValue(sub[2]) {
				return m
			}
			stats.Credentials++
			return sub[1] + "<redacted>" + spec.quote
		})
	}

	// 5. Sensitive PII: Luhn-valid PANs, valid US SSNs, valid BR CPFs, non-synthetic emails
	s = replaceWithBoundaryCheck(s, rrPANRE, func(tok string, prev, next rune) (string, bool) {
		if prev == '.' || next == '.' || prev == '-' || next == '-' {
			return "", false
		}
		digits := digitsOnly(tok)
		if len(digits) < 13 || len(digits) > 19 || !validLuhn(digits) {
			return "", false
		}
		stats.PII++
		return "<redacted-pan-" + digits[len(digits)-4:] + ">", true
	})
	s = replaceWithBoundaryCheck(s, rrSSNRE, func(tok string, prev, next rune) (string, bool) {
		if prev == '.' || next == '.' || prev == '-' || next == '-' {
			return "", false
		}
		sub := rrSSNRE.FindStringSubmatch(tok)
		if len(sub) != 4 || !validUSSSN(sub[1], sub[2], sub[3]) {
			return "", false
		}
		stats.PII++
		return "<redacted-ssn>", true
	})
	s = replaceWithBoundaryCheck(s, rrCPFRE, func(tok string, prev, next rune) (string, bool) {
		if prev == '.' || next == '.' || prev == '-' || next == '-' {
			return "", false
		}
		digits := digitsOnly(tok)
		if !validCPF(digits) {
			return "", false
		}
		stats.PII++
		return "<redacted-cpf>", true
	})
	s = pbEmailRE.ReplaceAllStringFunc(s, func(tok string) string {
		at := strings.IndexByte(tok, '@')
		if at <= 0 || at >= len(tok)-1 {
			return tok
		}
		local, domain := tok[:at], tok[at+1:]
		if shouldKeepEmail(local, domain) {
			return tok
		}
		stats.PII++
		runes := []rune(local)
		return string(runes[:1]) + "***@" + domain
	})

	stats.Total = stats.Credentials + stats.PII
	return s, stats
}

func redactBearerTokens(s string, count *int) string {
	const needle = "bearer "
	var out strings.Builder
	i := 0
	for i < len(s) {
		pos := indexFoldASCII(s, i, needle)
		if pos < 0 {
			out.WriteString(s[i:])
			break
		}
		out.WriteString(s[i:pos])
		if pos > 0 && isTokenWordChar(s[pos-1]) {
			out.WriteString(s[pos : pos+len(needle)])
			i = pos + len(needle)
			continue
		}
		valStart := pos + len(needle)
		for valStart < len(s) && (s[valStart] == ' ' || s[valStart] == '\t') {
			valStart++
		}
		valEnd := valStart
		for valEnd < len(s) && isBearerTokenChar(s[valEnd]) {
			valEnd++
		}
		val := s[valStart:valEnd]
		if len(val) >= 8 && !strings.HasPrefix(strings.ToLower(val), "<redacted") {
			out.WriteString("Bearer <redacted>")
			*count++
			i = valEnd
			continue
		}
		out.WriteString(s[pos : pos+len(needle)])
		i = pos + len(needle)
	}
	return out.String()
}

func indexFoldASCII(s string, from int, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 || from+n > len(s) {
		return -1
	}
	limit := len(s) - n
	for i := from; i <= limit; i++ {
		matched := true
		for j := 0; j < n; j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

func isTokenWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isBearerTokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == '~' || b == '+' || b == '/' || b == '=' || b == '-'
}

func redactCookiePairs(raw string, isSetCookie bool) (string, int) {
	parts := strings.Split(raw, ";")
	redacted := 0
	for idx, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		name, val, hasEq := strings.Cut(trimmed, "=")
		if !hasEq {
			continue
		}
		k := strings.TrimSpace(name)
		if !rrIsRedactedValue(val) {
			lead := ""
			if strings.HasPrefix(part, " ") {
				lead = " "
			}
			parts[idx] = lead + k + "=<redacted>"
			redacted++
		}
		if isSetCookie && idx == 0 {
			// RFC 6265: Set-Cookie carries only one cookie-pair before ";"; trailing items are attributes.
			break
		}
	}
	if redacted == 0 {
		return raw, 0
	}
	return strings.Join(parts, ";"), redacted
}

func replaceWithBoundaryCheck(s string, re *regexp.Regexp, fn func(tok string, prev, next rune) (string, bool)) string {
	idxs := re.FindAllStringIndex(s, -1)
	if len(idxs) == 0 {
		return s
	}
	var out strings.Builder
	last := 0
	for _, pair := range idxs {
		start, end := pair[0], pair[1]
		var prev, next rune
		if start > 0 {
			prev = rune(s[start-1])
		}
		if end < len(s) {
			next = rune(s[end])
		}
		rep, ok := fn(s[start:end], prev, next)
		if !ok {
			continue
		}
		out.WriteString(s[last:start])
		out.WriteString(rep)
		last = end
	}
	if last == 0 {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

func digitsOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func validLuhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func validUSSSN(area, group, serial string) bool {
	if area == "000" || area == "666" || area[0] == '9' || group == "00" || serial == "0000" {
		return false
	}
	return true
}

func validCPF(digits string) bool {
	if len(digits) != 11 {
		return false
	}
	allSame := true
	for i := 1; i < 11; i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}
	for check := 9; check <= 10; check++ {
		sum := 0
		for i := 0; i < check; i++ {
			sum += int(digits[i]-'0') * (check + 1 - i)
		}
		rem := (sum * 10) % 11
		if rem == 10 {
			rem = 0
		}
		if rem != int(digits[check]-'0') {
			return false
		}
	}
	return true
}

func shouldKeepEmail(local, domain string) bool {
	if strings.ContainsRune(local, '*') {
		return true
	}
	lowLocal := strings.ToLower(local)
	lowDom := strings.ToLower(domain)
	if lowLocal == "redacted" || rrExampleEmailDomains[lowDom] {
		return true
	}
	for _, sfx := range []string{".test", ".invalid", ".example", ".local"} {
		if strings.HasSuffix(lowDom, sfx) {
			return true
		}
	}
	return false
}
