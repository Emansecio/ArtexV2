package analyzer

import (
	"bytes"
	"math"
	"regexp"
	"strings"
)

type secretRule struct {
	id, name string
	re       *regexp.Regexp
	severity Severity
	anchors  [][]byte // at least one literal must appear in body before running re
}

var tier1SecretRules = []secretRule{
	{"secret_aws_access_key", "AWS Access Key ID", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), SeverityHigh, [][]byte{[]byte("AKIA"), []byte("ASIA")}},
	{"secret_github_token", "GitHub Token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`), SeverityHigh, [][]byte{[]byte("ghp_"), []byte("gho_"), []byte("ghu_"), []byte("ghs_"), []byte("github_pat_")}},
	{"secret_stripe_live", "Stripe Secret Key", regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b`), SeverityHigh, [][]byte{[]byte("sk_live_"), []byte("rk_live_")}},
	{"secret_slack_token", "Slack Token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{16,}\b`), SeverityHigh, [][]byte{[]byte("xox")}},
	{"secret_google_api_key", "Google API Key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`), SeverityHigh, [][]byte{[]byte("AIza")}},
	{"secret_private_key", "PEM Private Key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----`), SeverityHigh, [][]byte{[]byte("PRIVATE KEY-----")}},
	{"secret_dsn_credentials", "Connection URI with Credentials", regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[A-Za-z0-9._-]+:[^@\s"']{6,}@[^\s"']+`), SeverityHigh, [][]byte{[]byte("://")}},
}

var dsnSchemeAnchors = [][]byte{
	[]byte("postgres://"), []byte("postgresql://"), []byte("mysql://"),
	[]byte("mongodb://"), []byte("mongodb+srv://"), []byte("redis://"), []byte("amqp://"),
}

func hasAnyBytes(body []byte, anchors [][]byte) bool {
	for _, a := range anchors {
		if bytes.Contains(body, a) {
			return true
		}
	}
	return false
}

func hasSuffixFoldASCII(b []byte, end int, lower string) bool {
	start := end - len(lower)
	if start < 0 {
		return false
	}
	for i := 0; i < len(lower); i++ {
		if (b[start+i] | 0x20) != lower[i] {
			return false
		}
	}
	return true
}

// hasTier2Keyword scans body once with zero allocations for any tier2AssignRE keyword stem.
func hasTier2Keyword(b []byte) bool {
	n := len(b)
	for i := 0; i < n; i++ {
		switch b[i] | 0x20 {
		case 'c':
			if i >= 2 && i+3 < n && (b[i-2]|0x20) == 's' && (b[i-1]|0x20) == 'e' && (b[i+1]|0x20) == 'r' && (b[i+2]|0x20) == 'e' && (b[i+3]|0x20) == 't' {
				return true
			}
		case 'k':
			if i+2 < n && (b[i+1]|0x20) == 'e' && (b[i+2]|0x20) == 'y' {
				end := i
				if end > 0 && b[end-1] == '_' {
					end--
				}
				if hasSuffixFoldASCII(b, end, "api") || hasSuffixFoldASCII(b, end, "private") || hasSuffixFoldASCII(b, end, "signing") {
					return true
				}
			}
			if i >= 2 && i+2 < n && (b[i-2]|0x20) == 't' && (b[i-1]|0x20) == 'o' && (b[i+1]|0x20) == 'e' && (b[i+2]|0x20) == 'n' {
				end := i - 2
				if end > 0 && b[end-1] == '_' {
					end--
				}
				if hasSuffixFoldASCII(b, end, "access") || hasSuffixFoldASCII(b, end, "auth") {
					return true
				}
			}
		case 'b':
			if i >= 1 && (b[i-1]|0x20) == 'd' {
				j := i + 1
				if j < n && b[j] == '_' {
					j++
				}
				if j+3 < n && (b[j]|0x20) == 'p' && (b[j+1]|0x20) == 'a' && (b[j+2]|0x20) == 's' && (b[j+3]|0x20) == 's' {
					return true
				}
			}
		}
	}
	return false
}

var (
	tier2AssignRE      = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:secret|api_?key|private_?key|client_?secret|access_?token|db_?pass(?:word)?|auth_?token|signing_?key)[a-z0-9_.-]*)["']?\s*[:=]\s*["']([^\s"']{20,160})["']`)
	secretPlaceholders = []string{
		"example", "placeholder", "your_api_key", "your-key", "changeme",
		"dummy", "sample", "test_key", "fake", "localhost", "127.0.0.1",
		"xxxxxxxx", "00000000", "pk_live_", "pk_test_", "undefined",
	}
)

// scanSecrets runs Tier-1 format checks and optional Tier-2 key+entropy checks.
// Raw secret material is ALWAYS redacted via redactSecret before returning.
func scanSecrets(body []byte, tier2Enabled bool) []Signal {
	if len(body) == 0 {
		return nil
	}
	var out []Signal
	var seenRule map[string]bool
	markRule := func(id string) bool {
		if seenRule == nil {
			seenRule = make(map[string]bool, 4)
		}
		if seenRule[id] {
			return false
		}
		seenRule[id] = true
		return true
	}

	for _, rule := range tier1SecretRules {
		if !hasAnyBytes(body, rule.anchors) || (rule.id == "secret_dsn_credentials" && !hasAnyBytes(body, dsnSchemeAnchors)) {
			continue
		}
		for _, loc := range rule.re.FindAllIndex(body, 4) {
			match := string(body[loc[0]:loc[1]])
			if isPlaceholderSecret(match) || (strings.HasPrefix(match, "AKIA") && strings.Contains(match, "EXAMPLE")) || !markRule(rule.id) {
				continue
			}
			out = append(out, Signal{
				RuleID: rule.id, Category: "secret_exposure", Severity: rule.severity,
				Title:           rule.name + " exposed in response",
				Detail:          "High-confidence credential pattern matched in passive traffic; validate sensitivity and scope.",
				EvidencePreview: redactSecret(match),
			})
		}
	}

	if !tier2Enabled || !hasTier2Keyword(body) {
		return out
	}
	for _, m := range tier2AssignRE.FindAllSubmatch(body, 12) {
		if len(m) < 3 {
			continue
		}
		keyName, val := string(m[1]), string(m[2])
		if isPlaceholderSecret(val) || isPlaceholderSecret(keyName) || isHexBuildHash(val) || shannonEntropy(val) < 4.2 {
			continue
		}
		const ruleID = "secret_high_entropy_assignment"
		if !markRule(ruleID) {
			continue
		}
		out = append(out, Signal{
			RuleID: ruleID, Category: "secret_exposure", Severity: SeverityMedium,
			Title:           "High-entropy credential assignment (" + keyName + ")",
			Detail:          "Sensitive identifier assigned a high-entropy value; confirm whether this credential grants access.",
			EvidencePreview: keyName + "=" + redactSecret(val),
		})
	}
	return out
}

func isPlaceholderSecret(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return low == "" || hasAnySubstr(low, secretPlaceholders)
}

func isHexBuildHash(s string) bool {
	if len(s) != 32 && len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n, ent := float64(len(s)), 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			ent -= p * math.Log2(p)
		}
	}
	return ent
}

func redactSecret(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) <= 10 {
		if len(s) <= 2 {
			return "***"
		}
		return s[:2] + "..." + s[len(s)-2:]
	}
	if strings.HasPrefix(s, "-----BEGIN ") {
		return s[:min(32, len(s))] + "...[REDACTED_PEM]"
	}
	if idx := strings.Index(s, "://"); idx > 0 {
		if at := strings.Index(s[idx+3:], "@"); at >= 0 {
			return s[:idx+3] + "***:***@" + s[idx+3+at+1:]
		}
	}
	return s[:6] + "..." + s[len(s)-4:]
}
