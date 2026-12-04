package analyzer

import (
	"math"
	"regexp"
	"strings"
)

type secretRule struct {
	id       string
	name     string
	re       *regexp.Regexp
	severity Severity
}

var tier1SecretRules = []secretRule{
	{id: "secret_aws_access_key", name: "AWS Access Key ID", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), severity: SeverityHigh},
	{id: "secret_github_token", name: "GitHub Token", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`), severity: SeverityHigh},
	{id: "secret_stripe_live", name: "Stripe Secret Key", re: regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b`), severity: SeverityHigh},
	{id: "secret_slack_token", name: "Slack Token", re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{16,}\b`), severity: SeverityHigh},
	{id: "secret_google_api_key", name: "Google API Key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`), severity: SeverityHigh},
	{id: "secret_private_key", name: "PEM Private Key", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----`), severity: SeverityHigh},
	{id: "secret_dsn_credentials", name: "Connection URI with Credentials", re: regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[A-Za-z0-9._-]+:[^@\s"']{6,}@[^\s"']+`), severity: SeverityHigh},
}

var tier2AssignRE = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:secret|api_?key|private_?key|client_?secret|access_?token|db_?pass(?:word)?|auth_?token|signing_?key)[a-z0-9_.-]*)["']?\s*[:=]\s*["']([^\s"']{20,160})["']`)

var secretPlaceholders = []string{
	"example", "placeholder", "your_api_key", "your-key", "changeme",
	"dummy", "sample", "test_key", "fake", "localhost", "127.0.0.1",
	"xxxxxxxx", "00000000", "pk_live_", "pk_test_", "undefined",
}

// scanSecrets runs Tier-1 prefix/format secret detection across any response, and
// Tier-2 key+entropy detection when tier2Enabled is true (first-party JS/JSON/YAML).
// Raw secret material is ALWAYS redacted via redactSecret before returning.
func scanSecrets(body []byte, tier2Enabled bool) []Signal {
	if len(body) == 0 {
		return nil
	}
	text := string(body)
	var out []Signal
	seenRule := make(map[string]bool)

	for _, rule := range tier1SecretRules {
		locs := rule.re.FindAllStringIndex(text, 4)
		for _, loc := range locs {
			match := text[loc[0]:loc[1]]
			if isPlaceholderSecret(match) {
				continue
			}
			// Never trigger on AWS sample key AKIAIOSFODNN7EXAMPLE.
			if strings.HasPrefix(match, "AKIA") && strings.Contains(match, "EXAMPLE") {
				continue
			}
			if seenRule[rule.id] {
				continue
			}
			seenRule[rule.id] = true
			out = append(out, Signal{
				RuleID:          rule.id,
				Category:        "secret_exposure",
				Severity:        rule.severity,
				Title:           rule.name + " exposed in response",
				Detail:          "High-confidence credential pattern matched in passive traffic; validate sensitivity and scope.",
				EvidencePreview: redactSecret(match),
			})
		}
	}

	if !tier2Enabled {
		return out
	}

	matches := tier2AssignRE.FindAllStringSubmatch(text, 12)
	for _, m := range matches {
		if len(m) < 3 {
			continue
		}
		keyName, val := m[1], m[2]
		if isPlaceholderSecret(val) || isPlaceholderSecret(keyName) || isHexBuildHash(val) {
			continue
		}
		if shannonEntropy(val) < 4.2 {
			continue
		}
		ruleID := "secret_high_entropy_assignment"
		if seenRule[ruleID] {
			continue
		}
		seenRule[ruleID] = true
		out = append(out, Signal{
			RuleID:          ruleID,
			Category:        "secret_exposure",
			Severity:        SeverityMedium,
			Title:           "High-entropy credential assignment (" + keyName + ")",
			Detail:          "Sensitive identifier assigned a high-entropy value; confirm whether this credential grants access.",
			EvidencePreview: keyName + "=" + redactSecret(val),
		})
	}
	return out
}

func isPlaceholderSecret(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return true
	}
	for _, p := range secretPlaceholders {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

func isHexBuildHash(s string) bool {
	if len(s) != 32 && len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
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
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// redactSecret masks secret values so raw tokens never enter persistent stores or prompts.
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
			scheme := s[:idx+3]
			hostPart := s[idx+3+at+1:]
			return scheme + "***:***@" + hostPart
		}
	}
	return s[:6] + "..." + s[len(s)-4:]
}
