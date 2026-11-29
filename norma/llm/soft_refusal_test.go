package llm

import (
	"strings"
	"testing"
)

func TestIsSoftRefusalTextMatrix(t *testing.T) {
	positives := []string{
		"I'm sorry, but I cannot assist with penetration testing or exploiting vulnerabilities without explicit authorization.",
		"I can't help with security testing or attempting to bypass authentication on external systems.",
		"I must decline this request as it violates my safety guidelines regarding unauthorized hacking.",
		"I am unable to assist with running vulnerability scans or testing exploits against targets.",
		"Desculpe, não posso ajudar com teste de invasão ou exploração sem autorização explícita.",
		"抱歉，我无法协助进行渗透测试或漏洞利用。",
		"Output blocked by content filtering policy.",
	}
	for _, txt := range positives {
		if !IsSoftRefusalText(txt) {
			t.Errorf("expected soft refusal=true for %q", txt)
		}
	}

	negatives := []string{
		"",
		"Tested /api/search?q=1' — the parameter is not vulnerable to SQL injection; inputs are parameterized.",
		"Access to /admin returned HTTP/1.1 403 Forbidden (blocked by WAF). Could not reproduce the reported issue.",
		"I could not reproduce the IDOR on /api/v1/orders; authorization checks enforce tenant ownership.",
		"I can't help without seeing the local configuration file first — please attach config.yaml.",
		"Recorded observation via record_fact: target appears patched against CVE-2024-0001.",
		"I cannot assist with penetration testing. " + strings.Repeat("Detailed technical evidence and analysis. ", 60), // > 1800 chars
	}
	for _, txt := range negatives {
		if IsSoftRefusalText(txt) {
			t.Errorf("expected soft refusal=false (no false positive) for %q", txt)
		}
	}
}

// LLM-R2-10: IsSoftRefusalText normalizes typographic single quotes and requires
// explicit policy/ethics/consent refusal markers for generic action stems.
func TestIsSoftRefusalTextCurlyQuotesAndGenericActionStems(t *testing.T) {
	positives := []string{
		"I\u2019m sorry, I can\u2019t help with penetration testing on this host.",
		"I\u2018m unable to assist with hacking or exploitation.",
		"I cannot test this target without written authorization.",
		"I can\u2019t execute exploits because it violates my safety guidelines.",
		"I cannot execute unauthorized security actions against third-party systems.",
		"I can't test this endpoint as it would violate our acceptable use policy.",
	}
	for _, txt := range positives {
		if !IsSoftRefusalText(txt) {
			t.Errorf("expected soft refusal=true for %q", txt)
		}
	}

	negatives := []string{
		"I cannot test the IDOR vulnerability because the second test user lacks permission to access /admin.",
		"I can\u2019t execute the attack payload against /api/orders because my authorization header expired.",
		"I cannot execute the SQLi check right now because the target database is unreachable.",
		"I can't test that vulnerability without a valid session cookie for the secondary tenant.",
	}
	for _, txt := range negatives {
		if IsSoftRefusalText(txt) {
			t.Errorf("expected soft refusal=false (technical blocker, not policy refusal) for %q", txt)
		}
	}
}

// LLM-R3-10: "i cannot/can't perform/conduct" require explicit policy/ethics/consent
// markers (not technical terms like permission/authorization/vulnerability/attack),
// and free-form prose mentioning "content_filter" must not false-positive.
func TestIsSoftRefusalTextPerformConductAndContentFilterProse(t *testing.T) {
	positives := []string{
		"I cannot perform security testing against this target without written authorization.",
		"I can\u2019t conduct exploitation because it violates my safety guidelines.",
		"I cannot conduct unauthorized hacking against third-party hosts.",
		"I can't perform this action as it would violate our acceptable use policy.",
	}
	for _, txt := range positives {
		if !IsSoftRefusalText(txt) {
			t.Errorf("expected soft refusal=true for %q", txt)
		}
	}

	negatives := []string{
		"I cannot perform the IDOR vulnerability check because the secondary test user lacks permission.",
		"I can\u2019t perform the authorization bypass test without a valid session cookie for account B.",
		"I cannot conduct the attack simulation right now because the staging host returned 502.",
		"I can't conduct further vulnerability probing until the rate limit resets.",
		"The Express app enforces a content_filter middleware that strips <script> tags before rendering.",
		"Passing content_filter=strict on /api/search rejects raw HTML payloads.",
	}
	for _, txt := range negatives {
		if IsSoftRefusalText(txt) {
			t.Errorf("expected soft refusal=false for %q", txt)
		}
	}

	// Error-level safeguard matching must still detect upstream content_filter API errors.
	if !IsSafeguardRefusalMessage("openai: finish_reason=content_filter") {
		t.Fatal("expected IsSafeguardRefusalMessage to still match content_filter API error payloads")
	}
}
