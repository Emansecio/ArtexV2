package db

import "testing"

func rule(kind, pattern string, enabled bool) AssetInterceptRule {
	return AssetInterceptRule{Kind: kind, Pattern: pattern, Enabled: enabled}
}

func TestMatchAssetInterceptRules(t *testing.T) {
	cases := []struct {
		name    string
		rules   []AssetInterceptRule
		domains []string
		ips     []string
		urls    []string
		want    bool
		wantVal string
	}{
		{"built-in fuzzy government domain hit", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
			[]string{"www.beijing.gov.cn"}, nil, nil, true, "www.beijing.gov.cn"},
		{"fuzzy education domain hit", []AssetInterceptRule{rule("fuzzy_domain", ".edu", true)},
			[]string{"mit.edu"}, nil, nil, true, "mit.edu"},
		{"exact domain hit is case-insensitive", []AssetInterceptRule{rule("exact_domain", "Example.com", true)},
			[]string{"example.com"}, nil, nil, true, "example.com"},
		{"exact domain does not hit subdomain", []AssetInterceptRule{rule("exact_domain", "example.com", true)},
			[]string{"a.example.com"}, nil, nil, false, ""},
		{"exact IP hit", []AssetInterceptRule{rule("exact_ip", "203.0.113.5", true)},
			nil, []string{"203.0.113.5"}, nil, true, "203.0.113.5"},
		{"fuzzy IP prefix hit", []AssetInterceptRule{rule("fuzzy_ip", "203.0.113.", true)},
			nil, []string{"203.0.113.99"}, nil, true, "203.0.113.99"},
		{"CIDR hit", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"192.168.5.20"}, nil, true, "192.168.5.20"},
		{"CIDR no hit", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"10.0.0.1"}, nil, false, ""},
		{"exact URL hit", []AssetInterceptRule{rule("exact_url", "https://a.gov.cn/login", true)},
			nil, nil, []string{"https://a.gov.cn/login"}, true, "https://a.gov.cn/login"},
		{"fuzzy URL hits path", []AssetInterceptRule{rule("fuzzy_url", "/admin", true)},
			nil, nil, []string{"https://x.com/admin/panel"}, true, "https://x.com/admin/panel"},
		{"disabled rule does not hit", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", false)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
		{"no rules no hit", nil, []string{"www.gov.cn"}, nil, nil, false, ""},
		{"empty pattern no hit", []AssetInterceptRule{rule("fuzzy_domain", "  ", true)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, val, ok := MatchAssetInterceptRules(c.rules, c.domains, c.ips, c.urls)
			if ok != c.want {
				t.Fatalf("hit = %v, want %v (rule=%+v)", ok, c.want, r)
			}
			if ok && val != c.wantVal {
				t.Fatalf("matched value = %q, want %q", val, c.wantVal)
			}
		})
	}
}

func TestEvaluateAssetGate(t *testing.T) {
	block := []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}
	allow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", true)}

	// 1. Interception rule hit → reject (interception reason takes priority).
	if d := EvaluateAssetGate(block, allow, []string{"www.gov.cn"}, nil, nil); d.Allowed {
		t.Fatal("hitting an interception rule should be rejected")
	}

	// 2. No interception hit, allow rules exist but do not match → reject (not allowed).
	d := EvaluateAssetGate(block, allow, []string{"foo.other.com"}, nil, nil)
	if d.Allowed {
		t.Fatal("having a whitelist without a match should be rejected")
	}
	if d.Reason == "" {
		t.Fatal("rejection should carry a reason")
	}

	// 3. No interception hit, allow rule hit → allow.
	if d := EvaluateAssetGate(block, allow, []string{"api.example.com"}, nil, nil); !d.Allowed {
		t.Fatal("hitting the whitelist should be allowed")
	}

	// 4. No allow rules (whitelist not enabled) → no interception hit means allow.
	if d := EvaluateAssetGate(block, nil, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("with no whitelist, missing the interception rules should be allowed")
	}

	// 5. All allow rules disabled → treated as whitelist not enabled, allow.
	disabledAllow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", false)}
	if d := EvaluateAssetGate(nil, disabledAllow, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("with the whitelist fully disabled, should be allowed")
	}

	// 6. Interception beats allow: the same target hits both → reject.
	if d := EvaluateAssetGate(
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]string{"www.gov.cn"}, nil, nil,
	); d.Allowed {
		t.Fatal("interception should take priority over allow")
	}
}

func TestAssetInterceptCandidates(t *testing.T) {
	// Service asset carrying only a URL: the host should be split out into the
	// domain candidates, so it can be hit by fuzzy_domain.
	a := &Asset{Type: "service", URL: "https://portal.beijing.gov.cn:8443/app"}
	domains, _, urls := a.interceptCandidates()
	if len(urls) != 1 || urls[0] != a.URL {
		t.Fatalf("urls = %v", urls)
	}
	found := false
	for _, d := range domains {
		if d == "portal.beijing.gov.cn" {
			found = true
		}
	}
	if !found {
		t.Fatalf("URL host was not split into domain candidates: %v", domains)
	}
	r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}, domains, nil, urls)
	if !ok {
		t.Fatalf("a government service asset with only a URL should be hit by fuzzy_domain, rule=%+v", r)
	}

	// When the URL host is an IP it should go into the IP candidates, matchable by CIDR.
	b := &Asset{Type: "service", URL: "http://10.1.2.3/x"}
	_, ips, _ := b.interceptCandidates()
	if r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("cidr", "10.0.0.0/8", true)}, nil, ips, nil); !ok {
		t.Fatalf("an IP in a URL should be hit by CIDR, ips=%v rule=%+v", ips, r)
	}
}

func TestAssetInterceptCanonicalization(t *testing.T) {
	domainCases := []struct {
		name    string
		rule    AssetInterceptRule
		domains []string
		want    bool
	}{
		{"exact_domain unicode rule matches punycode candidate", rule("exact_domain", "münchen.de", true), []string{"xn--mnchen-3ya.de"}, true},
		{"exact_domain punycode rule matches unicode uppercase trailing dot", rule("exact_domain", "XN--MNCHEN-3YA.DE.", true), []string{"  MÜNCHEN.DE.  "}, true},
		{"exact_domain unicode ideographic dot matches punycode", rule("exact_domain", "bücher.example", true), []string{"xn--bcher-kva.example。"}, true},
		{"fuzzy_domain trailing dot in pattern matches canonical", rule("fuzzy_domain", ".gov.cn.", true), []string{"www.beijing.gov.cn"}, true},
		{"fuzzy_domain unicode rule matches punycode subdomain", rule("fuzzy_domain", ".münchen.de", true), []string{"api.xn--mnchen-3ya.de"}, true},
		{"fuzzy_domain punycode rule matches unicode uppercase", rule("fuzzy_domain", "xn--bcher-kva.example.", true), []string{"SHOP.BÜCHER.EXAMPLE."}, true},
		{"fuzzy_domain non-matching unicode", rule("fuzzy_domain", ".münchen.de", true), []string{"api.berlin.de"}, false},
	}
	for _, tc := range domainCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{tc.rule}, tc.domains, nil, nil)
			if ok != tc.want {
				t.Fatalf("MatchAssetInterceptRules = %v, want %v", ok, tc.want)
			}
			cs := CompileAssetInterceptRules([]AssetInterceptRule{tc.rule})
			if got := cs.MatchAny(tc.domains, nil, nil); got != tc.want {
				t.Fatalf("MatchAny = %v, want %v", got, tc.want)
			}
		})
	}

	ipCases := []struct {
		name string
		rule AssetInterceptRule
		ips  []string
		want bool
	}{
		{"fuzzy_ip v4-mapped rule matches canonical v4", rule("fuzzy_ip", "::ffff:127.0.0.1", true), []string{"127.0.0.1"}, true},
		{"fuzzy_ip v4 prefix rule matches v4-mapped target", rule("fuzzy_ip", "127.0.0.", true), []string{"::ffff:127.0.0.1"}, true},
		{"fuzzy_ip uppercase compressed v6 matches expanded target", rule("fuzzy_ip", "2001:DB8::1", true), []string{"2001:0db8:0000:0000:0000:0000:0000:0001"}, true},
		{"fuzzy_ip expanded v6 rule matches compressed target", rule("fuzzy_ip", "2001:0DB8:0000:0000:0000:0000:0000:0001", true), []string{"2001:db8::1"}, true},
		{"fuzzy_ip v6 prefix uppercase matches canonical v6", rule("fuzzy_ip", "2001:DB8:", true), []string{"2001:0db8::42"}, true},
		{"fuzzy_ip v4-mapped prefix uppercase matches uppercase target", rule("fuzzy_ip", "::FFFF:192.0.2.", true), []string{"::ffff:192.0.2.9"}, true},
		{"fuzzy_ip non-matching", rule("fuzzy_ip", "::ffff:127.0.0.1", true), []string{"127.0.0.2"}, false},
	}
	for _, tc := range ipCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{tc.rule}, nil, tc.ips, nil)
			if ok != tc.want {
				t.Fatalf("MatchAssetInterceptRules = %v, want %v", ok, tc.want)
			}
			cs := CompileAssetInterceptRules([]AssetInterceptRule{tc.rule})
			if got := cs.MatchAny(nil, tc.ips, nil); got != tc.want {
				t.Fatalf("MatchAny = %v, want %v", got, tc.want)
			}
		})
	}

	// EvaluateAssetGate fast-path (single domain + block + allow) must honor IDN and fuzzy_ip canonicalization.
	block := []AssetInterceptRule{
		rule("fuzzy_domain", ".münchen.de", true),
		rule("fuzzy_ip", "::ffff:127.0.0.1", true),
	}
	allow := []AssetInterceptRule{
		rule("exact_domain", "bücher.example", true),
		rule("fuzzy_ip", "2001:DB8::1", true),
	}
	if d := EvaluateAssetGate(block, allow, []string{"api.xn--mnchen-3ya.de"}, nil, nil); d.Allowed {
		t.Fatal("fast-path block IDN domain should reject")
	}
	if d := EvaluateAssetGate(block, allow, []string{"xn--bcher-kva.example."}, []string{"127.0.0.1"}, nil); d.Allowed {
		t.Fatal("fast-path block fuzzy_ip ::ffff:127.0.0.1 should reject 127.0.0.1")
	}
	if d := EvaluateAssetGate(block, allow, []string{"BÜCHER.EXAMPLE."}, nil, nil); !d.Allowed {
		t.Fatalf("fast-path allow IDN domain should allow: %+v", d)
	}
	if d := EvaluateAssetGate(block, allow, []string{"other.example"}, []string{"2001:0db8::1"}, nil); !d.Allowed {
		t.Fatalf("fast-path allow canonicalized fuzzy_ip should allow: %+v", d)
	}
}
