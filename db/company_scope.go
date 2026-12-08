package db

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// ParsedScope is one parsed asset-scope entry (kind: domain | ip | cidr | icp | keyword).
type ParsedScope struct {
	Kind, Domain, Net, Value, Raw string
}

// ScopeInput is the structured API form for a company scope rule.
type ScopeInput struct {
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value"`
}

// NormalizeICP removes every Unicode whitespace character and folds case.
func NormalizeICP(value string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(value)))
}

func normalizeKeyword(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(value), " "))
}

func looksLikeIPAddress(value string) bool {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
		return false
	}
	if strings.Count(value, ":") >= 2 {
		validSegments := 0
		for _, part := range strings.Split(value, ":") {
			if part == "" {
				if validSegments > 0 || strings.HasPrefix(value, "::") {
					return true
				}
				continue
			}
			if len(part) > 4 {
				return false
			}
			for _, r := range part {
				if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
					return false
				}
			}
			validSegments++
			if validSegments >= 2 {
				return true
			}
		}
		return false
	}
	if !strings.Contains(value, ".") {
		return false
	}
	for _, r := range value {
		if r != '.' && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// ParseScopeInput validates an explicitly typed rule (empty Kind auto-classifies).
func ParseScopeInput(input ScopeInput) (ParsedScope, error) {
	kind, raw := strings.ToLower(strings.TrimSpace(input.Kind)), strings.TrimSpace(input.Value)
	if kind == "" {
		return ParseAutoScopeLine(raw)
	}
	switch kind {
	case "domain", "ip", "cidr":
		rule, err := ParseScopeLine(raw)
		if err != nil {
			return rule, err
		}
		if rule.Kind != kind {
			return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("%q is not a valid %s scope", raw, kind)
		}
		return rule, nil
	case "icp":
		value := NormalizeICP(raw)
		if value == "" {
			return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("ICP must not be empty")
		}
		return ParsedScope{Kind: kind, Value: value, Raw: raw}, nil
	case "keyword":
		value := normalizeKeyword(raw)
		if value == "" {
			return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("company keyword must not be empty")
		}
		return ParsedScope{Kind: kind, Value: value, Raw: raw}, nil
	default:
		return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("unsupported scope kind: %s", kind)
	}
}

// ParseAutoScopeLine classifies one untyped textarea line.
func ParseAutoScopeLine(line string) (ParsedScope, error) {
	raw := strings.TrimSpace(line)
	if raw == "" {
		return ParsedScope{}, fmt.Errorf("empty line")
	}
	if _, _, err := net.ParseCIDR(raw); err == nil {
		return ParseScopeLine(raw)
	}
	if net.ParseIP(raw) != nil {
		return ParseScopeLine(raw)
	}
	if slash := strings.LastIndexByte(raw, '/'); slash > 0 {
		addr := strings.TrimSpace(raw[:slash])
		if net.ParseIP(addr) != nil || looksLikeIPAddress(addr) {
			return ParsedScope{Raw: raw}, fmt.Errorf("invalid CIDR: %s", raw)
		}
	}
	if looksLikeIPAddress(raw) {
		return ParsedScope{Raw: raw}, fmt.Errorf("invalid IP: %s", raw)
	}
	if strings.Contains(raw, "://") || (strings.Contains(raw, ".") && strings.IndexFunc(raw, unicode.IsSpace) < 0) {
		return ParseScopeLine(raw)
	}
	lower := strings.ToLower(raw)
	if !strings.ContainsAny(raw, ".\uff0e\u3002") && (strings.Contains(lower, "icp") || strings.Contains(lower, "filing")) {
		return ParseScopeInput(ScopeInput{Kind: "icp", Value: raw})
	}
	return ParseScopeInput(ScopeInput{Kind: "keyword", Value: raw})
}

func scopeHostname(raw string) (string, error) {
	candidate := strings.TrimSpace(raw)
	if candidate == "" {
		return "", fmt.Errorf("hostname is empty")
	}
	if strings.HasPrefix(candidate, "//") {
		candidate = "http:" + candidate
	} else if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.Host == "" {
		if err == nil {
			err = fmt.Errorf("missing hostname")
		}
		return "", err
	}
	host := strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), ".")
	if host == "" {
		return "", fmt.Errorf("hostname is empty")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if host, err = idna.Lookup.ToASCII(host); err != nil {
		return "", err
	}
	host = strings.ToLower(host)
	if len(host) > 253 {
		return "", fmt.Errorf("domain exceeds 253 characters")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain needs at least two labels")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain label")
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return "", fmt.Errorf("domain contains invalid characters")
			}
		}
	}
	return host, nil
}

func singleIPScope(ip net.IP, raw string) ParsedScope {
	mask := "/128"
	if ip.To4() != nil {
		mask = "/32"
	}
	return ParsedScope{Kind: "ip", Net: ip.String() + mask, Raw: raw}
}

// ParseScopeLine classifies and validates one scope line (root domain / IP / CIDR).
func ParseScopeLine(line string) (ParsedScope, error) {
	raw := strings.TrimSpace(line)
	r := ParsedScope{Raw: raw}
	if raw == "" {
		return r, fmt.Errorf("empty line")
	}
	if _, ipnet, err := net.ParseCIDR(raw); err == nil {
		ones, bits := ipnet.Mask.Size()
		if bits == 32 && ones < 16 {
			return r, fmt.Errorf("network too broad (IPv4 requires >= /16): %s", raw)
		}
		if bits == 128 && ones < 32 {
			return r, fmt.Errorf("network too broad (IPv6 requires >= /32): %s", raw)
		}
		r.Kind, r.Net = "cidr", ipnet.String()
		return r, nil
	}
	if ip := net.ParseIP(raw); ip != nil {
		return singleIPScope(ip, raw), nil
	}
	host, err := scopeHostname(raw)
	if err != nil {
		return r, fmt.Errorf("not recognizable as a valid domain/IP/CIDR: %s", raw)
	}
	if ip := net.ParseIP(host); ip != nil {
		return singleIPScope(ip, raw), nil
	}
	if looksLikeIPAddress(host) {
		return r, fmt.Errorf("invalid IP: %s", raw)
	}
	if strings.Contains(raw, "-") && strings.Count(raw, ".") >= 6 {
		return r, fmt.Errorf("express IP ranges as CIDR (e.g. 1.2.3.0/24): %s", raw)
	}
	d := DomainKey(host)
	if suf, icann := publicsuffix.PublicSuffix(d); icann && suf == d {
		return r, fmt.Errorf("a bare TLD cannot be used as a scope: %s", raw)
	}
	r.Kind, r.Domain = "domain", d
	return r, nil
}
