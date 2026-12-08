package intercept

import (
	"net/netip"
	"testing"
)

func TestIsNonPublicAddrRanges(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.127.255.254",
		"0.0.0.0",
		"::1",
		"::",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:100.64.0.1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if !IsNonPublicAddr(addr) {
			t.Errorf("IsNonPublicAddr(%s) = false, want true", raw)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if IsNonPublicAddr(addr) {
			t.Errorf("IsNonPublicAddr(%s) = true, want false", raw)
		}
	}
}

func TestNormalizeTargetFailClosed(t *testing.T) {
	invalid := []string{
		"",
		"   ",
		"http://",
		"://missing-scheme",
		"http://:80",
		"http://evil.com\\@example.com",
		"example.com:0",
		"example.com:65536",
		"example.com:notaport",
		"[::1",
		"[::1]80",
		"192.168.1.0/99",
	}
	for _, raw := range invalid {
		if got, ok := NormalizeTarget(raw); ok {
			t.Errorf("NormalizeTarget(%q) = (%+v, true), want fail-closed (ok=false)", raw, got)
		}
	}

	// Obfuscated loopback representations must normalize to TargetIP 127.0.0.1.
	for _, raw := range []string{
		"http://0x7f000001/",
		"http://2130706433/",
		"http://[::ffff:127.0.0.1]:8080/",
	} {
		got, ok := NormalizeTarget(raw)
		if !ok || got.Kind != TargetIP || got.Host != "127.0.0.1" {
			t.Errorf("NormalizeTarget(%q) = (%+v, %v), want TargetIP 127.0.0.1", raw, got, ok)
		}
	}

	// Pure-Go normalization must accept valid public domains and public IP literals without live DNS.
	for _, tc := range []struct {
		raw  string
		kind string
		host string
	}{
		{"https://hooks.example.com/webhook", TargetDomain, "hooks.example.com"},
		{"http://93.184.216.34:8080/hook", TargetIP, "93.184.216.34"},
		{"https://[2606:2800:220:1:248:1893:25c8:1946]/hook", TargetIP, "2606:2800:220:1:248:1893:25c8:1946"},
	} {
		got, ok := NormalizeTarget(tc.raw)
		if !ok || got.Kind != tc.kind || got.Host != tc.host {
			t.Errorf("NormalizeTarget(%q) = (%+v, %v), want (%s, %s, true)", tc.raw, got, ok, tc.kind, tc.host)
		}
		if tc.kind == TargetIP {
			addr := netip.MustParseAddr(got.Host)
			if IsNonPublicAddr(addr) {
				t.Errorf("IsNonPublicAddr(%s) = true, want false for public IP literal", got.Host)
			}
		}
	}
}
