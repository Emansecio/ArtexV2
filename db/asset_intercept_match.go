package db

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/net/idna"
)

// Matching/enforcement layer for asset interception rules. asset_intercept.go only
// stores rules; this file matches a target asset's domain/IP/URL candidates against
// the enabled rules. Called by agent tools (add_intent, insert_assets) before
// dispatching an intent / inserting assets; a hit means rejection.

// AssetInterceptKindLabel returns the human-readable label for kind, used in
// explanatory messages to the agent.
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "Domain (exact)"
	case "exact_ip":
		return "IP (exact)"
	case "exact_url":
		return "URL (exact)"
	case "fuzzy_domain":
		return "Domain (fuzzy)"
	case "fuzzy_ip":
		return "IP (fuzzy)"
	case "fuzzy_url":
		return "URL (fuzzy)"
	case "cidr":
		return "CIDR range"
	}
	return kind
}

// Reason returns a readable hit reason, e.g.: Matched asset interception rule [Domain (fuzzy): .gov.cn] (note).
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("Matched asset interception rule [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += " (" + note + ")"
	}
	return s
}

type compiledCIDRV4 struct {
	network uint32
	mask    uint32
	idx     int
}

type compiledCIDRV6 struct {
	prefix netip.Prefix
	idx    int
}

type compiledFuzzy struct {
	pattern  string
	charMask uint64
	idx      int
}

// CompiledRuleSet is an immutable, pre-indexed set of AssetInterceptRules for
// O(1) exact lookups, bitmask IPv4 / netip.Prefix IPv6 CIDR checks, and
// char-bitmask-prefiltered fuzzy matching.
type CompiledRuleSet struct {
	rules       []AssetInterceptRule
	hasEnabled  bool
	hasAnyMatch bool

	exactDomain          map[string]int
	exactDomainMinLen    int
	exactDomainMaxLen    int
	exactDomainFirstByte [4]uint64

	exactIP    map[netip.Addr]int
	exactIPRaw map[string]int

	exactURL          map[string]int
	exactURLMinLen    int
	exactURLMaxLen    int
	exactURLFirstByte [4]uint64

	cidrV4           []compiledCIDRV4
	cidrV4FirstOctet [4]uint64
	hasShortCIDRV4   bool
	cidrV6           []compiledCIDRV6

	fuzzyDomain           []compiledFuzzy
	fuzzyDomainMinLen     int
	fuzzyDomainCommonMask uint64
	fuzzyIP               []compiledFuzzy
	fuzzyURL              []compiledFuzzy
}

// AssetGateMatcher is a compiled pair of block and allow rule sets.
type AssetGateMatcher struct {
	block *CompiledRuleSet
	allow *CompiledRuleSet
}

func stringCharMask(s string) uint64 {
	var m uint64
	for i := 0; i < len(s); i++ {
		m |= uint64(1) << (s[i] & 63)
	}
	return m
}

func parseIPv4Fast(s string) (uint32, bool) {
	n := len(s)
	if n < 7 || n > 15 {
		return 0, false
	}
	var out uint32
	var val uint32
	dots := 0
	digits := 0
	for i := 0; i < n; i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			if digits == 1 && val == 0 {
				return 0, false // leading zero rejected by net.ParseIP/netip.ParseAddr
			}
			val = val*10 + uint32(c-'0')
			if val > 255 {
				return 0, false
			}
			digits++
		} else if c == '.' {
			if digits == 0 || dots == 3 {
				return 0, false
			}
			out = (out << 8) | val
			val = 0
			digits = 0
			dots++
		} else {
			return 0, false
		}
	}
	if digits == 0 || dots != 3 {
		return 0, false
	}
	return (out << 8) | val, true
}

// parseIPv4FirstOctetFast parses the first dotted-quad octet (0..255 followed by '.')
// in ~1ns so CIDR-only rule sets can reject non-matching /8+ ranges without
// parsing the rest of the IP address.
func parseIPv4FirstOctetFast(s string) (byte, bool) {
	n := len(s)
	if n < 7 || n > 15 {
		return 0, false
	}
	c0 := s[0]
	if c0 < '0' || c0 > '9' {
		return 0, false
	}
	if s[1] == '.' {
		return c0 - '0', true
	}
	if c0 == '0' {
		return 0, false
	}
	c1 := s[1]
	if c1 < '0' || c1 > '9' {
		return 0, false
	}
	if s[2] == '.' {
		return (c0-'0')*10 + (c1 - '0'), true
	}
	c2 := s[2]
	if c2 < '0' || c2 > '9' || s[3] != '.' {
		return 0, false
	}
	v := uint32(c0-'0')*100 + uint32(c1-'0')*10 + uint32(c2-'0')
	if v > 255 {
		return 0, false
	}
	return byte(v), true
}

// parseTrimmedIPFast trims whitespace and parses an IPv4/IPv6 address fast.

func parseTrimmedIPFast(s string, needAddr bool) (v4 uint32, isV4 bool, addr netip.Addr, ok bool, trimmed string) {
	trimmed = trimSpaceASCIIFast(s)
	if trimmed == "" {
		return 0, false, netip.Addr{}, false, ""
	}
	if ip4, ok4 := parseIPv4Fast(trimmed); ok4 {
		if needAddr {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], ip4)
			addr = netip.AddrFrom4(b)
		}
		return ip4, true, addr, true, trimmed
	}
	a, err := netip.ParseAddr(trimmed)
	if err != nil || a.Zone() != "" {
		return 0, false, netip.Addr{}, false, trimmed
	}
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return binary.BigEndian.Uint32(b[:]), true, a, true, trimmed
	}
	return 0, false, a, true, trimmed
}

func trimSpaceASCIIFast(s string) string {
	n := len(s)
	if n == 0 {
		return s
	}
	if s[0] > ' ' && s[0] < 0x80 && s[n-1] > ' ' && s[n-1] < 0x80 {
		return s
	}
	return strings.TrimSpace(s)
}

var assetDomainIDNA = idna.New(idna.MapForLookup(), idna.BidiRule())

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

func canonicalDomainKey(s string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return ""
	}
	t = strings.TrimSuffix(t, ".")
	if hasNonASCII(t) {
		if ascii, err := assetDomainIDNA.ToASCII(t); err == nil && ascii != "" {
			t = ascii
		}
	}
	return strings.TrimSuffix(strings.ToLower(t), ".")
}

// lowerAndMaskASCIIOrDetect lowercases ASCII s and computes its charMask in one
// pass, returning nonASCII=true if any byte >= 0x80 is present.
func lowerAndMaskASCIIOrDetect(s string) (string, uint64, bool) {
	var mask uint64
	var orAll byte
	n := len(s)
	i := 0
	for ; i+3 < n; i += 4 {
		_ = s[i+3]
		c0, c1, c2, c3 := s[i], s[i+1], s[i+2], s[i+3]
		orAll |= c0 | c1 | c2 | c3
		if uint8(c0-'A') <= 25 || uint8(c1-'A') <= 25 || uint8(c2-'A') <= 25 || uint8(c3-'A') <= 25 {
			if hasNonASCII(s) {
				return "", 0, true
			}
			ls, m := lowerAndMaskASCIISlow(s)
			return ls, m, false
		}
		m0 := (uint64(1) << (c0 & 63)) | (uint64(1) << (c1 & 63))
		m1 := (uint64(1) << (c2 & 63)) | (uint64(1) << (c3 & 63))
		mask |= m0 | m1
	}
	for ; i < n; i++ {
		c := s[i]
		orAll |= c
		if uint8(c-'A') <= 25 {
			if hasNonASCII(s) {
				return "", 0, true
			}
			ls, m := lowerAndMaskASCIISlow(s)
			return ls, m, false
		}
		mask |= uint64(1) << (c & 63)
	}
	if orAll >= 0x80 {
		return "", 0, true
	}
	return s, mask, false
}

func canonicalDomainAndMask(d string) (string, uint64) {
	ld, cm, nonASCII := lowerAndMaskASCIIOrDetect(d)
	if nonASCII {
		dk := canonicalDomainKey(d)
		return dk, stringCharMask(dk)
	}
	dk := domainKeyFromLower(ld)
	if len(dk) != len(ld) {
		cm = stringCharMask(dk)
	}
	return dk, cm
}

func prepareFuzzyIPCandidate(trimmed string, ok bool, addr netip.Addr) (rawLower string, cmRaw uint64, canon string, cmCanon uint64) {
	rawLower, cmRaw = lowerAndMaskASCIIFast(trimmed)
	if ok {
		c := addr.String()
		if c != rawLower {
			canon = c
			cmCanon = stringCharMask(c)
		}
	}
	return rawLower, cmRaw, canon, cmCanon
}

func matchFuzzyIPRule(f *compiledFuzzy, rawLower string, cmRaw uint64, canon string, cmCanon uint64) bool {
	if (cmRaw&f.charMask) == f.charMask && strings.Contains(rawLower, f.pattern) {
		return true
	}
	return canon != "" && (cmCanon&f.charMask) == f.charMask && strings.Contains(canon, f.pattern)
}

// lowerAndMaskASCIIFast lowercases s and computes its 64-bit byte-presence
// charMask in a single pass. Avoids allocating or zeroing a stack buffer on the
// common already-lowercase ASCII path.
func lowerAndMaskASCIIFast(s string) (string, uint64) {
	var mask uint64
	var orAll byte
	n := len(s)
	i := 0
	for ; i+3 < n; i += 4 {
		_ = s[i+3]
		c0, c1, c2, c3 := s[i], s[i+1], s[i+2], s[i+3]
		orAll |= c0 | c1 | c2 | c3
		if uint8(c0-'A') <= 25 || uint8(c1-'A') <= 25 || uint8(c2-'A') <= 25 || uint8(c3-'A') <= 25 {
			return lowerAndMaskASCIISlow(s)
		}
		m0 := (uint64(1) << (c0 & 63)) | (uint64(1) << (c1 & 63))
		m1 := (uint64(1) << (c2 & 63)) | (uint64(1) << (c3 & 63))
		mask |= m0 | m1
	}
	for ; i < n; i++ {
		c := s[i]
		orAll |= c
		if uint8(c-'A') <= 25 {
			return lowerAndMaskASCIISlow(s)
		}
		mask |= uint64(1) << (c & 63)
	}
	if orAll >= 0x80 {
		return lowerAndMaskASCIISlow(s)
	}
	return s, mask
}

func lowerAndMaskASCIISlow(s string) (string, uint64) {
	ls := strings.ToLower(s)
	return ls, stringCharMask(ls)
}

// domainKeyFromLower computes DomainKey from an already-lowercased string.
func domainKeyFromLower(lower string) string {
	t := trimSpaceASCIIFast(lower)
	if len(t) > 0 && t[len(t)-1] == '.' {
		t = t[:len(t)-1]
	}
	return t
}

func setBit256(bits *[4]uint64, b byte) {
	bits[b>>6] |= uint64(1) << (b & 63)
}

func hasBit256(bits *[4]uint64, b byte) bool {
	return (bits[b>>6] & (uint64(1) << (b & 63))) != 0
}

func containsSuffixFirst(s, pat string) bool {
	if len(s) < len(pat) {
		return false
	}
	if s[len(s)-len(pat):] == pat {
		return true
	}
	return strings.Contains(s, pat)
}

// CompileAssetInterceptRules compiles a slice of rules into an immutable
// CompiledRuleSet for fast repeated matching.
func CompileAssetInterceptRules(rules []AssetInterceptRule) *CompiledRuleSet {
	cs := &CompiledRuleSet{
		rules:             append([]AssetInterceptRule(nil), rules...),
		exactDomainMinLen: math.MaxInt,
		exactURLMinLen:    math.MaxInt,
		fuzzyDomainMinLen: math.MaxInt,
	}
	for i, r := range cs.rules {
		if !r.Enabled {
			continue
		}
		cs.hasEnabled = true
		p := strings.TrimSpace(r.Pattern)
		if p == "" {
			continue
		}
		switch r.Kind {
		case "exact_domain":
			kp := canonicalDomainKey(p)
			if kp == "" {
				continue
			}
			if cs.exactDomain == nil {
				cs.exactDomain = make(map[string]int, 8)
			}
			if _, exists := cs.exactDomain[kp]; !exists {
				cs.exactDomain[kp] = i
				if len(kp) < cs.exactDomainMinLen {
					cs.exactDomainMinLen = len(kp)
				}
				if len(kp) > cs.exactDomainMaxLen {
					cs.exactDomainMaxLen = len(kp)
				}
				setBit256(&cs.exactDomainFirstByte, kp[0])
			}
			cs.hasAnyMatch = true
		case "exact_ip":
			if a, err := netip.ParseAddr(p); err == nil && a.Zone() == "" {
				a = a.Unmap()
				if cs.exactIP == nil {
					cs.exactIP = make(map[netip.Addr]int, 8)
				}
				if _, exists := cs.exactIP[a]; !exists {
					cs.exactIP[a] = i
				}
				cs.hasAnyMatch = true
			} else {
				if cs.exactIPRaw == nil {
					cs.exactIPRaw = make(map[string]int, 4)
				}
				if _, exists := cs.exactIPRaw[p]; !exists {
					cs.exactIPRaw[p] = i
				}
				cs.hasAnyMatch = true
			}
		case "exact_url":
			if cs.exactURL == nil {
				cs.exactURL = make(map[string]int, 8)
			}
			if _, exists := cs.exactURL[p]; !exists {
				cs.exactURL[p] = i
				if len(p) < cs.exactURLMinLen {
					cs.exactURLMinLen = len(p)
				}
				if len(p) > cs.exactURLMaxLen {
					cs.exactURLMaxLen = len(p)
				}
				setBit256(&cs.exactURLFirstByte, p[0])
			}
			cs.hasAnyMatch = true
		case "fuzzy_domain":
			lp := canonicalDomainKey(p)
			if lp == "" {
				continue
			}
			if len(lp) < cs.fuzzyDomainMinLen {
				cs.fuzzyDomainMinLen = len(lp)
			}
			cm := stringCharMask(lp)
			if len(cs.fuzzyDomain) == 0 {
				cs.fuzzyDomainCommonMask = cm
			} else {
				cs.fuzzyDomainCommonMask &= cm
			}
			cs.fuzzyDomain = append(cs.fuzzyDomain, compiledFuzzy{
				pattern:  lp,
				charMask: cm,
				idx:      i,
			})
			cs.hasAnyMatch = true
		case "fuzzy_ip":
			lp := strings.ToLower(p)
			if a, err := netip.ParseAddr(lp); err == nil && a.Zone() == "" {
				lp = a.Unmap().String()
			}
			cs.fuzzyIP = append(cs.fuzzyIP, compiledFuzzy{
				pattern:  lp,
				charMask: stringCharMask(lp),
				idx:      i,
			})
			cs.hasAnyMatch = true
		case "fuzzy_url":
			lp := strings.ToLower(p)
			cs.fuzzyURL = append(cs.fuzzyURL, compiledFuzzy{
				pattern:  lp,
				charMask: stringCharMask(lp),
				idx:      i,
			})
			cs.hasAnyMatch = true
		case "cidr":
			pfx, err := netip.ParsePrefix(p)
			if err != nil {
				continue
			}
			pfx = pfx.Masked()
			addr := pfx.Addr()
			if addr.Is4() {
				b := addr.As4()
				bits := pfx.Bits()
				var mask uint32
				if bits > 0 {
					mask = ^uint32(0) << (32 - bits)
				}
				net32 := binary.BigEndian.Uint32(b[:]) & mask
				if bits >= 8 {
					setBit256(&cs.cidrV4FirstOctet, byte(net32>>24))
				} else {
					cs.hasShortCIDRV4 = true
				}
				cs.cidrV4 = append(cs.cidrV4, compiledCIDRV4{
					network: net32,
					mask:    mask,
					idx:     i,
				})
				cs.hasAnyMatch = true
			} else if addr.Is4In6() && pfx.Bits() >= 96 {
				b := addr.Unmap().As4()
				bits := pfx.Bits() - 96
				var mask uint32
				if bits > 0 {
					mask = ^uint32(0) << (32 - bits)
				}
				net32 := binary.BigEndian.Uint32(b[:]) & mask
				if bits >= 8 {
					setBit256(&cs.cidrV4FirstOctet, byte(net32>>24))
				} else {
					cs.hasShortCIDRV4 = true
				}
				cs.cidrV4 = append(cs.cidrV4, compiledCIDRV4{
					network: net32,
					mask:    mask,
					idx:     i,
				})
				cs.hasAnyMatch = true
			} else {
				cs.cidrV6 = append(cs.cidrV6, compiledCIDRV6{
					prefix: pfx,
					idx:    i,
				})
				cs.hasAnyMatch = true
			}
		}
	}
	return cs
}

// Match returns the first enabled rule (in original slice order) that matches
// any of the given domain/IP/URL candidates, along with the matched value.
func (cs *CompiledRuleSet) Match(domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	if cs == nil || !cs.hasAnyMatch {
		return AssetInterceptRule{}, "", false
	}
	bestIdx := math.MaxInt
	bestVal := ""

	// 1. Domain candidates (exact_domain + fuzzy_domain)
	if len(domains) > 0 && (len(cs.exactDomain) > 0 || len(cs.fuzzyDomain) > 0) {
		for _, d := range domains {
			if d == "" {
				continue
			}
			dk, cm := canonicalDomainAndMask(d)
			if dk == "" {
				continue
			}
			if len(cs.exactDomain) > 0 {
				if n := len(dk); n >= cs.exactDomainMinLen && n <= cs.exactDomainMaxLen && hasBit256(&cs.exactDomainFirstByte, dk[0]) {
					if idx, ok := cs.exactDomain[dk]; ok && idx < bestIdx {
						bestIdx = idx
						bestVal = d
						if bestIdx == 0 {
							return cs.rules[0], bestVal, true
						}
					}
				}
			}
			if len(cs.fuzzyDomain) > 0 && len(dk) >= cs.fuzzyDomainMinLen && cs.fuzzyDomain[0].idx < bestIdx &&
				(cm&cs.fuzzyDomainCommonMask) == cs.fuzzyDomainCommonMask {
				for i := range cs.fuzzyDomain {
					f := &cs.fuzzyDomain[i]
					if f.idx >= bestIdx {
						break
					}
					if (cm&f.charMask) == f.charMask && containsSuffixFirst(dk, f.pattern) {
						bestIdx = f.idx
						bestVal = d
						break
					}
				}
			}
		}
	}

	// 2. IP candidates (exact_ip + cidr + fuzzy_ip)
	if len(ips) > 0 && (len(cs.exactIP) > 0 || len(cs.exactIPRaw) > 0 || len(cs.cidrV4) > 0 || len(cs.cidrV6) > 0 || len(cs.fuzzyIP) > 0) {
		needAddr := len(cs.exactIP) > 0 || len(cs.fuzzyIP) > 0
		cidrV4Only := !needAddr && len(cs.exactIPRaw) == 0 && len(cs.cidrV6) == 0 && !cs.hasShortCIDRV4 && len(cs.cidrV4) > 0
		needParse := needAddr || len(cs.exactIPRaw) > 0 || len(cs.cidrV4) > 0 || len(cs.cidrV6) > 0
		for _, ip := range ips {
			if ip == "" {
				continue
			}
			var addr netip.Addr
			var ok bool
			var trimmed string
			if needParse {
				if cidrV4Only {
					t := trimSpaceASCIIFast(ip)
					if oct, okOct := parseIPv4FirstOctetFast(t); okOct && !hasBit256(&cs.cidrV4FirstOctet, oct) {
						goto checkFuzzyIP
					}
				}
				var v4 uint32
				var isV4 bool
				v4, isV4, addr, ok, trimmed = parseTrimmedIPFast(ip, needAddr)
				if ok {
					if needAddr {
						if idx, hit := cs.exactIP[addr]; hit && idx < bestIdx {
							bestIdx = idx
							bestVal = ip
							if bestIdx == 0 {
								return cs.rules[0], bestVal, true
							}
						}
					}
					if isV4 && len(cs.cidrV4) > 0 && cs.cidrV4[0].idx < bestIdx {
						if cs.hasShortCIDRV4 || hasBit256(&cs.cidrV4FirstOctet, byte(v4>>24)) {
							for i := range cs.cidrV4 {
								c := &cs.cidrV4[i]
								if c.idx >= bestIdx {
									break
								}
								if (v4 & c.mask) == c.network {
									bestIdx = c.idx
									bestVal = ip
									break
								}
							}
						}
					} else if !isV4 && len(cs.cidrV6) > 0 && cs.cidrV6[0].idx < bestIdx {
						for i := range cs.cidrV6 {
							c := &cs.cidrV6[i]
							if c.idx >= bestIdx {
								break
							}
							if c.prefix.Contains(addr) {
								bestIdx = c.idx
								bestVal = ip
								break
							}
						}
					}
				} else if len(cs.exactIPRaw) > 0 && trimmed != "" {
					if idx, hit := cs.exactIPRaw[trimmed]; hit && idx < bestIdx {
						bestIdx = idx
						bestVal = ip
						if bestIdx == 0 {
							return cs.rules[0], bestVal, true
						}
					}
				}
			}
		checkFuzzyIP:
			if len(cs.fuzzyIP) > 0 && cs.fuzzyIP[0].idx < bestIdx && trimmed != "" {
				rawLower, cmRaw, canon, cmCanon := prepareFuzzyIPCandidate(trimmed, ok, addr)
				for i := range cs.fuzzyIP {
					f := &cs.fuzzyIP[i]
					if f.idx >= bestIdx {
						break
					}
					if matchFuzzyIPRule(f, rawLower, cmRaw, canon, cmCanon) {
						bestIdx = f.idx
						bestVal = ip
						break
					}
				}
			}
		}
	}

	// 3. URL candidates (exact_url + fuzzy_url)
	if len(urls) > 0 && (len(cs.exactURL) > 0 || len(cs.fuzzyURL) > 0) {
		for _, u := range urls {
			if u == "" {
				continue
			}
			if len(cs.exactURL) > 0 {
				tu := trimSpaceASCIIFast(u)
				if n := len(tu); n >= cs.exactURLMinLen && n <= cs.exactURLMaxLen && hasBit256(&cs.exactURLFirstByte, tu[0]) {
					if idx, hit := cs.exactURL[tu]; hit && idx < bestIdx {
						bestIdx = idx
						bestVal = u
						if bestIdx == 0 {
							return cs.rules[0], bestVal, true
						}
					}
				}
			}
			if len(cs.fuzzyURL) > 0 && cs.fuzzyURL[0].idx < bestIdx {
				lu, cm := lowerAndMaskASCIIFast(u)
				for i := range cs.fuzzyURL {
					f := &cs.fuzzyURL[i]
					if f.idx >= bestIdx {
						break
					}
					if (cm&f.charMask) == f.charMask && strings.Contains(lu, f.pattern) {
						bestIdx = f.idx
						bestVal = u
						break
					}
				}
			}
		}
	}

	if bestIdx < math.MaxInt {
		return cs.rules[bestIdx], bestVal, true
	}
	return AssetInterceptRule{}, "", false
}

// MatchAny reports whether any enabled rule in cs matches the candidates,
// short-circuiting on the first hit without enforcing original slice order.
func (cs *CompiledRuleSet) MatchAny(domains, ips, urls []string) bool {
	if cs == nil || !cs.hasAnyMatch {
		return false
	}
	if len(domains) > 0 && (len(cs.exactDomain) > 0 || len(cs.fuzzyDomain) > 0) {
		useMask := len(cs.fuzzyDomain) > 2
		for _, d := range domains {
			if d == "" {
				continue
			}
			dk, cm := canonicalDomainAndMask(d)
			if dk == "" {
				continue
			}
			if len(cs.exactDomain) > 0 {
				if n := len(dk); n >= cs.exactDomainMinLen && n <= cs.exactDomainMaxLen && hasBit256(&cs.exactDomainFirstByte, dk[0]) {
					if _, ok := cs.exactDomain[dk]; ok {
						return true
					}
				}
			}
			if len(cs.fuzzyDomain) > 0 && len(dk) >= cs.fuzzyDomainMinLen {
				if useMask {
					if (cm & cs.fuzzyDomainCommonMask) == cs.fuzzyDomainCommonMask {
						for i := range cs.fuzzyDomain {
							f := &cs.fuzzyDomain[i]
							if (cm&f.charMask) == f.charMask && containsSuffixFirst(dk, f.pattern) {
								return true
							}
						}
					}
				} else {
					for i := range cs.fuzzyDomain {
						if containsSuffixFirst(dk, cs.fuzzyDomain[i].pattern) {
							return true
						}
					}
				}
			}
		}
	}
	if len(ips) > 0 && (len(cs.exactIP) > 0 || len(cs.exactIPRaw) > 0 || len(cs.cidrV4) > 0 || len(cs.cidrV6) > 0 || len(cs.fuzzyIP) > 0) {
		needAddr := len(cs.exactIP) > 0 || len(cs.fuzzyIP) > 0
		needParse := needAddr || len(cs.exactIPRaw) > 0 || len(cs.cidrV4) > 0 || len(cs.cidrV6) > 0
		for _, ip := range ips {
			if ip == "" {
				continue
			}
			var addr netip.Addr
			var ok bool
			var trimmed string
			if needParse {
				var v4 uint32
				var isV4 bool
				v4, isV4, addr, ok, trimmed = parseTrimmedIPFast(ip, needAddr)
				if ok {
					if len(cs.exactIP) > 0 {
						if _, hit := cs.exactIP[addr]; hit {
							return true
						}
					}
					if isV4 && len(cs.cidrV4) > 0 {
						if cs.hasShortCIDRV4 || hasBit256(&cs.cidrV4FirstOctet, byte(v4>>24)) {
							for i := range cs.cidrV4 {
								if (v4 & cs.cidrV4[i].mask) == cs.cidrV4[i].network {
									return true
								}
							}
						}
					} else if !isV4 {
						for i := range cs.cidrV6 {
							if cs.cidrV6[i].prefix.Contains(addr) {
								return true
							}
						}
					}
				} else if len(cs.exactIPRaw) > 0 && trimmed != "" {
					if _, hit := cs.exactIPRaw[trimmed]; hit {
						return true
					}
				}
			}
			if len(cs.fuzzyIP) > 0 && trimmed != "" {
				rawLower, cmRaw, canon, cmCanon := prepareFuzzyIPCandidate(trimmed, ok, addr)
				for i := range cs.fuzzyIP {
					if matchFuzzyIPRule(&cs.fuzzyIP[i], rawLower, cmRaw, canon, cmCanon) {
						return true
					}
				}
			}
		}
	}
	if len(urls) > 0 && (len(cs.exactURL) > 0 || len(cs.fuzzyURL) > 0) {
		for _, u := range urls {
			if u == "" {
				continue
			}
			if len(cs.exactURL) > 0 {
				tu := trimSpaceASCIIFast(u)
				if n := len(tu); n >= cs.exactURLMinLen && n <= cs.exactURLMaxLen && hasBit256(&cs.exactURLFirstByte, tu[0]) {
					if _, hit := cs.exactURL[tu]; hit {
						return true
					}
				}
			}
			if len(cs.fuzzyURL) > 0 {
				lu, cm := lowerAndMaskASCIIFast(u)
				for i := range cs.fuzzyURL {
					f := &cs.fuzzyURL[i]
					if (cm&f.charMask) == f.charMask && strings.Contains(lu, f.pattern) {
						return true
					}
				}
			}
		}
	}
	return false
}

// CompileAssetGate compiles block and allow rule sets into a reusable
// AssetGateMatcher.
func CompileAssetGate(blockRules, allowRules []AssetInterceptRule) *AssetGateMatcher {
	return &AssetGateMatcher{
		block: CompileAssetInterceptRules(blockRules),
		allow: CompileAssetInterceptRules(allowRules),
	}
}

// Evaluate applies the compiled "intercept first, then allow" gate to the
// candidate domain/IP/URL lists.
func (m *AssetGateMatcher) Evaluate(domains, ips, urls []string) AssetGateDecision {
	if m == nil {
		return AssetGateDecision{Allowed: true}
	}
	// Fast path for the common single-domain asset with both block and allow
	// rules: lowercase + compute charMask once, check block domain + CIDR inline,
	// then check allow domain inline with zero extra stack zeroing or call overhead.
	if len(domains) == 1 && domains[0] != "" {
		b := m.block
		a := m.allow
		if b != nil && b.hasAnyMatch && a != nil && a.hasEnabled &&
			(len(b.exactDomain) > 0 || len(b.fuzzyDomain) > 0) &&
			(len(a.exactDomain) > 0 || len(a.fuzzyDomain) > 0) &&
			len(b.exactURL) == 0 && len(b.fuzzyURL) == 0 {
			d := domains[0]
			dk, cm := canonicalDomainAndMask(d)

			// 1. Block domain check.
			domainHit := false
			if dk != "" {
				if len(b.exactDomain) > 0 {
					if n := len(dk); n >= b.exactDomainMinLen && n <= b.exactDomainMaxLen && hasBit256(&b.exactDomainFirstByte, dk[0]) {
						if _, ok := b.exactDomain[dk]; ok {
							domainHit = true
						}
					}
				}
				if !domainHit && len(b.fuzzyDomain) > 0 && len(dk) >= b.fuzzyDomainMinLen &&
					(cm&b.fuzzyDomainCommonMask) == b.fuzzyDomainCommonMask {
					for i := range b.fuzzyDomain {
						f := &b.fuzzyDomain[i]
						if (cm&f.charMask) == f.charMask && containsSuffixFirst(dk, f.pattern) {
							domainHit = true
							break
						}
					}
				}
			}
			if domainHit {
				if rule, _, ok := b.Match(domains, ips, urls); ok {
					return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
				}
			}

			// 2. Block IP check (inline fast reject for IPv4 /8+ CIDR-only blocklists).
			if len(ips) > 0 && (len(b.exactIP) > 0 || len(b.exactIPRaw) > 0 || len(b.cidrV4) > 0 || len(b.cidrV6) > 0 || len(b.fuzzyIP) > 0) {
				if len(b.exactIP) == 0 && len(b.exactIPRaw) == 0 && len(b.cidrV6) == 0 && len(b.fuzzyIP) == 0 && !b.hasShortCIDRV4 && len(b.cidrV4) > 0 {
					for _, ip := range ips {
						if ip == "" {
							continue
						}
						t := ip
						if t[0] <= ' ' || t[len(t)-1] <= ' ' {
							t = trimSpaceASCIIFast(ip)
						}
						if oct, okOct := parseIPv4FirstOctetFast(t); !okOct || hasBit256(&b.cidrV4FirstOctet, oct) {
							if rule, _, ok := b.Match(nil, ips, nil); ok {
								return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
							}
							break
						}
					}
				} else if rule, _, ok := b.Match(nil, ips, nil); ok {
					return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
				}
			}

			// 3. Allow domain check (reuse dk + cm!).
			if dk != "" {
				if len(a.exactDomain) > 0 {
					if n := len(dk); n >= a.exactDomainMinLen && n <= a.exactDomainMaxLen && hasBit256(&a.exactDomainFirstByte, dk[0]) {
						if _, ok := a.exactDomain[dk]; ok {
							return AssetGateDecision{Allowed: true}
						}
					}
				}
				if nFuzzy := len(a.fuzzyDomain); nFuzzy == 1 {
					pat := a.fuzzyDomain[0].pattern
					if len(dk) >= len(pat) && (dk[len(dk)-len(pat):] == pat || strings.Contains(dk, pat)) {
						return AssetGateDecision{Allowed: true}
					}
				} else if nFuzzy > 1 && len(dk) >= a.fuzzyDomainMinLen &&
					(cm&a.fuzzyDomainCommonMask) == a.fuzzyDomainCommonMask {
					for i := range a.fuzzyDomain {
						f := &a.fuzzyDomain[i]
						if (cm&f.charMask) == f.charMask && containsSuffixFirst(dk, f.pattern) {
							return AssetGateDecision{Allowed: true}
						}
					}
				}
			}
			if (len(ips) > 0 || len(urls) > 0) && a.MatchAny(nil, ips, urls) {
				return AssetGateDecision{Allowed: true}
			}
			return AssetGateDecision{Allowed: false, Reason: "Not in the task's allowed (whitelist) scope; testing is not permitted"}
		}
	}
	if m.block != nil {
		if rule, _, ok := m.block.Match(domains, ips, urls); ok {
			return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
		}
	}
	if m.allow != nil && m.allow.hasEnabled {
		if !m.allow.MatchAny(domains, ips, urls) {
			return AssetGateDecision{Allowed: false, Reason: "Not in the task's allowed (whitelist) scope; testing is not permitted"}
		}
	}
	return AssetGateDecision{Allowed: true}
}

// compiledRuleCacheEntry caches a compiled rule set alongside the exact backing
// slice header and a branchless fingerprint over rule headers so repeated calls
// with the same slice avoid recompiling while in-place mutations are detected.
type compiledRuleCacheEntry struct {
	ptr *AssetInterceptRule
	len int
	fp  uint64
	cs  *CompiledRuleSet
}

type compiledGateCacheEntry struct {
	block compiledRuleCacheEntry
	allow compiledRuleCacheEntry
	gate  *AssetGateMatcher
}

var (
	lastCompiledRules atomic.Pointer[compiledRuleCacheEntry]
	lastCompiledGate  atomic.Pointer[compiledGateCacheEntry]
)

// Verify the 64-byte header layout of AssetInterceptRule used by ruleSliceFingerprint:
// [0]=ID, [1]=Enabled(+pad), [2]=Kind.ptr, [3]=Kind.len, [4]=Pattern.ptr, [5]=Pattern.len, [6]=Note.ptr, [7]=Note.len.
const ruleHeaderWordsOK = unsafe.Offsetof(AssetInterceptRule{}.ID) == 0 &&
	unsafe.Offsetof(AssetInterceptRule{}.Enabled) == 8 &&
	unsafe.Offsetof(AssetInterceptRule{}.Kind) == 16 &&
	unsafe.Offsetof(AssetInterceptRule{}.Pattern) == 32 &&
	unsafe.Offsetof(AssetInterceptRule{}.Note) == 48 &&
	unsafe.Sizeof(AssetInterceptRule{}.Note) == 16

const ruleStructStride = unsafe.Sizeof(AssetInterceptRule{})

func ruleSliceFingerprint(rules []AssetInterceptRule) uint64 {
	n := len(rules)
	if n == 0 {
		return 0
	}
	if !ruleHeaderWordsOK {
		return ruleSliceFingerprintFallback(rules)
	}
	p := unsafe.Pointer(&rules[0])
	if n < 4 {
		var h uint64 = uint64(n)
		for i := 0; i < n; i++ {
			w := (*[8]uint64)(p)
			p = unsafe.Add(p, ruleStructStride)
			h = (h ^ (((w[0] ^ w[2]) ^ (w[4] ^ w[6])) ^ (((w[1] & 1) ^ w[3]) ^ (w[5] ^ w[7])))) * 0x9e3779b97f4a7c15
		}
		return h
	}
	var h0, h1, h2, h3 uint64
	i := 0
	for ; i+3 < n; i += 4 {
		w0 := (*[8]uint64)(p)
		w1 := (*[8]uint64)(unsafe.Add(p, ruleStructStride))
		w2 := (*[8]uint64)(unsafe.Add(p, 2*ruleStructStride))
		w3 := (*[8]uint64)(unsafe.Add(p, 3*ruleStructStride))
		p = unsafe.Add(p, 4*ruleStructStride)
		h0 += ((w0[0] ^ w0[2]) ^ (w0[4] ^ w0[6])) ^ (((w0[1] & 1) ^ w0[3]) ^ (w0[5] ^ w0[7]))
		h1 += ((w1[0] ^ w1[2]) ^ (w1[4] ^ w1[6])) ^ (((w1[1] & 1) ^ w1[3]) ^ (w1[5] ^ w1[7]))
		h2 += ((w2[0] ^ w2[2]) ^ (w2[4] ^ w2[6])) ^ (((w2[1] & 1) ^ w2[3]) ^ (w2[5] ^ w2[7]))
		h3 += ((w3[0] ^ w3[2]) ^ (w3[4] ^ w3[6])) ^ (((w3[1] & 1) ^ w3[3]) ^ (w3[5] ^ w3[7]))
	}
	for ; i < n; i++ {
		w := (*[8]uint64)(p)
		p = unsafe.Add(p, ruleStructStride)
		h0 = (h0 ^ (((w[0] ^ w[2]) ^ (w[4] ^ w[6])) ^ (((w[1] & 1) ^ w[3]) ^ (w[5] ^ w[7])))) * 0x9e3779b97f4a7c15
	}
	return (h0 * 0x9e3779b97f4a7c15) ^ (h1 * 0xbf58476d1ce4e5b9) ^ (h2 * 0x94d049bb133111eb) ^ (h3 * 0x517cc1b727220a95) ^ uint64(n)
}

func ruleSliceFingerprintFallback(rules []AssetInterceptRule) uint64 {
	var h0 uint64
	for i := range rules {
		r := &rules[i]
		h0 = (h0 ^ (uint64(r.ID) ^ (uint64(*(*uint8)(unsafe.Pointer(&r.Enabled))) << 63) ^
			uint64(uintptr(unsafe.Pointer(unsafe.StringData(r.Pattern)))) ^
			uint64(uintptr(unsafe.Pointer(unsafe.StringData(r.Kind)))) ^
			uint64(uintptr(unsafe.Pointer(unsafe.StringData(r.Note)))) ^
			(uint64(len(r.Pattern)) << 40) ^ (uint64(len(r.Kind)) << 32) ^ (uint64(len(r.Note)) << 48))) * 0x9e3779b97f4a7c15
	}
	return h0 ^ uint64(len(rules))
}

func sameRuleSlice(rules []AssetInterceptRule, e *compiledRuleCacheEntry) bool {
	return len(rules) == e.len && (len(rules) == 0 || (unsafe.SliceData(rules) == e.ptr && ruleSliceFingerprint(rules) == e.fp))
}

func makeRuleCacheEntry(rules []AssetInterceptRule, cs *CompiledRuleSet) compiledRuleCacheEntry {
	return compiledRuleCacheEntry{
		ptr: unsafe.SliceData(rules),
		len: len(rules),
		fp:  ruleSliceFingerprint(rules),
		cs:  cs,
	}
}

func getCompiledRules(rules []AssetInterceptRule) *CompiledRuleSet {
	if len(rules) == 0 {
		return nil
	}
	if c := lastCompiledRules.Load(); c != nil && sameRuleSlice(rules, c) {
		return c.cs
	}
	cs := CompileAssetInterceptRules(rules)
	entry := makeRuleCacheEntry(rules, cs)
	lastCompiledRules.Store(&entry)
	return cs
}

func compileAndCacheGate(blockRules, allowRules []AssetInterceptRule) *AssetGateMatcher {
	gate := CompileAssetGate(blockRules, allowRules)
	entry := &compiledGateCacheEntry{
		block: makeRuleCacheEntry(blockRules, gate.block),
		allow: makeRuleCacheEntry(allowRules, gate.allow),
		gate:  gate,
	}
	lastCompiledGate.Store(entry)
	return gate
}

func getCompiledGate(blockRules, allowRules []AssetInterceptRule) *AssetGateMatcher {
	if c := lastCompiledGate.Load(); c != nil &&
		sameRuleSlice(blockRules, &c.block) &&
		sameRuleSlice(allowRules, &c.allow) {
		return c.gate
	}
	return compileAndCacheGate(blockRules, allowRules)
}

// MatchAssetInterceptRules returns the first enabled rule matching the given
// domain/IP/URL candidates, plus the concrete matched value.
// Used by insert_assets to match raw input (assetInputItem not yet persisted).
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	if len(rules) == 0 {
		return AssetInterceptRule{}, "", false
	}
	return getCompiledRules(rules).Match(domains, ips, urls)
}

// interceptCandidates extracts a persisted asset's domain/IP/URL candidates for
// interception matching. A URL's host is split out and classified, so service
// assets that only carry a URL can still be hit by domain/IP rules.
func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, a.Domain)
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// InterceptLabel returns a short identifier for the asset, used in explanatory
// messages to the agent.
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("Asset #%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule reports whether the rule set contains any enabled rule.
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision is the result of the "intercept first, then allow" gate over
// a set of candidate strings.
type AssetGateDecision struct {
	Allowed bool
	Reason  string // rejection reason (without the asset identifier); empty when Allowed=true
}

// EvaluateAssetGate performs the task-level gate decision:
//  1. Any enabled blockRules hit → reject (interception reason).
//  2. Otherwise, if allowRules has enabled entries and none match → reject (outside the allowed scope).
//  3. Otherwise allow.
//
// When allowRules is empty / has no enabled entries, the allow gate is inert
// (i.e. no whitelist, everything is allowed), so that "no allow rules
// configured" does not block every asset.
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	if len(blockRules) == 0 && len(allowRules) == 0 {
		return AssetGateDecision{Allowed: true}
	}
	return getCompiledGate(blockRules, allowRules).Evaluate(domains, ips, urls)
}

// AssetInterceptHit describes an asset rejected by the gate (interception hit or
// outside the allowed scope).
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // readable reason
}

// Describe returns a readable explanation: asset info + reason.
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ListAssetInterceptRules is a pass-through of the *DB method of the same name,
// so callers that only hold an AssetStore (e.g. agent tools) can also read rules.
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept loads assets by id, runs the "intercept first, then allow"
// gate on each, and returns all rejected assets. Interception rules = global ∪
// task-level block; allow rules = task-level allow (this task only).
// Returns fast when there are no ids. Uses the global GetByIDs (not filtered by
// task scope) so interception is never weakened by scope.
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, err
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	// No interception rules and no enabled allow rules → nothing to decide, allow all.
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	matcher := CompileAssetGate(blockRules, allowRules)
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		if d := matcher.Evaluate(domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
