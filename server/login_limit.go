package server

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Per-IP login rate limiter (never per-account, preventing admin lockout).
const (
	loginMaxAttempts = 10
	loginWindow      = time.Minute
	loginBaseBlock   = time.Minute
	loginMaxBlock    = 15 * time.Minute
	loginSweepEvery  = time.Minute
	loginMaxEntries  = 10000
)

type loginEntry struct {
	attempts                            int
	windowStart, blockedUntil, lastSeen time.Time
	block                               time.Duration
}
type loginLimiter struct {
	mu        sync.Mutex
	now       func() time.Time
	entries   map[string]*loginEntry
	lastSweep time.Time
}

func newLoginLimiter(now func() time.Time) *loginLimiter {
	return &loginLimiter{now: now, entries: map[string]*loginEntry{}}
}

func (l *loginLimiter) allow(ip string) time.Duration {
	return withLockVal(&l.mu, func() time.Duration {
		now := l.now()
		l.sweep(now)
		e := l.entries[ip]
		if e == nil {
			if len(l.entries) >= loginMaxEntries {
				l.evictOldest()
			}
			e = &loginEntry{windowStart: now}
			l.entries[ip] = e
		}
		e.lastSeen = now
		if now.Before(e.blockedUntil) {
			e.block = min(2*e.block, loginMaxBlock)
			e.blockedUntil = now.Add(e.block)
			return e.block
		}
		if now.Sub(e.windowStart) >= loginWindow {
			e.attempts, e.windowStart = 0, now
		}
		if e.attempts >= loginMaxAttempts {
			if e.block == 0 {
				e.block = loginBaseBlock
			} else {
				e.block = min(2*e.block, loginMaxBlock)
			}
			e.blockedUntil, e.attempts, e.windowStart = now.Add(e.block), 0, now
			return e.block
		}
		e.attempts++
		return 0
	})
}

func (l *loginLimiter) reset(ip string) { withLock(&l.mu, func() { delete(l.entries, ip) }) }

func (l *loginLimiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < loginSweepEvery {
		return
	}
	l.lastSweep = now
	for ip, e := range l.entries {
		if now.Sub(e.lastSeen) >= loginMaxBlock {
			delete(l.entries, ip)
		}
	}
}

// evictOldest drops the oldest unblocked entry (preserving active lockouts), or earliest-expiring if all blocked.
func (l *loginLimiter) evictOldest() {
	now := l.now()
	var oldest string
	var at time.Time
	found := false
	for ip, e := range l.entries {
		if !now.Before(e.blockedUntil) && (!found || e.lastSeen.Before(at)) {
			oldest, at, found = ip, e.lastSeen, true
		}
	}
	if !found {
		for ip, e := range l.entries {
			if oldest == "" || e.blockedUntil.Before(at) {
				oldest, at = ip, e.blockedUntil
			}
		}
	}
	delete(l.entries, oldest)
}

func peerIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// clientIP returns TCP peer unless trusted; then walks X-Forwarded-For right-to-left to the first untrusted hop.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	peer := peerIP(r)
	addr, err := netip.ParseAddr(peer)
	if err != nil || !isTrusted(addr, trusted) {
		return peer
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = hop
		if !isTrusted(addr, trusted) {
			break
		}
	}
	return addr.Unmap().WithZone("").String()
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	a = a.Unmap().WithZone("")
	return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(a) })
}

func ParseTrustedProxies(s string) (out []netip.Prefix, err error) {
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		if p, perr := netip.ParsePrefix(f); perr == nil {
			out = append(out, p.Masked())
			continue
		}
		a, aerr := netip.ParseAddr(f)
		if aerr != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%q is not a CIDR or an IP address", f)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}
func WithTrustedProxies(p []netip.Prefix) Option { return func(s *Server) { s.trustedProxies = p } }
