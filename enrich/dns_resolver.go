package enrich

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultDNSMaxRetries = 3
	defaultDNSTimeout    = 4 * time.Second
)

var defaultFallbackResolvers = []string{
	"1.1.1.1:53",
	"8.8.8.8:53",
	"9.9.9.9:53",
}

type dnsResult struct {
	A     []string
	AAAA  []string
	CNAME []string
}

type dnsResolver struct {
	resolvers  []string
	explicit   bool
	maxRetries int
	timeout    time.Duration
	clientUDP  *dns.Client
	clientTCP  *dns.Client
	nextIdx    atomic.Uint64
}

func envTruthy(name string) bool {
	v := strings.TrimSpace(os.Getenv(name))
	return strings.EqualFold(v, "1") || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes") || strings.EqualFold(v, "on")
}

// newDNSResolver builds a lean DNS resolver over github.com/miekg/dns.
// Precedence:
//  1. Explicit arguments or ARTEX_DNS_RESOLVERS ("off"/"none"/"disabled" returns nil;
//     non-empty comma-separated list uses ONLY those resolvers with no public fallback).
//  2. /etc/resolv.conf deployment resolvers when at least 1 is present (no public fallback).
//  3. defaultFallbackResolvers only when /etc/resolv.conf yields 0 servers and
//     ARTEX_DNS_NO_PUBLIC_FALLBACK is not truthy (otherwise returns nil).
func newDNSResolver(resolvers ...string) *dnsResolver {
	return newDNSResolverWithResolvConf("/etc/resolv.conf", resolvers...)
}

func newDNSResolverWithResolvConf(resolvConfPath string, resolvers ...string) *dnsResolver {
	var list []string
	seen := make(map[string]struct{})
	add := func(raw, defaultPort string) {
		addr := normalizeResolverAddr(raw, defaultPort)
		if addr == "" {
			return
		}
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		list = append(list, addr)
	}

	explicit := false
	if len(resolvers) > 0 {
		explicit = true
		for _, s := range resolvers {
			add(s, "53")
		}
		if len(list) == 0 {
			return nil
		}
	} else if rawEnv := strings.TrimSpace(os.Getenv("ARTEX_DNS_RESOLVERS")); rawEnv != "" {
		switch strings.ToLower(rawEnv) {
		case "off", "none", "disabled":
			return nil
		}
		explicit = true
		for _, s := range strings.Split(rawEnv, ",") {
			add(s, "53")
		}
		if len(list) == 0 {
			return nil
		}
	} else {
		if resolvConfPath != "" {
			if cfg, err := dns.ClientConfigFromFile(resolvConfPath); err == nil && cfg != nil {
				port := strings.TrimSpace(cfg.Port)
				if port == "" {
					port = "53"
				}
				for _, s := range cfg.Servers {
					add(s, port)
				}
			}
		}
		if len(list) == 0 {
			if envTruthy("ARTEX_DNS_NO_PUBLIC_FALLBACK") {
				return nil
			}
			for _, fb := range defaultFallbackResolvers {
				add(fb, "53")
			}
		}
	}

	return &dnsResolver{
		resolvers:  list,
		explicit:   explicit,
		maxRetries: defaultDNSMaxRetries,
		timeout:    defaultDNSTimeout,
		clientUDP:  &dns.Client{Net: "udp", Timeout: defaultDNSTimeout},
		clientTCP:  &dns.Client{Net: "tcp", Timeout: defaultDNSTimeout},
	}
}

func normalizeResolverAddr(raw, defaultPort string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if defaultPort == "" {
		defaultPort = "53"
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		host = strings.TrimSpace(host)
		port = strings.TrimSpace(port)
		if host == "" {
			return ""
		}
		if port == "" {
			port = defaultPort
		}
		return net.JoinHostPort(host, port)
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if host == "" {
		return ""
	}
	return net.JoinHostPort(host, defaultPort)
}

// QueryMultiple resolves A, AAAA, and CNAME records for host under ctx.
func (r *dnsResolver) QueryMultiple(ctx context.Context, host string) (*dnsResult, error) {
	if r == nil || len(r.resolvers) == 0 {
		return nil, errors.New("no dns resolvers configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("empty host")
	}

	fqdn := dns.Fqdn(host)
	qtypes := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME}

	res := &dnsResult{}
	seenA := make(map[string]struct{})
	seenAAAA := make(map[string]struct{})
	seenCNAME := make(map[string]struct{})

	var lastErr error
	succeeded := 0

	for _, qt := range qtypes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		answers, err := r.queryType(ctx, fqdn, qt)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		succeeded++
		appendDNSAnswers(res, seenA, seenAAAA, seenCNAME, answers)
	}

	if succeeded == 0 && lastErr != nil {
		return nil, lastErr
	}
	return res, nil
}

func (r *dnsResolver) queryType(ctx context.Context, fqdn string, qtype uint16) ([]dns.RR, error) {
	retries := max(r.maxRetries, 0)
	var lastErr error

	for attempt := 0; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		idx := (r.nextIdx.Add(1) - 1) % uint64(len(r.resolvers))
		server := r.resolvers[idx]

		msg := new(dns.Msg)
		msg.SetQuestion(fqdn, qtype)
		msg.RecursionDesired = true

		attemptCtx := ctx
		var cancel context.CancelFunc
		if r.timeout > 0 {
			attemptCtx, cancel = context.WithTimeout(ctx, r.timeout)
		}
		resp, _, err := r.clientUDP.ExchangeContext(attemptCtx, msg, server)
		if err == nil && resp != nil && resp.Truncated {
			resp, _, err = r.clientTCP.ExchangeContext(attemptCtx, msg, server)
		}
		if cancel != nil {
			cancel()
		}

		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
			continue
		}
		if resp == nil {
			lastErr = errors.New("empty dns response")
			continue
		}

		switch resp.Rcode {
		case dns.RcodeSuccess:
			return resp.Answer, nil
		case dns.RcodeNameError:
			// Authoritative NXDOMAIN: fast-fail without retries for this qtype.
			return nil, nil
		case dns.RcodeServerFailure, dns.RcodeRefused:
			lastErr = fmt.Errorf("dns query %s %s failed: %s", fqdn, dns.TypeToString[qtype], rcodeLabel(resp.Rcode))
			continue
		default:
			return nil, fmt.Errorf("dns query %s %s failed: %s", fqdn, dns.TypeToString[qtype], rcodeLabel(resp.Rcode))
		}
	}

	return nil, lastErr
}

func rcodeLabel(rcode int) string {
	if s, ok := dns.RcodeToString[rcode]; ok {
		return s
	}
	return fmt.Sprintf("RCODE_%d", rcode)
}

func appendDNSAnswers(res *dnsResult, seenA, seenAAAA, seenCNAME map[string]struct{}, answers []dns.RR) {
	for _, rr := range answers {
		switch v := rr.(type) {
		case *dns.A:
			if v.A != nil {
				ip := v.A.String()
				if _, ok := seenA[ip]; !ok {
					seenA[ip] = struct{}{}
					res.A = append(res.A, ip)
				}
			}
		case *dns.AAAA:
			if v.AAAA != nil {
				ip := v.AAAA.String()
				if _, ok := seenAAAA[ip]; !ok {
					seenAAAA[ip] = struct{}{}
					res.AAAA = append(res.AAAA, ip)
				}
			}
		case *dns.CNAME:
			target := strings.TrimSuffix(strings.TrimSpace(v.Target), ".")
			if target != "" {
				if _, ok := seenCNAME[target]; !ok {
					seenCNAME[target] = struct{}{}
					res.CNAME = append(res.CNAME, target)
				}
			}
		}
	}
}
