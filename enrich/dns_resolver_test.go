package enrich

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func startLoopbackDNS(t *testing.T, withTCP bool, handler dns.HandlerFunc) string {
	t.Helper()

	var (
		pc   net.PacketConn
		ln   net.Listener
		addr string
		err  error
	)
	for range 10 {
		pc, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		addr = pc.LocalAddr().String()
		if !withTCP {
			break
		}
		ln, err = net.Listen("tcp", addr)
		if err == nil {
			break
		}
		_ = pc.Close()
		pc = nil
	}
	if pc == nil {
		t.Fatalf("failed to bind matching udp/tcp loopback port: %v", err)
	}

	udpReady := make(chan struct{})
	udpSrv := &dns.Server{
		PacketConn:        pc,
		Handler:           handler,
		NotifyStartedFunc: func() { close(udpReady) },
	}
	go func() { _ = udpSrv.ActivateAndServe() }()
	<-udpReady

	var tcpSrv *dns.Server
	if withTCP {
		tcpReady := make(chan struct{})
		tcpSrv = &dns.Server{
			Listener:          ln,
			Handler:           handler,
			NotifyStartedFunc: func() { close(tcpReady) },
		}
		go func() { _ = tcpSrv.ActivateAndServe() }()
		<-tcpReady
	}

	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		if tcpSrv != nil {
			_ = tcpSrv.Shutdown()
		}
	})

	return addr
}

func deadLoopbackAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp for dead addr: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func TestDNSResolver_RecordsStripTrailingDotAndDedup(t *testing.T) {
	addr := startLoopbackDNS(t, false, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		switch q.Qtype {
		case dns.TypeA:
			m.Answer = []dns.RR{
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: "edge.example.test.",
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "edge.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("93.184.216.34"),
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "edge.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("93.184.216.34"),
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "edge.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("93.184.216.35"),
				},
			}
		case dns.TypeAAAA:
			m.Answer = []dns.RR{
				&dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
					AAAA: net.ParseIP("2001:db8::1"),
				},
				&dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
					AAAA: net.ParseIP("2001:db8::1"),
				},
			}
		case dns.TypeCNAME:
			m.Answer = []dns.RR{
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: "edge.example.test.",
				},
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: "fallback.example.test.",
				},
			}
		}
		_ = w.WriteMsg(m)
	})

	res := newDNSResolver(addr)
	got, err := res.QueryMultiple(context.Background(), "app.example.test")
	if err != nil {
		t.Fatalf("QueryMultiple error: %v", err)
	}
	wantA := []string{"93.184.216.34", "93.184.216.35"}
	wantAAAA := []string{"2001:db8::1"}
	wantCNAME := []string{"edge.example.test", "fallback.example.test"}
	if !slices.Equal(got.A, wantA) {
		t.Fatalf("A = %v, want %v", got.A, wantA)
	}
	if !slices.Equal(got.AAAA, wantAAAA) {
		t.Fatalf("AAAA = %v, want %v", got.AAAA, wantAAAA)
	}
	if !slices.Equal(got.CNAME, wantCNAME) {
		t.Fatalf("CNAME = %v, want %v", got.CNAME, wantCNAME)
	}
}

func TestDNSResolver_TruncatedUDPFallsBackToTCP(t *testing.T) {
	var udpHits, tcpHits atomic.Int32
	addr := startLoopbackDNS(t, true, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if w.LocalAddr().Network() == "udp" {
			udpHits.Add(1)
			m.Truncated = true
			_ = w.WriteMsg(m)
			return
		}
		tcpHits.Add(1)
		if q.Qtype == dns.TypeA {
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("198.51.100.10"),
				},
			}
		}
		_ = w.WriteMsg(m)
	})

	res := newDNSResolver(addr)
	got, err := res.QueryMultiple(context.Background(), "trunc.example.test.")
	if err != nil {
		t.Fatalf("QueryMultiple error: %v", err)
	}
	if !slices.Equal(got.A, []string{"198.51.100.10"}) {
		t.Fatalf("A = %v, want [198.51.100.10]", got.A)
	}
	if udpHits.Load() != 3 || tcpHits.Load() != 3 {
		t.Fatalf("expected 3 UDP and 3 TCP exchanges, got udp=%d tcp=%d", udpHits.Load(), tcpHits.Load())
	}
}

func TestDNSResolver_RetryAndRotationOnServfailAndDeadServer(t *testing.T) {
	deadAddr := deadLoopbackAddr(t)

	var servfailHits atomic.Int32
	servfailAddr := startLoopbackDNS(t, false, func(w dns.ResponseWriter, r *dns.Msg) {
		servfailHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
	})

	var okHits atomic.Int32
	okAddr := startLoopbackDNS(t, false, func(w dns.ResponseWriter, r *dns.Msg) {
		okHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.42"),
				},
			}
		}
		_ = w.WriteMsg(m)
	})

	// Order: dead -> servfail -> healthy. Each qtype takes <= 2 retries to reach okAddr.
	res := newDNSResolver(deadAddr, servfailAddr, okAddr)
	got, err := res.QueryMultiple(context.Background(), "rotate.example.test")
	if err != nil {
		t.Fatalf("QueryMultiple error: %v", err)
	}
	if !slices.Equal(got.A, []string{"203.0.113.42"}) {
		t.Fatalf("A = %v, want [203.0.113.42]", got.A)
	}
	if servfailHits.Load() == 0 {
		t.Fatal("expected servfail server to be tried before rotating to okAddr")
	}
	if okHits.Load() != 3 {
		t.Fatalf("expected healthy server to answer all 3 qtypes, got %d", okHits.Load())
	}
}

func TestDNSResolver_AllRefusedExhaustsRetries(t *testing.T) {
	var hits atomic.Int32
	refusedAddr := startLoopbackDNS(t, false, func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
	})

	res := newDNSResolver(refusedAddr)
	_, err := res.QueryMultiple(context.Background(), "refused.example.test")
	if err == nil {
		t.Fatal("expected error when all attempts return REFUSED")
	}
	// 3 qtypes * (1 initial + 3 retries) = 12 requests.
	if want := int32(3 * (1 + defaultDNSMaxRetries)); hits.Load() != want {
		t.Fatalf("hits = %d, want %d", hits.Load(), want)
	}
}

func TestDNSResolver_ImmediateNoRetryOnNXDOMAIN(t *testing.T) {
	var (
		mu     sync.Mutex
		counts = map[uint16]int{}
	)
	nxHandler := func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		counts[r.Question[0].Qtype]++
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	}

	addr1 := startLoopbackDNS(t, false, nxHandler)
	addr2 := startLoopbackDNS(t, false, nxHandler)

	res := newDNSResolver(addr1, addr2)
	got, err := res.QueryMultiple(context.Background(), "missing.example.test")
	if err != nil {
		t.Fatalf("QueryMultiple NXDOMAIN unexpected err: %v", err)
	}
	if len(got.A) != 0 || len(got.AAAA) != 0 || len(got.CNAME) != 0 {
		t.Fatalf("expected empty result on NXDOMAIN, got %+v", got)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
		if counts[qt] != 1 {
			t.Fatalf("qtype %s hit %d times, want 1 (no retries on NXDOMAIN)", dns.TypeToString[qt], counts[qt])
		}
	}
}

func TestDNSResolver_ContextCancellation(t *testing.T) {
	var hits atomic.Int32
	slowAddr := startLoopbackDNS(t, false, func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		time.Sleep(500 * time.Millisecond)
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})

	res := newDNSResolver(slowAddr)

	// Pre-canceled context must return immediately with zero network traffic.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := res.QueryMultiple(canceledCtx, "example.test"); err == nil {
		t.Fatal("expected error for pre-canceled context")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 hits on pre-canceled context, got %d", hits.Load())
	}

	// Mid-flight cancellation must abort before resolver timeout (4s) or handler sleep (500ms).
	shortCtx, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	start := time.Now()
	_, err := res.QueryMultiple(shortCtx, "slow.example.test")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected context deadline error")
	}
	if elapsed >= 400*time.Millisecond {
		t.Fatalf("cancellation took too long: %v", elapsed)
	}
}

func TestFilterResolvableDomains(t *testing.T) {
	addr := startLoopbackDNS(t, false, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		switch q.Name {
		case "live-a.example.test.":
			if q.Qtype == dns.TypeA {
				m.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.1"),
				}}
			}
		case "live-cname.example.test.":
			if q.Qtype == dns.TypeCNAME {
				m.Answer = []dns.RR{&dns.CNAME{
					Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: "target.example.test.",
				}}
			}
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})

	resolv := newDNSResolver(addr)
	got := filterResolvableDomains(context.Background(), resolv, []string{
		"live-a.example.test",
		"dead.example.test",
		"live-cname.example.test",
	})
	want := []string{"live-a.example.test", "live-cname.example.test"}
	if !slices.Equal(got, want) {
		t.Fatalf("filterResolvableDomains = %v, want %v", got, want)
	}
}

func TestDNSResolver_NormalizationAndDefaults(t *testing.T) {
	r := newDNSResolver("127.0.0.1", "127.0.0.1:53", "::1", "[::1]:5353", "  ")
	want := []string{"127.0.0.1:53", "[::1]:53", "[::1]:5353"}
	if !slices.Equal(r.resolvers, want) {
		t.Fatalf("resolvers = %v, want %v", r.resolvers, want)
	}
	if !r.explicit {
		t.Fatal("expected explicit=true when resolvers are passed directly")
	}

	if _, err := r.QueryMultiple(context.Background(), "   "); err == nil {
		t.Fatal("expected error for empty/whitespace host")
	}

	// Empty resolv.conf without ARTEX_DNS_NO_PUBLIC_FALLBACK falls back to defaults.
	t.Setenv("ARTEX_DNS_RESOLVERS", "")
	t.Setenv("ARTEX_DNS_NO_PUBLIC_FALLBACK", "")
	emptyResolv := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(emptyResolv, []byte("# empty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	def := newDNSResolverWithResolvConf(emptyResolv)
	if def == nil {
		t.Fatal("expected fallback resolver when resolv.conf is empty and no-public-fallback is unset")
	}
	for _, fb := range defaultFallbackResolvers {
		if !slices.Contains(def.resolvers, fb) {
			t.Fatalf("default resolver list %v missing fallback %s", def.resolvers, fb)
		}
	}
}

func TestDNSResolver_EnvConfigAndFailClosed(t *testing.T) {
	// 1. Deployment resolv.conf with >=1 server must NOT include public fallbacks.
	t.Setenv("ARTEX_DNS_RESOLVERS", "")
	t.Setenv("ARTEX_DNS_NO_PUBLIC_FALLBACK", "")
	deployResolv := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(deployResolv, []byte("nameserver 10.10.0.53\nnameserver 10.10.0.54\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := newDNSResolverWithResolvConf(deployResolv)
	if r == nil {
		t.Fatal("expected deployment resolver")
	}
	if want := []string{"10.10.0.53:53", "10.10.0.54:53"}; !slices.Equal(r.resolvers, want) {
		t.Fatalf("deployment resolvers = %v, want %v", r.resolvers, want)
	}
	for _, fb := range defaultFallbackResolvers {
		if slices.Contains(r.resolvers, fb) {
			t.Fatalf("deployment resolvers %v unexpectedly contain public fallback %s", r.resolvers, fb)
		}
	}
	if r.explicit {
		t.Fatal("expected explicit=false for resolv.conf resolvers")
	}

	// 2. Explicit ARTEX_DNS_RESOLVERS uses ONLY configured servers (no fallback).
	t.Setenv("ARTEX_DNS_RESOLVERS", "192.168.10.53, 192.168.10.54:5353")
	r = newDNSResolverWithResolvConf(deployResolv)
	if r == nil {
		t.Fatal("expected explicit env resolver")
	}
	if want := []string{"192.168.10.53:53", "192.168.10.54:5353"}; !slices.Equal(r.resolvers, want) {
		t.Fatalf("ARTEX_DNS_RESOLVERS = %v, want %v", r.resolvers, want)
	}
	if !r.explicit {
		t.Fatal("expected explicit=true for ARTEX_DNS_RESOLVERS")
	}
	for _, fb := range defaultFallbackResolvers {
		if slices.Contains(r.resolvers, fb) {
			t.Fatalf("explicit resolvers %v unexpectedly contain public fallback %s", r.resolvers, fb)
		}
	}

	// 3. off/none/disabled modes return nil (fail-closed).
	for _, mode := range []string{"off", "OFF", "none", "disabled", "  Disabled "} {
		t.Setenv("ARTEX_DNS_RESOLVERS", mode)
		if got := newDNSResolverWithResolvConf(deployResolv); got != nil {
			t.Fatalf("ARTEX_DNS_RESOLVERS=%q returned %+v, want nil", mode, got)
		}
	}

	// 4. ARTEX_DNS_NO_PUBLIC_FALLBACK fails closed when resolv.conf has 0 servers.
	t.Setenv("ARTEX_DNS_RESOLVERS", "")
	emptyResolv := filepath.Join(t.TempDir(), "empty.conf")
	if err := os.WriteFile(emptyResolv, []byte("# no nameservers\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"1", "true", "TRUE"} {
		t.Setenv("ARTEX_DNS_NO_PUBLIC_FALLBACK", flag)
		got := newDNSResolverWithResolvConf(emptyResolv)
		if got != nil {
			t.Fatalf("ARTEX_DNS_NO_PUBLIC_FALLBACK=%q with empty resolv.conf returned %+v, want nil", flag, got)
		}
		if _, err := got.QueryMultiple(context.Background(), "example.test"); err == nil {
			t.Fatalf("expected nil resolver QueryMultiple error")
		}
	}
}

func TestEngine_DNSFailClosedOnProxy(t *testing.T) {
	t.Setenv("ARTEX_DNS_FAIL_CLOSED_ON_PROXY", "1")
	t.Setenv("ARTEX_DNS_RESOLVERS", "")

	proxyOn := func() string { return "http://127.0.0.1:8888" }
	proxyOff := func() string { return "" }

	// Non-explicit resolver + active proxy -> skip DNS enrichment.
	e := New(nil, proxyOn, 1)
	defer e.Close()
	if !e.shouldSkipDNSForProxy() {
		t.Fatal("expected shouldSkipDNSForProxy()=true when ARTEX_DNS_FAIL_CLOSED_ON_PROXY=1, proxy active, and no explicit resolvers")
	}

	// Empty proxy() -> allow DNS enrichment.
	eNoProxy := New(nil, proxyOff, 1)
	defer eNoProxy.Close()
	if eNoProxy.shouldSkipDNSForProxy() {
		t.Fatal("expected shouldSkipDNSForProxy()=false when proxy() returns empty string")
	}

	// Explicit ARTEX_DNS_RESOLVERS + active proxy -> allow DNS enrichment.
	t.Setenv("ARTEX_DNS_RESOLVERS", "127.0.0.1:5353")
	eExplicit := New(nil, proxyOn, 1)
	defer eExplicit.Close()
	if eExplicit.shouldSkipDNSForProxy() {
		t.Fatal("expected shouldSkipDNSForProxy()=false when explicit ARTEX_DNS_RESOLVERS is configured")
	}
}
