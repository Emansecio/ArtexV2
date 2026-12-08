package traffic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/intercept"
)

const (
	TransparentTCPEnabledEnv  = "ARTEX_TRANSPARENT_TCP_ENABLED"
	TransparentTCPAddrEnv     = "ARTEX_TRANSPARENT_TCP_ADDR"
	DefaultTransparentTCPAddr = "127.0.0.1:1081"
	afInet                    = 2
	sockaddrInSize            = 16
)

var (
	ErrTransparentTCPNotLinux        = errors.New("transparent TCP inbound (SO_ORIGINAL_DST) is only supported on Linux")
	ErrTransparentTCPIPv6Unsupported = errors.New("transparent TCP inbound currently supports IPv4 only; IPv6 is not covered")
)

type TransparentTCPConfig struct {
	Addr                          string
	MaxConcurrent, PreviewBytes   int
	MaxBytesPerDir                int64
	IdleTimeout, HandshakeTimeout time.Duration
	DialTimeout, PaceTimeout      time.Duration
	DialContext                   func(ctx context.Context, network, addr string) (net.Conn, error)
	BaseContext                   func() context.Context
	origDst                       func(conn net.Conn) (net.IP, int, error) // test hook
}

func TransparentTCPConfigFromEnv() (TransparentTCPConfig, bool) {
	enabled, set, ok := parseEnvBool(TransparentTCPEnabledEnv)
	if !ok {
		log.Printf("[traffic] %s=%q is not a boolean; leaving transparent TCP disabled", TransparentTCPEnabledEnv, strings.TrimSpace(os.Getenv(TransparentTCPEnabledEnv)))
		return TransparentTCPConfig{}, false
	}
	rawAddr := strings.TrimSpace(os.Getenv(TransparentTCPAddrEnv))
	if set && !enabled || (!set && rawAddr == "") {
		return TransparentTCPConfig{}, false
	}
	if rawAddr == "" {
		rawAddr = DefaultTransparentTCPAddr
	}
	return TransparentTCPConfig{Addr: rawAddr}, true
}

func (c TransparentTCPConfig) withDefaults() TransparentTCPConfig {
	if strings.TrimSpace(c.Addr) == "" {
		c.Addr = DefaultTransparentTCPAddr
	}
	c.MaxConcurrent = defaultOr(c.MaxConcurrent, DefaultSOCKS5MaxConcurrent)
	c.MaxBytesPerDir = defaultOr(c.MaxBytesPerDir, DefaultSOCKS5MaxBytesPerDir)
	c.PreviewBytes = defaultOr(c.PreviewBytes, DefaultSOCKS5PreviewBytes)
	c.IdleTimeout = defaultOr(c.IdleTimeout, DefaultSOCKS5IdleTimeout)
	c.HandshakeTimeout = defaultOr(c.HandshakeTimeout, DefaultSOCKS5HandshakeTimeout)
	c.DialTimeout = defaultOr(c.DialTimeout, DefaultSOCKS5DialTimeout)
	c.PaceTimeout = defaultOr(c.PaceTimeout, DefaultSOCKS5PaceTimeout)
	if c.DialContext == nil {
		c.DialContext = intercept.PinnedDialer("transparent", false)
	}
	if c.origDst == nil {
		c.origDst = originalDstIPv4
	}
	return c
}

// parseOriginalDstIPv4 parses Linux struct sockaddr_in from SO_ORIGINAL_DST.
func parseOriginalDstIPv4(raw []byte) (net.IP, int, error) {
	if len(raw) < sockaddrInSize {
		return nil, 0, fmt.Errorf("short SO_ORIGINAL_DST buffer: got %d bytes, want %d", len(raw), sockaddrInSize)
	}
	if family := binary.NativeEndian.Uint16(raw[0:2]); family != afInet {
		if family == 10 {
			return nil, 0, ErrTransparentTCPIPv6Unsupported
		}
		return nil, 0, fmt.Errorf("unsupported SO_ORIGINAL_DST address family %d (want AF_INET=%d)", family, afInet)
	}
	port := int(binary.BigEndian.Uint16(raw[2:4]))
	if port <= 0 || port > 65535 {
		return nil, 0, fmt.Errorf("invalid SO_ORIGINAL_DST port %d", port)
	}
	ip := net.IPv4(raw[4], raw[5], raw[6], raw[7]).To4()
	if ip == nil || ip.IsUnspecified() {
		return nil, 0, fmt.Errorf("invalid SO_ORIGINAL_DST IPv4 address %v", ip)
	}
	return ip, port, nil
}

func isSelfRedirect(origIP net.IP, origPort int, localAddr net.Addr) bool {
	localTCP, ok := localAddr.(*net.TCPAddr)
	if origIP == nil || origPort <= 0 || !ok || localTCP == nil || localTCP.Port != origPort {
		return false
	}
	return localTCP.IP == nil || localTCP.IP.IsUnspecified() || origIP.Equal(localTCP.IP)
}

type transparentServer struct {
	relayServerBase
	t   *Traffic
	cfg TransparentTCPConfig
}

func (t *Traffic) StartTransparentTCP(cfg TransparentTCPConfig) (string, error) {
	if !transparentTCPSupported && cfg.origDst == nil {
		return "", ErrTransparentTCPNotLinux
	}
	cfg = cfg.withDefaults()
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return "", fmt.Errorf("invalid transparent TCP listen address %q: %w", cfg.Addr, err)
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.To4() == nil {
		return "", ErrTransparentTCPIPv6Unsupported
	}
	ln, err := net.Listen("tcp4", cfg.Addr)
	if err != nil {
		return "", fmt.Errorf("listen transparent TCP on %s: %w", cfg.Addr, err)
	}
	srv := &transparentServer{relayServerBase: newRelayServerBase("transparent", ln, cfg.MaxConcurrent), t: t, cfg: cfg}
	t.transparentMu.Lock()
	if t.transparent != nil {
		existing := ""
		if t.transparent.ln != nil {
			existing = t.transparent.ln.Addr().String()
		}
		t.transparentMu.Unlock()
		_ = ln.Close()
		return "", fmt.Errorf("transparent TCP listener already running on %s", existing)
	}
	t.transparent = srv
	t.transparentMu.Unlock()
	srv.wg.Add(1)
	go srv.serve(srv.handleConn)
	return ln.Addr().String(), nil
}

func (t *Traffic) TransparentTCPAddr() string {
	t.transparentMu.Lock()
	defer t.transparentMu.Unlock()
	if t.transparent == nil {
		return ""
	}
	return t.transparent.listenAddr()
}

func (s *transparentServer) handleConn(client net.Conn) {
	_ = client.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	origIP, origPort, err := s.recoverOriginalDst(client)
	if err != nil || isSelfRedirect(origIP, origPort, s.ln.Addr()) {
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return
	}
	host := origIP.String()
	targetAddr := net.JoinHostPort(host, strconv.Itoa(origPort))
	upstream, _, err := dialPacedTCP(s.stop, s.cfg.BaseContext, s.cfg.PaceTimeout, s.cfg.DialTimeout, s.cfg.DialContext, targetAddr)
	if err != nil {
		return
	}
	if !s.trackConn(upstream) {
		_ = upstream.Close()
		return
	}
	defer s.untrackConn(upstream)
	defer upstream.Close()

	_ = client.SetDeadline(time.Time{})
	rec := relayBidirectional(client, upstream, host, origPort, false, s.cfg.MaxBytesPerDir, s.cfg.IdleTimeout)
	if s.t != nil {
		if _, err := s.t.RecordRawTCPStream(rec, s.cfg.PreviewBytes); err != nil {
			log.Printf("[traffic/transparent] failed to record raw TCP stream %s: %v", targetAddr, err)
		}
	}
}

func (s *transparentServer) recoverOriginalDst(client net.Conn) (net.IP, int, error) {
	type res struct {
		ip   net.IP
		port int
		err  error
	}
	ch := make(chan res, 1)
	go func() { ip, port, err := s.cfg.origDst(client); ch <- res{ip, port, err} }()
	timer := time.NewTimer(s.cfg.HandshakeTimeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, 0, r.err
		}
		ip4 := r.ip.To4()
		if r.ip == nil || ip4 == nil {
			return nil, 0, ErrTransparentTCPIPv6Unsupported
		}
		if r.port <= 0 || r.port > 65535 {
			return nil, 0, fmt.Errorf("invalid original destination port %d", r.port)
		}
		if ip4.IsUnspecified() {
			return nil, 0, errors.New("unspecified original destination IP")
		}
		return ip4, r.port, nil
	case <-timer.C:
		return nil, 0, context.DeadlineExceeded
	case <-s.stop:
		return nil, 0, net.ErrClosed
	}
}
