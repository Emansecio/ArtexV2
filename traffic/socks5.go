package traffic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
)

const (
	SOCKS5EnabledEnv    = "ARTEX_SOCKS5_ENABLED"
	SOCKS5AddrEnv       = "ARTEX_SOCKS5_ADDR"
	SOCKS5UDPEnabledEnv = "ARTEX_SOCKS5_UDP_ENABLED"

	DefaultSOCKS5Addr               = "127.0.0.1:1080"
	DefaultSOCKS5MaxConcurrent      = 64
	DefaultSOCKS5MaxBytesPerDir     = 4 * 1024 * 1024
	DefaultSOCKS5PreviewBytes       = blobPreview
	DefaultSOCKS5IdleTimeout        = 2 * time.Minute
	DefaultSOCKS5HandshakeTimeout   = 10 * time.Second
	DefaultSOCKS5DialTimeout        = 30 * time.Second
	DefaultSOCKS5PaceTimeout        = paceWaitMax
	DefaultSOCKS5UDPMaxDatagrams    = 1000
	DefaultSOCKS5UDPMaxBytes        = 4 * 1024 * 1024
	DefaultSOCKS5UDPIdleTimeout     = 2 * time.Minute
	DefaultSOCKS5UDPMaxDatagramSize = 65535
)

const (
	socks5Version      = 0x05
	socks5AuthNone     = 0x00
	socks5AuthUserPass = 0x02
	socks5AuthNoAccept = 0xFF
	socks5UserPassVer  = 0x01

	socks5CmdConnect      = 0x01
	socks5CmdBind         = 0x02
	socks5CmdUDPAssociate = 0x03

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSuccess            = 0x00
	socks5RepGeneralFailure     = 0x01
	socks5RepNotAllowed         = 0x02
	socks5RepNetworkUnreachable = 0x03
	socks5RepHostUnreachable    = 0x04
	socks5RepConnectionRefused  = 0x05
	socks5RepTTLExpired         = 0x06
	socks5RepCmdNotSupported    = 0x07
	socks5RepAtypNotSupported   = 0x08
)

type SOCKS5Config struct {
	Addr                             string
	MaxConcurrent, PreviewBytes      int
	MaxBytesPerDir                   int64
	IdleTimeout, HandshakeTimeout    time.Duration
	DialTimeout, PaceTimeout         time.Duration
	DialContext                      func(ctx context.Context, network, addr string) (net.Conn, error)
	BaseContext                      func() context.Context
	OnRecord                         func(RawTCPCapture)
	EnableUDP                        bool
	UDPMaxDatagrams, UDPPreviewBytes int
	UDPMaxBytes                      int64
	UDPIdleTimeout                   time.Duration
	ResolveUDP4                      func(ctx context.Context, addr string) (*net.UDPAddr, error)
	OnRecordUDP                      func(RawUDPCapture)
}

type RawTCPCapture struct {
	Host               string
	Port               int
	StartedAt, EndedAt time.Time
	C2SBytes, S2CBytes int64
	C2SData, S2CData   []byte
	Truncated, Paced   bool
}

func parseEnvBool(envName string) (val, set, ok bool) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(envName)))
	switch raw {
	case "":
		return false, false, true
	case "0", "false", "off", "no":
		return false, true, true
	case "1", "true", "on", "yes":
		return true, true, true
	default:
		return false, true, false
	}
}

func defaultOr[T ~int | ~int64](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

func SOCKS5ConfigFromEnv() (SOCKS5Config, bool) {
	enableUDP, _, udpOK := parseEnvBool(SOCKS5UDPEnabledEnv)
	if !udpOK {
		log.Printf("[traffic] %s=%q is not a boolean; leaving SOCKS5 UDP disabled", SOCKS5UDPEnabledEnv, strings.TrimSpace(os.Getenv(SOCKS5UDPEnabledEnv)))
	}
	enabled, set, ok := parseEnvBool(SOCKS5EnabledEnv)
	if !ok {
		log.Printf("[traffic] %s=%q is not a boolean; leaving SOCKS5 disabled", SOCKS5EnabledEnv, strings.TrimSpace(os.Getenv(SOCKS5EnabledEnv)))
		return SOCKS5Config{}, false
	}
	rawAddr := strings.TrimSpace(os.Getenv(SOCKS5AddrEnv))
	if set && !enabled || (!set && rawAddr == "" && !enableUDP) {
		return SOCKS5Config{}, false
	}
	if rawAddr == "" {
		rawAddr = DefaultSOCKS5Addr
	}
	return SOCKS5Config{Addr: rawAddr, EnableUDP: enableUDP}, true
}

func (c SOCKS5Config) withDefaults() SOCKS5Config {
	if strings.TrimSpace(c.Addr) == "" {
		c.Addr = DefaultSOCKS5Addr
	}
	c.MaxConcurrent = defaultOr(c.MaxConcurrent, DefaultSOCKS5MaxConcurrent)
	c.MaxBytesPerDir = defaultOr(c.MaxBytesPerDir, DefaultSOCKS5MaxBytesPerDir)
	c.PreviewBytes = defaultOr(c.PreviewBytes, DefaultSOCKS5PreviewBytes)
	c.IdleTimeout = defaultOr(c.IdleTimeout, DefaultSOCKS5IdleTimeout)
	c.HandshakeTimeout = defaultOr(c.HandshakeTimeout, DefaultSOCKS5HandshakeTimeout)
	c.DialTimeout = defaultOr(c.DialTimeout, DefaultSOCKS5DialTimeout)
	c.PaceTimeout = defaultOr(c.PaceTimeout, DefaultSOCKS5PaceTimeout)
	if c.DialContext == nil {
		c.DialContext = intercept.PinnedDialer("socks5", false)
	}
	c.UDPMaxDatagrams = defaultOr(c.UDPMaxDatagrams, DefaultSOCKS5UDPMaxDatagrams)
	c.UDPMaxBytes = defaultOr(c.UDPMaxBytes, DefaultSOCKS5UDPMaxBytes)
	c.UDPIdleTimeout = defaultOr(c.UDPIdleTimeout, DefaultSOCKS5UDPIdleTimeout)
	c.UDPPreviewBytes = defaultOr(c.UDPPreviewBytes, c.PreviewBytes)
	if c.ResolveUDP4 == nil {
		c.ResolveUDP4 = intercept.PinnedUDP4Resolver("socks5-udp", false)
	}
	return c
}

// relayServerBase owns listener accept/tracking/shutdown shared by SOCKS5 and transparent TCP.
type relayServerBase struct {
	tag    string
	ln     net.Listener
	sem    chan struct{}
	stop   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
	mu     sync.Mutex
	active map[io.Closer]struct{}
}

func newRelayServerBase(tag string, ln net.Listener, maxConcurrent int) relayServerBase {
	return relayServerBase{
		tag: tag, ln: ln, sem: make(chan struct{}, maxConcurrent),
		stop: make(chan struct{}), active: map[io.Closer]struct{}{},
	}
}

func (s *relayServerBase) listenAddr() string {
	if s == nil || s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *relayServerBase) Close() error {
	var closeErr error
	s.once.Do(func() {
		close(s.stop)
		closeErr = s.ln.Close()
		s.mu.Lock()
		for c := range s.active {
			_ = c.Close()
		}
		s.mu.Unlock()
	})
	s.wg.Wait()
	return closeErr
}

func (s *relayServerBase) stopping() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

func (s *relayServerBase) trackConn(c io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping() {
		return false
	}
	s.active[c] = struct{}{}
	return true
}

func (s *relayServerBase) untrackConn(c io.Closer) {
	s.mu.Lock()
	delete(s.active, c)
	s.mu.Unlock()
}

func (s *relayServerBase) serve(handle func(net.Conn)) {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.stopping() || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Printf("[traffic/%s] accept error: %v", s.tag, err)
			return
		}
		if !s.trackConn(conn) {
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			defer c.Close()
			handle(c)
		}(conn)
	}
}

type socks5Server struct {
	relayServerBase
	t   *Traffic
	cfg SOCKS5Config
}

func (t *Traffic) StartSOCKS5(cfg SOCKS5Config) (string, error) {
	cfg = cfg.withDefaults()
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return "", fmt.Errorf("socks5 listen %s: %w", cfg.Addr, err)
	}
	srv := &socks5Server{relayServerBase: newRelayServerBase("socks5", ln, cfg.MaxConcurrent), t: t, cfg: cfg}
	t.socksMu.Lock()
	if t.socks != nil {
		t.socksMu.Unlock()
		_ = ln.Close()
		return "", errors.New("socks5 listener already running")
	}
	t.socks = srv
	t.socksMu.Unlock()
	srv.wg.Add(1)
	go srv.serve(srv.handleConn)
	return ln.Addr().String(), nil
}

func (t *Traffic) SOCKS5Addr() string {
	t.socksMu.Lock()
	defer t.socksMu.Unlock()
	if t.socks == nil {
		return ""
	}
	return t.socks.listenAddr()
}

func (t *Traffic) SOCKS5UDPEnabled() bool {
	t.socksMu.Lock()
	defer t.socksMu.Unlock()
	return t.socks != nil && t.socks.cfg.EnableUDP
}

func (s *socks5Server) handleConn(client net.Conn) {
	_ = client.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	paced, ok := s.negotiateAuth(client)
	if !ok {
		return
	}
	cmd, atyp, host, port, rep := readSOCKS5Request(client, s.cfg.EnableUDP)
	if rep != socks5RepSuccess {
		_ = writeSOCKS5Reply(client, rep, nil)
		return
	}
	if cmd == socks5CmdUDPAssociate {
		s.handleUDPAssociate(client, atyp, host, port)
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	upstream, dialCalled, err := dialPacedTCP(s.stop, s.cfg.BaseContext, s.cfg.PaceTimeout, s.cfg.DialTimeout, s.cfg.DialContext, targetAddr)
	if err != nil {
		rep := byte(socks5RepNotAllowed)
		if dialCalled {
			rep = mapDialErrorToSOCKS5Reply(err)
		}
		_ = writeSOCKS5Reply(client, rep, nil)
		return
	}
	if !s.trackConn(upstream) {
		_ = upstream.Close()
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	defer s.untrackConn(upstream)
	defer upstream.Close()

	_ = client.SetDeadline(time.Time{})
	if err := writeSOCKS5Reply(client, socks5RepSuccess, upstream.LocalAddr()); err != nil {
		return
	}
	rec := relayBidirectional(client, upstream, host, port, paced, s.cfg.MaxBytesPerDir, s.cfg.IdleTimeout)
	if s.t != nil && s.t.db != nil {
		if _, err := s.t.RecordRawTCPStream(rec, s.cfg.PreviewBytes); err != nil {
			log.Printf("[traffic/socks5] failed to record raw tcp stream %s:%d: %v", rec.Host, rec.Port, err)
		}
	}
	if s.cfg.OnRecord != nil {
		s.cfg.OnRecord(rec)
	}
}

func (s *socks5Server) negotiateAuth(conn net.Conn) (paced, ok bool) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != socks5Version || hdr[1] == 0 {
		return false, false
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return false, false
	}
	var hasNone, hasUserPass bool
	for _, m := range methods {
		if m == socks5AuthNone {
			hasNone = true
		} else if m == socks5AuthUserPass {
			hasUserPass = true
		}
	}
	// Restrict both no-auth and unverified user/pass to loopback peers.
	if isLoopbackRemote(conn.RemoteAddr()) {
		if hasUserPass {
			if _, err := conn.Write([]byte{socks5Version, socks5AuthUserPass}); err != nil {
				return false, false
			}
			return readSOCKS5UserPass(conn)
		}
		if hasNone {
			_, err := conn.Write([]byte{socks5Version, socks5AuthNone})
			return false, err == nil
		}
	}
	_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
	return false, false
}

func readExactBytes(r io.Reader, n int) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	return buf, err
}

func resolveBaseCtx(fn func() context.Context) context.Context {
	if fn != nil {
		if ctx := fn(); ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

func readSOCKS5UserPass(conn net.Conn) (paced, ok bool) {
	head, err := readExactBytes(conn, 2)
	if err != nil {
		return false, false
	}
	if head[0] != socks5UserPassVer {
		_, _ = conn.Write([]byte{socks5UserPassVer, 0x01})
		return false, false
	}
	uname, err := readExactBytes(conn, int(head[1]))
	if err != nil {
		return false, false
	}
	plen, err := readExactBytes(conn, 1)
	if err != nil {
		return false, false
	}
	if _, err := readExactBytes(conn, int(plen[0])); err != nil {
		return false, false
	}
	if _, err := conn.Write([]byte{socks5UserPassVer, 0x00}); err != nil {
		return false, false
	}
	return string(uname) == egress.PaceUser, true
}

func readSOCKS5Request(conn net.Conn, enableUDP bool) (cmd, atyp byte, host string, port int, rep byte) {
	hdr, err := readExactBytes(conn, 4)
	if err != nil || hdr[0] != socks5Version || hdr[2] != 0x00 {
		return 0, 0, "", 0, socks5RepGeneralFailure
	}
	cmd, atyp = hdr[1], hdr[3]
	switch atyp {
	case socks5AtypIPv4, socks5AtypIPv6:
		n := 4
		if atyp == socks5AtypIPv6 {
			n = 16
		}
		ip, err := readExactBytes(conn, n)
		if err != nil {
			return cmd, atyp, "", 0, socks5RepGeneralFailure
		}
		host = net.IP(ip).String()
	case socks5AtypDomain:
		l, err := readExactBytes(conn, 1)
		if err != nil || l[0] == 0 {
			return cmd, atyp, "", 0, socks5RepGeneralFailure
		}
		dom, err := readExactBytes(conn, int(l[0]))
		if err != nil {
			return cmd, atyp, "", 0, socks5RepGeneralFailure
		}
		if host = strings.TrimSpace(string(dom)); host == "" {
			return cmd, atyp, "", 0, socks5RepGeneralFailure
		}
	default:
		return cmd, atyp, "", 0, socks5RepAtypNotSupported
	}
	pbuf, err := readExactBytes(conn, 2)
	if err != nil {
		return cmd, atyp, "", 0, socks5RepGeneralFailure
	}
	port = int(binary.BigEndian.Uint16(pbuf))
	switch cmd {
	case socks5CmdConnect:
		if port <= 0 || port > 65535 {
			return cmd, atyp, "", 0, socks5RepGeneralFailure
		}
		return cmd, atyp, host, port, socks5RepSuccess
	case socks5CmdUDPAssociate:
		if !enableUDP {
			return cmd, atyp, "", 0, socks5RepCmdNotSupported
		}
		if atyp == socks5AtypIPv6 {
			return cmd, atyp, "", 0, socks5RepAtypNotSupported
		}
		return cmd, atyp, host, port, socks5RepSuccess
	default:
		return cmd, atyp, "", 0, socks5RepCmdNotSupported
	}
}

func writeSOCKS5Reply(conn net.Conn, rep byte, bindAddr net.Addr) error {
	var bndIP net.IP
	var bndPort int
	switch a := bindAddr.(type) {
	case *net.TCPAddr:
		if a != nil {
			bndIP, bndPort = a.IP, a.Port
		}
	case *net.UDPAddr:
		if a != nil {
			bndIP, bndPort = a.IP, a.Port
		}
	}
	out := make([]byte, 0, 22)
	if ip4 := bndIP.To4(); ip4 != nil {
		out = append(append(out, socks5Version, rep, 0x00, socks5AtypIPv4), ip4...)
	} else if ip16 := bndIP.To16(); ip16 != nil {
		out = append(append(out, socks5Version, rep, 0x00, socks5AtypIPv6), ip16...)
	} else {
		out = append(out, socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(bndPort))
	_, err := conn.Write(out)
	return err
}

func dialPacedTCP(
	stop <-chan struct{},
	baseCtxFn func() context.Context,
	paceTimeout, dialTimeout time.Duration,
	dialFn func(context.Context, string, string) (net.Conn, error),
	targetAddr string,
) (conn net.Conn, dialCalled bool, err error) {
	stopCtx, stopCancel := context.WithCancel(resolveBaseCtx(baseCtxFn))
	defer stopCancel()
	go func() {
		select {
		case <-stop:
			stopCancel()
		case <-stopCtx.Done():
		}
	}()
	govCtx, govCancel := context.WithTimeout(stopCtx, paceTimeout)
	defer govCancel()
	conn, err = egress.Do(egress.Current(), govCtx, &url.URL{Scheme: "tcp", Host: targetAddr}, func() (net.Conn, error) {
		dialCalled = true
		dialCtx, dialCancel := context.WithTimeout(stopCtx, dialTimeout)
		defer dialCancel()
		return dialFn(dialCtx, "tcp", targetAddr)
	})
	return conn, dialCalled, err
}

func mapDialErrorToSOCKS5Reply(err error) byte {
	if _, blocked := intercept.IsTargetBlocked(err); blocked {
		return socks5RepNotAllowed
	}
	var dnsErr *net.DNSError
	low := strings.ToLower(err.Error())
	switch {
	case errors.As(err, &dnsErr), errors.Is(err, syscall.EHOSTUNREACH),
		strings.Contains(low, "no route to host"), strings.Contains(low, "no such host"), strings.Contains(low, "host is unreachable"):
		return socks5RepHostUnreachable
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(low, "connection refused"):
		return socks5RepConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH), strings.Contains(low, "network is unreachable"):
		return socks5RepNetworkUnreachable
	case errors.Is(err, context.DeadlineExceeded):
		return socks5RepTTLExpired
	}
	return socks5RepGeneralFailure
}

func isLoopbackRemote(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	if a, ok := addr.(*net.TCPAddr); ok {
		return a.IP != nil && a.IP.IsLoopback()
	}
	h, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		h = addr.String()
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

type limitedCapture struct {
	max, total int64
	buf        []byte
	truncated  bool
}

func (c *limitedCapture) record(p []byte) {
	if len(p) == 0 {
		return
	}
	c.total += int64(len(p))
	rem := c.max - int64(len(c.buf))
	if int64(len(p)) > rem {
		c.truncated = true
		if rem > 0 {
			c.buf = append(c.buf, p[:rem]...)
		}
		return
	}
	c.buf = append(c.buf, p...)
}

func relayBidirectional(client, upstream net.Conn, host string, port int, paced bool, maxBytes int64, idle time.Duration) RawTCPCapture {
	startedAt := time.Now().UTC()
	c2sCap, s2cCap := &limitedCapture{max: maxBytes}, &limitedCapture{max: maxBytes}
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); relayHalf(upstream, client, c2sCap, idle, &lastActive); closeWrite(upstream) }()
	go func() { defer wg.Done(); relayHalf(client, upstream, s2cCap, idle, &lastActive); closeWrite(client) }()
	wg.Wait()
	return RawTCPCapture{
		Host: host, Port: port, StartedAt: startedAt, EndedAt: time.Now().UTC(),
		C2SBytes: c2sCap.total, S2CBytes: s2cCap.total, C2SData: c2sCap.buf, S2CData: s2cCap.buf,
		Truncated: c2sCap.truncated || s2cCap.truncated, Paced: paced,
	}
}

func relayHalf(dst, src net.Conn, cap *limitedCapture, idle time.Duration, lastActive *atomic.Int64) {
	buf, nextWait := make([]byte, 32*1024), idle
	for {
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(nextWait))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if lastActive != nil {
				lastActive.Store(time.Now().UnixNano())
			}
			chunk := buf[:n]
			cap.record(chunk)
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			if _, werr := dst.Write(chunk); werr != nil {
				return
			}
			if lastActive != nil {
				lastActive.Store(time.Now().UnixNano())
			}
			nextWait = idle
		}
		if rerr != nil {
			var ne net.Error
			if idle > 0 && lastActive != nil && errors.As(rerr, &ne) && ne.Timeout() {
				if rem := idle - time.Since(time.Unix(0, lastActive.Load())); rem > 0 {
					nextWait = min(rem, idle)
					continue
				}
			}
			return
		}
	}
}

func closeWrite(c net.Conn) {
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
	}
}
