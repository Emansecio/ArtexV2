package traffic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/egress"
)

var (
	errSOCKS5UDPShortPacket     = errors.New("short SOCKS5 UDP packet")
	errSOCKS5UDPBadReserved     = errors.New("non-zero SOCKS5 UDP RSV field")
	errSOCKS5UDPFragmented      = errors.New("SOCKS5 UDP fragmentation (FRAG != 0) is not supported")
	errSOCKS5UDPUnsupportedAtyp = errors.New("unsupported SOCKS5 UDP address type (IPv4/domain only)")
	errSOCKS5UDPBadDestination  = errors.New("invalid SOCKS5 UDP destination address or port")
)

var fallbackUDPAssocSeq atomic.Int64

type RawUDPCapture struct {
	AssociationID, Host string
	Port                int
	Direction           string // "c2s" | "s2c"
	Timestamp           time.Time
	Payload             []byte
}

// parseSOCKS5UDPHeader parses RFC 1928 §7 UDP header (IPv4/domain only, FRAG must be 0).
func parseSOCKS5UDPHeader(pkt []byte) (atyp byte, host string, port int, payload []byte, err error) {
	if len(pkt) < 4 {
		return 0, "", 0, nil, errSOCKS5UDPShortPacket
	}
	if pkt[0] != 0 || pkt[1] != 0 {
		return 0, "", 0, nil, errSOCKS5UDPBadReserved
	}
	if pkt[2] != 0 {
		return 0, "", 0, nil, errSOCKS5UDPFragmented
	}
	atyp, off := pkt[3], 4
	switch atyp {
	case socks5AtypIPv4:
		if len(pkt) < off+6 {
			return atyp, "", 0, nil, errSOCKS5UDPShortPacket
		}
		ip := net.IPv4(pkt[off], pkt[off+1], pkt[off+2], pkt[off+3]).To4()
		if ip == nil || ip.IsUnspecified() {
			return atyp, "", 0, nil, errSOCKS5UDPBadDestination
		}
		host, off = ip.String(), off+4
	case socks5AtypDomain:
		if len(pkt) < off+1 {
			return atyp, "", 0, nil, errSOCKS5UDPShortPacket
		}
		domLen := int(pkt[off])
		off++
		if domLen == 0 || len(pkt) < off+domLen+2 {
			return atyp, "", 0, nil, errSOCKS5UDPShortPacket
		}
		if host = strings.TrimSpace(string(pkt[off : off+domLen])); host == "" {
			return atyp, "", 0, nil, errSOCKS5UDPBadDestination
		}
		off += domLen
	default:
		return atyp, "", 0, nil, errSOCKS5UDPUnsupportedAtyp
	}
	if port = int(binary.BigEndian.Uint16(pkt[off : off+2])); port <= 0 || port > 65535 {
		return atyp, "", 0, nil, errSOCKS5UDPBadDestination
	}
	return atyp, host, port, pkt[off+2:], nil
}

func buildSOCKS5UDPPacket(srcIP net.IP, srcPort int, payload []byte) ([]byte, error) {
	ip4 := srcIP.To4()
	if ip4 == nil || srcPort <= 0 || srcPort > 65535 {
		return nil, errSOCKS5UDPBadDestination
	}
	out := make([]byte, 10+len(payload))
	out[3] = socks5AtypIPv4
	copy(out[4:8], ip4)
	binary.BigEndian.PutUint16(out[8:10], uint16(srcPort))
	copy(out[10:], payload)
	return out, nil
}

func (s *socks5Server) newUDPAssociationID(started time.Time) string {
	seq := &fallbackUDPAssocSeq
	if s.t != nil {
		seq = &s.t.seq
	}
	return fmt.Sprintf("udpa-%d-%04d", started.UnixMilli(), seq.Add(1)%10000)
}

func (s *socks5Server) listenTrackedUDP4(ip net.IP) (*net.UDPConn, bool) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 0})
	if err != nil {
		return nil, false
	}
	if !s.trackConn(c) {
		_ = c.Close()
		return nil, false
	}
	return c, true
}

func (s *socks5Server) handleUDPAssociate(client net.Conn, reqAtyp byte, reqHost string, reqPort int) {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}

	bindIP := net.IPv4(127, 0, 0, 1)
	if ltcp, ok := client.LocalAddr().(*net.TCPAddr); ok && ltcp != nil {
		if ip4 := ltcp.IP.To4(); ip4 != nil && !ip4.IsUnspecified() {
			bindIP = ip4
		}
	}
	relayConn, ok := s.listenTrackedUDP4(bindIP)
	if !ok {
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	defer func() { s.untrackConn(relayConn); _ = relayConn.Close() }()
	upstreamConn, ok := s.listenTrackedUDP4(net.IPv4zero)
	if !ok {
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	defer func() { s.untrackConn(upstreamConn); _ = upstreamConn.Close() }()

	_ = client.SetDeadline(time.Time{})
	if err := writeSOCKS5Reply(client, socks5RepSuccess, relayConn.LocalAddr().(*net.UDPAddr)); err != nil {
		return
	}

	var expectedClientIP net.IP
	expectedClientPort := 0
	if reqAtyp == socks5AtypIPv4 {
		if ip := net.ParseIP(reqHost).To4(); ip != nil && !ip.IsUnspecified() {
			expectedClientIP = ip
		}
		if reqPort > 0 && reqPort <= 65535 {
			expectedClientPort = reqPort
		}
	}
	if expectedClientIP == nil {
		if rtcp, ok := client.RemoteAddr().(*net.TCPAddr); ok && rtcp != nil {
			expectedClientIP = rtcp.IP.To4()
		}
	}

	assocID := s.newUDPAssociationID(time.Now().UTC())
	assocCtx, assocCancel := context.WithCancel(resolveBaseCtx(s.cfg.BaseContext))
	var closeOnce sync.Once
	closeAssoc := func() {
		closeOnce.Do(func() {
			assocCancel()
			_ = relayConn.Close()
			_ = upstreamConn.Close()
			_ = client.Close()
		})
	}
	defer closeAssoc()

	stopWatchDone := make(chan struct{})
	go func() {
		select {
		case <-s.stop:
			closeAssoc()
		case <-assocCtx.Done():
		}
		close(stopWatchDone)
	}()
	defer func() { <-stopWatchDone }()

	var idleTimer *time.Timer
	if s.cfg.UDPIdleTimeout > 0 {
		idleTimer = time.AfterFunc(s.cfg.UDPIdleTimeout, closeAssoc)
		defer idleTimer.Stop()
	}
	touchIdle := func() {
		if idleTimer != nil {
			idleTimer.Reset(s.cfg.UDPIdleTimeout)
		}
	}

	var (
		assocMu       sync.Mutex
		clientUDPAddr *net.UDPAddr
		allowedPeers  = map[string]string{}
		datagramCount int
		byteCount     int64
	)
	consumeBudget := func(payloadLen int) bool {
		assocMu.Lock()
		defer assocMu.Unlock()
		if datagramCount+1 > s.cfg.UDPMaxDatagrams || byteCount+int64(payloadLen) > s.cfg.UDPMaxBytes {
			return false
		}
		datagramCount++
		byteCount += int64(payloadLen)
		return true
	}

	var wg sync.WaitGroup
	wg.Add(3)
	// TCP control connection watcher: association ends when TCP control closes.
	go func() {
		defer wg.Done()
		var discard [64]byte
		for {
			if _, err := client.Read(discard[:]); err != nil {
				closeAssoc()
				return
			}
		}
	}()
	// c2s relay
	go func() {
		defer wg.Done()
		buf := make([]byte, DefaultSOCKS5UDPMaxDatagramSize)
		for {
			n, from, err := relayConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !s.acceptClientUDPSource(from, expectedClientIP, expectedClientPort, &assocMu, &clientUDPAddr) {
				continue
			}
			_, dstHost, dstPort, payload, err := parseSOCKS5UDPHeader(buf[:n])
			if err != nil {
				continue
			}
			payloadCopy := append([]byte(nil), payload...)
			dstUDPAddr, err := s.resolveAndPaceUDP4(assocCtx, net.JoinHostPort(dstHost, strconv.Itoa(dstPort)))
			if err != nil {
				continue
			}
			if !consumeBudget(len(payloadCopy)) {
				closeAssoc()
				return
			}
			assocMu.Lock()
			allowedPeers[dstUDPAddr.String()] = dstHost
			assocMu.Unlock()
			if _, err := upstreamConn.WriteToUDP(payloadCopy, dstUDPAddr); err != nil {
				if assocCtx.Err() != nil {
					return
				}
				continue
			}
			touchIdle()
			s.recordUDPCapture(RawUDPCapture{assocID, dstHost, dstPort, "c2s", time.Now().UTC(), payloadCopy})
		}
	}()
	// s2c relay
	go func() {
		defer wg.Done()
		buf := make([]byte, DefaultSOCKS5UDPMaxDatagramSize)
		for {
			n, from, err := upstreamConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			assocMu.Lock()
			origHost, allowed := allowedPeers[from.String()]
			cli := clientUDPAddr
			assocMu.Unlock()
			if !allowed || cli == nil {
				continue
			}
			payloadCopy := append([]byte(nil), buf[:n]...)
			if !consumeBudget(len(payloadCopy)) {
				closeAssoc()
				return
			}
			wrapped, err := buildSOCKS5UDPPacket(from.IP, from.Port, payloadCopy)
			if err != nil {
				continue
			}
			if _, err := relayConn.WriteToUDP(wrapped, cli); err != nil {
				if assocCtx.Err() != nil {
					return
				}
				continue
			}
			touchIdle()
			s.recordUDPCapture(RawUDPCapture{assocID, origHost, from.Port, "s2c", time.Now().UTC(), payloadCopy})
		}
	}()
	wg.Wait()
}

func (s *socks5Server) acceptClientUDPSource(from *net.UDPAddr, expectedIP net.IP, expectedPort int, mu *sync.Mutex, pinned **net.UDPAddr) bool {
	if from == nil || from.IP == nil {
		return false
	}
	fromIP4 := from.IP.To4()
	if fromIP4 == nil || (expectedIP != nil && !fromIP4.Equal(expectedIP)) || (expectedPort > 0 && from.Port != expectedPort) {
		return false
	}
	mu.Lock()
	defer mu.Unlock()
	if *pinned == nil {
		*pinned = &net.UDPAddr{IP: append(net.IP(nil), fromIP4...), Port: from.Port}
		return true
	}
	return (*pinned).IP.Equal(fromIP4) && (*pinned).Port == from.Port
}

func (s *socks5Server) resolveAndPaceUDP4(assocCtx context.Context, targetAddr string) (*net.UDPAddr, error) {
	resCtx, resCancel := context.WithTimeout(assocCtx, s.cfg.DialTimeout)
	defer resCancel()
	dstAddr, err := s.cfg.ResolveUDP4(resCtx, targetAddr)
	if err != nil {
		return nil, err
	}
	if dstAddr == nil || dstAddr.IP == nil || dstAddr.IP.To4() == nil || dstAddr.Port <= 0 {
		return nil, errSOCKS5UDPBadDestination
	}
	govCtx, govCancel := context.WithTimeout(assocCtx, s.cfg.PaceTimeout)
	defer govCancel()
	if _, err = egress.Do(egress.Current(), govCtx, &url.URL{Scheme: "udp", Host: targetAddr}, func() (struct{}, error) { return struct{}{}, nil }); err != nil {
		return nil, err
	}
	return dstAddr, nil
}

func (s *socks5Server) recordUDPCapture(rec RawUDPCapture) {
	if s.cfg.OnRecordUDP != nil {
		s.cfg.OnRecordUDP(rec)
		return
	}
	if s.t != nil && s.t.db != nil {
		if _, err := s.t.RecordRawUDPDatagram(rec, s.cfg.UDPPreviewBytes); err != nil {
			log.Printf("[traffic/socks5-udp] failed to record datagram assoc=%s dst=%s:%d: %v", rec.AssociationID, rec.Host, rec.Port, err)
		}
	}
}
