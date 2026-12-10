package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/egress"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	raceHardMaxRequests = 30
	raceDefaultRepeat   = 15
	raceMinRepeat       = 2
	raceMinTimeoutSec   = 5
	raceDefaultTimeout  = 15
	raceMaxTimeoutSec   = 30
)

// RaceStrategy controls how concurrent requests are synchronized on the wire.
type RaceStrategy string

const (
	RaceAuto           RaceStrategy = "auto"
	RaceSinglePacketH2 RaceStrategy = "single_packet_h2"
	RaceLastByteH1     RaceStrategy = "last_byte_h1"
	RaceParallel       RaceStrategy = "parallel"
)

// RaceSpec configures a synchronized burst of HTTP requests.
type RaceSpec struct {
	Requests        []StructuredReplayInput `json:"requests"`
	RepeatSingle    int                     `json:"repeat_single"`
	Strategy        RaceStrategy            `json:"strategy"`
	TimeoutSec      int                     `json:"timeout_sec"`
	ForceUnsafe     bool                    `json:"force_unsafe,omitempty"`
	TaskID          string                  `json:"task_id,omitempty"`
	timeoutOverride time.Duration
}

// RaceCluster summarizes a group of similar responses from a race burst.
type RaceCluster struct {
	Status          int    `json:"status"`
	LenRange        [2]int `json:"len_range"`
	Count           int    `json:"count"`
	SampleTrafficID string `json:"sample_traffic_id"`
	Preview         string `json:"preview"`
}

// RaceReport summarizes timing spread and response clusters for a race burst.
type RaceReport struct {
	StrategyUsed        RaceStrategy  `json:"strategy_used"`
	TotalSent           int           `json:"total_sent"`
	Errors              int           `json:"errors,omitempty"`
	WindowSpreadMS      float64       `json:"window_spread_ms"`
	Clusters            []RaceCluster `json:"clusters"`
	RaceAnomalyDetected bool          `json:"race_anomaly_detected"`
}

type raceAttemptResult struct {
	req      ReplayRequest
	status   int
	headers  http.Header
	body     []byte
	sentAt   time.Time
	finished time.Time
	err      error
}

// RunRace executes a synchronized burst of up to 30 HTTP requests using HTTP/2
// single-packet flushing, HTTP/1.1 last-byte synchronization, or parallel dispatch.
func (t *Traffic) RunRace(ctx context.Context, spec RaceSpec, opts ToolOptions) (RaceReport, error) {
	if t == nil || t.db == nil {
		return RaceReport{}, errors.New("traffic store unavailable")
	}
	if len(spec.Requests) == 0 {
		return RaceReport{}, errors.New("requests must contain at least 1 item")
	}

	inputs := spec.Requests
	if len(inputs) == 1 {
		n := spec.RepeatSingle
		if n <= 0 {
			n = raceDefaultRepeat
		}
		if n < raceMinRepeat {
			n = raceMinRepeat
		}
		if n > raceHardMaxRequests {
			n = raceHardMaxRequests
		}
		expanded := make([]StructuredReplayInput, n)
		for i := range expanded {
			expanded[i] = inputs[0]
		}
		inputs = expanded
	} else if len(inputs) > raceHardMaxRequests {
		return RaceReport{}, fmt.Errorf("requests exceeds hard limit of %d (got %d)", raceHardMaxRequests, len(inputs))
	}

	timeoutSec := spec.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = raceDefaultTimeout
	} else if timeoutSec < raceMinTimeoutSec {
		timeoutSec = raceMinTimeoutSec
	} else if timeoutSec > raceMaxTimeoutSec {
		timeoutSec = raceMaxTimeoutSec
	}
	runTimeout := time.Duration(timeoutSec) * time.Second
	if spec.timeoutOverride > 0 {
		runTimeout = spec.timeoutOverride
	}
	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	taskIDNum, taskIDStr := opts.resolveTaskID(ctx, spec.TaskID)
	reqs := make([]ReplayRequest, 0, len(inputs))
	for i, in := range inputs {
		if strings.TrimSpace(in.FromID) == "" {
			return RaceReport{}, fmt.Errorf("requests[%d]: from_id is required", i)
		}
		baseReq, _, err := t.loadExchangeSnapshots(in.FromID)
		if err != nil {
			return RaceReport{}, fmt.Errorf("requests[%d]: %w", i, err)
		}
		in.TaskID = taskIDStr
		rr, err := ApplyStructuredReplayMutations(baseReq, in)
		if err != nil {
			return RaceReport{}, fmt.Errorf("requests[%d]: %w", i, err)
		}
		rr.SourceTool = "race"
		rr.DialContext = opts.DialContext
		rr.CheckURL = opts.CheckURL
		if prof := strings.TrimSpace(in.Profile); prof != "" {
			if opts.Session == nil {
				return RaceReport{}, fmt.Errorf("requests[%d]: session profile %q requested, but session manager is unavailable", i, prof)
			}
			if err := opts.Session.ApplyProfile(runCtx, taskIDNum, prof, &rr); err != nil {
				return RaceReport{}, fmt.Errorf("requests[%d]: apply profile %q: %w", i, prof, err)
			}
		}
		if opts.CheckURL != nil {
			if err := opts.CheckURL(runCtx, "traffic_race", rr.URL); err != nil {
				return RaceReport{}, err
			}
		}
		if rr.EnforceSafety || !spec.ForceUnsafe {
			if safety := ClassifyReplaySafety(rr.Method, rr.URL, rr.Headers, rr.Body, nil); !safety.Safe {
				return RaceReport{}, fmt.Errorf("%w: %s (set force_unsafe=true to race it anyway)", ErrReplayUnsafe, safety.Reason)
			}
		}
		reqs = append(reqs, rr)
	}

	strategy := spec.Strategy
	if strategy == "" {
		strategy = RaceAuto
	}
	switch strategy {
	case RaceAuto, RaceSinglePacketH2, RaceLastByteH1, RaceParallel:
	default:
		return RaceReport{}, fmt.Errorf("invalid strategy %q (expected auto, single_packet_h2, last_byte_h1, or parallel)", strategy)
	}
	if strategy == RaceSinglePacketH2 && !canUseSinglePacketH2(reqs) {
		return RaceReport{}, errors.New("single_packet_h2 requires all requests to share the same https host")
	}

	// Admit egress once per unique target host before direct raw H2/H1 bursts so
	// quarantine and rate/backoff limits apply without serializing the race window.
	// RaceParallel delegates to t.Replay, which performs its own egress admission
	// and response observation; holding LaneActive across t.Replay would self-deadlock
	// when the dynamic per-host limit is <= 2 (1 slot reserved for Verify/Session).
	var egressReleases []func()
	defer func() {
		for i := len(egressReleases) - 1; i >= 0; i-- {
			egressReleases[i]()
		}
	}()
	if strategy != RaceParallel {
		type hostTarget struct {
			key string
			u   *url.URL
		}
		seenHosts := make(map[string]bool, len(reqs))
		var hostTargets []hostTarget
		for _, rr := range reqs {
			u, uerr := url.Parse(rr.URL)
			if uerr != nil || u.Host == "" {
				continue
			}
			hk := egress.HostKey(u)
			if !seenHosts[hk] {
				seenHosts[hk] = true
				hostTargets = append(hostTargets, hostTarget{key: hk, u: u})
			}
		}
		slices.SortFunc(hostTargets, func(a, b hostTarget) int { return strings.Compare(a.key, b.key) })
		for _, ht := range hostTargets {
			rel, _, _, aerr := admitReplayEgress(runCtx, ht.u, taskIDStr)
			if aerr != nil {
				return RaceReport{}, aerr
			}
			egressReleases = append(egressReleases, rel)
		}
	}

	var results []raceAttemptResult
	var used RaceStrategy
	var err error

	switch strategy {
	case RaceAuto:
		if canUseSinglePacketH2(reqs) {
			results, err = t.runSinglePacketH2(runCtx, reqs, opts.DialContext)
			if err == nil {
				used = RaceSinglePacketH2
			}
		}
		if used == "" {
			results = t.runLastByteH1(runCtx, reqs, opts.DialContext)
			used = RaceLastByteH1
		}
	case RaceSinglePacketH2:
		results, err = t.runSinglePacketH2(runCtx, reqs, opts.DialContext)
		if err != nil {
			return RaceReport{}, err
		}
		used = RaceSinglePacketH2
	case RaceLastByteH1:
		results = t.runLastByteH1(runCtx, reqs, opts.DialContext)
		used = RaceLastByteH1
	case RaceParallel:
		results = t.runParallelRace(runCtx, reqs)
		used = RaceParallel
	}

	for i := len(egressReleases) - 1; i >= 0; i-- {
		egressReleases[i]()
	}
	egressReleases = nil
	if used != RaceParallel {
		if gov := egress.Current(); gov != nil {
			for _, res := range results {
				u, uerr := url.Parse(res.req.URL)
				if uerr != nil || u.Host == "" {
					continue
				}
				hk := egress.HostKey(u)
				var dur time.Duration
				if !res.sentAt.IsZero() && !res.finished.IsZero() && res.finished.After(res.sentAt) {
					dur = res.finished.Sub(res.sentAt)
				}
				if res.err != nil {
					if isTimeoutError(res.err) {
						gov.ObserveResponse(hk, 0, nil, dur, true)
					}
				} else if res.status > 0 {
					gov.ObserveResponseWithBody(hk, res.status, res.headers, egress.DecodeWAFBodyPreview(res.headers, res.body), dur, false)
				}
			}
		}
	}

	recCtx, recCancel := context.WithTimeout(ctx, 5*time.Second)
	defer recCancel()
	return t.summarizeRaceResults(recCtx, used, reqs, results), nil
}

func canUseSinglePacketH2(reqs []ReplayRequest) bool {
	if len(reqs) == 0 {
		return false
	}
	var host string
	for _, r := range reqs {
		u, err := url.Parse(r.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return false
		}
		if host == "" {
			host = strings.ToLower(u.Host)
		} else if strings.ToLower(u.Host) != host {
			return false
		}
	}
	return true
}

func setTCPNoDelay(conn net.Conn) {
	type noDelay interface{ SetNoDelay(bool) error }
	if tc, ok := conn.(noDelay); ok {
		_ = tc.SetNoDelay(true)
	}
}

func (t *Traffic) runSinglePacketH2(ctx context.Context, reqs []ReplayRequest, dialCtx func(context.Context, string, string) (net.Conn, error)) ([]raceAttemptResult, error) {
	firstURL, err := url.Parse(reqs[0].URL)
	if err != nil {
		return nil, err
	}
	host := firstURL.Hostname()
	port := firstURL.Port()
	if port == "" {
		port = "443"
	}
	dialAddr := net.JoinHostPort(host, port)
	if dialCtx == nil {
		dialCtx = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	rawConn, err := t.dialRawTarget(ctx, dialCtx, dialAddr)
	if err != nil {
		return nil, fmt.Errorf("h2 dial: %w", err)
	}
	defer rawConn.Close()
	setTCPNoDelay(rawConn)

	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.SetDeadline(time.Now()) })
	defer stopCancel()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, //nolint:gosec // matches MITM proxy SslInsecure for authorized targets
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2"},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("h2 tls handshake: %w", err)
	}
	if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
		return nil, errors.New("server did not negotiate h2 ALPN")
	}

	if _, err := io.WriteString(tlsConn, http2.ClientPreface); err != nil {
		return nil, fmt.Errorf("h2 preface: %w", err)
	}
	fr := http2.NewFramer(tlsConn, tlsConn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(); err != nil {
		return nil, fmt.Errorf("h2 settings: %w", err)
	}
	warmPing := [8]byte{'a', 'r', 't', 'e', 'x', 'h', '2', '0'}
	if err := fr.WritePing(false, warmPing); err != nil {
		return nil, fmt.Errorf("h2 warm ping: %w", err)
	}

	maxFrameSize := 16384
	connWindow := int64(65535)
	initialStreamWindow := 65535
	_ = rawConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
initLoop:
	for {
		f, serr := fr.ReadFrame()
		if serr != nil {
			break
		}
		switch frame := f.(type) {
		case *http2.SettingsFrame:
			if !frame.IsAck() {
				if v, ok := frame.Value(http2.SettingMaxFrameSize); ok && v >= 16384 && v <= 16777215 {
					maxFrameSize = int(v)
				}
				if v, ok := frame.Value(http2.SettingInitialWindowSize); ok && v <= 0x7fffffff {
					initialStreamWindow = int(v)
				}
				_ = fr.WriteSettingsAck()
			}
		case *http2.WindowUpdateFrame:
			if frame.StreamID == 0 {
				connWindow += int64(frame.Increment)
			}
		case *http2.PingFrame:
			if frame.IsAck() {
				if frame.Data == warmPing {
					break initLoop
				}
			} else {
				_ = fr.WritePing(true, frame.Data)
			}
		}
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Time{})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var totalBodyBytes int64
	for i, rr := range reqs {
		if len(rr.Body) > initialStreamWindow {
			return nil, fmt.Errorf("h2 request %d body (%d bytes) exceeds initial stream flow-control window (%d)", i, len(rr.Body), initialStreamWindow)
		}
		totalBodyBytes += int64(len(rr.Body))
	}
	if totalBodyBytes > connWindow {
		return nil, fmt.Errorf("h2 staged body bytes (%d) exceed connection flow-control window (%d)", totalBodyBytes, connWindow)
	}

	// Stage HEADERS and all-but-last DATA byte on the connection, holding final END_STREAM frames in finalBuf.
	var hpackBuf bytes.Buffer
	henc := hpack.NewEncoder(&hpackBuf)
	var finalBuf bytes.Buffer
	finalFramer := http2.NewFramer(&finalBuf, nil)

	streamIdx := make(map[uint32]int, len(reqs))
	results := make([]raceAttemptResult, len(reqs))

	for i, rr := range reqs {
		u, err := url.Parse(rr.URL)
		if err != nil {
			return nil, err
		}
		streamID := uint32(1 + i*2)
		streamIdx[streamID] = i
		results[i] = raceAttemptResult{req: rr, headers: http.Header{}}

		hpackBuf.Reset()
		reqPath := u.RequestURI()
		if reqPath == "" {
			reqPath = "/"
		}
		_ = henc.WriteField(hpack.HeaderField{Name: ":method", Value: rr.Method})
		_ = henc.WriteField(hpack.HeaderField{Name: ":scheme", Value: u.Scheme})
		_ = henc.WriteField(hpack.HeaderField{Name: ":authority", Value: u.Host})
		_ = henc.WriteField(hpack.HeaderField{Name: ":path", Value: reqPath})
		for _, h := range rr.Headers {
			lk := strings.ToLower(strings.TrimSpace(h.Name))
			if lk == "" || strings.HasPrefix(lk, ":") || !validHeaderName(lk) || strings.ContainsAny(h.Value, "\r\n\x00") ||
				lk == "host" || lk == "connection" || lk == "content-length" || lk == "transfer-encoding" ||
				lk == "keep-alive" || lk == "proxy-connection" || lk == "proxy-authorization" || lk == "upgrade" {
				continue
			}
			val := h.Value
			if lk == "te" {
				if !strings.EqualFold(strings.TrimSpace(val), "trailers") {
					continue
				}
				val = "trailers"
			}
			_ = henc.WriteField(hpack.HeaderField{Name: lk, Value: val})
		}
		if len(rr.Body) > 0 {
			_ = henc.WriteField(hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(rr.Body))})
		}

		hdrBlock := append([]byte(nil), hpackBuf.Bytes()...)
		if err := writeH2HeaderChunks(fr, streamID, hdrBlock, maxFrameSize); err != nil {
			return nil, fmt.Errorf("h2 write headers stream %d: %w", streamID, err)
		}
		if len(rr.Body) > 1 {
			prefix := rr.Body[:len(rr.Body)-1]
			for off := 0; off < len(prefix); off += maxFrameSize {
				chunk := prefix[off:min(off+maxFrameSize, len(prefix))]
				if err := fr.WriteData(streamID, false, chunk); err != nil {
					return nil, fmt.Errorf("h2 write prefix data stream %d: %w", streamID, err)
				}
			}
			if err := finalFramer.WriteData(streamID, true, rr.Body[len(rr.Body)-1:]); err != nil {
				return nil, err
			}
		} else {
			if err := finalFramer.WriteData(streamID, true, rr.Body); err != nil {
				return nil, err
			}
		}
	}

	// Single-packet flush of all held END_STREAM frames in one Write call.
	flushAt := time.Now()
	if _, err := tlsConn.Write(finalBuf.Bytes()); err != nil {
		return nil, fmt.Errorf("h2 single-packet flush: %w", err)
	}
	for i := range results {
		results[i].sentAt = flushAt
	}

	// Read frames until every stream finishes or context expires.
	remaining := len(reqs)
	doneStream := make(map[uint32]bool, len(reqs))
	for remaining > 0 {
		f, err := fr.ReadFrame()
		if err != nil {
			for sid, idx := range streamIdx {
				if !doneStream[sid] {
					results[idx].err = err
				}
			}
			break
		}
		switch frame := f.(type) {
		case *http2.SettingsFrame:
			if !frame.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !frame.IsAck() {
				_ = fr.WritePing(true, frame.Data)
			}
		case *http2.MetaHeadersFrame:
			idx, ok := streamIdx[frame.StreamID]
			if !ok {
				continue
			}
			for _, hf := range frame.Fields {
				if hf.Name == ":status" {
					if code, perr := strconv.Atoi(hf.Value); perr == nil {
						results[idx].status = code
					}
				} else if !strings.HasPrefix(hf.Name, ":") {
					results[idx].headers.Add(http.CanonicalHeaderKey(hf.Name), hf.Value)
				}
			}
			if frame.StreamEnded() && !doneStream[frame.StreamID] {
				doneStream[frame.StreamID] = true
				results[idx].finished = time.Now()
				remaining--
			}
		case *http2.DataFrame:
			idx, ok := streamIdx[frame.StreamID]
			if !ok {
				continue
			}
			chunk := frame.Data()
			if len(results[idx].body) < maxReplayResponse {
				remCap := maxReplayResponse - len(results[idx].body)
				results[idx].body = append(results[idx].body, chunk[:min(len(chunk), remCap)]...)
			}
			if len(chunk) > 0 {
				_ = fr.WriteWindowUpdate(0, uint32(len(chunk)))
				_ = fr.WriteWindowUpdate(frame.StreamID, uint32(len(chunk)))
			}
			if frame.StreamEnded() && !doneStream[frame.StreamID] {
				doneStream[frame.StreamID] = true
				results[idx].finished = time.Now()
				remaining--
			}
		case *http2.RSTStreamFrame:
			if idx, ok := streamIdx[frame.StreamID]; ok && !doneStream[frame.StreamID] {
				doneStream[frame.StreamID] = true
				results[idx].err = fmt.Errorf("stream reset: %v", frame.ErrCode)
				remaining--
			}
		case *http2.GoAwayFrame:
			for sid, idx := range streamIdx {
				if !doneStream[sid] && sid > frame.LastStreamID {
					doneStream[sid] = true
					results[idx].err = fmt.Errorf("goaway: %v", frame.ErrCode)
					remaining--
				}
			}
		}
	}
	return results, nil
}

func writeH2HeaderChunks(fr *http2.Framer, streamID uint32, hdrBlock []byte, maxFrameSize int) error {
	if len(hdrBlock) <= maxFrameSize {
		return fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: hdrBlock,
			EndStream:     false,
			EndHeaders:    true,
		})
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: hdrBlock[:maxFrameSize],
		EndStream:     false,
		EndHeaders:    false,
	}); err != nil {
		return err
	}
	for off := maxFrameSize; off < len(hdrBlock); off += maxFrameSize {
		end := min(off+maxFrameSize, len(hdrBlock))
		if err := fr.WriteContinuation(streamID, end == len(hdrBlock), hdrBlock[off:end]); err != nil {
			return err
		}
	}
	return nil
}

func buildHTTP1WireBytes(rr ReplayRequest, u *url.URL) []byte {
	reqTarget := u.RequestURI()
	if reqTarget == "" {
		reqTarget = "/"
	}
	var buf bytes.Buffer
	buf.WriteString(rr.Method)
	buf.WriteByte(' ')
	buf.WriteString(reqTarget)
	buf.WriteString(" HTTP/1.1\r\n")
	buf.WriteString("Host: ")
	buf.WriteString(u.Host)
	buf.WriteString("\r\n")
	for _, h := range rr.Headers {
		name := strings.TrimSpace(h.Name)
		if !validHeaderName(name) || strings.ContainsAny(h.Value, "\r\n\x00") {
			continue
		}
		lk := strings.ToLower(name)
		if lk == "" || lk == "host" || lk == "connection" || lk == "keep-alive" || lk == "content-length" || lk == "transfer-encoding" || lk == "proxy-connection" || lk == "proxy-authorization" {
			continue
		}
		buf.WriteString(name)
		buf.WriteString(": ")
		buf.WriteString(h.Value)
		buf.WriteString("\r\n")
	}
	buf.WriteString("Connection: close\r\n")
	if len(rr.Body) > 0 {
		buf.WriteString("Content-Length: ")
		buf.WriteString(strconv.Itoa(len(rr.Body)))
		buf.WriteString("\r\n")
	}
	buf.WriteString("\r\n")
	buf.Write(rr.Body)
	return buf.Bytes()
}

func (t *Traffic) runLastByteH1(ctx context.Context, reqs []ReplayRequest, dialCtx func(context.Context, string, string) (net.Conn, error)) []raceAttemptResult {
	if dialCtx == nil {
		dialCtx = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	results := make([]raceAttemptResult, len(reqs))
	var readyWG, doneWG sync.WaitGroup
	gate := make(chan struct{})

	readyWG.Add(len(reqs))
	doneWG.Add(len(reqs))

	for i, rr := range reqs {
		go func(idx int, req ReplayRequest) {
			defer doneWG.Done()
			res := raceAttemptResult{req: req}
			u, err := url.Parse(req.URL)
			if err != nil {
				readyWG.Done()
				res.err = err
				results[idx] = res
				return
			}
			host := u.Hostname()
			port := u.Port()
			if port == "" {
				if u.Scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}
			rawConn, err := t.dialRawTarget(ctx, dialCtx, net.JoinHostPort(host, port))
			if err != nil {
				readyWG.Done()
				res.err = err
				results[idx] = res
				return
			}
			defer rawConn.Close()
			setTCPNoDelay(rawConn)
			if dl, ok := ctx.Deadline(); ok {
				_ = rawConn.SetDeadline(dl)
			}
			stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.SetDeadline(time.Now()) })
			defer stopCancel()

			var conn net.Conn = rawConn
			if u.Scheme == "https" {
				tlsConn := tls.Client(rawConn, &tls.Config{
					ServerName:         host,
					InsecureSkipVerify: true, //nolint:gosec // matches MITM proxy SslInsecure
					MinVersion:         tls.VersionTLS12,
					NextProtos:         []string{"http/1.1"},
				})
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					readyWG.Done()
					res.err = err
					results[idx] = res
					return
				}
				conn = tlsConn
			}

			wire := buildHTTP1WireBytes(req, u)
			if len(wire) > 1 {
				if _, err := conn.Write(wire[:len(wire)-1]); err != nil {
					readyWG.Done()
					res.err = err
					results[idx] = res
					return
				}
			}

			// Signal ready and wait on synchronized release barrier.
			readyWG.Done()
			select {
			case <-gate:
			case <-ctx.Done():
				res.err = ctx.Err()
				results[idx] = res
				return
			}

			res.sentAt = time.Now()
			if len(wire) > 0 {
				if _, err := conn.Write(wire[len(wire)-1:]); err != nil {
					res.err = err
					results[idx] = res
					return
				}
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: req.Method, URL: u})
			if err != nil {
				res.err = err
				results[idx] = res
				return
			}
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse))
			_ = resp.Body.Close()
			if rerr != nil {
				res.err = rerr
				results[idx] = res
				return
			}
			res.status = resp.StatusCode
			res.headers = resp.Header
			res.body = body
			res.finished = time.Now()
			results[idx] = res
		}(i, rr)
	}

	readyWG.Wait()
	close(gate)
	doneWG.Wait()
	return results
}

func (t *Traffic) runParallelRace(ctx context.Context, reqs []ReplayRequest) []raceAttemptResult {
	results := make([]raceAttemptResult, len(reqs))
	var readyWG, doneWG sync.WaitGroup
	gate := make(chan struct{})
	readyWG.Add(len(reqs))
	doneWG.Add(len(reqs))

	for i, rr := range reqs {
		go func(idx int, req ReplayRequest) {
			defer doneWG.Done()
			readyWG.Done()
			select {
			case <-gate:
			case <-ctx.Done():
				results[idx] = raceAttemptResult{req: req, err: ctx.Err()}
				return
			}
			sentAt := time.Now()
			rres, err := t.Replay(ctx, req)
			hdr := http.Header{}
			for _, h := range rres.Headers {
				hdr.Add(h.Name, h.Value)
			}
			results[idx] = raceAttemptResult{
				req:      req,
				status:   rres.Status,
				headers:  hdr,
				body:     rres.Body,
				sentAt:   sentAt,
				finished: time.Now(),
				err:      err,
			}
		}(i, rr)
	}
	readyWG.Wait()
	close(gate)
	doneWG.Wait()
	return results
}

func (t *Traffic) summarizeRaceResults(ctx context.Context, used RaceStrategy, reqs []ReplayRequest, results []raceAttemptResult) RaceReport {
	type clusterKey struct {
		status    int
		lenBucket int
	}
	type clusterAcc struct {
		status    int
		minLen    int
		maxLen    int
		count     int
		sampleIdx int
		preview   string
	}

	clustersMap := make(map[clusterKey]*clusterAcc)
	var minSent, maxSent time.Time
	errCount := 0
	success2xx := 0

	for i, r := range results {
		if r.err != nil {
			errCount++
			continue
		}
		if !r.sentAt.IsZero() {
			if minSent.IsZero() || r.sentAt.Before(minSent) {
				minSent = r.sentAt
			}
			if maxSent.IsZero() || r.sentAt.After(maxSent) {
				maxSent = r.sentAt
			}
		}
		if r.status >= 200 && r.status < 300 {
			success2xx++
		}
		key := clusterKey{status: r.status, lenBucket: len(r.body) / 64}
		acc, ok := clustersMap[key]
		if !ok {
			acc = &clusterAcc{
				status:    r.status,
				minLen:    len(r.body),
				maxLen:    len(r.body),
				sampleIdx: i,
				preview:   truncateUTF8(r.body, 256),
			}
			clustersMap[key] = acc
		}
		acc.count++
		if len(r.body) < acc.minLen {
			acc.minLen = len(r.body)
		}
		if len(r.body) > acc.maxLen {
			acc.maxLen = len(r.body)
		}
	}

	// Record one representative exchange per cluster into SQLite so every cluster has a real sample_traffic_id.
	clusters := make([]RaceCluster, 0, len(clustersMap))
	for _, acc := range clustersMap {
		sample := results[acc.sampleIdx]
		sampleID := t.recordRaceSample(ctx, sample)
		clusters = append(clusters, RaceCluster{
			Status:          acc.status,
			LenRange:        [2]int{acc.minLen, acc.maxLen},
			Count:           acc.count,
			SampleTrafficID: sampleID,
			Preview:         acc.preview,
		})
	}
	slices.SortFunc(clusters, func(a, b RaceCluster) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return a.Status - b.Status
	})

	spreadMS := 0.0
	if !minSent.IsZero() && !maxSent.IsZero() {
		spreadMS = math.Round(float64(maxSent.Sub(minSent).Microseconds())/10.0) / 100.0
	}

	mutating := false
	for _, rr := range reqs {
		if isMutatingMethod(strings.ToUpper(rr.Method)) {
			mutating = true
			break
		}
	}
	anomaly := len(clusters) > 1 || (mutating && success2xx > 1)

	return RaceReport{
		StrategyUsed:        used,
		TotalSent:           len(results),
		Errors:              errCount,
		WindowSpreadMS:      spreadMS,
		Clusters:            clusters,
		RaceAnomalyDetected: anomaly,
	}
}

func (t *Traffic) recordRaceSample(ctx context.Context, r raceAttemptResult) string {
	if t == nil || t.db == nil {
		return ""
	}
	u, err := url.Parse(r.req.URL)
	if err != nil {
		return ""
	}
	reqHdr := http.Header{}
	for _, h := range r.req.Headers {
		reqHdr.Add(h.Name, h.Value)
	}
	notifier := newRecordResultNotifier()
	t.recordViewsWithMeta(
		requestView{method: r.req.Method, url: u, proto: "HTTP/1.1", header: reqHdr, body: r.req.Body},
		responseView{status: r.status, header: r.headers, body: r.body},
		nil,
		recordMeta{taskID: r.req.TaskID, isReplay: true, sourceTool: "race", notifier: notifier},
	)
	select {
	case id := <-notifier.ch:
		return id
	case <-ctx.Done():
		return ""
	case <-t.closed:
		return ""
	}
}
