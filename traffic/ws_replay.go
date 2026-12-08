package traffic

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const (
	wsMaxFrames          = 20
	wsDefaultReadTimeout = 1500
	wsMinReadTimeout     = 200
	wsMaxReadTimeout     = 5000
	wsCallHardTimeout    = 12 * time.Second
	wsMaxReplies         = 50
)

// WSFrameSpec describes one outbound WebSocket frame.
type WSFrameSpec struct {
	Type    string `json:"type"` // "text" | "binary"
	Payload string `json:"payload"`
}

// WSSendSpec configures a WebSocket replay session based on a captured handshake.
type WSSendSpec struct {
	FromID        string        `json:"from_id"`
	Profile       string        `json:"profile,omitempty"`
	Frames        []WSFrameSpec `json:"frames"`
	ReadTimeoutMS int           `json:"read_timeout_ms"`
	TaskID        string        `json:"task_id,omitempty"`
}

// WSReplyFrame summarizes one inbound frame received during WebSocket replay.
type WSReplyFrame struct {
	Seq             int    `json:"seq"`
	Type            string `json:"type"`
	Payload         string `json:"payload"`
	Size            int    `json:"size"`
	MatchedBaseline bool   `json:"matched_baseline,omitempty"`
}

// WSReplayResult summarizes the recorded WebSocket replay exchange and replies.
type WSReplayResult struct {
	TrafficID     string         `json:"traffic_id"`
	BaselineID    string         `json:"baseline_id"`
	URL           string         `json:"url"`
	SentCount     int            `json:"sent_count"`
	ReceivedCount int            `json:"received_count"`
	Replies       []WSReplyFrame `json:"replies"`
	DurationMS    int64          `json:"duration_ms"`
}

var wsManagedHeaders = map[string]bool{
	"upgrade":                  true,
	"connection":               true,
	"sec-websocket-key":        true,
	"sec-websocket-version":    true,
	"sec-websocket-extensions": true,
	"content-length":           true,
	"host":                     true,
	"proxy-connection":         true,
	"proxy-authorization":      true,
}

// SendWebSocketFrames replays a captured WebSocket handshake (optionally updating
// auth via SessionInjector), sends the requested frames, reads replies within
// read_timeout_ms, records the stream in SQLite, and returns the reply diff.
func (t *Traffic) SendWebSocketFrames(ctx context.Context, spec WSSendSpec, opts ToolOptions) (WSReplayResult, error) {
	if t == nil || t.db == nil {
		return WSReplayResult{}, errors.New("traffic store unavailable")
	}
	if strings.TrimSpace(spec.FromID) == "" {
		return WSReplayResult{}, errors.New("from_id is required")
	}
	if len(spec.Frames) == 0 {
		return WSReplayResult{}, errors.New("frames must contain at least 1 frame")
	}
	if len(spec.Frames) > wsMaxFrames {
		return WSReplayResult{}, fmt.Errorf("frames exceeds max of %d (got %d)", wsMaxFrames, len(spec.Frames))
	}

	type preparedWSFrame struct {
		msgType int
		payload []byte
		ctype   string
	}
	prepared := make([]preparedWSFrame, len(spec.Frames))
	for i, frame := range spec.Frames {
		ft := strings.ToLower(strings.TrimSpace(frame.Type))
		if ft == "" {
			ft = "text"
		}
		switch ft {
		case "text":
			prepared[i] = preparedWSFrame{msgType: websocket.TextMessage, payload: []byte(frame.Payload), ctype: "text/plain; charset=utf-8"}
		case "binary":
			var payload []byte
			if decoded, derr := base64.StdEncoding.DecodeString(frame.Payload); derr == nil {
				payload = decoded
			} else {
				payload = []byte(frame.Payload)
			}
			prepared[i] = preparedWSFrame{msgType: websocket.BinaryMessage, payload: payload, ctype: "application/octet-stream"}
		default:
			return WSReplayResult{}, fmt.Errorf("frames[%d]: invalid type %q (expected 'text' or 'binary')", i, frame.Type)
		}
	}

	readMS := spec.ReadTimeoutMS
	if readMS <= 0 {
		readMS = wsDefaultReadTimeout
	} else if readMS < wsMinReadTimeout {
		readMS = wsMinReadTimeout
	} else if readMS > wsMaxReadTimeout {
		readMS = wsMaxReadTimeout
	}

	runCtx, cancel := context.WithTimeout(ctx, wsCallHardTimeout)
	defer cancel()

	taskIDNum, taskIDStr := opts.resolveTaskID(ctx, spec.TaskID)
	baseReq, _, err := t.loadExchangeSnapshots(spec.FromID)
	if err != nil {
		return WSReplayResult{}, err
	}
	wsURL, err := toWebSocketURL(baseReq.URL)
	if err != nil {
		return WSReplayResult{}, err
	}

	rr := ReplayRequest{
		Method:  http.MethodGet,
		URL:     wsURL.String(),
		TaskID:  taskIDStr,
		Headers: append([]ReplayHeader(nil), baseReq.Headers...),
	}
	if prof := strings.TrimSpace(spec.Profile); prof != "" {
		if opts.Session == nil {
			return WSReplayResult{}, fmt.Errorf("session profile %q requested, but session manager is unavailable", prof)
		}
		if err := opts.Session.ApplyProfile(runCtx, taskIDNum, prof, &rr); err != nil {
			return WSReplayResult{}, fmt.Errorf("apply session profile %q: %w", prof, err)
		}
	}

	dialHeader := http.Header{}
	for _, h := range rr.Headers {
		name := strings.TrimSpace(h.Name)
		lk := strings.ToLower(name)
		if name == "" || wsManagedHeaders[lk] {
			continue
		}
		dialHeader.Add(http.CanonicalHeaderKey(name), h.Value)
	}

	if opts.CheckURL != nil {
		if err := opts.CheckURL(runCtx, "traffic_ws_send", rr.URL); err != nil {
			return WSReplayResult{}, err
		}
	}

	dial := opts.DialContext
	if t != nil && t.upstream.Load() != nil {
		dial = nil
	}
	dialer := websocket.Dialer{
		NetDialContext:   dial,
		Proxy:            t.upstreamProxyFunc(),
		HandshakeTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // matches MITM proxy SslInsecure for authorized targets
			MinVersion:         tls.VersionTLS12,
		},
	}

	releaseEgress, egressHost, egressGov, err := admitReplayEgress(runCtx, wsURL, taskIDStr)
	if err != nil {
		return WSReplayResult{}, err
	}
	defer releaseEgress()

	start := time.Now()
	conn, resp, err := dialer.DialContext(runCtx, wsURL.String(), dialHeader)
	if err != nil {
		if egressGov != nil {
			if resp != nil {
				egressGov.ObserveResponse(egressHost, resp.StatusCode, resp.Header, time.Since(start), false)
			} else if isTimeoutError(err) {
				egressGov.ObserveResponse(egressHost, 0, nil, time.Since(start), true)
			}
		}
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return WSReplayResult{}, fmt.Errorf("websocket dial %s: %w", wsURL.Redacted(), err)
	}
	if egressGov != nil && resp != nil {
		egressGov.ObserveResponse(egressHost, resp.StatusCode, resp.Header, time.Since(start), false)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	defer conn.Close()
	conn.SetReadLimit(maxStreamPayload)
	stopCancel := context.AfterFunc(runCtx, func() {
		now := time.Now()
		_ = conn.SetReadDeadline(now)
		_ = conn.SetWriteDeadline(now)
	})
	defer stopCancel()

	// Collect baseline s2c payloads for diff tagging using identical preview normalization.
	basePayloads := make(map[string]struct{})
	if baseMsgs, _, berr := t.StreamMessagesByDirection(spec.FromID, "s2c", 0, 200); berr == nil {
		for _, m := range baseMsgs {
			if m.Direction == "s2c" {
				norm := m.Payload
				if m.Type == "binary" {
					if raw, derr := base64.StdEncoding.DecodeString(m.Payload); derr == nil {
						norm = base64.StdEncoding.EncodeToString(clipBytes(raw, toolStreamPreview))
					}
				} else {
					norm = truncateUTF8([]byte(m.Payload), toolStreamPreview)
				}
				basePayloads[norm] = struct{}{}
			}
		}
	}

	var rows []streamRow
	var reqBytes, respBytes int64
	sentCount := 0

	for i, pf := range prepared {
		writeDL := time.Now().Add(3 * time.Second)
		if ctxDL, ok := runCtx.Deadline(); ok && ctxDL.Before(writeDL) {
			writeDL = ctxDL
		}
		_ = conn.SetWriteDeadline(writeDL)
		if err := conn.WriteMessage(pf.msgType, pf.payload); err != nil {
			return WSReplayResult{}, fmt.Errorf("write frame %d: %w", i, err)
		}
		sentCount++
		reqBytes += int64(len(pf.payload))
		rows = append(rows, streamRow{
			ts:        time.Now().Unix(),
			direction: "c2s",
			kind:      pf.msgType,
			size:      len(pf.payload),
			payload:   pf.payload,
			ctype:     pf.ctype,
		})
	}

	readDeadline := time.Now().Add(time.Duration(readMS) * time.Millisecond)
	if ctxDL, ok := runCtx.Deadline(); ok && ctxDL.Before(readDeadline) {
		readDeadline = ctxDL
	}
	_ = conn.SetReadDeadline(readDeadline)

	replies := make([]WSReplyFrame, 0)
	for len(replies) < wsMaxReplies {
		msgType, data, rerr := conn.ReadMessage()
		if rerr != nil {
			break
		}
		respBytes += int64(len(data))
		kind := wsText
		fType := "text"
		ctype := "text/plain; charset=utf-8"
		preview := truncateUTF8(data, toolStreamPreview)
		if msgType == websocket.BinaryMessage {
			kind = wsBinary
			fType = "binary"
			ctype = "application/octet-stream"
			preview = base64.StdEncoding.EncodeToString(clipBytes(data, toolStreamPreview))
		}
		rows = append(rows, streamRow{
			ts:        time.Now().Unix(),
			direction: "s2c",
			kind:      kind,
			size:      len(data),
			payload:   data,
			ctype:     ctype,
		})
		_, matched := basePayloads[preview]
		replies = append(replies, WSReplyFrame{
			Seq:             len(replies) + 1,
			Type:            fType,
			Payload:         preview,
			Size:            len(data),
			MatchedBaseline: matched,
		})
	}
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(200*time.Millisecond))

	// Record the new WebSocket stream into SQLite.
	streamID, recErr := t.recordStreamStart(
		requestView{method: http.MethodGet, url: wsURL, proto: "HTTP/1.1", header: dialHeader},
		responseView{status: http.StatusSwitchingProtocols},
		"websocket",
		nil,
		recordMeta{taskID: taskIDStr, isReplay: true, sourceTool: "ws_send"},
	)
	if recErr == nil && streamID != "" {
		st := &streamState{id: streamID, kind: "websocket", reqBytes: reqBytes, respBytes: respBytes}
		t.persistStream(st, rows)
		t.finishStream(st)
	}

	return WSReplayResult{
		TrafficID:     streamID,
		BaselineID:    spec.FromID,
		URL:           wsURL.String(),
		SentCount:     sentCount,
		ReceivedCount: len(replies),
		Replies:       replies,
		DurationMS:    time.Since(start).Milliseconds(),
	}, nil
}

func toWebSocketURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid websocket url %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "wss":
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	default:
		return nil, fmt.Errorf("unsupported websocket url scheme %q", u.Scheme)
	}
	return u, nil
}
