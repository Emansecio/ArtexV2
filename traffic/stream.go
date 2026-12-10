package traffic

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic/rewrite"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	wsText            = 1
	wsBinary          = 2
	streamPreview     = 4 * 1024
	maxStreamInline   = streamPreview
	toolStreamPreview = 1024
)

type streamState struct {
	mu                  sync.Mutex
	id, kind, taskID    string
	consumed, stored    int
	seq, storedBytes    int64
	dropped             bool
	droppedMsgs         int64
	droppedBytes        int64
	reqBytes, respBytes int64
	sampled             int
	sampleSeen          map[string]bool
}

type streamRow struct {
	ts                int64
	direction         string
	kind, retry, size int
	event, eventID    string
	payload           []byte
	truncated         bool
	ctype             string
}

func (s *sink) WebSocketStart(f *mproxy.Flow) { s.startStream(f, "websocket") }
func (s *sink) SSEStart(f *mproxy.Flow) {
	if s != nil && f != nil {
		if _, pending := s.egressPending.LoadAndDelete(keyOf(f)); pending {
			s.observeFlowEgress(f)
			s.egressObserved.Store(keyOf(f), f.Done())
		}
	}
	s.startStream(f, "sse")
}
func (s *sink) WebSocketEnd(f *mproxy.Flow) { s.finishFlowStream(f) }
func (s *sink) SSEEnd(f *mproxy.Flow)       { s.finishFlowStream(f) }

func (s *sink) drainStream(f *mproxy.Flow, st *streamState) {
	if st.kind == "websocket" && f.WebScoket != nil {
		rows := wsMessagesSince(f.WebScoket, st)
		s.t.persistStream(st, rows)
		s.t.observeStreamRows(f, st, rows)
	} else if st.kind == "sse" && f.SSE != nil {
		rows := sseEventsSince(f.SSE, st)
		s.t.persistStream(st, rows)
		s.t.observeStreamRows(f, st, rows)
	}
}

const (
	maxObservedStreamFrames = 16
	maxObservedStreamBytes  = 16 * 1024
)

func (t *Traffic) observeStreamRows(f *mproxy.Flow, st *streamState, rows []streamRow) {
	if t == nil || st == nil || st.id == "" || len(rows) == 0 || !t.hasObserver() || st.sampled >= maxObservedStreamFrames {
		return
	}
	if f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return
	}
	method := "WS_FRAME"
	if st.kind == "sse" {
		method = "SSE_EVENT"
	}
	if st.sampleSeen == nil {
		st.sampleSeen = make(map[string]bool)
	}
	for _, r := range rows {
		if st.sampled >= maxObservedStreamFrames {
			break
		}
		if r.kind == wsBinary || len(r.payload) == 0 {
			continue
		}
		payload := r.payload
		if len(payload) > maxObservedStreamBytes {
			payload = payload[:maxObservedStreamBytes]
		}
		sig := r.direction + ":" + streamFrameSignature(payload)
		if st.sampleSeen[sig] {
			continue
		}
		st.sampleSeen[sig] = true
		st.sampled++
		ex := ObservedExchange{
			ID:          st.id,
			TaskID:      st.taskID,
			Host:        host,
			URL:         f.Request.URL.String(),
			Method:      method,
			Status:      200,
			ContentType: r.ctype,
		}
		if r.direction == "c2s" {
			ex.ReqBody = append([]byte(nil), payload...)
		} else {
			ex.RespBody = append([]byte(nil), payload...)
		}
		t.emitObserved(ex)
	}
}

func streamFrameSignature(payload []byte) string {
	n := min(len(payload), 64)
	return strings.TrimSpace(string(payload[:n]))
}

func (s *sink) onStreamMessage(f *mproxy.Flow) {
	if st := s.stream(f); st != nil {
		st.mu.Lock()
		defer st.mu.Unlock()
		s.drainStream(f, st)
	}
}

func (s *sink) WebSocketMessage(f *mproxy.Flow) { s.onStreamMessage(f) }
func (s *sink) SSEMessage(f *mproxy.Flow)       { s.onStreamMessage(f) }

func (s *sink) finishFlowStream(f *mproxy.Flow) {
	if s == nil || f == nil {
		return
	}
	v, ok := s.streams.LoadAndDelete(f)
	if !ok {
		return
	}
	st := v.(*streamState)
	st.mu.Lock()
	defer st.mu.Unlock()
	s.drainStream(f, st)
	s.t.finishStream(st)
}

func (s *sink) sweepFinishedStreams() {
	if s == nil {
		return
	}
	s.streams.Range(func(k, _ any) bool {
		if f, ok := k.(*mproxy.Flow); !ok || f == nil {
			s.streams.Delete(k)
		} else if doneClosed(f.Done()) {
			s.finishFlowStream(f)
		}
		return true
	})
}

func (s *sink) hasStreams() bool {
	if s == nil {
		return false
	}
	found := false
	s.streams.Range(func(_, _ any) bool { found = true; return false })
	return found
}

func (s *sink) stream(f *mproxy.Flow) *streamState {
	if v, ok := s.streams.Load(f); ok {
		return v.(*streamState)
	}
	return nil
}

func (s *sink) startStream(f *mproxy.Flow, kind string) {
	if f == nil || f.Request == nil || f.Request.URL == nil || (kind == "sse" && f.Response == nil) {
		if f != nil {
			s.takeAttribution(f).notifier.Resolve("")
		}
		return
	}
	meta := s.takeAttribution(f)
	st := &streamState{kind: kind, taskID: sanitizeTaskIDAttr(meta.taskID)}
	st.mu.Lock()
	defer st.mu.Unlock()
	s.streams.Store(f, st)
	s.t.snaps.wakeSweeper()
	rq, rs, lines, res := s.rewriteStream(f, kind, meta.taskID)
	id, err := s.t.recordStreamStart(rq, rs, kind, lines, meta)
	s.applyStreamResponse(f, res)
	if err != nil {
		if rewritten, ruleIDs := appliedRules(lines); rewritten {
			step := "recording"
			var re *recordError
			if errors.As(err, &re) && re != nil {
				step = re.step
			}
			log.Printf("[traffic] failed to record a rewritten %s stream of %s (%s; rules %v)", kind, f.Request.URL.Hostname(), step, ruleIDs)
		} else {
			log.Printf("[traffic] failed to record %s stream %s: %v", kind, f.Request.URL, err)
		}
		return
	}
	st.id = id
	if kind == "sse" {
		st.reqBytes = int64(len(rq.body))
	}
}

type recordError struct {
	step string
	err  error
}

func (e *recordError) Error() string { return e.step + ": " + e.err.Error() }
func (e *recordError) Unwrap() error { return e.err }

// libMutex reaches go-mitmproxy's unexported mu on WebSocketData/SSEData to
// avoid data races when draining appended messages (guarded by TestLibMutexFound).
func libMutex(v any) *sync.Mutex {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return nil
	}
	f := rv.Elem().FieldByName("mu")
	if !f.IsValid() || f.Type() != reflect.TypeOf(sync.Mutex{}) || !f.CanAddr() {
		return nil
	}
	return (*sync.Mutex)(unsafe.Pointer(f.UnsafeAddr()))
}

var libMutexMissing sync.Once

func lockLib(v any) (func(), bool) {
	mu := libMutex(v)
	if mu == nil {
		libMutexMissing.Do(func() {
			log.Printf("[traffic] go-mitmproxy stream data has no mu field; stream messages are not recorded")
		})
		return nil, false
	}
	mu.Lock()
	return mu.Unlock, true
}

func drainLibSlice[T any](target any, slicePtr *[]T, st *streamState) []T {
	unlock, ok := lockLib(target)
	if !ok {
		return nil
	}
	items := *slicePtr
	if st.consumed > len(items) {
		st.consumed = len(items)
	}
	fresh := items[st.consumed:]
	*slicePtr = nil
	st.consumed = 0
	unlock()
	return fresh
}

func wsMessagesSince(ws *mproxy.WebSocketData, st *streamState) []streamRow {
	fresh := drainLibSlice(ws, &ws.Messages, st)
	rows := make([]streamRow, 0, len(fresh))
	for _, m := range fresh {
		if m == nil {
			continue
		}
		dir, ctype := "s2c", "text/plain; charset=utf-8"
		if m.FromClient {
			dir = "c2s"
			st.reqBytes += int64(len(m.Content))
		} else {
			st.respBytes += int64(len(m.Content))
		}
		if m.Type == wsBinary {
			ctype = "application/octet-stream"
		}
		rows = append(rows, streamRow{ts: m.Timestamp.Unix(), direction: dir, kind: m.Type, size: len(m.Content), payload: m.Content, ctype: ctype})
	}
	return rows
}

func sseEventsSince(sse *mproxy.SSEData, st *streamState) []streamRow {
	fresh := drainLibSlice(sse, &sse.Events, st)
	rows := make([]streamRow, 0, len(fresh))
	for _, e := range fresh {
		if e == nil {
			continue
		}
		st.respBytes += int64(len(e.Raw))
		rows = append(rows, streamRow{
			ts: e.Time.Unix(), direction: "s2c", event: e.Event, eventID: e.ID,
			retry: e.Retry, size: len(e.Data), payload: []byte(e.Data), ctype: "text/event-stream",
		})
	}
	return rows
}

func streamDisplayURL(reqMethod string, reqURL *url.URL, kind string) (method, display, tmpl string) {
	u, method := *reqURL, reqMethod
	if kind == "websocket" {
		if strings.EqualFold(method, "CONNECT") {
			host := u.Host
			if host == "" {
				host = u.Opaque
			}
			return "GET", (&url.URL{Scheme: "ws", Host: host, Path: "/"}).String(), "/"
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "":
			u.Scheme = "ws"
		case "https":
			u.Scheme = "wss"
		}
	}
	return method, u.String(), db.TemplatePath(reqURL.EscapedPath())
}

func (t *Traffic) recordStreamStart(rq requestView, rs responseView, kind string, lines []rewrite.TraceLine, meta recordMeta) (string, error) {
	var committedID string
	defer func() {
		meta.notifier.Resolve(committedID)
	}()
	now := time.Now()
	id := t.newExchangeID(now)
	method, display, tmpl, host, target := rq.method, "", "", "", ""
	if rq.url != nil {
		method, display, tmpl = streamDisplayURL(rq.method, rq.url, kind)
		host, target = rq.url.Hostname(), rq.url.RequestURI()
		if strings.EqualFold(rq.method, "CONNECT") {
			target = rq.url.Host
		}
	}
	reqHead := requestHead(rq, target)
	status, ct, respHead := 101, "websocket", "HTTP/1.1 101 Switching Protocols\n"
	if kind == "sse" {
		status, ct = rs.status, rs.header.Get("Content-Type")
		respHead = fmt.Sprintf("HTTP %d\n%s", status, headerLines(rs.header))
	}

	sourceTool := strings.TrimSpace(meta.sourceTool)
	if sourceTool == "" {
		if meta.isReplay {
			sourceTool = "replay"
		} else {
			sourceTool = "proxy"
		}
	}

	t.wmu.Lock()
	defer t.wmu.Unlock()
	rewritten, ruleIDs := appliedRules(lines)
	item := preparedRecord{
		id: id, ts: now.Unix(), host: host, method: method, tmpl: tmpl, url: display,
		status: status, ct: ct, reqLen: len(rq.body),
		taskID: sanitizeTaskIDAttr(meta.taskID), isReplay: meta.isReplay, sourceTool: sourceTool,
		reqHead: reqHead, respHead: respHead,
		reqB: t.spill(rq.body, rq.header.Get("Content-Type")), lines: lines, trace: t.spillTrace(lines),
		rewritten: rewritten, ruleIDs: ruleIDs,
	}
	tx, err := t.db.Begin()
	if err != nil {
		return "", &recordError{"beginning transaction", err}
	}
	defer tx.Rollback() //nolint:errcheck
	if step, err := t.insertPreparedRecord(tx, item); err != nil {
		return "", &recordError{step, err}
	}
	if err := tx.Commit(); err != nil {
		return "", &recordError{"committing", err}
	}
	committedID = id
	t.exchangeCount.Add(1)
	t.indexGen.Add(1)
	return id, nil
}

func (t *Traffic) persistStream(st *streamState, rows []streamRow) {
	if st.id == "" || len(rows) == 0 {
		return
	}
	keep, addMeta := make([]streamRow, 0, len(rows)), false
	for _, r := range rows {
		if len(r.payload) > maxStreamPayload {
			r.payload, r.truncated = r.payload[:maxStreamPayload], true
		}
		cost := streamStoredCost(r)
		if st.dropped || st.stored >= t.streamMessageLimit() || st.storedBytes+cost > maxStreamBytes {
			if !st.dropped {
				st.dropped, addMeta = true, true
			}
			st.droppedMsgs++
			st.droppedBytes += int64(r.size)
			continue
		}
		st.stored++
		st.storedBytes += cost
		keep = append(keep, r)
	}
	var meta []byte
	if addMeta {
		meta = streamMetaPayload(st)
	}
	if len(keep) == 0 && meta == nil {
		return
	}

	t.wmu.Lock()
	defer t.wmu.Unlock()
	type preparedRow struct {
		streamRow
		seq  int64
		body storedBody
	}
	prepared := make([]preparedRow, 0, len(keep))
	for _, r := range keep {
		st.seq++
		prepared = append(prepared, preparedRow{r, st.seq, t.spillAt(r.payload, r.ctype, maxStreamInline, false)})
	}
	var metaSeq int64
	if meta != nil {
		st.seq++
		metaSeq = st.seq
	}

	tx, err := t.db.Begin()
	if err != nil {
		log.Printf("[traffic] failed to record stream messages of %s (beginning transaction): %v", st.id, err)
		return
	}
	defer tx.Rollback() //nolint:errcheck
	for _, p := range prepared {
		inline := p.body.inline
		if inline == nil {
			inline = []byte{}
		}
		if _, err := tx.Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, st.id, p.seq, p.ts, p.direction, p.kind, p.event, p.eventID, p.retry, p.size,
			inline, nullIfZero(p.body.hash), boolInt(p.truncated)); err != nil {
			log.Printf("[traffic] failed to record stream message %d of %s: %v", p.seq, st.id, err)
			return
		}
		if err := insertBlobRefs(tx, st.id, p.body.hash); err != nil {
			log.Printf("[traffic] failed to record stream message %d of %s (registering blob reference): %v", p.seq, st.id, err)
			return
		}
	}
	if meta != nil {
		if _, err := tx.Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?,?,?,'meta',0,?,?)`,
			st.id, metaSeq, time.Now().Unix(), len(meta), meta); err != nil {
			log.Printf("[traffic] failed to record stream limit marker of %s: %v", st.id, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		log.Printf("[traffic] failed to record stream messages of %s (committing): %v", st.id, err)
	}
}

func streamStoredCost(r streamRow) int64 {
	n := int64(len(r.payload))
	if len(r.payload) <= maxStreamInline {
		return n
	}
	if isBinaryBody(r.ctype, r.payload) {
		return n + int64(len(binaryTag(r.ctype, r.payload)))
	}
	return n + int64(len(truncateUTF8(r.payload, blobPreview)))
}

func streamMetaPayload(st *streamState) []byte {
	b, _ := json.Marshal(map[string]int64{"dropped_messages": st.droppedMsgs, "dropped_bytes": st.droppedBytes})
	return b
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (t *Traffic) finishStream(st *streamState) {
	if st.id == "" {
		return
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if _, err := t.db.Exec(`UPDATE exchanges SET req_len=?, resp_len=? WHERE id=?`, st.reqBytes, st.respBytes, st.id); err != nil {
		log.Printf("[traffic] failed to record stream sizes of %s: %v", st.id, err)
	} else {
		t.indexGen.Add(1)
	}
	if st.dropped {
		meta := streamMetaPayload(st)
		if _, err := t.db.Exec(`UPDATE stream_messages SET payload=?, size=? WHERE exchange_id=? AND direction='meta'`, meta, len(meta), st.id); err != nil {
			log.Printf("[traffic] failed to update stream limit marker of %s: %v", st.id, err)
		}
	}
}

type StreamMessage struct {
	Seq       int64  `json:"seq"`
	TS        int64  `json:"ts"`
	Direction string `json:"direction"`
	Kind      int    `json:"kind"`
	Type      string `json:"type"`
	Event     string `json:"event,omitempty"`
	EventID   string `json:"event_id,omitempty"`
	Retry     int    `json:"retry,omitempty"`
	Size      int    `json:"size"`
	Payload   string `json:"payload"`
	Encoding  string `json:"encoding,omitempty"`
	Blob      string `json:"blob,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

func (t *Traffic) StreamMessages(exchangeID string, offset, limit int) ([]StreamMessage, int, error) {
	return t.StreamMessagesByDirection(exchangeID, "", offset, limit)
}

var ErrBadStreamDirection = errors.New(`direction must be "c2s", "s2c" or empty`)

func streamDirectionFilter(direction string) (string, []any, error) {
	switch direction {
	case "":
		return "", nil, nil
	case "c2s", "s2c":
		return ` AND direction IN (?, 'meta')`, []any{direction}, nil
	default:
		return "", nil, ErrBadStreamDirection
	}
}

func (t *Traffic) StreamMessagesByDirection(exchangeID, direction string, offset, limit int) ([]StreamMessage, int, error) {
	return t.StreamMessagesFiltered(exchangeID, direction, "", offset, limit)
}

func (t *Traffic) StreamMessagesFiltered(exchangeID, direction, contains string, offset, limit int) ([]StreamMessage, int, error) {
	if t == nil || t.db == nil {
		return nil, 0, errors.New("traffic store unavailable")
	}
	cond, dirArgs, err := streamDirectionFilter(direction)
	if err != nil {
		return nil, 0, err
	}
	limit, offset = clampLimitOffset(limit, offset, 50, 200)
	args := append([]any{exchangeID}, dirArgs...)
	if c := strings.ToLower(strings.TrimSpace(contains)); c != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(c)
		like := "%" + escaped + "%"
		cond += ` AND (direction='meta' OR LOWER(CAST(payload AS TEXT)) LIKE ? ESCAPE '\' OR LOWER(event) LIKE ? ESCAPE '\')`
		args = append(args, like, like)
	}
	var total int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM stream_messages WHERE exchange_id=?`+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := t.db.Query(`SELECT seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated
FROM stream_messages WHERE exchange_id=?`+cond+` ORDER BY seq LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	out, err := scanNonNil(rows, err, func(sc rowScanner) (StreamMessage, error) {
		var m StreamMessage
		var payload []byte
		var blob sql.NullString
		var truncated int
		if err := sc.Scan(&m.Seq, &m.TS, &m.Direction, &m.Kind, &m.Event, &m.EventID, &m.Retry, &m.Size, &payload, &blob, &truncated); err != nil {
			return m, err
		}
		m.Truncated, m.Blob = truncated != 0, blob.String
		switch {
		case m.Direction == "meta":
			m.Type = "meta"
		case m.Kind == wsBinary:
			m.Type = "binary"
		case m.Kind == wsText:
			m.Type = "text"
		default:
			m.Type = "event"
		}
		if m.Type == "binary" {
			if m.Blob != "" {
				payload, _, _ = t.BlobRange(m.Blob, 0, streamPreview)
			}
			m.Payload, m.Encoding = base64.StdEncoding.EncodeToString(clipBytes(payload, streamPreview)), "base64"
		} else {
			m.Payload = truncateUTF8(payload, streamPreview)
		}
		return m, nil
	})
	return out, total, err
}

func (t *Traffic) StreamInfo(exchangeID string) (count int, kind string, err error) {
	var ct sql.NullString
	if err = t.db.QueryRow(`SELECT content_type FROM exchanges WHERE id=?`, exchangeID).Scan(&ct); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, "", err
	}
	if c := strings.ToLower(ct.String); c == "websocket" {
		kind = "websocket"
	} else if strings.Contains(c, "text/event-stream") {
		kind = "sse"
	}
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM stream_messages WHERE exchange_id=?`, exchangeID).Scan(&count); err != nil {
		return 0, "", err
	}
	return count, kind, nil
}

func streamToolPreview(m StreamMessage) string {
	if m.Encoding == "base64" {
		raw, _ := base64.StdEncoding.DecodeString(m.Payload)
		return "hex:" + fmt.Sprintf("%x", clipBytes(raw, toolStreamPreview/2))
	}
	p := m.Payload
	if len(p) > toolStreamPreview {
		p = truncateUTF8([]byte(p), toolStreamPreview)
	}
	if !utf8.ValidString(p) {
		p = strings.ToValidUTF8(p, "\ufffd")
	}
	return p
}
