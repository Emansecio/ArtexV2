package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type wsControlMsg struct {
	Op      string `json:"op"`                // "sub" | "unsub" | "ping"
	Channel string `json:"channel,omitempty"` // "task:<id>" | "conv:<id>" | "side:<id>" | "logs"
	Since   int64  `json:"since,omitempty"`
}

type wsOutbound struct {
	Channel string `json:"channel,omitempty"`
	Event   string `json:"event"` // "activity" | "delta" | "side" | "log" | "status" | "subscribed" | "pong"
	Data    any    `json:"data,omitempty"`
}

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:    4096,
	WriteBufferSize:   16384,
	EnableCompression: true,
	CheckOrigin: func(r *http.Request) bool {
		return isOriginAllowed(r.Header.Get("Origin"), r.Host)
	},
}

const (
	wsQueueCap             = 512
	maxCoalescedDeltaBytes = 256 * 1024
)

type wsDeltaKey struct {
	channel     string
	worker      string
	hasIntentID bool
	intentID    int64
	hasMainSeg  bool
	mainSeg     int
	kind        string
}

func makeWSDeltaKey(ch string, df DeltaFrame) wsDeltaKey {
	k := wsDeltaKey{
		channel: ch,
		worker:  df.Worker,
		kind:    df.Kind,
	}
	if df.IntentID != nil {
		k.hasIntentID = true
		k.intentID = *df.IntentID
	}
	if df.MainSeg != nil {
		k.hasMainSeg = true
		k.mainSeg = *df.MainSeg
	}
	return k
}

// wsSendQueue is a single bounded FIFO queue for outbound WebSocket frames with
// in-place coalescing for consecutive deltas. Keeping deltas and non-delta
// frames (activity, status, etc.) in one FIFO queue guarantees a finalizing
// activity never reorders with or overtakes deltas from the same or next turn.
type wsSendQueue struct {
	mu          sync.Mutex
	queue       []wsOutbound
	head        int                // logical index of queue[0]
	activeDelta map[wsDeltaKey]int // delta key -> logical index (>= head) in queue
	resync      map[string]struct{}
	notifyCh    chan struct{}
}

func newWSSendQueue() *wsSendQueue {
	return &wsSendQueue{
		queue:       make([]wsOutbound, 0, 16),
		activeDelta: make(map[wsDeltaKey]int, 8),
		resync:      make(map[string]struct{}),
		notifyCh:    make(chan struct{}, 1),
	}
}

func (q *wsSendQueue) notify() <-chan struct{} { return q.notifyCh }

func (q *wsSendQueue) signal() {
	select {
	case q.notifyCh <- struct{}{}:
	default:
	}
}

func (q *wsSendQueue) invalidateChannelLocked(ch string) {
	if ch == "" {
		return
	}
	for k := range q.activeDelta {
		if k.channel == ch {
			delete(q.activeDelta, k)
		}
	}
}

// purgeChannelLocked drops queued stale data frames belonging to ch (keeping
// "subscribed" control ACKs) and compacts q.queue while keeping q.activeDelta
// logical indices valid for all remaining channels. Caller must hold q.mu.
func (q *wsSendQueue) purgeChannelLocked(ch string) {
	if ch == "" {
		return
	}
	q.invalidateChannelLocked(ch)
	if len(q.queue) == 0 {
		return
	}
	hasActive := len(q.activeDelta) > 0
	var remapBuf [wsQueueCap]int
	var remap []int
	if hasActive {
		if len(q.queue) <= len(remapBuf) {
			remap = remapBuf[:len(q.queue)]
		} else {
			remap = make([]int, len(q.queue))
		}
	}
	write := 0
	for read, item := range q.queue {
		if item.Channel == ch && item.Event != "subscribed" {
			if hasActive {
				remap[read] = -1
			}
			continue
		}
		if write != read {
			q.queue[write] = item
		}
		if hasActive {
			remap[read] = write
		}
		write++
	}
	if write == len(q.queue) {
		return
	}
	clear(q.queue[write:])
	q.queue = q.queue[:write]
	if len(q.queue) == 0 {
		q.head = 0
		clear(q.activeDelta)
		return
	}
	if hasActive {
		for k, idx := range q.activeDelta {
			pos := idx - q.head
			if pos < 0 || pos >= len(remap) || remap[pos] < 0 {
				delete(q.activeDelta, k)
				continue
			}
			q.activeDelta[k] = q.head + remap[pos]
		}
	}
}

func (q *wsSendQueue) markResync(ch string) {
	if ch == "" {
		return
	}
	q.mu.Lock()
	q.purgeChannelLocked(ch)
	q.resync[ch] = struct{}{}
	q.mu.Unlock()
	q.signal()
}

func (q *wsSendQueue) enqueue(msg wsOutbound) {
	q.mu.Lock()
	if msg.Event == "delta" {
		if df, ok := msg.Data.(DeltaFrame); ok {
			k := makeWSDeltaKey(msg.Channel, df)
			if idx, exists := q.activeDelta[k]; exists && !df.Reset {
				pos := idx - q.head
				if idx >= q.head && pos < len(q.queue) {
					cur := q.queue[pos]
					prev := cur.Data.(DeltaFrame)
					if len(prev.Text)+len(df.Text) > maxCoalescedDeltaBytes {
						if msg.Channel != "" {
							q.purgeChannelLocked(msg.Channel)
							q.resync[msg.Channel] = struct{}{}
						} else {
							delete(q.activeDelta, k)
							q.queue[pos] = wsOutbound{Channel: msg.Channel, Event: "resync"}
						}
					} else {
						prev.Text += df.Text
						cur.Data = prev
						q.queue[pos] = cur
					}
					q.mu.Unlock()
					q.signal()
					return
				}
				delete(q.activeDelta, k)
			}
			if len(q.queue) >= wsQueueCap {
				if msg.Channel != "" {
					q.purgeChannelLocked(msg.Channel)
					q.resync[msg.Channel] = struct{}{}
				} else {
					delete(q.activeDelta, k)
				}
				q.mu.Unlock()
				q.signal()
				return
			}
			q.queue = append(q.queue, msg)
			q.activeDelta[k] = q.head + len(q.queue) - 1
			q.mu.Unlock()
			q.signal()
			return
		}
	}
	// Any non-delta frame on a channel closes active delta coalescing slots for
	// that channel so subsequent deltas append after it and cannot leapfrog.
	q.invalidateChannelLocked(msg.Channel)
	if len(q.queue) >= wsQueueCap {
		if msg.Channel != "" && (msg.Event == "activity" || msg.Event == "status" || msg.Event == "resync") {
			q.purgeChannelLocked(msg.Channel)
			q.resync[msg.Channel] = struct{}{}
			q.mu.Unlock()
			q.signal()
			return
		}
		q.mu.Unlock()
		return
	}
	q.queue = append(q.queue, msg)
	q.mu.Unlock()
	q.signal()
}

func (q *wsSendQueue) drain(dst []wsOutbound, maxBatch int) []wsOutbound {
	q.mu.Lock()
	n := len(q.queue)
	if n > maxBatch {
		n = maxBatch
	}
	if n > 0 {
		dst = append(dst, q.queue[:n]...)
		if n == len(q.queue) {
			clear(q.queue)
			q.queue = q.queue[:0]
			q.head = 0
			clear(q.activeDelta)
		} else {
			clear(q.queue[:n])
			rem := copy(q.queue, q.queue[n:])
			clear(q.queue[rem:])
			q.queue = q.queue[:rem]
			q.head += n
			for k, idx := range q.activeDelta {
				if idx < q.head {
					delete(q.activeDelta, k)
				}
			}
		}
	}
	for ch := range q.resync {
		dst = append(dst, wsOutbound{Channel: ch, Event: "resync"})
		delete(q.resync, ch)
	}
	q.mu.Unlock()
	return dst
}

// wsStream provides a single multiplexed WebSocket endpoint (/api/ws) carrying
// live task activities/deltas, conversation deltas/activities, side-question
// snapshots, and server logs without saturating HTTP/1.1 browser connection limits.
func (s *Server) wsStream(w http.ResponseWriter, r *http.Request) {
	tok := extractToken(r)
	if !s.sessionOK(tok) {
		writeErr(w, 401, "token is invalid or expired")
		return
	}
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(64 * 1024)

	doneCh := make(chan struct{})
	var closeOnce sync.Once
	shutdown := func() { closeOnce.Do(func() { close(doneCh); _ = conn.Close() }) }
	defer shutdown()

	sendQ := newWSSendQueue()
	enqueue := sendQ.enqueue
	markResync := sendQ.markResync

	var subsMu sync.Mutex
	subs := map[string]func(){}
	unsubChannel := func(chName string) {
		subsMu.Lock()
		if fn, ok := subs[chName]; ok {
			delete(subs, chName)
			subsMu.Unlock()
			fn()
			return
		}
		subsMu.Unlock()
	}
	defer func() {
		subsMu.Lock()
		fns := make([]func(), 0, len(subs))
		for k, fn := range subs {
			fns = append(fns, fn)
			delete(subs, k)
		}
		subsMu.Unlock()
		for _, fn := range fns {
			fn()
		}
	}()

	const maxWSSubsPerConn = 32
	subscribeChannel := func(chName string, since int64) {
		unsubChannel(chName)
		subsMu.Lock()
		tooMany := len(subs) >= maxWSSubsPerConn
		subsMu.Unlock()
		if tooMany {
			return
		}
		subStop := make(chan struct{})
		var subStopOnce sync.Once
		var wg sync.WaitGroup

		switch {
		case chName == "global":
			dch, dov, dunsub := s.deltaHub.SubscribeResync("global")
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer dunsub()
				for {
					select {
					case <-doneCh:
						return
					case <-subStop:
						return
					case <-dov:
						markResync(chName)
					case msg, ok := <-dch:
						if !ok {
							return
						}
						enqueue(wsOutbound{Channel: chName, Event: msg.Event, Data: msg.Data})
					}
				}
			}()
		case chName == "logs":
			lch, lunsub := logSink.subscribe()
			// Cap initial catch-up to 256 entries so it never overflows outCh (512).
			if recent, cursor := logSink.recent(since, 256); len(recent) > 0 {
				for _, l := range recent {
					enqueue(wsOutbound{Channel: chName, Event: "log", Data: l})
				}
				if cursor > since {
					since = cursor
				}
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer lunsub()
				for {
					select {
					case <-doneCh:
						return
					case <-subStop:
						return
					case l, ok := <-lch:
						if !ok {
							return
						}
						if l.Seq <= since {
							continue
						}
						since = l.Seq
						enqueue(wsOutbound{Channel: chName, Event: "log", Data: l})
					}
				}
			}()
		case strings.HasPrefix(chName, "task:"):
			taskID := strings.TrimPrefix(chName, "task:")
			if t := s.m.ResolveTask(taskID); t != nil {
				ach, aov, aunsub := s.engine.Broadcaster().SubscribeResync(t.ID)
				dch, dov, dunsub := s.deltaHub.SubscribeResync("task:" + t.ID)
				lastID := since
				if since > 0 {
					if items, cursor, err := t.Store.ActivityList(nil, since, 200); err == nil {
						for _, a := range items {
							enqueue(wsOutbound{Channel: chName, Event: "activity", Data: activityDTO(a)})
						}
						if cursor > lastID {
							lastID = cursor
						}
						if len(items) == 200 {
							enqueue(wsOutbound{Channel: chName, Event: "resync"})
						}
					}
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer aunsub()
					defer dunsub()
					drainDeltas := func() bool {
						for {
							select {
							case msg, ok := <-dch:
								if !ok {
									return false
								}
								enqueue(wsOutbound{Channel: chName, Event: msg.Event, Data: msg.Data})
							default:
								return true
							}
						}
					}
					for {
						select {
						case <-doneCh:
							return
						case <-subStop:
							return
						case <-aov:
							markResync(chName)
						case <-dov:
							markResync(chName)
						case msg, ok := <-dch:
							if !ok {
								return
							}
							enqueue(wsOutbound{Channel: chName, Event: msg.Event, Data: msg.Data})
						case a, ok := <-ach:
							if !ok {
								return
							}
							// Drain any queued deltas before forwarding the finalized activity
							// so deltas are never delivered after their own finalization.
							if !drainDeltas() {
								return
							}
							if a.ID <= lastID {
								continue
							}
							lastID = a.ID
							enqueue(wsOutbound{Channel: chName, Event: "activity", Data: activityDTO(a)})
						}
					}
				}()
			}
		case strings.HasPrefix(chName, "conv:") || strings.HasPrefix(chName, "side:"):
			dch, dov, dunsub := s.deltaHub.SubscribeResync(chName)
			lastSeq := since
			if strings.HasPrefix(chName, "conv:") && since > 0 && s.m.pg != nil {
				if cid, err := strconv.ParseInt(strings.TrimPrefix(chName, "conv:"), 10, 64); err == nil {
					if items, cursor, err := s.m.pg.ConvActivityList(cid, since, 200); err == nil {
						for _, a := range items {
							enqueue(wsOutbound{Channel: chName, Event: "activity", Data: activityDTO(a)})
						}
						if cursor > lastSeq {
							lastSeq = cursor
						}
						if len(items) == 200 {
							enqueue(wsOutbound{Channel: chName, Event: "resync"})
						}
					}
				}
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer dunsub()
				for {
					select {
					case <-doneCh:
						return
					case <-subStop:
						return
					case <-dov:
						markResync(chName)
					case msg, ok := <-dch:
						if !ok {
							return
						}
						if msg.Event == "activity" {
							if dto, ok := msg.Data.(ActivityDTO); ok && dto.Seq > 0 {
								if dto.Seq <= lastSeq {
									continue
								}
								lastSeq = dto.Seq
							}
						}
						enqueue(wsOutbound{Channel: chName, Event: msg.Event, Data: msg.Data})
					}
				}
			}()
		default:
			return
		}

		subsMu.Lock()
		subs[chName] = func() {
			subStopOnce.Do(func() { close(subStop) })
			wg.Wait()
		}
		subsMu.Unlock()
		enqueue(wsOutbound{Channel: chName, Event: "subscribed"})
	}

	// Single writer goroutine: drains the FIFO send queue into batched WebSocket
	// frames (up to 64 messages per write) to cut syscalls and permessage-deflate
	// flushes under multi-worker streaming load while preserving exact ordering.
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer shutdown()
		ping := time.NewTicker(25 * time.Second)
		defer ping.Stop()
		lastAuth := time.Now()
		batch := make([]wsOutbound, 0, 64)
		flushBatch := func() bool {
			if len(batch) == 0 {
				return true
			}
			if time.Since(lastAuth) >= 25*time.Second {
				if !s.sessionOK(tok) {
					return false
				}
				lastAuth = time.Now()
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			var err error
			if len(batch) == 1 {
				err = conn.WriteJSON(batch[0])
			} else {
				err = conn.WriteJSON(wsOutbound{Event: "batch", Data: batch})
			}
			batch = batch[:0]
			return err == nil
		}
		for {
			select {
			case <-doneCh:
				return
			case <-s.ctx.Done():
				return
			case <-sendQ.notify():
				for {
					batch = sendQ.drain(batch[:0], 64)
					if len(batch) == 0 {
						break
					}
					if !flushBatch() {
						return
					}
					select {
					case <-doneCh:
						return
					case <-s.ctx.Done():
						return
					default:
					}
				}
			case <-ping.C:
				if !s.sessionOK(tok) {
					return
				}
				lastAuth = time.Now()
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
					return
				}
			}
		}
	}()

	_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		return nil
	})
	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		var ctrl wsControlMsg
		if json.Unmarshal(raw, &ctrl) != nil {
			continue
		}
		switch ctrl.Op {
		case "sub":
			if ctrl.Channel != "" {
				subscribeChannel(ctrl.Channel, ctrl.Since)
			}
		case "unsub":
			if ctrl.Channel != "" {
				unsubChannel(ctrl.Channel)
			}
		case "ping":
			enqueue(wsOutbound{Event: "pong"})
		}
	}
	shutdown()
	<-writerDone
}
