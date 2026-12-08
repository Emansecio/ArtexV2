package server

import (
	"context"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"`
	TS    string `json:"ts"`
	Level string `json:"level"`
	Tag   string `json:"tag"`
	Text  string `json:"text"`
}
type dbWriteReq struct {
	seq int64
	ll  LogLine
}
type logSinkT struct {
	mu     sync.Mutex
	ring   []LogLine
	cap    int
	seq    int64
	subs   map[chan LogLine]struct{}
	out    io.Writer
	dbOnce sync.Once
	dbCh   chan dbWriteReq
}

var (
	logSink      = &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: os.Stderr}
	logErrWords  = []string{"fatal", "panic", "error", "err:", "failed", "dropped", "refused", "✕", "unreachable"}
	logWarnWords = []string{"warn", "disabled", "disable", "skip", "stopped", "⚠", "retry"}
)

func StartLogCapture() { log.SetOutput(logSink) }

func (s *logSinkT) SetDB(ctx context.Context, pg *db.DB) {
	if pg == nil {
		return
	}
	s.dbOnce.Do(func() {
		ch := make(chan dbWriteReq, 2000)
		logs, err := pg.RecentLogs(100)
		withLock(&s.mu, func() {
			if err == nil && len(logs) > 0 {
				shift := int64(len(logs))
				restored := make([]LogLine, len(logs))
				for i, l := range logs {
					restored[i] = LogLine{int64(i + 1), l.ID, rfc3339(l.CreatedAt), l.Level, l.Tag, l.Text}
				}
				for i := range s.ring {
					s.ring[i].Seq += shift
				}
				s.seq += shift
				s.ring = append(restored, s.ring...)
				if len(s.ring) > s.cap {
					s.ring = s.ring[len(s.ring)-s.cap:]
				}
			}
			s.dbCh = ch
		})
		go func() {
			const maxBatch = 64
			batch := make([]dbWriteReq, 0, maxBatch)
			timer := time.NewTimer(time.Hour)
			timer.Stop()
			defer timer.Stop()
			var timerC <-chan time.Time
			flush := func() {
				if len(batch) == 0 {
					return
				}
				rows := mapSlice(batch, func(req dbWriteReq) db.DBLog {
					return db.DBLog{Level: req.ll.Level, Tag: req.ll.Tag, Text: req.ll.Text}
				})
				if ids, err := pg.InsertLogsBatch(rows); err != nil {
					_, _ = os.Stderr.Write([]byte("[logsink] db batch write: " + err.Error() + "\n"))
				} else {
					withLock(&s.mu, func() {
						n := len(s.ring)
						for i, req := range batch {
							if i >= len(ids) {
								break
							}
							if n > 0 {
								if idx := int(req.seq - s.ring[0].Seq); idx >= 0 && idx < n && s.ring[idx].Seq == req.seq {
									s.ring[idx].DBID = ids[i]
									continue
								}
							}
							for j := n - 1; j >= 0; j-- {
								if s.ring[j].Seq == req.seq {
									s.ring[j].DBID = ids[i]
									break
								}
							}
						}
					})
				}
				batch, timerC = batch[:0], nil
			}
			for {
				select {
				case req, ok := <-ch:
					if !ok {
						flush()
						return
					}
					if len(batch) == 0 {
						timer.Reset(50 * time.Millisecond)
						timerC = timer.C
					}
					if batch = append(batch, req); len(batch) >= maxBatch {
						timer.Stop()
						flush()
					}
				case <-timerC:
					flush()
				case <-ctx.Done():
					flush()
					return
				}
			}
		}()
	})
}

func (s *logSinkT) Write(p []byte) (int, error) {
	_, _ = s.out.Write(p)
	if line := strings.TrimRight(string(p), "\n"); strings.TrimSpace(line) != "" {
		s.add(parseLog(line))
	}
	return len(p), nil
}

func (s *logSinkT) add(l LogLine) {
	ch := withLockVal(&s.mu, func() chan dbWriteReq {
		s.seq++
		l.Seq = s.seq
		if len(s.ring) < s.cap {
			s.ring = append(s.ring, l)
		} else if s.cap > 0 {
			copy(s.ring, s.ring[1:])
			s.ring[s.cap-1] = l
		}
		for sub := range s.subs {
			trySend(sub, l)
		}
		return s.dbCh
	})
	if ch != nil {
		trySend(ch, dbWriteReq{l.Seq, l})
	}
}

func (s *logSinkT) recent(since int64, limit int) (lines []LogLine, cursor int64) {
	withLock(&s.mu, func() {
		cursor = s.seq
		if limit <= 0 || limit > s.cap {
			limit = s.cap
		}
		for _, l := range s.ring {
			if l.Seq > since {
				lines = append(lines, l)
			}
		}
		if len(lines) > limit {
			lines = lines[len(lines)-limit:]
		}
	})
	return lines, cursor
}

func (s *logSinkT) subscribe() (<-chan LogLine, func()) {
	ch := make(chan LogLine, 256)
	withLock(&s.mu, func() { s.subs[ch] = struct{}{} })
	var once sync.Once
	return ch, func() { once.Do(func() { withLock(&s.mu, func() { delete(s.subs, ch) }); close(ch) }) }
}

func parseLog(line string) LogLine {
	msg := line
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	tag := ""
	if strings.HasPrefix(msg, "[") {
		if i := strings.IndexByte(msg, ']'); i > 1 {
			tag = msg[1:i]
		}
	}
	return LogLine{TS: rfc3339(time.Now()), Level: levelOf(msg), Tag: tag, Text: msg}
}

func levelOf(msg string) string {
	low := strings.ToLower(msg)
	has := func(k string) bool { return strings.Contains(low, k) }
	if slices.ContainsFunc(logErrWords, has) {
		return "error"
	}
	if slices.ContainsFunc(logWarnWords, has) {
		return "warn"
	}
	return "info"
}
