package traffic

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const paceWaitMax = 30 * time.Second

type paceLease struct {
	release func()
	done    <-chan struct{}
}

// Requestheaders strips X-ARTEX-Replay-Nonce and Proxy-Authorization before any
// body buffering/streaming, tracks connection attribution/pacing, and paces marked clients.
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil {
		return
	}
	if nonce, present := takeReplayNonce(f.Request.Header); present && f.Request.Method != http.MethodConnect && f.Request.URL != nil {
		if entry, ok := consumeReplayNonceMeta(nonce); ok {
			s.markFlowMeta(f, entry.taskID, true, entry.sourceTool, entry.notifier)
			if entry.bypassRules {
				s.markBypass(f)
			}
		}
	}
	if f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return
	}
	id := f.ConnContext.ClientConn.Id
	paced, isReplay, taskID := egress.ParseProxyAttribution(f.Request.Header.Get("Proxy-Authorization"))
	if paced {
		s.paced.Store(id, struct{}{})
	}
	if isReplay || taskID != "" {
		s.connMeta.Store(id, connAttribution{taskID: taskID, isReplay: isReplay})
	}
	f.Request.Header.Del("Proxy-Authorization")
	if f.Request.Method == http.MethodConnect || f.Request.URL == nil {
		return
	}
	if _, marked := s.paced.Load(id); marked {
		s.pace(f)
	}
}

// Responseheaders releases any admitted egress slot for f and feeds non-replay
// responses into the adaptive egress governor.
func (s *sink) Responseheaders(f *mproxy.Flow) {
	if s == nil || f == nil {
		return
	}
	s.releasePace(f)
	if f.Request == nil || f.Request.URL == nil || f.Response == nil {
		return
	}
	if s.isFlowReplay(f) {
		return
	}
	var latency time.Duration
	if !f.StartTime.IsZero() {
		latency = time.Since(f.StartTime)
	}
	host := egress.HostKey(f.Request.URL)
	egress.Current().ObserveResponse(host, f.Response.StatusCode, f.Response.Header, latency, false)
}

func (s *sink) ClientDisconnected(c *mproxy.ClientConn) {
	if c != nil {
		s.paced.Delete(c.Id)
		s.connMeta.Delete(c.Id)
	}
	s.sweepFinished()
	if s.t != nil {
		s.t.snaps.requestSweep()
	}
}

func (s *sink) pace(f *mproxy.Flow) {
	ctx := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		ctx = raw.Context()
	}
	ctx, cancel := context.WithTimeout(ctx, paceWaitMax)
	defer cancel()
	gov := egress.Current()
	host := egress.HostKey(f.Request.URL)
	if gov.Profile().RPS <= 0 {
		// Preserve off-profile zero-count behavior while still honoring adaptive backoff/quarantine.
		if err := gov.Wait(ctx, host); err != nil {
			log.Printf("[traffic] pacing a Bash request to %s stopped waiting (%v); sending it unpaced", host, err)
		}
		return
	}
	taskID, _ := strconv.ParseInt(sanitizeTaskIDAttr(s.peekTaskID(f)), 10, 64)
	release, err := gov.Admit(ctx, egress.AdmitReq{
		Host:   host,
		TaskID: taskID,
		Lane:   egress.LaneActive,
	})
	if err != nil {
		log.Printf("[traffic] pacing a Bash request to %s stopped waiting (%v); sending it unpaced", host, err)
		return
	}
	if release != nil {
		if prev, loaded := s.paceRelease.Swap(keyOf(f), paceLease{release: release, done: f.Done()}); loaded {
			if lease, ok := prev.(paceLease); ok && lease.release != nil {
				lease.release()
			}
		}
	}
}

func (s *sink) releasePace(f *mproxy.Flow) {
	if s == nil || f == nil {
		return
	}
	if v, loaded := s.paceRelease.LoadAndDelete(keyOf(f)); loaded {
		if lease, ok := v.(paceLease); ok && lease.release != nil {
			lease.release()
		}
	}
}

func (s *sink) isFlowReplay(f *mproxy.Flow) bool {
	if s == nil || f == nil {
		return false
	}
	if v, ok := s.flowMeta.Load(keyOf(f)); ok {
		if fa, ok := v.(flowAttribution); ok && fa.isReplay {
			return true
		}
	}
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		if v, ok := s.connMeta.Load(f.ConnContext.ClientConn.Id); ok {
			if ca, ok := v.(connAttribution); ok && ca.isReplay {
				return true
			}
		}
	}
	return false
}
