package traffic

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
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
	if isPlainHTTPFlow(f) {
		// Prevent go-mitmproxy from reusing ConnContext.ServerConn across
		// plain-HTTP requests on the same client TCP connection.
		f.UseSeparateClient = true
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
// responses into the adaptive egress governor (deferring buffered HTTP bodies
// to Response(f) so WAF challenge body previews are inspected).
func (s *sink) Responseheaders(f *mproxy.Flow) {
	if s == nil || f == nil {
		return
	}
	s.releasePace(f)
	if f.Request == nil || f.Request.URL == nil || f.Response == nil {
		return
	}
	if isPlainHTTPFlow(f) && f.Response.StatusCode != http.StatusSwitchingProtocols {
		if f.Response.Header == nil {
			f.Response.Header = make(http.Header)
		}
		f.Response.Header.Set("Connection", "close")
	}
	if s.isFlowReplay(f) {
		return
	}
	if f.Response.Header != nil && f.Response.Header.Get("X-Artex-Policy-Block") != "" {
		return
	}
	isSSE := f.Response.Header != nil && strings.Contains(strings.ToLower(f.Response.Header.Get("Content-Type")), "text/event-stream")
	if f.Response.Body != nil || f.Request.Method == http.MethodConnect || f.Stream || isSSE {
		s.observeFlowEgress(f)
		s.egressObserved.Store(keyOf(f), f.Done())
		return
	}
	// go-mitmproxy populates f.Response.Body only once the body is buffered and
	// Response(f) fires; defer observation until Response(f) (or stream/error
	// fallback) so up to 4 KiB of decoded body is available for WAF detection.
	s.egressPending.Store(keyOf(f), f.Done())
}

func (s *sink) observeFlowEgress(f *mproxy.Flow) {
	if s == nil || f == nil || f.Request == nil || f.Request.URL == nil || f.Response == nil {
		return
	}
	if s.isFlowReplay(f) {
		return
	}
	if f.Response.Header != nil && f.Response.Header.Get("X-Artex-Policy-Block") != "" {
		return
	}
	var latency time.Duration
	if !f.StartTime.IsZero() {
		latency = time.Since(f.StartTime)
	}
	host := egress.HostKey(f.Request.URL)
	gov := egress.Current()
	gov.ObserveResponseWithBody(host, f.Response.StatusCode, f.Response.Header, egress.DecodeWAFBodyPreview(f.Response.Header, f.Response.Body), latency, false)
	if isAuth, authKey := egress.ClassifyAuthAttempt(f.Request.Method, f.Request.URL); isAuth && egress.IsAuthSuccessResponse(f.Response.StatusCode, f.Response.Header, authKey) {
		taskID, _ := strconv.ParseInt(sanitizeTaskIDAttr(s.peekTaskID(f)), 10, 64)
		gov.RecordAuthSuccess(taskID, host, authKey)
	}
}

func isPlainHTTPFlow(f *mproxy.Flow) bool {
	return f != nil &&
		f.Request != nil &&
		f.Request.Method != http.MethodConnect &&
		f.ConnContext != nil &&
		f.ConnContext.ClientConn != nil &&
		!f.ConnContext.ClientConn.Tls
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

func (s *sink) blockFlowWithPolicyResponse(f *mproxy.Flow, status int, reason, body string) {
	if f == nil {
		return
	}
	f.Response = &mproxy.Response{
		StatusCode: status,
		Header: http.Header{
			"Content-Type":         {"text/plain; charset=utf-8"},
			"X-Artex-Policy-Block": {reason},
			"Retry-After":          {"30"},
		},
		Body: []byte(body),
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
	taskID, _ := strconv.ParseInt(sanitizeTaskIDAttr(s.peekTaskID(f)), 10, 64)
	isAuth, authKey := egress.ClassifyAuthAttempt(f.Request.Method, f.Request.URL)
	if gov.Profile().RPS <= 0 && !isAuth {
		// Preserve off-profile zero-count behavior while still enforcing fail-closed quarantine.
		if err := gov.Wait(ctx, host); err != nil {
			if errors.Is(err, egress.ErrHostQuarantined) {
				s.blockFlowWithPolicyResponse(f, http.StatusTooManyRequests, "host_quarantined",
					"Artex egress policy blocked request: host "+host+" is in temporary WAF/timeout quarantine; wait or switch strategy.")
				return
			}
			log.Printf("[traffic] pacing a Bash request to %s stopped waiting (%v); sending it unpaced", host, err)
		}
		return
	}
	lane := egress.LaneActive
	if isAuth {
		lane = egress.LaneSession
	}
	release, err := gov.Admit(ctx, egress.AdmitReq{
		Host:          host,
		TaskID:        taskID,
		Lane:          lane,
		AuthKey:       authKey,
		IsAuthAttempt: isAuth,
	})
	if err != nil {
		switch {
		case errors.Is(err, egress.ErrAuthAttemptBudgetExceeded):
			s.blockFlowWithPolicyResponse(f, http.StatusTooManyRequests, "auth_budget_exceeded",
				"Artex egress policy blocked request: auth attempt budget exceeded for "+authKey+" (anti-lockout cap). Stop password guessing and pivot strategy.")
			return
		case errors.Is(err, egress.ErrHostQuarantined):
			s.blockFlowWithPolicyResponse(f, http.StatusTooManyRequests, "host_quarantined",
				"Artex egress policy blocked request: host "+host+" is quarantined after repeated WAF/timeout blocks. Reduce noise or switch vector.")
			return
		default:
			log.Printf("[traffic] pacing a Bash request to %s stopped waiting (%v); sending it unpaced", host, err)
			return
		}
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
