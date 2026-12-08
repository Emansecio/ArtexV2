package server

import (
	"errors"
	"math/rand/v2"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
)

func (s *Server) retryPolicy() db.LLMRetryPolicy {
	if s.m == nil || s.m.pg == nil {
		return db.LLMRetryPolicy{}
	}
	return s.m.pg.LLMRetryPolicy()
}

func resolveRetry(o db.RetryOverride, pol db.LLMRetryPolicy) agent.RetryConfig {
	c, e, st := o.Connect.Or(pol.Connect), o.Empty.Or(pol.Empty), o.Stream.Or(pol.Stream)
	return agent.RetryConfig{
		ConnectAttempts: c.Attempts, ConnectInterval: c.Interval(),
		EmptyAttempts: e.Attempts, EmptyInterval: e.Interval(),
		StreamAttempts: st.Attempts, StreamInterval: st.Interval(),
	}
}

func (s *Server) applyProfileRetry(cfg *agent.Config, p *db.LLMProfile) {
	if p != nil {
		cfg.Retry = resolveRetry(p.Retry, s.retryPolicy())
	}
}

func (s *Server) applyRetryPolicy() {
	if s.llmHealth != nil {
		pol := s.retryPolicy()
		s.llmHealth.SetPolicy(pol.Breaker.Attempts, pol.Breaker.Interval())
	}
}

var modelErrorExhaustedBackoff = []time.Duration{5 * time.Second, 20 * time.Second, 45 * time.Second}

func (e *Engine) modelErrorRetryPolicy() (retries int, backoff time.Duration) {
	retries, backoff, _, _ = e.modelErrorRetryConfig()
	return retries, backoff
}

func (e *Engine) modelErrorRetryConfig() (retries int, backoff time.Duration, customAttempts, customInterval bool) {
	retries, backoff = modelErrorRetries, modelErrorRetryBackoff
	if e == nil || e.m == nil || e.m.pg == nil {
		return retries, backoff, false, false
	}
	rule := e.m.pg.LLMRetryPolicy().Intent
	if rule.Attempts != 0 {
		retries, customAttempts = max(rule.Attempts, 0), true
	}
	if d := rule.Interval(); d > 0 {
		backoff, customInterval = d, true
	}
	return retries, backoff, customAttempts, customInterval
}

func jitterHalf(wait time.Duration) time.Duration {
	if half := wait / 2; half > 0 {
		return half + time.Duration(rand.Int64N(int64(half)+1))
	}
	return wait
}

func (e *Engine) modelErrorRetryWait(attempt int, baseBackoff time.Duration, customInterval bool, err error) time.Duration {
	if !customInterval && errors.Is(err, llmpool.ErrExhausted) {
		if e != nil && e.llmHealth != nil {
			if reopen := e.llmHealth.EarliestReopen(nil); reopen > 0 && reopen <= 60*time.Second {
				return max(reopen+time.Second, 3*time.Second) + time.Duration(rand.Int64N(int64(2*time.Second)))
			}
		}
		idx := min(max(attempt-1, 0), len(modelErrorExhaustedBackoff)-1)
		return jitterHalf(modelErrorExhaustedBackoff[idx])
	}
	return jitterHalf(baseBackoff)
}

func (e *Engine) emptyTurnNudgeLimit() int {
	if e == nil || e.m == nil || e.m.pg == nil {
		return defaultEmptyTurnNudges
	}
	switch n := e.m.pg.LLMRetryPolicy().Empty.Attempts; {
	case n == 0:
		return defaultEmptyTurnNudges
	case n < 0:
		return 0
	default:
		return n
	}
}
