package analyzer

import (
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

type Severity string

const (
	SeverityInfo   Severity = "info"
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

type Signal struct {
	TaskID, RuleID, Category string
	Severity                 Severity
	Host, Method             string
	URLTemplate              string
	Title, Detail            string
	EvidencePreview          string
	ExchangeID               string
	Metadata                 map[string]any
}

type DiscoveredRoute struct {
	TaskID, Host, URL, Method, Source string
	Params                            []map[string]any
	Priority                          bool
}

type TechHint struct{ TaskID, Host, URL, Name string }

type AuthObservation struct {
	TaskID, Host, URL, ExchangeID string
	Cookies                       map[string]string
	Headers                       map[string]string
	JWTExp                        int64
}

type Result struct {
	TaskID, Host, ExchangeID string
	Signals                  []Signal
	Routes                   []DiscoveredRoute
	TechHints                []TechHint
	AuthObservations         []AuthObservation
}

type Sink func(Result)

type Config struct {
	Workers, QueueSize, MaxAPIBodyBytes, MaxJSBodyBytes, CacheCapacity int
	JobTimeout                                                         time.Duration
}

func defaultInt(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

func (c Config) withDefaults() Config {
	c.Workers = defaultInt(c.Workers, 3)
	c.QueueSize = defaultInt(c.QueueSize, 256)
	c.MaxAPIBodyBytes = defaultInt(c.MaxAPIBodyBytes, 512*1024)
	c.MaxJSBodyBytes = defaultInt(c.MaxJSBodyBytes, 4*1024*1024)
	c.CacheCapacity = defaultInt(c.CacheCapacity, 4096)
	if c.JobTimeout <= 0 {
		c.JobTimeout = 750 * time.Millisecond
	}
	return c
}

type Stats struct {
	Enqueued, Dropped, DedupHits, Analyzed, Timeouts, SignalsEmitted atomic.Int64
}

func newSignal(ex traffic.ObservedExchange, tmpl, ruleID, cat string, sev Severity, title, detail, preview string, meta map[string]any) Signal {
	return Signal{
		TaskID: ex.TaskID, RuleID: ruleID, Category: cat, Severity: sev,
		Host: ex.Host, Method: ex.Method, URLTemplate: tmpl,
		Title: title, Detail: detail, EvidencePreview: preview,
		ExchangeID: ex.ID, Metadata: meta,
	}
}

func stampSignals(ex traffic.ObservedExchange, tmpl string, sigs []Signal) []Signal {
	for i := range sigs {
		sigs[i].TaskID, sigs[i].Host, sigs[i].ExchangeID = ex.TaskID, ex.Host, ex.ID
		if sigs[i].Method == "" {
			sigs[i].Method = ex.Method
		}
		if sigs[i].URLTemplate == "" {
			sigs[i].URLTemplate = tmpl
		}
	}
	return sigs
}

func isShadowAPIPath(tmpl string) bool {
	return strings.Contains(tmpl, "/api") || strings.Contains(tmpl, "/v") || strings.Contains(tmpl, "/admin") || strings.Contains(tmpl, "/internal")
}

func hasAnyPrefix(s string, ps []string) bool {
	return slices.ContainsFunc(ps, func(p string) bool { return strings.HasPrefix(s, p) })
}

func hasAnySubstr(s string, subs []string) bool {
	return slices.ContainsFunc(subs, func(sub string) bool { return strings.Contains(s, sub) })
}

func mapKeysSorted(m map[string]bool, limit int) []string {
	out := slices.Sorted(maps.Keys(m))
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}
