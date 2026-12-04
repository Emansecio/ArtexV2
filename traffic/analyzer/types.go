package analyzer

import (
	"sync/atomic"
	"time"
)

// Severity mirrors passive finding tiers; info/low stay out of the Planner,
// while medium/high are surfaced in ARTEX_DATA passive_signals.
type Severity string

const (
	SeverityInfo   Severity = "info"
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// Signal is one passive vulnerability, exposure, or misconfiguration signal.
type Signal struct {
	TaskID          string
	RuleID          string
	Category        string
	Severity        Severity
	Host            string
	Method          string
	URLTemplate     string
	Title           string
	Detail          string
	EvidencePreview string
	ExchangeID      string
	Metadata        map[string]any
}

// DiscoveredRoute is an API or application route mined from JS/OpenAPI/GraphQL.
type DiscoveredRoute struct {
	TaskID   string
	Host     string
	URL      string
	Method   string
	Source   string
	Params   []map[string]any
	Priority bool
}

// TechHint is a passive framework/server technology fingerprint (always info-tier).
type TechHint struct {
	TaskID string
	Host   string
	URL    string
	Name   string
}

// Result bundles all passive artifacts extracted from one ObservedExchange.
type Result struct {
	TaskID     string
	Host       string
	ExchangeID string
	Signals    []Signal
	Routes     []DiscoveredRoute
	TechHints  []TechHint
}

// Sink consumes non-empty passive analyzer results asynchronously.
type Sink func(Result)

// Config bounds queue sizes, worker concurrency, timeouts, and decompression caps.
type Config struct {
	Workers         int
	QueueSize       int
	JobTimeout      time.Duration
	MaxAPIBodyBytes int
	MaxJSBodyBytes  int
	CacheCapacity   int
}

func (c Config) withDefaults() Config {
	if c.Workers <= 0 {
		c.Workers = 3
	}
	if c.QueueSize <= 0 {
		c.QueueSize = 256
	}
	if c.JobTimeout <= 0 {
		c.JobTimeout = 750 * time.Millisecond
	}
	if c.MaxAPIBodyBytes <= 0 {
		c.MaxAPIBodyBytes = 512 * 1024
	}
	if c.MaxJSBodyBytes <= 0 {
		c.MaxJSBodyBytes = 4 * 1024 * 1024
	}
	if c.CacheCapacity <= 0 {
		c.CacheCapacity = 4096
	}
	return c
}

// Stats tracks lock-free throughput and backpressure counters.
type Stats struct {
	Enqueued       atomic.Int64
	Dropped        atomic.Int64
	DedupHits      atomic.Int64
	Analyzed       atomic.Int64
	Timeouts       atomic.Int64
	SignalsEmitted atomic.Int64
}
