package server

import (
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/analyzer"
)

const (
	passiveBatchFlushInterval = 3 * time.Second
	passiveBatchMaxResults    = 32
	passiveMaxRoutesPerHost   = 64
	passiveMaxRouteDedupKeys  = 2048
	passiveMaxTechDedupKeys   = 2048
	passiveScopeCacheTTL      = 5 * time.Second
	passiveMaxMatchedTasks    = 4
)

type passiveIntelItem struct {
	res   *analyzer.Result
	flush chan struct{}
}

type scopeRule struct {
	taskID int64
	kind   string
	domain string
	ip     string
	cidr   *net.IPNet
}

type hostScopeCache struct {
	mu       sync.Mutex
	pg       *pgdb.DB
	graphVer uint64
	loadedAt time.Time
	rules    []scopeRule
}

func newHostScopeCache(pg *pgdb.DB) *hostScopeCache {
	return &hostScopeCache{pg: pg}
}

func (c *hostScopeCache) resolveTasks(host string) []int64 {
	if c == nil || c.pg == nil {
		return nil
	}
	host = normalizeScopeHost(host)
	if host == "" {
		return nil
	}
	hostIP := net.ParseIP(host)

	rules := c.snapshot()
	if len(rules) == 0 {
		return nil
	}

	seen := make(map[int64]bool)
	var out []int64
	for _, r := range rules {
		if seen[r.taskID] {
			continue
		}
		matched := false
		switch r.kind {
		case "root_domain":
			matched = r.domain != "" && (host == r.domain || strings.HasSuffix(host, "."+r.domain))
		case "subdomain":
			matched = r.domain != "" && (host == r.domain || strings.HasSuffix(host, "."+r.domain))
		case "ip":
			matched = r.ip != "" && host == r.ip
		case "cidr":
			matched = hostIP != nil && r.cidr != nil && r.cidr.Contains(hostIP)
		}
		if matched {
			seen[r.taskID] = true
			out = append(out, r.taskID)
			if len(out) >= passiveMaxMatchedTasks {
				break
			}
		}
	}
	return out
}

func (c *hostScopeCache) snapshot() []scopeRule {
	c.mu.Lock()
	defer c.mu.Unlock()

	curVer := c.pg.GraphVersion()
	if !c.loadedAt.IsZero() && c.graphVer == curVer && time.Since(c.loadedAt) < passiveScopeCacheTTL {
		return c.rules
	}

	rows, err := c.pg.ListActiveTaskScopesForRouting()
	if err != nil {
		return c.rules
	}
	rules := make([]scopeRule, 0, len(rows))
	for _, r := range rows {
		sr := scopeRule{taskID: r.TaskID, kind: r.Kind}
		if d := normalizeScopeHost(r.Domain); d != "" {
			sr.domain = d
		} else if d := normalizeScopeHost(r.Value); d != "" && (r.Kind == "root_domain" || r.Kind == "subdomain") {
			sr.domain = d
		}
		if r.Net != "" {
			if _, ipnet, err := net.ParseCIDR(r.Net); err == nil {
				sr.cidr = ipnet
				if ones, bits := ipnet.Mask.Size(); ones == bits && bits > 0 {
					sr.ip = ipnet.IP.String()
				}
			} else if ip := net.ParseIP(r.Net); ip != nil {
				sr.ip = ip.String()
			}
		}
		if sr.ip == "" && r.Value != "" {
			if ip := net.ParseIP(strings.TrimSpace(r.Value)); ip != nil {
				sr.ip = ip.String()
			}
		}
		rules = append(rules, sr)
	}
	c.rules = rules
	c.graphVer = curVer
	c.loadedAt = time.Now()
	return c.rules
}

func normalizeScopeHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.TrimSuffix(s, ".")
}

// passiveIntelBridge connects traffic.Traffic's immutable ObservedExchange
// stream through the pure-Go analyzer.Engine into deduplicated PostgreSQL
// passive_signals and AssetStore enrichment without ever waking the Planner
// urgently or writing hint nodes.
type passiveIntelBridge struct {
	m          *Manager
	engine     *analyzer.Engine
	scopes     *hostScopeCache
	resCh      chan passiveIntelItem
	closeCh    chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup
	dedupMu    sync.Mutex
	routeCount map[string]int  // "taskID\x00host" -> count
	routeSeen  map[string]bool // "taskID\x00method\x00url" -> seen
	techSeen   map[string]bool // "taskID\x00host\x00tech" -> seen
}

func newPassiveIntelBridge(m *Manager) *passiveIntelBridge {
	b := &passiveIntelBridge{
		m:          m,
		scopes:     newHostScopeCache(m.pg),
		resCh:      make(chan passiveIntelItem, 128),
		closeCh:    make(chan struct{}),
		routeCount: make(map[string]int),
		routeSeen:  make(map[string]bool),
		techSeen:   make(map[string]bool),
	}
	b.engine = analyzer.New(analyzer.Config{}, b.onResult)
	b.engine.Start()
	b.wg.Go(b.batchLoop)
	return b
}

func (b *passiveIntelBridge) Observe(ex traffic.ObservedExchange) {
	if b == nil || b.engine == nil {
		return
	}
	b.engine.Observe(ex)
}

func (b *passiveIntelBridge) onResult(res analyzer.Result) {
	if b == nil {
		return
	}
	select {
	case <-b.closeCh:
		return
	default:
	}
	r := res
	select {
	case b.resCh <- passiveIntelItem{res: &r}:
	case <-b.closeCh:
	default:
		// Drop only under sustained PostgreSQL backpressure; MITM never blocks.
	}
}

// Flush drains currently queued analyzer work and persists all pending batches.
func (b *passiveIntelBridge) Flush() {
	if b == nil {
		return
	}
	done := make(chan struct{})
	select {
	case b.resCh <- passiveIntelItem{flush: done}:
	case <-b.closeCh:
		return
	}
	select {
	case <-done:
	case <-b.closeCh:
	}
}

func (b *passiveIntelBridge) Close() {
	if b == nil {
		return
	}
	// Stop and drain analyzer workers BEFORE closing resCh/batchLoop so tail
	// results produced during engine drain still flush to PostgreSQL cleanly.
	if b.engine != nil {
		b.engine.Close()
	}
	b.closeOnce.Do(func() {
		close(b.closeCh)
	})
	b.wg.Wait()
}

func (b *passiveIntelBridge) batchLoop() {
	ticker := time.NewTicker(passiveBatchFlushInterval)
	defer ticker.Stop()

	pending := make([]analyzer.Result, 0, passiveBatchMaxResults)
	flush := func(waiters []chan struct{}) {
		if len(pending) > 0 {
			b.persistBatch(pending)
			pending = pending[:0]
		}
		for _, ch := range waiters {
			close(ch)
		}
	}

	var waiters []chan struct{}
	for {
		select {
		case it := <-b.resCh:
			if it.res != nil {
				pending = append(pending, *it.res)
			}
			if it.flush != nil {
				waiters = append(waiters, it.flush)
			}
			if len(pending) >= passiveBatchMaxResults || len(waiters) > 0 {
				flush(waiters)
				waiters = nil
			}
		case <-ticker.C:
			if len(pending) > 0 {
				flush(waiters)
				waiters = nil
			}
		case <-b.closeCh:
			for {
				select {
				case it := <-b.resCh:
					if it.res != nil {
						pending = append(pending, *it.res)
					}
					if it.flush != nil {
						waiters = append(waiters, it.flush)
					}
				default:
					flush(waiters)
					return
				}
			}
		}
	}
}

func (b *passiveIntelBridge) resolveTaskIDs(res analyzer.Result) []int64 {
	if res.TaskID != "" {
		if id, err := strconv.ParseInt(res.TaskID, 10, 64); err == nil && id > 0 {
			return []int64{id}
		}
	}
	return b.scopes.resolveTasks(res.Host)
}

func (b *passiveIntelBridge) persistBatch(results []analyzer.Result) {
	if b.m == nil || b.m.pg == nil {
		return
	}
	var signals []pgdb.PassiveSignal
	for _, res := range results {
		taskIDs := b.resolveTaskIDs(res)
		if len(taskIDs) == 0 {
			continue
		}
		for _, s := range res.Signals {
			for _, tid := range taskIDs {
				signals = append(signals, pgdb.PassiveSignal{
					TaskID:          tid,
					RuleID:          s.RuleID,
					Category:        s.Category,
					Severity:        string(s.Severity),
					Host:            s.Host,
					Method:          s.Method,
					URLTemplate:     s.URLTemplate,
					Title:           s.Title,
					Detail:          s.Detail,
					EvidencePreview: s.EvidencePreview,
					ExchangeID:      s.ExchangeID,
					Metadata:        s.Metadata,
				})
			}
		}

		if b.m.assets != nil {
			for _, tid := range taskIDs {
				b.persistTechs(tid, res.TechHints)
				b.persistRoutes(tid, res.Routes)
			}
		}
	}

	if len(signals) > 0 {
		if _, err := b.m.pg.UpsertPassiveSignalsBatch(signals); err != nil {
			log.Printf("[passive-intel] persist batch (%d signals): %v", len(signals), err)
		}
	}
}

func (b *passiveIntelBridge) persistTechs(taskID int64, hints []analyzer.TechHint) {
	if len(hints) == 0 {
		return
	}
	byURL := make(map[string][]string)
	b.dedupMu.Lock()
	for _, h := range hints {
		if h.URL == "" || h.Name == "" {
			continue
		}
		key := fmt.Sprintf("%d\x00%s\x00%s", taskID, strings.ToLower(h.Host), strings.ToLower(h.Name))
		if b.techSeen[key] {
			continue
		}
		if len(b.techSeen) >= passiveMaxTechDedupKeys {
			b.techSeen = make(map[string]bool)
		}
		b.techSeen[key] = true
		byURL[h.URL] = append(byURL[h.URL], h.Name)
	}
	b.dedupMu.Unlock()

	for rawURL, techs := range byURL {
		if _, err := b.m.assets.UpsertHTTPService(pgdb.UpsertHTTPServiceReq{
			URL:          rawURL,
			Technologies: techs,
			TaskID:       taskID,
		}); err != nil {
			log.Printf("[passive-intel] upsert tech service %s: %v", rawURL, err)
		}
	}
}

func (b *passiveIntelBridge) persistRoutes(taskID int64, routes []analyzer.DiscoveredRoute) {
	if len(routes) == 0 {
		return
	}
	var pending []analyzer.DiscoveredRoute
	b.dedupMu.Lock()
	for _, r := range routes {
		if r.URL == "" || r.Method == "" {
			continue
		}
		hostKey := fmt.Sprintf("%d\x00%s", taskID, strings.ToLower(r.Host))
		if b.routeCount[hostKey] >= passiveMaxRoutesPerHost {
			continue
		}
		dedupKey := fmt.Sprintf("%d\x00%s\x00%s", taskID, strings.ToUpper(r.Method), r.URL)
		if b.routeSeen[dedupKey] {
			continue
		}
		if len(b.routeSeen) >= passiveMaxRouteDedupKeys {
			b.routeSeen = make(map[string]bool)
		}
		b.routeSeen[dedupKey] = true
		b.routeCount[hostKey]++
		pending = append(pending, r)
	}
	b.dedupMu.Unlock()

	for _, r := range pending {
		if _, err := b.m.assets.UpsertEndpoint(pgdb.UpsertEndpointReq{
			URL:    r.URL,
			Method: r.Method,
			Params: r.Params,
			TaskID: taskID,
		}); err != nil {
			log.Printf("[passive-intel] upsert discovered endpoint %s %s: %v", r.Method, r.URL, err)
		}
	}
}
