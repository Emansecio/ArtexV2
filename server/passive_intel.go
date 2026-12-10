package server

import (
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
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
	taskID           int64
	kind, domain, ip string
	cidr             *net.IPNet
}
type hostScopeCache struct {
	mu       sync.Mutex
	pg       *pgdb.DB
	graphVer uint64
	loadedAt time.Time
	rules    []scopeRule
}

func newHostScopeCache(pg *pgdb.DB) *hostScopeCache { return &hostScopeCache{pg: pg} }

func (c *hostScopeCache) resolveTasks(host string) (out []int64) {
	if c == nil || c.pg == nil {
		return nil
	}
	host = normalizeScopeHost(host)
	rules := c.snapshot()
	if host == "" || len(rules) == 0 {
		return nil
	}
	hostIP, seen := net.ParseIP(host), map[int64]bool{}
	for _, r := range rules {
		if seen[r.taskID] {
			continue
		}
		var matched bool
		switch r.kind {
		case "root_domain", "subdomain":
			matched = r.domain != "" && (host == r.domain || strings.HasSuffix(host, "."+r.domain))
		case "ip":
			matched = r.ip != "" && host == r.ip
		case "cidr":
			matched = hostIP != nil && r.cidr != nil && r.cidr.Contains(hostIP)
		}
		if matched {
			seen[r.taskID], out = true, append(out, r.taskID)
			if len(out) >= passiveMaxMatchedTasks {
				break
			}
		}
	}
	return out
}

func (c *hostScopeCache) snapshot() []scopeRule {
	return withLockVal(&c.mu, func() []scopeRule {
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
			if sr.ip == "" {
				if ip := net.ParseIP(strings.TrimSpace(r.Value)); ip != nil {
					sr.ip = ip.String()
				}
			}
			rules = append(rules, sr)
		}
		c.rules, c.graphVer, c.loadedAt = rules, curVer, time.Now()
		return c.rules
	})
}

func normalizeScopeHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.TrimSuffix(s, ".")
}

type passiveIntelBridge struct {
	m                   *Manager
	engine              *analyzer.Engine
	scopes              *hostScopeCache
	resCh               chan passiveIntelItem
	closeCh             chan struct{}
	closeOnce           sync.Once
	wg                  sync.WaitGroup
	dedupMu             sync.Mutex
	routeCount          map[string]int
	routeSeen, techSeen map[string]bool
	onTechDiscovered    func(taskID, assetID int64, technologies []string)
}

func newPassiveIntelBridge(m *Manager) *passiveIntelBridge {
	b := &passiveIntelBridge{
		m: m, scopes: newHostScopeCache(m.pg), resCh: make(chan passiveIntelItem, 128), closeCh: make(chan struct{}),
		routeCount: map[string]int{}, routeSeen: map[string]bool{}, techSeen: map[string]bool{},
	}
	b.engine = analyzer.New(analyzer.Config{}, b.onResult)
	b.engine.Start()
	b.wg.Go(b.batchLoop)
	return b
}
func (b *passiveIntelBridge) Observe(ex traffic.ObservedExchange) {
	if b == nil {
		return
	}
	if ex.IsReplay {
		if ex.Status >= 500 {
			if res, ok := analyzer.AnalyzeActive5xxDBMSError(ex); ok {
				b.onResult(res)
			}
		}
		if res, ok := analyzer.AnalyzeReplayAnomalies(ex); ok {
			b.onResult(res)
		}
	}
	if b.engine != nil {
		b.engine.Observe(ex)
	}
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
	}
}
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
	if b.engine != nil {
		b.engine.Close() // drain analyzer before closing closeCh so tail results flush to PG
	}
	b.closeOnce.Do(func() { close(b.closeCh) })
	b.wg.Wait()
}

func (b *passiveIntelBridge) batchLoop() {
	ticker := time.NewTicker(passiveBatchFlushInterval)
	defer ticker.Stop()
	pending := make([]analyzer.Result, 0, passiveBatchMaxResults)
	var waiters []chan struct{}
	add := func(it passiveIntelItem) {
		if it.res != nil {
			pending = append(pending, *it.res)
		}
		if it.flush != nil {
			waiters = append(waiters, it.flush)
		}
	}
	flush := func() {
		if len(pending) > 0 {
			b.persistBatch(pending)
			pending = pending[:0]
		}
		for _, ch := range waiters {
			close(ch)
		}
		waiters = nil
	}
	for {
		select {
		case it := <-b.resCh:
			add(it)
			if len(pending) >= passiveBatchMaxResults || len(waiters) > 0 {
				flush()
			}
		case <-ticker.C:
			if len(pending) > 0 {
				flush()
			}
		case <-b.closeCh:
			for {
				select {
				case it := <-b.resCh:
					add(it)
				default:
					flush()
					return
				}
			}
		}
	}
}

func (b *passiveIntelBridge) resolveTaskIDs(res analyzer.Result) []int64 {
	if id, err := strconv.ParseInt(res.TaskID, 10, 64); err == nil && id > 0 {
		return []int64{id}
	}
	return b.scopes.resolveTasks(res.Host)
}

func (b *passiveIntelBridge) persistBatch(results []analyzer.Result) {
	if b.m == nil || b.m.pg == nil {
		return
	}
	var signals []pgdb.PassiveSignal
	for _, res := range results {
		preArmFromTechHints(res)
		// AuthObservations MUST carry an explicit non-empty TaskID; never attribute via hostScopeCache.
		if explicitTaskID, perr := strconv.ParseInt(strings.TrimSpace(res.TaskID), 10, 64); perr == nil && explicitTaskID > 0 && len(res.AuthObservations) > 0 {
			if sess := b.m.Sessions(); sess != nil {
				sess.ObservePassiveAuth(explicitTaskID, res.AuthObservations)
			}
		}
		taskIDs := b.resolveTaskIDs(res)
		if len(taskIDs) == 0 {
			continue
		}
		for _, s := range res.Signals {
			for _, tid := range taskIDs {
				signals = append(signals, pgdb.PassiveSignal{
					TaskID: tid, RuleID: s.RuleID, Category: s.Category, Severity: string(s.Severity),
					Host: s.Host, Method: s.Method, URLTemplate: s.URLTemplate, Title: s.Title,
					Detail: s.Detail, EvidencePreview: s.EvidencePreview, ExchangeID: s.ExchangeID, Metadata: s.Metadata,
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

func preArmFromTechHints(res analyzer.Result) {
	if len(res.TechHints) == 0 {
		return
	}
	gov := egress.Current()
	if gov == nil {
		return
	}
	// Pre-arm WAF vendors before CDN vendors since PreArm applies once per host.
	var wafHints, cdnHints []analyzer.TechHint
	for _, h := range res.TechHints {
		low := strings.ToLower(strings.TrimSpace(h.Name))
		if low == "" {
			continue
		}
		switch {
		case isPassiveWAFVendor(low):
			wafHints = append(wafHints, h)
		case isPassiveCDNVendor(low):
			cdnHints = append(cdnHints, h)
		}
	}
	for _, h := range append(wafHints, cdnHints...) {
		hostKey := passiveHostKey(h, res.Host)
		if hostKey != "" {
			gov.PreArm(hostKey, h.Name)
		}
	}
}

func passiveHostKey(h analyzer.TechHint, fallbackHost string) string {
	if h.URL != "" {
		if u, err := url.Parse(h.URL); err == nil && u.Host != "" {
			return egress.HostKey(u)
		}
	}
	host := strings.TrimSpace(h.Host)
	if host == "" {
		host = strings.TrimSpace(fallbackHost)
	}
	if host == "" {
		return ""
	}
	if u, err := url.Parse("https://" + host); err == nil && u.Host != "" {
		return egress.HostKey(u)
	}
	return normalizeScopeHost(host)
}

func isPassiveWAFVendor(low string) bool {
	for _, k := range []string{
		"cloudflare", "akamai", "imperva", "incapsula", "aws waf", "awswaf",
		"sucuri", "datadome", "perimeterx", "kasada", "big-ip", "bigip",
		"radware", "fortiweb", "barracuda", "modsecurity", "waf",
	} {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

func isPassiveCDNVendor(low string) bool {
	for _, k := range []string{
		"cloudfront", "fastly", "vercel", "netlify", "front door", "frontdoor",
		"stackpath", "edgecast", "bunny", "cdn",
	} {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

func (b *passiveIntelBridge) persistTechs(taskID int64, hints []analyzer.TechHint) {
	if len(hints) == 0 {
		return
	}
	byURL := map[string][]string{}
	withLock(&b.dedupMu, func() {
		for _, h := range hints {
			if h.URL == "" || h.Name == "" {
				continue
			}
			key := fmt.Sprintf("%d\x00%s\x00%s", taskID, strings.ToLower(h.Host), strings.ToLower(h.Name))
			if b.techSeen[key] {
				continue
			}
			if len(b.techSeen) >= passiveMaxTechDedupKeys {
				clear(b.techSeen)
			}
			b.techSeen[key], byURL[h.URL] = true, append(byURL[h.URL], h.Name)
		}
	})
	for rawURL, techs := range byURL {
		if assetID, err := b.m.assets.UpsertHTTPService(pgdb.UpsertHTTPServiceReq{URL: rawURL, Technologies: techs, TaskID: taskID}); err != nil {
			log.Printf("[passive-intel] upsert tech service %s: %v", rawURL, err)
		} else if b.onTechDiscovered != nil {
			b.onTechDiscovered(taskID, assetID, techs)
		}
	}
}

func (b *passiveIntelBridge) persistRoutes(taskID int64, routes []analyzer.DiscoveredRoute) {
	if len(routes) == 0 {
		return
	}
	var pending []analyzer.DiscoveredRoute
	withLock(&b.dedupMu, func() {
		for _, r := range routes {
			if r.URL == "" || r.Method == "" {
				continue
			}
			hostKey := fmt.Sprintf("%d\x00%s", taskID, strings.ToLower(r.Host))
			dedupKey := fmt.Sprintf("%d\x00%s\x00%s", taskID, strings.ToUpper(r.Method), r.URL)
			if b.routeCount[hostKey] >= passiveMaxRoutesPerHost || b.routeSeen[dedupKey] {
				continue
			}
			if len(b.routeSeen) >= passiveMaxRouteDedupKeys {
				clear(b.routeSeen)
			}
			b.routeSeen[dedupKey] = true
			b.routeCount[hostKey]++
			pending = append(pending, r)
		}
	})
	for _, r := range pending {
		if _, err := b.m.assets.UpsertEndpoint(pgdb.UpsertEndpointReq{URL: r.URL, Method: r.Method, Params: r.Params, TaskID: taskID}); err != nil {
			log.Printf("[passive-intel] upsert discovered endpoint %s %s: %v", r.Method, r.URL, err)
		}
	}
}
