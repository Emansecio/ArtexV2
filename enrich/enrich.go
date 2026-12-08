// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in the asset model and auto-association design doc §5: an async worker pool that
// resolves domains (dnsx) and probes web assets (HTTP, through the recording proxy)
// and writes the results back into the asset graph — creating IP/port nodes,
// resolves/exposes edges, and filling attrs.dns / attrs.http. DNS is ungated; HTTP
// probing is gated by RoE (§5.2).
package enrich

import (
	"context"
	"crypto/tls"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

type jobKind int

const (
	jobDNS  jobKind = iota // resolve a domain
	jobHTTP                // probe a web asset (site)
)

type job struct {
	kind jobKind
	id   int64           // asset id (domain for DNS, site for HTTP)
	arg  string          // host (DNS) or url (HTTP)
	ctx  context.Context // HTTP: carries the target scope the probe dials under
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as     *db.AssetStore
	resolv *dnsx.DNSX
	client *http.Client
	tr     *http.Transport

	ctx    context.Context
	cancel context.CancelFunc
	jobs   chan job
	cool      sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)
	coolCount atomic.Int64
	once      sync.Once
	closed chan struct{}
	wg     sync.WaitGroup
}

const (
	cooldown    = 5 * time.Minute
	httpTimeout = 12 * time.Second
	queueSize   = 1024
)

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. Returns a usable
// engine even if the resolver fails to init (DNS becomes a no-op).
func New(as *db.AssetStore, proxy func() string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
	}
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		log.Printf("[enrich] dnsx init failed, DNS resolution disabled: %v", err)
		resolv = nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	client, tr := buildClient(proxy)
	e := &Engine{
		as:     as,
		resolv: resolv,
		client: client,
		tr:     tr,
		ctx:    ctx,
		cancel: cancel,
		jobs:   make(chan job, queueSize),
		closed: make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		e.wg.Add(1)
		go e.worker()
	}
	return e
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live) and skips
// TLS verification (the proxy re-signs with its MITM CA; targets are often
// self-signed — this is a pentest probe). Every connection goes through
// intercept.PinnedDialer, under the target scope of the request's context: a
// probe without a scope is refused. When the scope's gate is on, the probe
// connects to the target itself, without the proxy, so that the dialer decides
// on the target and connects only to the addresses a pin covers. Every request
// goes through the egress governor current at that request (the noise profile;
// off by default), so a changed profile applies without rebuilding the client.
func buildClient(proxy func() string) (*http.Client, *http.Transport) {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
		DialContext:         intercept.PinnedDialer("enrich", true),
	}
	if proxy != nil {
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if intercept.GateOn(req.Context()) {
				return nil, nil // direct: the dialer decides on the target
			}
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: egress.Dynamic("enrich", tr),
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, tr
}

// ResolveDomain enqueues a DNS resolution for a domain asset (ungated). host is the
// FQDN. No-op for an empty engine.
func (e *Engine) ResolveDomain(id int64, host string) { e.enqueue(job{jobDNS, id, host, nil}) }

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
// ctx carries the target scope of the call that asks for the probe: the probe
// connects under that scope (see buildClient).
func (e *Engine) ProbeSite(ctx context.Context, id int64, rawURL string) {
	e.enqueue(job{jobHTTP, id, rawURL, ctx})
}

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	select {
	case <-e.closed:
		return
	default:
	}
	select {
	case <-e.closed:
		return
	case e.jobs <- j:
	default: // queue full → drop (best-effort enrichment)
		log.Printf("[enrich] queue full, dropping job kind=%d id=%d", j.kind, j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close cancels in-flight probes, stops the workers, and waits for them to exit (idempotent).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() {
		close(e.closed)
		if e.cancel != nil {
			e.cancel()
		}
		if e.tr != nil {
			e.tr.CloseIdleConnections()
		}
	})
	e.wg.Wait()
}

func (e *Engine) worker() {
	defer e.wg.Done()
	for {
		select {
		case <-e.closed:
			return
		default:
		}
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			select {
			case <-e.closed:
				return
			default:
			}
			if e.onCooldown(j) {
				continue
			}
			switch j.kind {
			case jobDNS:
				e.doDNS(j.id, j.arg)
			case jobHTTP:
				e.doHTTP(j.ctx, j.id, j.arg)
			}
		}
	}
}

const maxCooldownEntries = 4096

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	now := time.Now()
	key := string(rune(j.kind)) + ":" + itoa(j.id)
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && now.Sub(t) < cooldown {
			return true
		}
	} else {
		if e.coolCount.Add(1) > maxCooldownEntries {
			e.pruneCooldown(now)
		}
	}
	e.cool.Store(key, now)
	return false
}

func (e *Engine) pruneCooldown(now time.Time) {
	var remaining int64
	e.cool.Range(func(k, v any) bool {
		if t, ok := v.(time.Time); !ok || now.Sub(t) >= cooldown {
			e.cool.Delete(k)
			return true
		}
		remaining++
		return true
	})
	e.coolCount.Store(remaining)
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

func (e *Engine) doDNS(id int64, host string) {
	if e.as == nil || e.resolv == nil || (e.ctx != nil && e.ctx.Err() != nil) {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil || (e.ctx != nil && e.ctx.Err() != nil) {
		return
	}
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	// Upsert resolved IPs into the asset store.
	for _, ip := range ips {
		_, _ = e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{host},
		})
	}
	// Record A records as subdomains if host looks like a subdomain.
	for _, a := range data.A {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "A",
			RecordValue: []string{a},
		})
	}
	for _, aaaa := range data.AAAA {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "AAAA",
			RecordValue: []string{aaaa},
		})
	}
	for _, cname := range data.CNAME {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "CNAME",
			RecordValue: []string{cname},
		})
	}
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (e *Engine) doHTTP(ctx context.Context, id int64, rawURL string) {
	if e.ctx != nil && e.ctx.Err() != nil {
		return
	}
	host := hostOf(rawURL)
	if host == "" {
		return
	}
	if ctx == nil {
		ctx = e.ctx
	} else if e.ctx != nil {
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(e.ctx, cancel)
		defer stop()
		ctx = reqCtx
	}
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
	if e.ctx != nil && e.ctx.Err() != nil {
		return
	}
	statusCode := resp.StatusCode
	bodyLen := int64(len(body))
	title := extractTitle(body)
	techs := detectTechnologies(resp.Header, body, nil)
	preArmEgressForHost(rawURL, resp.Header, body)
	if e.as != nil {
		_, _ = e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:           rawURL,
			Technologies:  techs,
			StatusCode:    &statusCode,
			ContentLength: &bodyLen,
			PageTitle:     title,
		})
	}
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
