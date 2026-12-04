package analyzer

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"container/list"
	"context"
	"crypto/sha256"
	"io"
	"net/url"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/traffic"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// Engine runs bounded, pure-Go passive analyzers over immutable MITM exchanges.
type Engine struct {
	cfg        Config
	sink       Sink
	queue      chan traffic.ObservedExchange
	closeCh    chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup
	cache      *sha256LRU
	normalizer *HostPathNormalizer
	surface    *hostSurfaceTracker
	htmlFields *htmlFieldTracker
	stats      Stats
}

// New constructs a passive analyzer Engine. Call Start() to spawn workers and
// Close() to drain queued jobs on shutdown.
func New(cfg Config, sink Sink) *Engine {
	cfg = cfg.withDefaults()
	return &Engine{
		cfg:        cfg,
		sink:       sink,
		queue:      make(chan traffic.ObservedExchange, cfg.QueueSize),
		closeCh:    make(chan struct{}),
		cache:      newSHA256LRU(cfg.CacheCapacity),
		normalizer: NewHostPathNormalizer(),
		surface:    newHostSurfaceTracker(),
		htmlFields: newHTMLFieldTracker(),
	}
}

// Start spawns the bounded worker pool.
func (e *Engine) Start() {
	for range e.cfg.Workers {
		e.wg.Go(e.workerLoop)
	}
}

// Close signals workers to stop accepting new items, drains pending queued
// exchanges, and waits for all workers to finish.
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.closeOnce.Do(func() {
		close(e.closeCh)
	})
	e.wg.Wait()
}

// Stats returns a pointer to the engine's atomic counters.
func (e *Engine) Stats() *Stats { return &e.stats }

// Observe implements traffic.ExchangeObserver. It never blocks the MITM hot path.
func (e *Engine) Observe(ex traffic.ObservedExchange) {
	if e == nil || ex.IsReplay || ex.Host == "" || isThirdPartyNoiseHost(ex.Host) {
		return
	}
	if isIgnoredContentType(ex.ContentType) {
		return
	}
	select {
	case <-e.closeCh:
		return
	default:
	}
	select {
	case e.queue <- ex:
		e.stats.Enqueued.Add(1)
	default:
		e.stats.Dropped.Add(1)
	}
}

func (e *Engine) workerLoop() {
	for {
		select {
		case ex := <-e.queue:
			e.processExchange(ex)
		case <-e.closeCh:
			for {
				select {
				case ex := <-e.queue:
					e.processExchange(ex)
				default:
					return
				}
			}
		}
	}
}

func (e *Engine) processExchange(ex traffic.ObservedExchange) {
	ctx, cancel := context.WithTimeout(context.Background(), e.cfg.JobTimeout)
	defer cancel()

	rawPath := "/"
	if u, err := url.Parse(ex.URL); err == nil && u.EscapedPath() != "" {
		rawPath = u.EscapedPath()
	}
	tmpl := e.normalizer.Normalize(ex.Host, rawPath)
	isAuth := hasSessionCredentials(ex)

	maxResp := e.cfg.MaxAPIBodyBytes
	if isLargeTextCandidate(ex) {
		maxResp = e.cfg.MaxJSBodyBytes
	}
	reqBody := decodeLimitedBody(ex.ReqBody, ex.ReqHeader.Get("Content-Encoding"), e.cfg.MaxAPIBodyBytes)
	respBody := decodeLimitedBody(ex.RespBody, ex.RespHeader.Get("Content-Encoding"), maxResp)

	// Per-request/response signals (CORS, JWT, OAuth, stack traces, tech headers).
	sigs, techs := analyzeWebSignals(ex, tmpl, reqBody, respBody, struct{ isAuth bool }{isAuth: isAuth})
	var routes []DiscoveredRoute

	// Track live API surface for OpenAPI 4-way shadow route diffing.
	if !isLikelyJS(ex) && !isLikelySourceMap(ex, respBody) {
		if shadow, hasSpec := e.surface.recordObserved(ex.TaskID, ex.Host, ex.Method, tmpl); hasSpec && shadow {
			if strings.Contains(tmpl, "/api") || strings.Contains(tmpl, "/v") || strings.Contains(tmpl, "/admin") || strings.Contains(tmpl, "/internal") {
				sigs = append(sigs, Signal{
					TaskID:          ex.TaskID,
					RuleID:          "openapi_shadow_api_routes",
					Category:        "openapi",
					Severity:        SeverityMedium,
					Host:            ex.Host,
					Method:          ex.Method,
					URLTemplate:     tmpl,
					Title:           "Shadow API route observed outside OpenAPI specification",
					Detail:          "Live traffic hit an API endpoint not documented in the host's OpenAPI specification.",
					EvidencePreview: ex.Method + " " + tmpl,
					ExchangeID:      ex.ID,
				})
			}
		}
	}

	// GraphQL runs even when response caches might match static queries vs dynamic responses.
	if isGraphQLExchange(ex, reqBody, respBody) {
		sigs = append(sigs, analyzeGraphQLExchange(ex, tmpl, reqBody, respBody, isAuth)...)
	}

	// Correlate JSON/form request payload keys against hidden/readonly DOM fields on this host.
	if len(reqBody) > 0 && e.htmlFields != nil {
		sigs = append(sigs, correlateRequestWithHTMLFields(ex, tmpl, reqBody, e.htmlFields)...)
	}

	// Body-heavy parsers (JS, SourceMap, OpenAPI, HTML, generic secret scan) deduplicate by (taskID, host, SHA-256).
	if len(respBody) > 0 {
		sum := sha256.Sum256(respBody)
		cacheKey := ex.TaskID + "\x00" + ex.Host + "\x00" + string(sum[:])
		if e.cache.SeenOrAdd(cacheKey) {
			e.stats.DedupHits.Add(1)
		} else {
			switch {
			case isLikelySourceMap(ex, respBody):
				smSigs, smRoutes, gqlDocs := analyzeSourceMap(ctx, ex, tmpl, respBody, e.normalizer)
				sigs = append(sigs, smSigs...)
				routes = append(routes, smRoutes...)
				for _, doc := range gqlDocs {
					if sig, ok := parseGraphQLOperationSignal(ex, tmpl, doc, "sourcemap"); ok {
						sigs = append(sigs, sig)
					}
				}
			case isLikelyJS(ex):
				jsSigs, jsRoutes, gqlDocs := analyzeJSExchange(ctx, ex, tmpl, respBody, e.normalizer)
				sigs = append(sigs, jsSigs...)
				routes = append(routes, jsRoutes...)
				for _, doc := range gqlDocs {
					if sig, ok := parseGraphQLOperationSignal(ex, tmpl, doc, "js_bundle"); ok {
						sigs = append(sigs, sig)
					}
				}
			case isLikelyOpenAPI(ex, respBody):
				if spec, ok := parseOpenAPIStructural(respBody, e.normalizer, ex.Host); ok {
					oaiSigs, oaiRoutes := e.surface.setSpecAndDiff(ex, spec, tmpl)
					sigs = append(sigs, oaiSigs...)
					routes = append(routes, oaiRoutes...)
				}
			case isLikelyHTML(ex):
				htmlSigs, htmlRoutes := analyzeHTMLResponse(ctx, ex, tmpl, respBody, e.normalizer, e.htmlFields)
				sigs = append(sigs, htmlSigs...)
				routes = append(routes, htmlRoutes...)
				for _, s := range scanSecrets(respBody, false) {
					s.TaskID = ex.TaskID
					s.Host = ex.Host
					s.Method = ex.Method
					s.URLTemplate = tmpl
					s.ExchangeID = ex.ID
					sigs = append(sigs, s)
				}
			default:
				tier2 := strings.Contains(strings.ToLower(ex.ContentType), "json") || strings.Contains(strings.ToLower(ex.ContentType), "yaml")
				for _, s := range scanSecrets(respBody, tier2) {
					s.TaskID = ex.TaskID
					s.Host = ex.Host
					s.Method = ex.Method
					s.URLTemplate = tmpl
					s.ExchangeID = ex.ID
					sigs = append(sigs, s)
				}
			}
		}
	}

	if ctx.Err() != nil {
		e.stats.Timeouts.Add(1)
	}
	e.stats.Analyzed.Add(1)
	if len(sigs) == 0 && len(routes) == 0 && len(techs) == 0 {
		return
	}
	e.stats.SignalsEmitted.Add(int64(len(sigs)))
	if e.sink != nil {
		e.sink(Result{
			TaskID:     ex.TaskID,
			Host:       ex.Host,
			ExchangeID: ex.ID,
			Signals:    sigs,
			Routes:     routes,
			TechHints:  techs,
		})
	}
}

func isIgnoredContentType(ct string) bool {
	low := strings.ToLower(strings.TrimSpace(ct))
	if low == "" {
		return false
	}
	for _, p := range []string{
		"image/", "font/", "video/", "audio/",
		"text/css", "application/wasm", "application/pdf", "application/octet-stream",
		"application/zip", "application/x-gzip", "application/font-",
	} {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func isLargeTextCandidate(ex traffic.ObservedExchange) bool {
	if isLikelyJS(ex) {
		return true
	}
	u, err := url.Parse(ex.URL)
	if err == nil {
		low := strings.ToLower(u.Path)
		if strings.HasSuffix(low, ".map") || strings.Contains(low, "openapi") || strings.Contains(low, "swagger") || strings.Contains(low, "api-docs") || strings.Contains(low, "graphql") {
			return true
		}
	}
	return false
}

func hasSessionCredentials(ex traffic.ObservedExchange) bool {
	if ex.ReqHeader.Get("Authorization") != "" || ex.ReqHeader.Get("X-API-Key") != "" {
		return true
	}
	for _, cookieHdr := range ex.ReqHeader.Values("Cookie") {
		low := strings.ToLower(cookieHdr)
		for _, part := range strings.Split(low, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			for _, prefix := range []string{"session", "sess", "sid", "auth", "token", "jwt", "access_token", "refresh_token", "phpsessid", "jsessionid", "connect.sid"} {
				if name == prefix || strings.HasPrefix(name, prefix+"_") || strings.HasPrefix(name, prefix+"-") {
					return true
				}
			}
		}
	}
	return false
}

// decodeLimitedBody safely decompresses Content-Encoding payloads capped at
// maxBytes via io.LimitReader to neutralize zip-bombs.
func decodeLimitedBody(raw []byte, contentEncoding string, maxBytes int) []byte {
	if len(raw) == 0 || maxBytes <= 0 {
		return nil
	}
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	var r io.Reader = bytes.NewReader(raw)
	switch {
	case enc == "", enc == "identity":
		if len(raw) > maxBytes {
			return raw[:maxBytes]
		}
		return raw
	case strings.Contains(enc, "gzip"):
		gr, err := gzip.NewReader(r)
		if err != nil {
			return clipBytesLimit(raw, maxBytes)
		}
		defer gr.Close()
		r = gr
	case strings.Contains(enc, "deflate"):
		fr := flate.NewReader(r)
		defer fr.Close()
		r = fr
	case strings.Contains(enc, "br"):
		r = brotli.NewReader(r)
	case strings.Contains(enc, "zstd"):
		zr, err := zstd.NewReader(r)
		if err != nil {
			return clipBytesLimit(raw, maxBytes)
		}
		defer zr.Close()
		r = zr
	default:
		return clipBytesLimit(raw, maxBytes)
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)))
	if err != nil && len(out) == 0 {
		return clipBytesLimit(raw, maxBytes)
	}
	return out
}

func clipBytesLimit(b []byte, limit int) []byte {
	if len(b) > limit {
		return b[:limit]
	}
	return b
}

type sha256LRU struct {
	mu    sync.Mutex
	cap   int
	ll    *list.List
	items map[string]*list.Element
}

func newSHA256LRU(capacity int) *sha256LRU {
	if capacity <= 0 {
		capacity = 4096
	}
	return &sha256LRU{
		cap:   capacity,
		ll:    list.New(),
		items: make(map[string]*list.Element, capacity),
	}
}

func (c *sha256LRU) SeenOrAdd(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		return true
	}
	el := c.ll.PushFront(key)
	c.items[key] = el
	if c.ll.Len() > c.cap {
		oldest := c.ll.Back()
		if oldest != nil {
			c.ll.Remove(oldest)
			delete(c.items, oldest.Value.(string))
		}
	}
	return false
}
