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

func New(cfg Config, sink Sink) *Engine {
	cfg = cfg.withDefaults()
	return &Engine{
		cfg: cfg, sink: sink,
		queue:      make(chan traffic.ObservedExchange, cfg.QueueSize),
		closeCh:    make(chan struct{}),
		cache:      newSHA256LRU(cfg.CacheCapacity),
		normalizer: NewHostPathNormalizer(),
		surface:    newHostSurfaceTracker(),
		htmlFields: newHTMLFieldTracker(),
	}
}

func (e *Engine) Start() {
	for range e.cfg.Workers {
		e.wg.Go(e.workerLoop)
	}
}

func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.closeOnce.Do(func() { close(e.closeCh) })
	e.wg.Wait()
}

func (e *Engine) Stats() *Stats { return &e.stats }

// Observe implements traffic.ExchangeObserver without blocking the MITM hot path.
func (e *Engine) Observe(ex traffic.ObservedExchange) {
	if e == nil || ex.IsReplay || ex.Host == "" || isThirdPartyNoiseHost(ex.Host) || isIgnoredContentType(ex.ContentType) {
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
	if ex.Method == "WS_FRAME" || ex.Method == "SSE_EVENT" {
		payload := ex.RespBody
		if len(payload) == 0 {
			payload = ex.ReqBody
		}
		sigs := analyzeStreamFrame(ex, tmpl, payload)
		if ctx.Err() != nil {
			e.stats.Timeouts.Add(1)
		}
		e.stats.Analyzed.Add(1)
		if len(sigs) > 0 {
			e.stats.SignalsEmitted.Add(int64(len(sigs)))
			if e.sink != nil {
				e.sink(Result{
					TaskID:     ex.TaskID,
					Host:       ex.Host,
					ExchangeID: ex.ID,
					Signals:    sigs,
				})
			}
		}
		return
	}
	isAuth := hasSessionCredentials(ex)

	maxResp := e.cfg.MaxAPIBodyBytes
	if isLargeTextCandidate(ex) {
		maxResp = e.cfg.MaxJSBodyBytes
	}
	reqBody := decodeLimitedBody(ex.ReqBody, ex.ReqHeader.Get("Content-Encoding"), e.cfg.MaxAPIBodyBytes)
	respBody := decodeLimitedBody(ex.RespBody, ex.RespHeader.Get("Content-Encoding"), maxResp)

	sigs, techs := analyzeWebSignals(ex, tmpl, reqBody, respBody, struct{ isAuth bool }{isAuth: isAuth})
	var routes []DiscoveredRoute

	if !isLikelyJS(ex) && !isLikelySourceMap(ex, respBody) {
		if shadow, hasSpec := e.surface.recordObserved(ex.TaskID, ex.Host, ex.Method, tmpl); hasSpec && shadow && isShadowAPIPath(tmpl) {
			sigs = append(sigs, newSignal(ex, tmpl, "openapi_shadow_api_routes", "openapi", SeverityMedium,
				"Shadow API route observed outside OpenAPI specification",
				"Live traffic hit an API endpoint not documented in the host's OpenAPI specification.",
				ex.Method+" "+tmpl, nil))
		}
	}
	if isGraphQLExchange(ex, reqBody, respBody) {
		sigs = append(sigs, analyzeGraphQLExchange(ex, tmpl, reqBody, respBody, isAuth)...)
	}
	if len(reqBody) > 0 && e.htmlFields != nil {
		sigs = append(sigs, correlateRequestWithHTMLFields(ex, tmpl, reqBody, e.htmlFields)...)
	}

	if len(respBody) > 0 {
		sum := sha256.Sum256(respBody)
		if e.cache.SeenOrAdd(ex.TaskID + "\x00" + ex.Host + "\x00" + string(sum[:])) {
			e.stats.DedupHits.Add(1)
		} else {
			appendGQLDocs := func(docs []string, src string) {
				for _, doc := range docs {
					if sig, ok := parseGraphQLOperationSignal(ex, tmpl, doc, src); ok {
						sigs = append(sigs, sig)
					}
				}
			}
			switch {
			case isLikelySourceMap(ex, respBody):
				smSigs, smRoutes, gqlDocs := analyzeSourceMap(ctx, ex, tmpl, respBody, e.normalizer)
				sigs, routes = append(sigs, smSigs...), append(routes, smRoutes...)
				appendGQLDocs(gqlDocs, "sourcemap")
			case isLikelyJS(ex):
				jsSigs, jsRoutes, gqlDocs := analyzeJSExchange(ctx, ex, tmpl, respBody, e.normalizer)
				sigs, routes = append(sigs, jsSigs...), append(routes, jsRoutes...)
				appendGQLDocs(gqlDocs, "js_bundle")
			case isLikelyOpenAPI(ex, respBody):
				if spec, ok := parseOpenAPIStructural(respBody, e.normalizer, ex.Host); ok {
					oaiSigs, oaiRoutes := e.surface.setSpecAndDiff(ex, spec, tmpl)
					sigs, routes = append(sigs, oaiSigs...), append(routes, oaiRoutes...)
				}
			case isLikelyHTML(ex):
				htmlSigs, htmlRoutes := analyzeHTMLResponse(ctx, ex, tmpl, respBody, e.normalizer, e.htmlFields)
				sigs = append(append(sigs, htmlSigs...), stampSignals(ex, tmpl, scanSecrets(respBody, false))...)
				routes = append(routes, htmlRoutes...)
			default:
				lowCT := strings.ToLower(ex.ContentType)
				sigs = append(sigs, stampSignals(ex, tmpl, scanSecrets(respBody, strings.Contains(lowCT, "json") || strings.Contains(lowCT, "yaml")))...)
			}
		}
	}

	if ctx.Err() != nil {
		e.stats.Timeouts.Add(1)
	}
	var authObs []AuthObservation
	if obs, ok := extractAuthObservation(ex, respBody); ok {
		authObs = []AuthObservation{obs}
	}
	e.stats.Analyzed.Add(1)
	if len(sigs) == 0 && len(routes) == 0 && len(techs) == 0 && len(authObs) == 0 {
		return
	}
	e.stats.SignalsEmitted.Add(int64(len(sigs)))
	if e.sink != nil {
		e.sink(Result{
			TaskID: ex.TaskID, Host: ex.Host, ExchangeID: ex.ID,
			Signals: sigs, Routes: routes, TechHints: techs, AuthObservations: authObs,
		})
	}
}

var (
	ignoredContentTypes   = []string{"image/", "font/", "video/", "audio/", "text/css", "application/wasm", "application/pdf", "application/octet-stream", "application/zip", "application/x-gzip", "application/font-"}
	sessionCookiePrefixes = []string{"session", "sess", "sid", "auth", "token", "jwt", "access_token", "refresh_token", "phpsessid", "jsessionid", "connect.sid"}
)

func isIgnoredContentType(ct string) bool {
	return hasAnyPrefix(strings.ToLower(strings.TrimSpace(ct)), ignoredContentTypes)
}

func isLargeTextCandidate(ex traffic.ObservedExchange) bool {
	if isLikelyJS(ex) {
		return true
	}
	if u, err := url.Parse(ex.URL); err == nil {
		low := strings.ToLower(u.Path)
		return strings.HasSuffix(low, ".map") || strings.Contains(low, "openapi") || strings.Contains(low, "swagger") || strings.Contains(low, "api-docs") || strings.Contains(low, "graphql")
	}
	return false
}

func hasSessionCredentials(ex traffic.ObservedExchange) bool {
	if ex.ReqHeader.Get("Authorization") != "" || ex.ReqHeader.Get("X-API-Key") != "" {
		return true
	}
	for _, cookieHdr := range ex.ReqHeader.Values("Cookie") {
		for _, part := range strings.Split(strings.ToLower(cookieHdr), ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			for _, prefix := range sessionCookiePrefixes {
				if name == prefix || strings.HasPrefix(name, prefix+"_") || strings.HasPrefix(name, prefix+"-") {
					return true
				}
			}
		}
	}
	return false
}

// decodeLimitedBody decompresses Content-Encoding capped at maxBytes via io.LimitReader.
func decodeLimitedBody(raw []byte, contentEncoding string, maxBytes int) []byte {
	if len(raw) == 0 || maxBytes <= 0 {
		return nil
	}
	clip := func() []byte { return raw[:min(len(raw), maxBytes)] }
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	if enc == "" || enc == "identity" {
		return clip()
	}
	var r io.Reader = bytes.NewReader(raw)
	switch {
	case strings.Contains(enc, "gzip"):
		gr, err := gzip.NewReader(r)
		if err != nil {
			return clip()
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
			return clip()
		}
		defer zr.Close()
		r = zr
	default:
		return clip()
	}
	if out, err := io.ReadAll(io.LimitReader(r, int64(maxBytes))); err == nil || len(out) > 0 {
		return out
	}
	return clip()
}

type sha256LRU struct {
	mu    sync.Mutex
	cap   int
	ll    *list.List
	items map[string]*list.Element
}

func newSHA256LRU(capacity int) *sha256LRU {
	capacity = defaultInt(capacity, 4096)
	return &sha256LRU{cap: capacity, ll: list.New(), items: make(map[string]*list.Element, capacity)}
}

func (c *sha256LRU) SeenOrAdd(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		return true
	}
	c.items[key] = c.ll.PushFront(key)
	if c.ll.Len() > c.cap {
		if oldest := c.ll.Back(); oldest != nil {
			c.ll.Remove(oldest)
			delete(c.items, oldest.Value.(string))
		}
	}
	return false
}
