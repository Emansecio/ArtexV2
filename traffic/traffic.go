// Package traffic implements the MITM capture proxy, SQLite/blob exchange index,
// full-text search, rewrite/hook pipeline, replay, HAR, and raw TCP/UDP capture.
package traffic

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic/rewrite"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	_ "modernc.org/sqlite"
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS exchanges (id TEXT PRIMARY KEY, ts INTEGER, host TEXT, method TEXT, url_template TEXT, url TEXT, status INTEGER, content_type TEXT, req_len INTEGER, resp_len INTEGER, path TEXT, task_id TEXT NOT NULL DEFAULT '', is_replay INTEGER NOT NULL DEFAULT 0, headers_only INTEGER NOT NULL DEFAULT 0, source_tool TEXT NOT NULL DEFAULT 'proxy');
CREATE INDEX IF NOT EXISTS idx_ex_host   ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl   ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts     ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_ts_id  ON exchanges(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);
CREATE TABLE IF NOT EXISTS exchange_bodies (id TEXT PRIMARY KEY, req_head TEXT NOT NULL DEFAULT '', req_body BLOB, req_blob TEXT, resp_head TEXT NOT NULL DEFAULT '', resp_body BLOB, resp_blob TEXT);
CREATE TABLE IF NOT EXISTS blob_refs (hash TEXT NOT NULL, exchange_id TEXT NOT NULL, PRIMARY KEY (hash, exchange_id));
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);
CREATE TABLE IF NOT EXISTS stream_messages (exchange_id TEXT NOT NULL, seq INTEGER NOT NULL, ts INTEGER NOT NULL, direction TEXT NOT NULL, kind INTEGER NOT NULL, event TEXT NOT NULL DEFAULT '', event_id TEXT NOT NULL DEFAULT '', retry INTEGER NOT NULL DEFAULT 0, size INTEGER NOT NULL, payload BLOB, payload_blob TEXT, truncated INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (exchange_id, seq));
CREATE INDEX IF NOT EXISTS idx_stream_messages_ex ON stream_messages(exchange_id, seq);
CREATE TABLE IF NOT EXISTS exchange_rewrites (exchange_id TEXT NOT NULL, seq INTEGER NOT NULL, phase TEXT NOT NULL, source_kind TEXT NOT NULL DEFAULT 'rule', rule_id INTEGER, hook_id INTEGER, hook_version INTEGER, rule_snapshot TEXT, action TEXT, field TEXT, outcome TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', before_hash TEXT, after_hash TEXT, after_inline BLOB, after_blob TEXT, PRIMARY KEY (exchange_id, seq));
CREATE INDEX IF NOT EXISTS idx_er_applied ON exchange_rewrites(exchange_id) WHERE outcome='applied';
CREATE TABLE IF NOT EXISTS raw_tcp_streams (id TEXT PRIMARY KEY, protocol TEXT NOT NULL DEFAULT 'tcp', host TEXT NOT NULL, port INTEGER NOT NULL, started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL, duration_ms INTEGER NOT NULL, c2s_bytes INTEGER NOT NULL DEFAULT 0, s2c_bytes INTEGER NOT NULL DEFAULT 0, truncated INTEGER NOT NULL DEFAULT 0, c2s_preview BLOB, c2s_blob TEXT, s2c_preview BLOB, s2c_blob TEXT);
CREATE INDEX IF NOT EXISTS idx_raw_tcp_host    ON raw_tcp_streams(host);
CREATE INDEX IF NOT EXISTS idx_raw_tcp_started ON raw_tcp_streams(started_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS raw_udp_datagrams (id TEXT PRIMARY KEY, association_id TEXT NOT NULL, protocol TEXT NOT NULL DEFAULT 'udp', host TEXT NOT NULL, port INTEGER NOT NULL, direction TEXT NOT NULL, ts INTEGER NOT NULL, size INTEGER NOT NULL DEFAULT 0, preview BLOB, blob TEXT);
CREATE INDEX IF NOT EXISTS idx_raw_udp_assoc ON raw_udp_datagrams(association_id, ts);
CREATE INDEX IF NOT EXISTS idx_raw_udp_host  ON raw_udp_datagrams(host);
CREATE INDEX IF NOT EXISTS idx_raw_udp_ts    ON raw_udp_datagrams(ts DESC, id DESC);
`

const ftsSchema = `CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(content, tokenize='trigram', content='', contentless_delete=1);`

const (
	maxInlineBody         = 256 * 1024
	maxStreamPayload      = 1024 * 1024
	maxStreamMessages     = 10000
	maxStreamBytes        = 32 * 1024 * 1024
	blobPreview           = 8 * 1024
	maxIndexBody          = 4 * 1024 * 1024
	minTrigram            = 3
	maxBlobRead           = 8 * 1024
	autoVacuumIncremental = 2
	reclaimChunkPages     = 8192
	reclaimMergePages     = 256
	reclaimMergeSteps     = 16
	reclaimMaxSteps       = 512
	reclaimBudget         = 5 * time.Minute
	passthroughTTL        = time.Minute
	unavailableMarker     = "[original request unavailable]\n"
	recordQueueSize       = 512
	recordBatchMax        = 32
)

const TrafficSearchDescription = "Query captured target traffic with structured filters (host is required unless task_only=true; accepts bare host, host:port, or full URL). Supports method, status (exact '403', class '5xx', or comma list '200,302'), content_type, resp_min/resp_max, rewritten, source_tool, exclude_static (default true), task_only, contains (URL/template substring), and body_contains (FTS5 trigram >=3 chars). Returns a compact index with total_matched; inspect candidates with traffic_get or replay with traffic_replay, then bind supporting IDs with bind_finding_traffic. Default limit 10, max 25."

const TrafficGetDescription = "Fetch one captured traffic record by id. Supports view='compact' (default: strips noisy infra headers and collapses long JSON arrays while preserving auth/security headers), view='distilled' (schema-distilled JSON and form/route/reflection-context-tagged HTML, preserving @blob sha256 pointers; optional reflect_query tags exact reflection context), view='full' (up to 8KB per section), view='headers_only', and server-side grep_regex (searches full body/blob and returns context_chars snippets). WebSocket (101) and SSE records show only their handshake here; use traffic_messages for frames. When proxy rewrite rules changed the exchange, the result starts with a REWRITTEN line naming the rule ids and shows original client request / target response values."

const TrafficSitemapDescription = "List deduplicated endpoints captured by the proxy grouped by (host, method, url_template), showing observed statuses, hit counts, min/max response lengths, content type, and most recent sample_id. Call this first on any web host to map the attack surface without static asset noise (exclude_static defaults to true)."

const TrafficReplayDescription = "Replay a captured HTTP exchange (from_id) with structured mutations (method, url, set_query, drop_query, set_headers, drop_headers, json_patch with dot-paths, form_patch, body_replace, raw_body, preserve_raw_framing), optional auth profile injection, CSRF refresh, and automatic Content-Length recalculation. Records the new exchange and returns its traffic_id, auth_stale flag, and a structured ReplayDiff against the baseline."

// Traffic runs the recording proxy and owns the blob store and SQLite index.
type Traffic struct {
	dir, addr                                   string
	db                                          *sql.DB
	wmu, socksMu, transparentMu, upstreamGateMu sync.Mutex // wmu serializes writes vs DeleteHost/blob GC
	seq, recPending, exchangeCount              atomic.Int64
	proxy                                       *mproxy.Proxy
	fts, incrementalVacuum                      bool
	reaping, sweeping, recWg                    sync.WaitGroup
	reclaiming, rawDBUsed, hasAppliedRewrites   atomic.Bool
	closed                                      chan struct{}
	closeOnce                                   sync.Once
	pass                                        sync.Map // host -> expiry time.Time (fail-open passthrough)
	passStrikesMu                               sync.Mutex
	passStrikes                                 map[string]time.Time // host -> first H2 strike in 30s window
	upstream                                    atomic.Pointer[url.URL]
	upstreamGate                                *mitmUpstreamGate
	upstreamGateURL                             atomic.Pointer[url.URL]
	rewriteRules                                atomic.Pointer[rewrite.Set]
	tamperHooks                                 atomic.Pointer[HookSet]
	taskOverlayMu                               sync.Mutex
	taskOverlays                                atomic.Pointer[taskRewriteSnapshot]
	snaps                                       *snapTable
	socks                                       *socks5Server
	transparent                                 *transparentServer
	sink                                        *sink
	recMu                                       sync.RWMutex // RLock for recordViews enqueue, Lock in Close
	recCh                                       chan recItem
	indexGen                                    atomic.Uint64
	pageCacheMu                                 sync.RWMutex
	pageCache                                   pageCacheEntry
	stmtPageNoRW, stmtPageRW                    *sql.Stmt
	observer                                    atomic.Pointer[ExchangeObserver]
	replayClientMu                              sync.Mutex
	replayHTTPTr                                *http.Transport
	replayHTTPCli                               *http.Client
	replayRootCAs                               *x509.CertPool
	maxStreamMsgs                               int
}

func (t *Traffic) streamMessageLimit() int {
	if t != nil && t.maxStreamMsgs > 0 {
		return t.maxStreamMsgs
	}
	return maxStreamMessages
}

type pageCacheEntry struct {
	gen               uint64
	page, size, total int
	rows              []ExchangeMeta
}

var (
	testPreseedCA func(caDir string) error
	disableTestCA atomic.Bool
)

func Open(dir, addr string) (*Traffic, error) {
	for _, d := range []string{dir, filepath.Join(dir, "_index"), filepath.Join(dir, "_blobs"), filepath.Join(dir, "_ca")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	index := filepath.Join(dir, "_index", "index.sqlite")
	dsn := index
	if !strings.ContainsRune(index, '?') {
		dsn = "file:" + index + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-8000)&_pragma=mmap_size(67108864)"
	}
	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	sqldb.SetMaxOpenConns(3)
	sqldb.SetMaxIdleConns(2)
	sqldb.SetConnMaxIdleTime(2 * time.Minute)
	t := &Traffic{
		dir: dir, addr: addr, db: sqldb, closed: make(chan struct{}),
		snaps: newSnapTable(), recCh: make(chan recItem, recordQueueSize),
	}
	t.indexGen.Store(1)
	if err := t.initIndex(); err != nil {
		sqldb.Close()
		return nil, err
	}
	caDir := filepath.Join(dir, "_ca")
	if testPreseedCA != nil && !disableTestCA.Load() {
		_ = testPreseedCA(caDir)
	}
	p, err := mproxy.NewProxy(&mproxy.Options{Addr: addr, SslInsecure: true, CaRootPath: caDir})
	if err != nil {
		sqldb.Close()
		return nil, err
	}
	if err := os.Chmod(filepath.Join(caDir, "mitmproxy-ca.pem"), 0o600); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("restrict the MITM CA key: %w", err)
	}
	p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) {
		if g := t.upstreamGateURL.Load(); g != nil {
			return g, nil
		}
		return t.upstream.Load(), nil
	})
	p.SetShouldInterceptRule(func(req *http.Request) bool { return !t.tunneling(hostOnly(req.Host)) })
	t.sink = &sink{t: t}
	p.AddAddon(t.sink)
	t.proxy = p
	t.recWg.Go(t.recordLoop)
	t.sweeping.Go(t.sweepSnapshots)
	return t, nil
}

func execAll(ctx context.Context, conn *sql.Conn, stmts ...string) error {
	for _, s := range stmts {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

func queryInt64(ctx context.Context, conn *sql.Conn, q string) (n int64, err error) {
	return n, conn.QueryRowContext(ctx, q).Scan(&n)
}

// initIndex applies schema on one pinned connection so auto_vacuum=incremental sticks.
func (t *Traffic) initIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	pageCount, err := queryInt64(ctx, conn, `PRAGMA page_count`)
	if err != nil {
		return err
	}
	if pageCount == 0 {
		if err := execAll(ctx, conn, `PRAGMA auto_vacuum=incremental`); err != nil {
			return err
		}
	}
	if err := execAll(ctx, conn,
		`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA temp_store=MEMORY`,
		`PRAGMA cache_size=-8000`, `PRAGMA mmap_size=67108864`, `PRAGMA busy_timeout=5000`,
	); err != nil {
		return err
	}
	mode, err := queryInt64(ctx, conn, `PRAGMA auto_vacuum`)
	if err != nil {
		return err
	}
	if mode != autoVacuumIncremental {
		tables, err := queryInt64(ctx, conn, `SELECT count(*) FROM sqlite_master WHERE type='table'`)
		if err != nil {
			return err
		}
		if tables == 0 {
			if err := execAll(ctx, conn, `PRAGMA auto_vacuum=incremental`, `VACUUM`); err != nil {
				return err
			}
			if mode, err = queryInt64(ctx, conn, `PRAGMA auto_vacuum`); err != nil {
				return err
			}
		}
	}
	if t.incrementalVacuum = mode == autoVacuumIncremental; !t.incrementalVacuum {
		log.Printf("[traffic] index database does not have incremental vacuum enabled (auto_vacuum=%d): deleting traffic will not shrink index.sqlite; run one storage compaction to convert it", mode)
	}
	if err := execAll(ctx, conn, indexSchema); err != nil {
		return err
	}
	if err := ensureTableColumns(ctx, conn, "exchanges", [][2]string{
		{"task_id", `ALTER TABLE exchanges ADD COLUMN task_id TEXT NOT NULL DEFAULT ''`},
		{"is_replay", `ALTER TABLE exchanges ADD COLUMN is_replay INTEGER NOT NULL DEFAULT 0`},
		{"headers_only", `ALTER TABLE exchanges ADD COLUMN headers_only INTEGER NOT NULL DEFAULT 0`},
		{"source_tool", `ALTER TABLE exchanges ADD COLUMN source_tool TEXT NOT NULL DEFAULT 'proxy'`},
	}); err != nil {
		return err
	}
	if err := ensureTableColumns(ctx, conn, "exchange_rewrites", [][2]string{
		{"source_kind", `ALTER TABLE exchange_rewrites ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'rule'`},
		{"hook_id", `ALTER TABLE exchange_rewrites ADD COLUMN hook_id INTEGER`},
		{"hook_version", `ALTER TABLE exchange_rewrites ADD COLUMN hook_version INTEGER`},
	}); err != nil {
		return err
	}
	if err := execAll(ctx, conn,
		`CREATE INDEX IF NOT EXISTS idx_ex_task ON exchanges(task_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ex_task_template ON exchanges(task_id, host, method, url_template)`,
	); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, ftsSchema); err != nil {
		log.Printf("[traffic] full-text index unavailable; body search will be disabled (metadata search is unaffected): %v", err)
	} else {
		t.fts = true
	}
	if cnt, err := queryInt64(ctx, conn, `SELECT COUNT(*) FROM exchanges`); err == nil {
		t.exchangeCount.Store(cnt)
	}
	if hasRW, err := queryInt64(ctx, conn, `SELECT EXISTS(SELECT 1 FROM exchange_rewrites WHERE outcome='applied')`); err == nil && hasRW != 0 {
		t.hasAppliedRewrites.Store(true)
	}
	t.stmtPageNoRW, _ = t.db.Prepare(`SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,0,task_id,is_replay!=0,source_tool,headers_only!=0 FROM exchanges ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`)
	t.stmtPageRW, _ = t.db.Prepare(`SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,` + rewrittenExistsSQL + `,task_id,is_replay!=0,source_tool,headers_only!=0 FROM exchanges ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`)
	return nil
}

func ensureTableColumns(ctx context.Context, conn *sql.Conn, table string, cols [][2]string) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	names, err := scanRows(rows, err, func(sc rowScanner) (string, error) {
		var cid, notnull, pk int
		var name, ctype string
		var dflt any
		return name, sc.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk)
	})
	if err != nil {
		return err
	}
	for _, col := range cols {
		if !slices.Contains(names, col[0]) {
			if err := execAll(ctx, conn, col[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *Traffic) SetTamperHooks(hs *HookSet) {
	if t != nil {
		t.tamperHooks.Store(hs)
	}
}

func (t *Traffic) TamperHooks() *HookSet {
	if t == nil {
		return nil
	}
	return t.tamperHooks.Load()
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func (t *Traffic) ProxyAddr() string {
	if strings.HasPrefix(t.addr, ":") {
		return "http://127.0.0.1" + t.addr
	}
	return "http://" + t.addr
}

func (t *Traffic) SetUpstreamProxy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		t.upstream.Store(nil)
		return nil
	}
	u, err := ValidateProxyURL(raw)
	if err != nil {
		return err
	}
	t.upstream.Store(u)
	return nil
}

func (t *Traffic) SetRewriteRules(s *rewrite.Set) { t.rewriteRules.Store(s) }
func (t *Traffic) RewriteRules() *rewrite.Set     { return t.rewriteRules.Load() }

func ValidateProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse proxy address %q: %w", raw, err)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	case "":
		return nil, fmt.Errorf("proxy %q is missing a scheme (use http://, https://, or socks5://)", raw)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (use http, https, or socks5)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("proxy %q is missing a host", raw)
	}
	return u, nil
}

func (t *Traffic) CACertPath() string { return filepath.Join(t.dir, "_ca", "mitmproxy-ca-cert.pem") }
func (t *Traffic) Start() error       { return t.proxy.Start() }

func closeGuarded[T interface {
	comparable
	io.Closer
}](mu *sync.Mutex, p *T) {
	mu.Lock()
	v := *p
	var zero T
	*p = zero
	mu.Unlock()
	if v != zero {
		_ = v.Close()
	}
}

func (t *Traffic) Close() error {
	if t.proxy != nil {
		_ = t.proxy.Close()
	}
	if t.closed != nil {
		t.closeOnce.Do(func() { t.recMu.Lock(); close(t.closed); t.recMu.Unlock() })
	}
	closeGuarded(&t.socksMu, &t.socks)
	closeGuarded(&t.transparentMu, &t.transparent)
	t.upstreamGateURL.Store(nil)
	closeGuarded(&t.upstreamGateMu, &t.upstreamGate)
	t.recWg.Wait()
	t.reaping.Wait()
	t.sweeping.Wait()
	t.replayClientMu.Lock()
	if t.replayHTTPTr != nil {
		t.replayHTTPTr.CloseIdleConnections()
	}
	t.replayClientMu.Unlock()
	for _, st := range []*sql.Stmt{t.stmtPageNoRW, t.stmtPageRW} {
		if st != nil {
			_ = st.Close()
		}
	}
	return t.db.Close()
}

func (t *Traffic) stopping() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}

func (t *Traffic) DB() *sql.DB {
	t.flushPending()
	t.rawDBUsed.Store(true)
	return t.db
}

type sink struct {
	mproxy.BaseAddon
	t                                                                                      *Traffic
	paced, paceRelease, connMeta, flowMeta, streams, bypass, egressPending, egressObserved sync.Map
}

type recordResultNotifier struct {
	once sync.Once
	ch   chan string
}

func newRecordResultNotifier() *recordResultNotifier {
	return &recordResultNotifier{ch: make(chan string, 1)}
}

func (n *recordResultNotifier) Resolve(id string) {
	if n == nil {
		return
	}
	n.once.Do(func() {
		if id != "" {
			n.ch <- id
		}
		close(n.ch)
	})
}

type (
	connAttribution struct {
		taskID   string
		isReplay bool
	}
	flowAttribution struct {
		taskID     string
		isReplay   bool
		sourceTool string
		notifier   *recordResultNotifier
		done       <-chan struct{}
	}
	recordMeta struct {
		taskID      string
		isReplay    bool
		sourceTool  string
		headersOnly bool
		notifier    *recordResultNotifier
	}
)

func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || !proxyCausedErr(err) {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" || t.tunneling(host) {
		return
	}
	if isTransientH2Err(err) {
		now := time.Now()
		const h2StrikeWindow = 30 * time.Second
		const maxPassStrikes = 512
		t.passStrikesMu.Lock()
		if t.passStrikes == nil {
			t.passStrikes = make(map[string]time.Time)
		}
		if len(t.passStrikes) >= maxPassStrikes {
			for k, ts := range t.passStrikes {
				if now.Sub(ts) > h2StrikeWindow {
					delete(t.passStrikes, k)
				}
			}
			if len(t.passStrikes) >= maxPassStrikes {
				clear(t.passStrikes)
			}
		}
		if first, ok := t.passStrikes[host]; ok && now.Sub(first) <= h2StrikeWindow {
			delete(t.passStrikes, host)
			t.passStrikesMu.Unlock()
		} else {
			t.passStrikes[host] = now
			t.passStrikesMu.Unlock()
			return
		}
	}
	if _, loaded := t.pass.LoadOrStore(host, time.Now().Add(passthroughTTL)); !loaded {
		log.Printf("[traffic] MITM with %s failed, falling back to passthrough for %s: %v", host, passthroughTTL, err)
	}
}

func (t *Traffic) tunneling(host string) bool {
	v, ok := t.pass.Load(host)
	if !ok {
		return false
	}
	if until, ok := v.(time.Time); !ok || !time.Now().Before(until) {
		t.pass.CompareAndDelete(host, v)
		return false
	}
	return true
}

func proxyCausedErr(err error) bool {
	s := strings.ToLower(err.Error())
	for _, p := range []string{"head request", "http2", "http/2", "protocol error", "protocol_error", "malformed"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func isTransientH2Err(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "head request") {
		return false
	}
	return strings.Contains(s, "http2") || strings.Contains(s, "http/2")
}

func (t *Traffic) record(f *mproxy.Flow) { t.recordWithMeta(f, recordMeta{}) }

func (t *Traffic) recordWithMeta(f *mproxy.Flow, meta recordMeta) {
	t.recordViewsWithMeta(flowRequestView(f.Request), flowResponseView(f.Response), nil, meta)
}

type requestView struct {
	method, proto, rawHost string
	url                    *url.URL
	header                 http.Header
	body                   []byte
	unavailable            bool
}

type responseView struct {
	status int
	header http.Header
	body   []byte
}

func flowRequestView(r *mproxy.Request) requestView {
	v := requestView{method: r.Method, url: r.URL, proto: r.Proto, header: r.Header, body: r.Body}
	if raw := r.Raw(); raw != nil {
		v.rawHost = raw.Host
	}
	return v
}

func flowResponseView(r *mproxy.Response) responseView {
	return responseView{status: r.StatusCode, header: r.Header, body: r.Body}
}

type pendingRecord struct {
	rq    requestView
	rs    responseView
	lines []rewrite.TraceLine
	meta  recordMeta
	now   time.Time
}

type recItem struct {
	rec   *pendingRecord
	flush chan struct{}
}

type preparedRecord struct {
	id, host, method, tmpl, url, ct, taskID, sourceTool, reqHead, respHead string
	ts                                                                     int64
	status, reqLen, respLen                                                int
	isReplay, headersOnly, rewritten                                       bool
	reqB, respB                                                            storedBody
	lines                                                                  []rewrite.TraceLine
	trace                                                                  []storedBody
	ruleIDs                                                                []int64
}

func cloneRequestView(rq requestView) requestView {
	if rq.url != nil {
		u := *rq.url
		rq.url = &u
	}
	rq.header = rq.header.Clone()
	return rq
}

func cloneResponseView(rs responseView) responseView { rs.header = rs.header.Clone(); return rs }

func (t *Traffic) recordViews(rq requestView, rs responseView, lines []rewrite.TraceLine) {
	t.recordViewsWithMeta(rq, rs, lines, recordMeta{})
}

func (t *Traffic) recordViewsWithMeta(rq requestView, rs responseView, lines []rewrite.TraceLine, meta recordMeta) {
	meta.taskID = sanitizeTaskIDAttr(meta.taskID)
	rec := pendingRecord{cloneRequestView(rq), cloneResponseView(rs), slices.Clone(lines), meta, time.Now()}
	if t.recCh == nil {
		t.writeBatch([]pendingRecord{rec})
		return
	}
	if t.stopping() {
		meta.notifier.Resolve("")
		return
	}
	t.recMu.RLock()
	defer t.recMu.RUnlock()
	if t.stopping() {
		meta.notifier.Resolve("")
		return
	}
	t.recPending.Add(1)
	t.recCh <- recItem{rec: &rec}
}

func (t *Traffic) flushPending() {
	if t == nil || t.recCh == nil || t.recPending.Load() == 0 {
		return
	}
	done := make(chan struct{})
	select {
	case t.recCh <- recItem{flush: done}:
	case <-t.closed:
		t.recWg.Wait()
		return
	}
	select {
	case <-done:
	case <-t.closed:
		t.recWg.Wait()
	}
}

func (t *Traffic) recordLoop() {
	drain := func() {
		for {
			select {
			case item := <-t.recCh:
				t.drainAndWrite(item)
			default:
				return
			}
		}
	}
	for {
		select {
		case item := <-t.recCh:
			t.drainAndWrite(item)
		case <-t.closed:
			drain()
			return
		}
	}
}

func (t *Traffic) drainAndWrite(first recItem) {
	batch := make([]pendingRecord, 0, recordBatchMax)
	var flushes []chan struct{}
	collect := func(it recItem) {
		if it.rec != nil {
			batch = append(batch, *it.rec)
		}
		if it.flush != nil {
			flushes = append(flushes, it.flush)
		}
	}
	collect(first)
drainLoop:
	for len(batch) < recordBatchMax {
		select {
		case it := <-t.recCh:
			collect(it)
		default:
			break drainLoop
		}
	}
	if len(batch) > 0 {
		t.writeBatch(batch)
		t.recPending.Add(-int64(len(batch)))
	}
	for _, ch := range flushes {
		close(ch)
	}
}

func (t *Traffic) prepareRecord(rec pendingRecord) preparedRecord {
	var host, tmpl, rawURL, uri string
	if rec.rq.url != nil {
		host, tmpl, rawURL, uri = rec.rq.url.Hostname(), db.TemplatePath(rec.rq.url.EscapedPath()), rec.rq.url.String(), rec.rq.url.RequestURI()
	}
	ct := rec.rs.header.Get("Content-Type")
	rewritten, ruleIDs := appliedRules(rec.lines)
	sourceTool := strings.TrimSpace(rec.meta.sourceTool)
	if sourceTool == "" {
		if rec.meta.isReplay {
			sourceTool = "replay"
		} else {
			sourceTool = "proxy"
		}
	}
	var reqB, respB storedBody
	if !rec.meta.headersOnly {
		reqB = t.spill(rec.rq.body, rec.rq.header.Get("Content-Type"))
		respB = t.spill(rec.rs.body, ct)
	}
	return preparedRecord{
		id: t.newExchangeID(rec.now), ts: rec.now.Unix(), host: host, method: rec.rq.method,
		tmpl: tmpl, url: rawURL, status: rec.rs.status, ct: ct,
		reqLen: len(rec.rq.body), respLen: len(rec.rs.body),
		taskID: sanitizeTaskIDAttr(rec.meta.taskID), isReplay: rec.meta.isReplay,
		headersOnly: rec.meta.headersOnly, sourceTool: sourceTool,
		reqHead: requestHead(rec.rq, uri), respHead: fmt.Sprintf("HTTP %d\n%s", rec.rs.status, headerLines(rec.rs.header)),
		reqB: reqB, respB: respB,
		lines: rec.lines, trace: t.spillTrace(rec.lines), rewritten: rewritten, ruleIDs: ruleIDs,
	}
}

func logBatchFail(items []preparedRecord, step string, err error) {
	for _, it := range items {
		if it.rewritten {
			log.Printf("[traffic] failed to record a rewritten exchange of %s (%s; rules %v)", it.host, step, it.ruleIDs)
		} else {
			log.Printf("[traffic] failed to record %s (%s): %v", it.url, step, err)
		}
	}
}

func (t *Traffic) writeBatch(batch []pendingRecord) {
	for _, ex := range t.writeBatchLocked(batch) {
		t.emitObserved(ex)
	}
}

func buildObservedExchange(it preparedRecord, rec pendingRecord) ObservedExchange {
	return ObservedExchange{
		ID: it.id, TS: it.ts, Host: it.host, Method: it.method, URLTemplate: it.tmpl, URL: it.url,
		Status: it.status, ContentType: it.ct, TaskID: it.taskID, SourceTool: it.sourceTool, IsReplay: it.isReplay,
		ReqHeader: rec.rq.header.Clone(), ReqBody: boundedBodyCopy(rec.rq.body, maxObserverReqBody),
		RespHeader: rec.rs.header.Clone(), RespBody: boundedBodyCopy(rec.rs.body, maxObserverRespBody),
	}
}

func (t *Traffic) writeBatchLocked(batch []pendingRecord) []ObservedExchange {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	items := make([]preparedRecord, 0, len(batch))
	for _, rec := range batch {
		items = append(items, t.prepareRecord(rec))
	}
	wantObs := t.hasObserver()

	tx, err := t.db.Begin()
	if err != nil {
		logBatchFail(items, "beginning transaction", err)
		for i := range batch {
			batch[i].meta.notifier.Resolve("")
		}
		return nil
	}
	batchOK := true
	for _, item := range items {
		if step, err := t.insertPreparedRecord(tx, item); err != nil {
			_ = tx.Rollback()
			batchOK = false
			if len(items) == 1 {
				logBatchFail([]preparedRecord{item}, step, err)
				batch[0].meta.notifier.Resolve("")
				return nil
			}
			break
		}
	}
	if batchOK {
		if err := tx.Commit(); err == nil {
			t.exchangeCount.Add(int64(len(items)))
			t.indexGen.Add(1)
			for i, item := range items {
				batch[i].meta.notifier.Resolve(item.id)
			}
			if !wantObs {
				return nil
			}
			out := make([]ObservedExchange, len(items))
			for i, item := range items {
				out[i] = buildObservedExchange(item, batch[i])
			}
			return out
		}
		_ = tx.Rollback()
	}

	// Fallback: commit each valid item individually so one bad record never drops siblings.
	var okCount int64
	var out []ObservedExchange
	for i, item := range items {
		if step, err := t.commitOnePrepared(item); err != nil {
			logBatchFail([]preparedRecord{item}, step, err)
			batch[i].meta.notifier.Resolve("")
			continue
		}
		batch[i].meta.notifier.Resolve(item.id)
		okCount++
		if wantObs {
			out = append(out, buildObservedExchange(item, batch[i]))
		}
	}
	if okCount > 0 {
		t.exchangeCount.Add(okCount)
		t.indexGen.Add(1)
	}
	return out
}

func (t *Traffic) commitOnePrepared(item preparedRecord) (string, error) {
	tx, err := t.db.Begin()
	if err != nil {
		return "beginning transaction", err
	}
	defer tx.Rollback() //nolint:errcheck
	if step, err := t.insertPreparedRecord(tx, item); err != nil {
		return step, err
	}
	if err := tx.Commit(); err != nil {
		return "committing", err
	}
	return "", nil
}

func (t *Traffic) insertPreparedRecord(tx *sql.Tx, it preparedRecord) (string, error) {
	if _, err := tx.Exec(`DELETE FROM exchange_rewrites WHERE exchange_id=?`, it.id); err != nil {
		return "clearing rewrite trace", err
	}
	if t.fts {
		var oldRowID int64
		if err := tx.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, it.id).Scan(&oldRowID); err == nil {
			_, _ = tx.Exec(`DELETE FROM ex_fts WHERE rowid=?`, oldRowID)
		}
	}
	sourceTool := strings.TrimSpace(it.sourceTool)
	if sourceTool == "" {
		sourceTool = "proxy"
	}
	res, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,is_replay,headers_only,source_tool)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?,?)`,
		it.id, it.ts, it.host, it.method, it.tmpl, it.url, it.status, it.ct,
		it.reqLen, it.respLen, it.taskID, boolInt(it.isReplay), boolInt(it.headersOnly), sourceTool)
	if err != nil {
		return "writing index", err
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return "fetching rowid", err
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob) VALUES(?,?,?,?,?,?,?)`,
		it.id, it.reqHead, it.reqB.inline, nullIfZero(it.reqB.hash), it.respHead, it.respB.inline, nullIfZero(it.respB.hash)); err != nil {
		return "writing body", err
	}
	if err := insertBlobRefs(tx, it.id, it.reqB.hash, it.respB.hash); err != nil {
		return "registering blob reference", err
	}
	if err := writeTrace(tx, it.id, it.lines, it.trace); err != nil {
		var re *recordError
		if errors.As(err, &re) && re != nil {
			return re.step, re.err
		}
		return "writing rewrite trace", err
	}
	if it.rewritten {
		t.hasAppliedRewrites.Store(true)
	}
	if t.fts {
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, strings.Join([]string{it.url, it.reqHead, it.reqB.index, it.respHead, it.respB.index}, "\n")); err != nil {
			return "writing full-text index", err
		}
	}
	return "", nil
}

func appliedRules(lines []rewrite.TraceLine) (rewritten bool, ids []int64) {
	for _, l := range lines {
		if l.Outcome != rewrite.OutcomeApplied {
			continue
		}
		rewritten = true
		if l.RuleID != 0 && !slices.Contains(ids, l.RuleID) {
			ids = append(ids, l.RuleID)
		}
	}
	return rewritten, ids
}

func (t *Traffic) newExchangeID(now time.Time) string {
	return fmt.Sprintf("%d-%04d", now.Unix(), t.seq.Add(1)%10000)
}

type storedBody struct {
	inline []byte
	hash   string
	index  string
}

func (t *Traffic) spill(body []byte, contentType string) storedBody {
	return t.spillAt(body, contentType, maxInlineBody, true)
}

func (t *Traffic) spillNoIndex(body []byte, contentType string) storedBody {
	return t.spillAt(body, contentType, maxInlineBody, false)
}

func (t *Traffic) spillAt(body []byte, contentType string, maxInline int, wantIndex bool) storedBody {
	if len(body) == 0 {
		return storedBody{}
	}
	text := !isBinaryBody(contentType, body)
	indexText := ""
	if wantIndex && text {
		indexText = collapseIndexRuns(clipBytes(body, maxIndexBody))
	}
	if len(body) <= maxInline {
		return storedBody{inline: body, index: indexText}
	}
	h, err := t.writeContentBlob(body)
	if err != nil {
		log.Printf("[traffic] failed to spill blob: %v", err)
		return storedBody{inline: clipBytes(body, blobPreview), index: indexText}
	}
	sb := storedBody{hash: h, index: indexText}
	if text {
		sb.inline = []byte(truncateUTF8(body, blobPreview))
	} else {
		sb.inline = []byte(binaryTag(contentType, body))
	}
	return sb
}

// collapseIndexRuns caps consecutive identical bytes at 256 to prevent FTS5 trigram stalls.
func collapseIndexRuns(b []byte) string {
	if len(b) <= 256 {
		return string(b)
	}
	out := make([]byte, 0, len(b))
	var prev byte
	run := 0
	for i, c := range b {
		if i > 0 && c == prev {
			if run++; run >= 256 {
				continue
			}
		} else {
			prev, run = c, 0
		}
		out = append(out, c)
	}
	return string(out)
}

var binaryTypes = []string{
	"image/", "audio/", "video/", "font/", "application/octet-stream", "application/zip", "application/gzip",
	"application/x-gzip", "application/x-tar", "application/x-7z-compressed", "application/x-rar", "application/pdf",
	"application/x-msdownload", "application/vnd.android.package-archive", "application/java-archive", "application/wasm", "application/x-shockwave-flash",
}

func isBinaryBody(contentType string, body []byte) bool {
	ct, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(contentType)), ";")
	ct = strings.TrimSpace(ct)
	return slices.ContainsFunc(binaryTypes, func(p string) bool { return strings.HasPrefix(ct, p) }) || bytes.IndexByte(clipBytes(body, 512), 0) >= 0
}

func binaryTag(contentType string, body []byte) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	return fmt.Sprintf("[binary %s, %d bytes, magic=%s]", ct, len(body), hex.EncodeToString(clipBytes(body, 4)))
}

func clipBytes(b []byte, n int) []byte { return b[:min(len(b), n)] }

func truncateUTF8(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	b = b[:n]
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	return string(b)
}

func headerLines(h map[string][]string) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func requestHeaderLines(req *mproxy.Request) string {
	v := flowRequestView(req)
	return requestHeaderLinesOf(v.header, req.URL.Host, v.rawHost)
}

func requestHead(rq requestView, target string) string {
	urlHost := ""
	if rq.url != nil {
		urlHost = rq.url.Host
	}
	if rq.unavailable {
		return fmt.Sprintf("%s %s %s\n%s%s", rq.method, target, rq.proto, requestHeaderLinesOf(nil, urlHost, rq.rawHost), unavailableMarker)
	}
	return fmt.Sprintf("%s %s %s\n%s", rq.method, target, rq.proto, requestHeaderLinesOf(rq.header, urlHost, rq.rawHost))
}

func requestHeaderLinesOf(header http.Header, urlHost, rawHost string) string {
	headers := header.Clone()
	headers.Del("Host")
	host := urlHost
	if strings.TrimSpace(rawHost) != "" {
		host = rawHost
	}
	var b strings.Builder
	if host = strings.TrimSpace(host); host != "" {
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteByte('\n')
	}
	b.WriteString(headerLines(headers))
	return b.String()
}

var sanitizeReplacer = strings.NewReplacer("/", "_", "\\", "_", ":", "_", "?", "_", "*", "_", "\"", "_", "<", "_", ">", "_", "|", "_")

func sanitize(s string) string {
	out := sanitizeReplacer.Replace(s)
	if out == "" || out == "_" {
		return "root"
	}
	return out[:min(len(out), 120)]
}

var blobHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (t *Traffic) blobPath(hash string) (string, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !blobHashRe.MatchString(hash) {
		return "", fmt.Errorf("invalid blob hash")
	}
	for _, p := range []string{
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin"),
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash[2:4], hash+".bin"),
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("blob %s does not exist", hash)
}

func (t *Traffic) Blob(hash string) (*os.File, int64, error) {
	p, err := t.blobPath(hash)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

func (t *Traffic) BlobRange(hash string, offset, length int64) ([]byte, int64, error) {
	f, size, err := t.Blob(hash)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	offset, length, empty := clampBlobRange(offset, length, size)
	if empty {
		return nil, size, nil
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, size, err
	}
	return buf[:n], size, nil
}

func clampBlobRange(offset, length, size int64) (off, n int64, empty bool) {
	offset = max(offset, 0)
	if size <= 0 || offset >= size {
		return offset, 0, true
	}
	remain := size - offset
	if length <= 0 || length > remain {
		length = remain
	}
	return offset, length, false
}

type ExchangeMeta struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Path        string `json:"path"`
	Rewritten   bool   `json:"rewritten"`
	TaskID      string `json:"task_id,omitempty"`
	IsReplay    bool   `json:"is_replay,omitempty"`
	SourceTool  string `json:"source_tool,omitempty"`
	HeadersOnly bool   `json:"headers_only,omitempty"`
}

const rewrittenExistsSQL = `EXISTS(SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id AND r.outcome='applied')`

func scanExchangeMeta(sc rowScanner) (ExchangeMeta, error) {
	var m ExchangeMeta
	return m, sc.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.Rewritten, &m.TaskID, &m.IsReplay, &m.SourceTool, &m.HeadersOnly)
}

func (t *Traffic) Search(host string, page, size int) ([]ExchangeMeta, error) {
	t.flushPending()
	if size <= 0 || size > 500 {
		size = 100
	}
	q, args := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,`+rewrittenExistsSQL+`,task_id,is_replay!=0,source_tool,headers_only!=0 FROM exchanges`, []any{}
	if host != "" {
		q, args = q+` WHERE host=?`, append(args, host)
	}
	rows, err := t.db.Query(q+` ORDER BY ts DESC LIMIT ? OFFSET ?`, append(args, size, page*size)...)
	return scanRows(rows, err, scanExchangeMeta)
}

func (t *Traffic) ftsFilter(term string) (string, any, bool) {
	term = strings.TrimSpace(term)
	if !t.fts || utf8.RuneCountInString(term) < minTrigram {
		return "", nil, false
	}
	return `rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, ftsQuote(term), true
}

func ftsQuote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

const (
	RewriteFilterAll       = "all"
	RewriteFilterRewritten = "rewritten"
	RewriteFilterOriginal  = "original"
)

type PageQuery struct {
	Host, Method, Query, Body, Path, Status, Rewritten string
	RespMin, RespMax                                   int64
	Sort, Order                                        string
}

func rewriteFilterSQL(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case RewriteFilterRewritten, "true", "1":
		return rewrittenExistsSQL, true
	case RewriteFilterOriginal, "false", "0":
		return "NOT " + rewrittenExistsSQL, true
	}
	return "", false
}

var sortColumns = map[string]string{"ts": "ts", "status": "status", "resp_len": "resp_len"}

func statusFilter(s string) (string, []any, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil, false
	}
	if len(s) == 3 && s[0] >= '1' && s[0] <= '5' && s[1:] == "xx" {
		base := int(s[0]-'0') * 100
		return "status>=? AND status<?", []any{base, base + 100}, true
	}
	if n, err := strconv.Atoi(s); err == nil {
		return "status=?", []any{n}, true
	}
	return "", nil, false
}

func (t *Traffic) pageWhere(f PageQuery) (where string, args []any) {
	add := func(cond string, vs ...any) {
		if where == "" {
			where = " WHERE " + cond
		} else {
			where += " AND " + cond
		}
		args = append(args, vs...)
	}
	if h := strings.TrimSpace(f.Host); h != "" {
		add("host LIKE ?", "%"+h+"%")
	}
	if m := strings.TrimSpace(f.Method); m != "" {
		add("method=?", strings.ToUpper(m))
	}
	if p := strings.TrimSpace(f.Path); p != "" {
		add("url_template LIKE ?", "%"+p+"%")
	}
	if cond, sargs, ok := statusFilter(f.Status); ok {
		add(cond, sargs...)
	}
	if cond, ok := rewriteFilterSQL(f.Rewritten); ok {
		add(cond)
	}
	if f.RespMin >= 0 {
		add("resp_len>=?", f.RespMin)
	}
	if f.RespMax >= 0 {
		add("resp_len<=?", f.RespMax)
	}
	if s := strings.TrimSpace(f.Query); s != "" {
		like := "%" + s + "%"
		const meta = "host LIKE ? OR url LIKE ? OR url_template LIKE ? OR method LIKE ? OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?"
		if cond, arg, ok := t.ftsFilter(s); ok {
			add("(("+meta+") OR "+cond+")", like, like, like, like, like, like, arg)
		} else {
			add("("+meta+")", like, like, like, like, like, like)
		}
	}
	if cond, arg, ok := t.ftsFilter(f.Body); ok {
		add(cond, arg)
	}
	return where, args
}

func (t *Traffic) Page(f PageQuery, page, size int) ([]ExchangeMeta, int, error) {
	t.flushPending()
	return t.PageFast(f, page, size)
}

func (t *Traffic) PageFast(f PageQuery, page, size int) (rows []ExchangeMeta, total int, err error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	page = max(page, 0)
	where, args := t.pageWhere(f)
	rawDB := t.rawDBUsed.Load()
	col := sortColumns[strings.ToLower(strings.TrimSpace(f.Sort))]
	if col == "" {
		col = "ts"
	}
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.Order), "asc") {
		dir = "ASC"
	}
	cacheable := where == "" && col == "ts" && dir == "DESC" && !rawDB
	var curGen uint64
	if cacheable {
		curGen = t.indexGen.Load()
		t.pageCacheMu.RLock()
		if t.pageCache.gen == curGen && curGen != 0 && t.pageCache.page == page && t.pageCache.size == size {
			cachedTotal := t.pageCache.total
			var out []ExchangeMeta
			if len(t.pageCache.rows) > 0 {
				out = make([]ExchangeMeta, len(t.pageCache.rows))
				copy(out, t.pageCache.rows)
			}
			t.pageCacheMu.RUnlock()
			return out, cachedTotal, nil
		}
		t.pageCacheMu.RUnlock()
	}
	if where == "" && !rawDB {
		total = max(int(t.exchangeCount.Load()), 0)
	} else if err = t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	var rs *sql.Rows
	if where == "" && col == "ts" && dir == "DESC" {
		if !rawDB && !t.hasAppliedRewrites.Load() && t.stmtPageNoRW != nil {
			rs, err = t.stmtPageNoRW.Query(size, page*size)
		} else if t.stmtPageRW != nil {
			rs, err = t.stmtPageRW.Query(size, page*size)
		}
	}
	if rs == nil && err == nil {
		rwExpr := rewrittenExistsSQL
		if !rawDB && !t.hasAppliedRewrites.Load() {
			rwExpr = "0"
		}
		sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,` + rwExpr + `,task_id,is_replay!=0,source_tool,headers_only!=0 FROM exchanges` +
			where + ` ORDER BY ` + col + ` ` + dir + `, id DESC LIMIT ? OFFSET ?`
		rs, err = t.db.Query(sel, append(append([]any{}, args...), size, page*size)...)
	}
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	rows = make([]ExchangeMeta, 0, size)
	for rs.Next() {
		var m ExchangeMeta
		if err := rs.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.Rewritten, &m.TaskID, &m.IsReplay, &m.SourceTool, &m.HeadersOnly); err != nil {
			return nil, 0, err
		}
		rows = append(rows, m)
	}
	if err := rs.Err(); err != nil {
		return nil, 0, err
	}
	if len(rows) == 0 {
		rows = nil
	}
	if cacheable && curGen != 0 && t.indexGen.Load() == curGen {
		var cached []ExchangeMeta
		if len(rows) > 0 {
			cached = make([]ExchangeMeta, len(rows))
			copy(cached, rows)
		}
		t.pageCacheMu.Lock()
		if t.indexGen.Load() == curGen {
			t.pageCache = pageCacheEntry{curGen, page, size, total, cached}
		}
		t.pageCacheMu.Unlock()
	}
	return rows, total, nil
}

func (t *Traffic) Get(id string) (req, resp string, err error) {
	t.flushPending()
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	var reqLen, respLen int
	err = t.db.QueryRow(`SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.req_len,e.resp_len
FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob, &reqLen, &respLen)
	if err == nil {
		return assembleRaw(reqHead, reqBody, reqBlob, reqLen), assembleRaw(respHead, respBody, respBlob, respLen), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	var rel string
	if err = t.db.QueryRow(`SELECT path FROM exchanges WHERE id=?`, id).Scan(&rel); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(rel) == "" {
		return "", "", fmt.Errorf("exchange %s has no body record", id)
	}
	rb, _ := os.ReadFile(filepath.Join(t.dir, rel, "request.http"))
	pb, _ := os.ReadFile(filepath.Join(t.dir, rel, "response.http"))
	return string(rb), string(pb), nil
}

func assembleRaw(head string, body []byte, blob sql.NullString, total int) string {
	var b strings.Builder
	b.WriteString(head)
	b.WriteByte('\n')
	b.Write(body)
	if blob.Valid && blob.String != "" {
		fmt.Fprintf(&b, "\n…[truncated] @blob sha256:%s (len=%d)", blob.String, total)
	}
	return b.String()
}

type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

func (t *Traffic) Hosts() ([]HostCount, error) {
	t.flushPending()
	return t.HostsFast()
}

func (t *Traffic) HostsFast() ([]HostCount, error) {
	rows, err := t.db.Query(`SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges GROUP BY host ORDER BY last DESC`)
	return scanRows(rows, err, func(sc rowScanner) (HostCount, error) {
		var h HostCount
		var last int64
		return h, sc.Scan(&h.Host, &h.Count, &last)
	})
}

func (t *Traffic) Count() (int, error) {
	t.flushPending()
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n)
	if err == nil {
		t.exchangeCount.Store(int64(n))
	}
	return n, err
}

func (t *Traffic) CountFast() int {
	if t == nil {
		return 0
	}
	return max(int(t.exchangeCount.Load()), 0)
}

func (t *Traffic) decrementExchangeCount(n int64) {
	if n <= 0 {
		return
	}
	if t.exchangeCount.Add(-n) < 0 {
		t.exchangeCount.Store(0)
	}
	t.indexGen.Add(1)
}

func (t *Traffic) deleteStagedLocked(trees []string, where string, args ...any) (n, rawN int64, stageDir string, err error) {
	tx, err := t.db.Begin()
	if err != nil {
		return 0, 0, "", err
	}
	defer tx.Rollback() //nolint:errcheck
	if n, rawN, err = t.deleteWhere(tx, where, args...); err != nil {
		return 0, 0, "", err
	}
	var moves []stagedTrafficPath
	if stageDir, moves, err = t.stageTrees(trees); err != nil {
		return 0, 0, "", errors.Join(err, restoreTrees(stageDir, moves))
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, "", errors.Join(fmt.Errorf("commit traffic index deletion: %w", err), restoreTrees(stageDir, moves))
	}
	return n, rawN, stageDir, nil
}

func (t *Traffic) DeleteHost(host string) (int64, error) {
	t.flushPending()
	like := "%" + host + "%"
	t.wmu.Lock()
	defer t.wmu.Unlock()
	legacy, err := t.hostTrees(`host LIKE ?`, like)
	if err != nil {
		return 0, err
	}
	n, rawN, stageDir, err := t.deleteStagedLocked(legacy, `host LIKE ?`, like)
	if err != nil {
		return 0, err
	}
	t.decrementExchangeCount(n)
	t.reapStage(stageDir)
	if n > 0 || rawN > 0 {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			return n, err
		}
	}
	return n, nil
}

func (t *Traffic) DeleteAll() (deleted, reclaimed int64, err error) {
	t.flushPending()
	t.wmu.Lock()
	defer t.wmu.Unlock()
	before := t.indexBytesLocked()
	trees, err := t.allHostTrees()
	if err != nil {
		return 0, 0, err
	}
	var stageDir string
	if deleted, _, stageDir, err = t.deleteStagedLocked(trees, `1=1`); err != nil {
		return 0, 0, err
	}
	t.exchangeCount.Store(0)
	t.indexGen.Add(1)
	t.pageCacheMu.Lock()
	t.pageCache = pageCacheEntry{}
	t.pageCacheMu.Unlock()
	t.reapStage(stageDir)
	if err := t.gcBlobs(); err != nil {
		return deleted, 0, err
	}
	if err := t.compactIndex(); err != nil {
		log.Printf("[traffic] failed to compact index: %v", err)
		return deleted, 0, nil
	}
	return deleted, before - t.indexBytesLocked(), nil
}

func (t *Traffic) allHostTrees() ([]string, error) {
	entries, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), "_") {
			dirs = append(dirs, filepath.Join(t.dir, e.Name()))
		}
	}
	return dirs, nil
}

// compactIndex runs optimize + incremental auto_vacuum + VACUUM + WAL truncate. Caller holds wmu.
func (t *Traffic) compactIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if t.fts {
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts) VALUES('optimize')`); err != nil {
			return fmt.Errorf("merge full-text index: %w", err)
		}
	}
	if err := execAll(ctx, conn, `PRAGMA auto_vacuum=incremental`); err != nil {
		return err
	}
	if err := execAll(ctx, conn, `VACUUM`); err != nil {
		return fmt.Errorf("compact index: %w", err)
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	t.incrementalVacuum = mode == autoVacuumIncremental
	if err := execAll(ctx, conn, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("truncate WAL: %w", err)
	}
	return nil
}

func (t *Traffic) deleteExchangeRows(tx *sql.Tx, where string, args ...any) (int64, error) {
	if t.fts {
		if _, err := tx.Exec(`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE `+where+`)`, args...); err != nil {
			return 0, fmt.Errorf("delete full-text index: %w", err)
		}
	}
	for _, q := range []struct {
		table, label, col string
	}{
		{"exchange_bodies", "bodies", "id"},
		{"stream_messages", "stream messages", "exchange_id"},
		{"exchange_rewrites", "rewrite trace", "exchange_id"},
		{"blob_refs", "blob references", "exchange_id"},
	} {
		if _, err := tx.Exec(`DELETE FROM `+q.table+` WHERE `+q.col+` IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
			return 0, fmt.Errorf("delete %s: %w", q.label, err)
		}
	}
	res, err := tx.Exec(`DELETE FROM exchanges WHERE `+where, args...)
	if err != nil {
		return 0, fmt.Errorf("delete index rows: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (t *Traffic) deleteRawWhere(tx *sql.Tx, table, label, where string, args ...any) (int64, error) {
	if _, err := tx.Exec(`DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM `+table+` WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete %s blob references: %w", label, err)
	}
	r, err := tx.Exec(`DELETE FROM `+table+` WHERE `+where, args...)
	if err != nil {
		return 0, fmt.Errorf("delete %s: %w", table, err)
	}
	rn, _ := r.RowsAffected()
	return rn, nil
}

func (t *Traffic) deleteWhere(tx *sql.Tx, where string, args ...any) (int64, int64, error) {
	n, err := t.deleteExchangeRows(tx, where, args...)
	if err != nil {
		return 0, 0, err
	}
	var rawDeleted int64
	for _, raw := range [][2]string{{"raw_tcp_streams", "raw tcp"}, {"raw_udp_datagrams", "raw udp"}} {
		rn, err := t.deleteRawWhere(tx, raw[0], raw[1], where, args...)
		if err != nil {
			return 0, 0, err
		}
		rawDeleted += rn
	}
	return n, rawDeleted, nil
}

func (t *Traffic) totalDiskBytesLocked() int64 {
	total := t.indexBytesLocked()
	_ = filepath.WalkDir(filepath.Join(t.dir, "_blobs"), func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func (t *Traffic) flushIncrementalVacuumLocked() {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return
	}
	defer conn.Close()
	if t.incrementalVacuum {
		_, _ = conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, reclaimChunkPages))
	}
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
}

// PruneExpired deletes HTTP exchanges (and raw captures) older than maxAge,
// and if maxBytes > 0 and total traffic storage exceeds maxBytes, deletes oldest
// exchanges in batches until under budget or empty, then runs blob GC and reclaim.
func (t *Traffic) PruneExpired(maxAge time.Duration, maxBytes int64) (int64, error) {
	if t == nil || t.db == nil {
		return 0, nil
	}
	t.flushPending()
	t.wmu.Lock()
	defer t.wmu.Unlock()

	var (
		removed      int64
		rawRemoved   int64
		blobsCleaned bool
	)

	if maxAge > 0 {
		cutoff := time.Now().Add(-maxAge).Unix()
		tx, err := t.db.Begin()
		if err != nil {
			return 0, err
		}
		n, err := t.deleteExchangeRows(tx, `ts < ?`, cutoff)
		if err != nil {
			_ = tx.Rollback()
			return 0, err
		}
		rTCP, err := t.deleteRawWhere(tx, "raw_tcp_streams", "raw tcp", `started_at < ?`, cutoff)
		if err != nil {
			_ = tx.Rollback()
			return 0, err
		}
		rUDP, err := t.deleteRawWhere(tx, "raw_udp_datagrams", "raw udp", `ts < ?`, cutoff)
		if err != nil {
			_ = tx.Rollback()
			return 0, err
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
		removed += n
		rawRemoved += rTCP + rUDP
		t.decrementExchangeCount(n)
	}

	if maxBytes > 0 {
		if removed > 0 || rawRemoved > 0 {
			if err := t.gcBlobs(); err != nil {
				return removed, err
			}
			blobsCleaned = true
			t.flushIncrementalVacuumLocked()
		}
		for t.totalDiskBytesLocked() > maxBytes {
			tx, err := t.db.Begin()
			if err != nil {
				return removed, err
			}
			n, err := t.deleteExchangeRows(tx, `id IN (SELECT id FROM exchanges ORDER BY ts ASC, id ASC LIMIT 500)`)
			if err != nil {
				_ = tx.Rollback()
				return removed, err
			}
			if err := tx.Commit(); err != nil {
				return removed, err
			}
			if n == 0 {
				break
			}
			removed += n
			t.decrementExchangeCount(n)
			if err := t.gcBlobs(); err != nil {
				return removed, err
			}
			blobsCleaned = true
			t.flushIncrementalVacuumLocked()
		}
	}

	if removed > 0 || rawRemoved > 0 {
		t.pageCacheMu.Lock()
		t.pageCache = pageCacheEntry{}
		t.pageCacheMu.Unlock()
		if !blobsCleaned {
			if err := t.gcBlobs(); err != nil {
				return removed, err
			}
		}
		t.reclaim()
	}
	return removed, nil
}

func (t *Traffic) hostTrees(where string, args ...any) ([]string, error) {
	rows, err := t.db.Query(`SELECT DISTINCT host FROM exchanges WHERE `+where, args...)
	return scanRows(rows, err, func(sc rowScanner) (string, error) {
		var h string
		err := sc.Scan(&h)
		return filepath.Join(t.dir, sanitize(h)), err
	})
}

type stagedTrafficPath struct{ source, staged string }

type hostDeleteStageJournal struct {
	Version   int                   `json:"version"`
	ArchiveID int64                 `json:"archive_id,omitempty"`
	TaskID    int64                 `json:"task_id,omitempty"`
	Hosts     []string              `json:"hosts,omitempty"`
	Moves     []hostDeleteStageMove `json:"moves"`
}

type hostDeleteStageMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

const hostDeleteStageJournalName = "journal.json"

func (t *Traffic) stageTrees(dirs []string) (string, []stagedTrafficPath, error) {
	return t.stageTreesForArchive(dirs, nil, 0, 0)
}

func (t *Traffic) stageTreesForArchive(dirs, hosts []string, archiveID, taskID int64) (stageDir string, moves []stagedTrafficPath, err error) {
	seen, planned := make(map[string]struct{}, len(dirs)), make([]stagedTrafficPath, 0, len(dirs))
	for _, source := range dirs {
		if _, dup := seen[source]; dup {
			continue
		}
		seen[source] = struct{}{}
		if _, err := os.Lstat(source); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return stageDir, moves, fmt.Errorf("inspect legacy traffic directory %s: %w", source, err)
		}
		planned = append(planned, stagedTrafficPath{source: source})
	}
	uniqueHosts := uniqueArchiveHosts(hosts)
	if len(planned) == 0 && len(uniqueHosts) == 0 {
		return "", nil, nil
	}
	parent := filepath.Join(t.dir, "_delete_staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", nil, fmt.Errorf("create traffic staging directory: %w", err)
	}
	if stageDir, err = os.MkdirTemp(parent, "hosts-"); err != nil {
		return "", nil, fmt.Errorf("create traffic staging directory: %w", err)
	}
	journal := hostDeleteStageJournal{Version: 1, ArchiveID: archiveID, TaskID: taskID, Hosts: uniqueHosts}
	for i := range planned {
		planned[i].staged = filepath.Join(stageDir, fmt.Sprintf("%d-%s", i, filepath.Base(planned[i].source)))
		journal.Moves = append(journal.Moves, hostDeleteStageMove{planned[i].source, planned[i].staged})
	}
	if err := writeHostDeleteStageJournal(filepath.Join(stageDir, hostDeleteStageJournalName), journal); err != nil {
		_ = os.RemoveAll(stageDir)
		return "", nil, err
	}
	for _, move := range planned {
		if err := os.Rename(move.source, move.staged); err != nil {
			return stageDir, moves, fmt.Errorf("move out legacy traffic directory %s: %w", move.source, err)
		}
		moves = append(moves, move)
	}
	return stageDir, moves, nil
}

func writeHostDeleteStageJournal(path string, journal hostDeleteStageJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func restoreTrees(stageDir string, moves []stagedTrafficPath) error {
	var errs []error
	for i := len(moves) - 1; i >= 0; i-- {
		move := moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && stageDir != "" {
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove traffic stage: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (t *Traffic) reapStage(stageDir string) {
	if stageDir == "" {
		return
	}
	t.reaping.Go(func() {
		if err := os.RemoveAll(stageDir); err != nil {
			log.Printf("[traffic] failed to clean up legacy traffic directory %s: %v", stageDir, err)
		}
	})
}

func (t *Traffic) DeleteHostsExact(hosts []string) (int64, error) {
	stage, err := t.StageDeleteHostsExact(hosts)
	if err != nil {
		return 0, err
	}
	deleted := stage.Deleted()
	return deleted, stage.Commit()
}

type HostDeleteStage struct {
	traffic  *Traffic
	tx       *sql.Tx
	stageDir string
	moves    []stagedTrafficPath
	deleted  int64
	done     bool
}

func (s *HostDeleteStage) Deleted() int64 {
	if s == nil {
		return 0
	}
	return s.deleted
}

func (t *Traffic) StageDeleteHostsExact(hosts []string) (*HostDeleteStage, error) {
	return t.stageDeleteHostsExact(hosts, 0, 0)
}

func (t *Traffic) StageDeleteHostsExactForArchive(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	if archiveID <= 0 || taskID <= 0 {
		return nil, errors.New("archive and task ids must be positive")
	}
	return t.stageDeleteHostsExact(hosts, archiveID, taskID)
}

func (t *Traffic) stageDeleteHostsExact(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	t.flushPending()
	t.wmu.Lock()
	stage := &HostDeleteStage{traffic: t}
	fail := func(cause error) (*HostDeleteStage, error) {
		if rerr := stage.rollbackLocked(); rerr != nil {
			return nil, errors.Join(cause, fmt.Errorf("roll back traffic deletion: %w", rerr))
		}
		return nil, cause
	}
	unique, seen := make([]string, 0, len(hosts)), make(map[string]struct{}, len(hosts))
	var legacy []string
	for _, h := range hosts {
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			unique, legacy = append(unique, h), append(legacy, filepath.Join(t.dir, sanitize(h)))
		}
	}
	tx, err := t.db.Begin()
	if err != nil {
		t.wmu.Unlock()
		stage.done = true
		return nil, err
	}
	stage.tx = tx
	for _, h := range unique {
		n, _, err := t.deleteWhere(tx, `host=?`, h)
		if err != nil {
			return fail(err)
		}
		stage.deleted += n
	}
	if stage.stageDir, stage.moves, err = t.stageTreesForArchive(legacy, unique, archiveID, taskID); err != nil {
		return fail(err)
	}
	return stage, nil
}

func (t *Traffic) RecoverHostDeleteStages(archiveCommitted func(int64, int64) (bool, error)) error {
	if t == nil {
		return nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	parent := filepath.Join(t.dir, "_delete_staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	needsGC := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		gc, err := t.recoverOneStage(filepath.Join(parent, entry.Name()), archiveCommitted)
		if err != nil {
			errs = append(errs, err)
		} else if gc {
			needsGC = true
		}
	}
	if needsGC {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (t *Traffic) recoverOneStage(stageDir string, archiveCommitted func(int64, int64) (bool, error)) (bool, error) {
	raw, err := os.ReadFile(filepath.Join(stageDir, hostDeleteStageJournalName))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var journal hostDeleteStageJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return false, fmt.Errorf("read traffic staging journal %s: %w", stageDir, err)
	}
	if journal.Version != 1 {
		return false, fmt.Errorf("traffic staging journal %s has unsupported version %d", stageDir, journal.Version)
	}
	moves := make([]stagedTrafficPath, 0, len(journal.Moves))
	for _, move := range journal.Moves {
		if !pathWithin(t.dir, move.Source) || !pathWithin(stageDir, move.Staged) {
			return false, fmt.Errorf("traffic staging journal contains an out-of-bounds path: %s", stageDir)
		}
		if _, err := os.Lstat(move.Staged); err == nil {
			moves = append(moves, stagedTrafficPath{move.Source, move.Staged})
		} else if !os.IsNotExist(err) {
			return false, err
		}
	}
	committed := false
	if journal.ArchiveID > 0 {
		if archiveCommitted == nil {
			return false, fmt.Errorf("no state resolver for traffic archive %d", journal.ArchiveID)
		}
		if committed, err = archiveCommitted(journal.ArchiveID, journal.TaskID); err != nil {
			return false, err
		}
	} else if len(journal.Hosts) > 0 {
		if committed, err = t.hostsHaveNoExchanges(journal.Hosts); err != nil {
			return false, err
		}
	}
	if !committed {
		return false, restoreTrees(stageDir, moves)
	}
	if err := t.deleteArchivedHosts(journal.Hosts); err != nil {
		return false, err
	}
	return true, os.RemoveAll(stageDir)
}

func (t *Traffic) hostsHaveNoExchanges(hosts []string) (bool, error) {
	for _, host := range hosts {
		var count int
		if err := t.db.QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return false, nil
		}
	}
	return true, nil
}

func (t *Traffic) deleteArchivedHosts(hosts []string) error {
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var total int64
	for _, host := range hosts {
		n, _, err := t.deleteWhere(tx, `host=?`, host)
		if err != nil {
			return err
		}
		total += n
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	t.decrementExchangeCount(total)
	return nil
}

func pathWithin(root, candidate string) bool {
	rootAbs, err1 := filepath.Abs(root)
	candidateAbs, err2 := filepath.Abs(candidate)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(rootAbs, candidateAbs)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (s *HostDeleteStage) finish() { s.done = true; s.traffic.wmu.Unlock() }

func (s *HostDeleteStage) Rollback() error {
	if s == nil || s.done {
		return nil
	}
	return s.rollbackLocked()
}

func (s *HostDeleteStage) rollbackLocked() error {
	if s == nil || s.done {
		return nil
	}
	defer s.finish()
	var errs []error
	if s.tx != nil {
		if err := s.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			errs = append(errs, fmt.Errorf("roll back traffic index: %w", err))
		}
	}
	if err := restoreTrees(s.stageDir, s.moves); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *HostDeleteStage) Commit() error {
	if s == nil || s.done {
		return nil
	}
	defer s.finish()
	if err := s.tx.Commit(); err != nil {
		return errors.Join(fmt.Errorf("commit traffic index deletion: %w", err), restoreTrees(s.stageDir, s.moves))
	}
	s.traffic.decrementExchangeCount(s.deleted)
	s.traffic.reapStage(s.stageDir)
	s.traffic.reclaim()
	if err := s.traffic.gcBlobs(); err != nil {
		return fmt.Errorf("reclaim traffic blob: %w", err)
	}
	return nil
}

func (t *Traffic) indexBytes() int64 {
	t.flushPending()
	return t.indexBytesLocked()
}

func (t *Traffic) indexBytesLocked() int64 {
	base := filepath.Join(t.dir, "_index", "index.sqlite")
	var total int64
	for _, p := range []string{base, base + "-wal", base + "-shm"} {
		if st, err := os.Stat(p); err == nil {
			total += st.Size()
		}
	}
	return total
}

func (t *Traffic) reclaim() {
	if !t.reclaiming.CompareAndSwap(false, true) {
		return
	}
	t.reaping.Go(func() {
		defer t.reclaiming.Store(false)
		ctx := context.Background()
		conn, err := t.db.Conn(ctx)
		if err != nil {
			log.Printf("[traffic] failed to reclaim index space (getting a connection): %v", err)
			return
		}
		defer conn.Close()
		deadline, merges := time.Now().Add(reclaimBudget), reclaimMergeSteps
		for step := 0; ; step++ {
			t.wmu.Lock()
			progressed, err := t.reclaimChunk(ctx, conn, &merges)
			t.wmu.Unlock()
			if err != nil {
				log.Printf("[traffic] failed to reclaim index space: %v", err)
				return
			}
			if !progressed {
				break
			}
			if t.stopping() {
				return
			}
			if step+1 >= reclaimMaxSteps || time.Now().After(deadline) {
				log.Printf("[traffic] index space reclamation unfinished (used up step/time budget); will continue on the next deletion")
				return
			}
		}
		t.wmu.Lock()
		defer t.wmu.Unlock()
		if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			log.Printf("[traffic] failed to truncate WAL: %v", err)
		}
	})
}

func (t *Traffic) reclaimChunk(ctx context.Context, conn *sql.Conn, merges *int) (bool, error) {
	progressed := false
	if t.fts && *merges > 0 {
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)`, -reclaimMergePages); err != nil {
			return false, fmt.Errorf("merge full-text index: %w", err)
		}
		*merges--
		progressed = true
	}
	if !t.incrementalVacuum {
		return progressed, nil
	}
	before, err := queryInt64(ctx, conn, `PRAGMA freelist_count`)
	if err != nil || before == 0 {
		return progressed, err
	}
	if err := execAll(ctx, conn, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, reclaimChunkPages)); err != nil {
		return false, fmt.Errorf("reclaim free index pages: %w", err)
	}
	after, err := queryInt64(ctx, conn, `PRAGMA freelist_count`)
	return progressed || after < before, err
}

// gcBlobs removes unreferenced blobs and empty bucket directories. Caller holds wmu.
func (t *Traffic) gcBlobs() error {
	globalTrafficBlobCache.clearPrefix(t.dir + ":")
	rows, err := t.db.Query(`SELECT DISTINCT hash FROM blob_refs`)
	hashes, err := scanRows(rows, err, func(sc rowScanner) (string, error) { var h string; return h, sc.Scan(&h) })
	if err != nil {
		return err
	}
	refs := make(map[string]struct{}, len(hashes))
	for _, h := range hashes {
		refs[h] = struct{}{}
	}
	if err := t.legacyBlobRefs(refs); err != nil {
		return err
	}
	root := filepath.Join(t.dir, "_blobs", "sha256")
	var buckets []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if p != root {
				buckets = append(buckets, p)
			}
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".blob-") || strings.HasSuffix(name, ".tmp") {
			return nil
		}
		if _, ok := refs[strings.TrimSuffix(name, ".bin")]; !ok {
			os.Remove(p)
		}
		return nil
	}); err != nil {
		return err
	}
	sort.Slice(buckets, func(i, j int) bool { return len(buckets[i]) > len(buckets[j]) })
	for _, b := range buckets {
		os.Remove(b)
	}
	return nil
}

var legacyBlobPtrRe = regexp.MustCompile(`@blob sha256:([0-9a-f]{64})`)

func (t *Traffic) legacyBlobRefs(refs map[string]struct{}) error {
	var n int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE path<>''`).Scan(&n); err != nil || n == 0 {
		return err
	}
	return filepath.WalkDir(t.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if p != t.dir && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if nm := d.Name(); nm != "request.http" && nm != "response.http" {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil {
			for _, m := range legacyBlobPtrRe.FindAllSubmatch(b, -1) {
				refs[string(m[1])] = struct{}{}
			}
		}
		return nil
	})
}

func (t *Traffic) query(host, contains, bodyContains string, page, limit int) ([]ExchangeMeta, error) {
	t.flushPending()
	limit, page = clampLimitOffset(limit, page, 3, 10)
	q, args := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges WHERE 1=1`, []any{}
	if host != "" {
		hostName, port, err := normalizeSearchHost(host)
		if err != nil {
			return nil, err
		}
		q, args = q+` AND host=?`, append(args, hostName)
		if port != "" {
			authority := net.JoinHostPort(hostName, port)
			q += ` AND (url LIKE ? OR url LIKE ? OR url LIKE ?)`
			args = append(args, "%://"+authority+"/%", "%://"+authority+"?%", "%://"+authority)
		}
	}
	if contains != "" {
		q += ` AND (url LIKE ? OR url_template LIKE ?)`
		args = append(args, "%"+contains+"%", "%"+contains+"%")
	}
	if b := strings.TrimSpace(bodyContains); b != "" {
		cond, arg, ok := t.ftsFilter(b)
		if !ok {
			if !t.fts {
				return nil, fmt.Errorf("the current instance has no full-text index; body search is unavailable")
			}
			return nil, fmt.Errorf("body search keyword needs at least %d characters (currently %d)", minTrigram, utf8.RuneCountInString(b))
		}
		q, args = q+` AND `+cond, append(args, arg)
	}
	rows, err := t.db.Query(q+` ORDER BY ts DESC LIMIT ? OFFSET ?`, append(args, limit, page*limit)...)
	return scanRows(rows, err, func(sc rowScanner) (ExchangeMeta, error) {
		var m ExchangeMeta
		return m, sc.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path)
	})
}

func normalizeSearchHost(raw string) (host, port string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("host is a required parameter")
	}
	switch {
	case strings.Contains(raw, "://"):
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Host == "" {
			return "", "", fmt.Errorf("cannot parse host: %q", raw)
		}
		host, port = u.Hostname(), u.Port()
	default:
		if h, p, splitErr := net.SplitHostPort(raw); splitErr == nil {
			host, port = h, p
		} else {
			host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
		}
	}
	if host = strings.Trim(strings.TrimSpace(host), "[]"); host == "" {
		return "", "", fmt.Errorf("cannot parse host: %q", raw)
	}
	if port != "" {
		p, parseErr := strconv.Atoi(port)
		if parseErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("invalid port: %q", port)
		}
		port = strconv.Itoa(p)
	}
	return strings.ToLower(host), port, nil
}

func decodeToolArgs[T any](in json.RawMessage) (a T, err error) {
	trimmed := bytes.TrimSpace(in)
	if len(trimmed) == 0 {
		return a, nil
	}
	if err := json.Unmarshal(trimmed, &a); err != nil {
		return a, err
	}
	return a, nil
}

// SessionInjector bridges task-scoped auth session profiles into traffic tools
// without coupling package traffic to package server.
type SessionInjector interface {
	ApplyProfile(ctx context.Context, taskID int64, profileName string, req *ReplayRequest) error
	RefreshIfStale(ctx context.Context, taskID int64, profileName string, respStatus int, respHeaders []ReplayHeader, respBody []byte) (refreshed bool, err error)
}

// OOBInteraction represents an out-of-band callback matched to a correlation ID.
type OOBInteraction struct {
	CorrID          string `json:"corr_id"`
	Protocol        string `json:"protocol"`
	RemoteAddr      string `json:"remote_addr,omitempty"`
	OriginTrafficID string `json:"origin_traffic_id,omitempty"`
	Param           string `json:"param,omitempty"`
	VulnClass       string `json:"vuln_class,omitempty"`
	Summary         string `json:"summary,omitempty"`
	ReceivedAt      string `json:"received_at,omitempty"`
}

// OOBProvider bridges out-of-band / Interactsh mint & poll capabilities into
// traffic tools without coupling package traffic to package server.
type OOBProvider interface {
	Mint(ctx context.Context, taskID, intentID int64, tag, originTrafficID, param, vulnClass string) (corrID, fqdn string, err error)
	Poll(ctx context.Context, taskID int64, corrID string, onlyUnconsumed bool) ([]OOBInteraction, error)
}

// RouteRealityWarning is an advisory warning returned when a replay or fuzz
// target path has not been observed in captured traffic or discovered assets.
type RouteRealityWarning struct {
	Known   bool     `json:"known"`
	Closest []string `json:"closest,omitempty"`
	Message string   `json:"message,omitempty"`
}

// ToolOptions configures runtime dependencies injected into Traffic tools.
type ToolOptions struct {
	RunContextFrom    func(context.Context) (taskID, intentID int64)
	DialContext       func(context.Context, string, string) (net.Conn, error)
	CheckURL          func(ctx context.Context, toolName, rawURL string) error
	CheckRouteReality func(ctx context.Context, taskID int64, toolName, method, rawURL string) *RouteRealityWarning
	IsDiscoveryIntent func(ctx context.Context) bool
	OnFuzzComplete    func(ctx context.Context, taskID, intentID int64, spec FuzzSpec, method, urlTemplate string, report FuzzReport)
	Session           SessionInjector
	OOB               OOBProvider
}

func (o ToolOptions) resolveTaskID(ctx context.Context, fallback string) (int64, string) {
	if o.RunContextFrom != nil && ctx != nil {
		if taskID, _ := o.RunContextFrom(ctx); taskID > 0 {
			return taskID, strconv.FormatInt(taskID, 10)
		}
	}
	clean := sanitizeTaskIDAttr(fallback)
	if clean == "" {
		return 0, ""
	}
	id, _ := strconv.ParseInt(clean, 10, 64)
	return id, clean
}

func (t *Traffic) Tools() []actool.CoreTool {
	return t.ToolsWithOptions(ToolOptions{})
}

func (t *Traffic) ToolsWithOptions(opts ToolOptions) []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }
	prop := func(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }
	build := func(name, desc string, props map[string]any, req []any, run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name: name, Description: desc,
			Schema:   map[string]any{"type": "object", "properties": props, "required": req},
			ReadOnly: ro, Concurrent: ro, Permissions: allow, Run: run,
		})
	}

	search := t.buildSearchTool(opts)
	sitemap := t.buildSitemapTool(opts)
	get := t.buildGetTool()
	replay := t.buildReplayTool(opts)
	blob := build("traffic_blob", "Read oversized request/response bodies in segments. Anything traffic_get shows as '…[truncated] @blob sha256:<hash>' lives here; pass that hash in to fetch the full content. Returns at most 8KB per call; use offset to keep reading further (the result reports the total length). Suited to browsing backup files, source-code leaks, large JSON exports, and other responses beyond the inline threshold.", map[string]any{
		"hash":   prop("string", "the 64-character hex value after @blob sha256: in traffic_get"),
		"offset": prop("integer", "starting byte offset, default 0"),
		"length": prop("integer", "bytes to read this call, default capped to output limit, max 8192"),
	}, []any{"hash"}, func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		a, err := decodeToolArgs[struct {
			Hash           string
			Offset, Length int64
		}](in)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
		}
		if a.Length <= 0 {
			defaultChunk := int64(maxBlobRead)
			if tc != nil && tc.MaxOutputChars > 0 {
				defaultChunk = min(defaultChunk, max(int64(1024), int64(tc.MaxOutputChars-256)))
			}
			a.Length = defaultChunk
		} else if a.Length > maxBlobRead {
			a.Length = maxBlobRead
		}
		blobKey := fmt.Sprintf("%s:%s:%d:%d", t.dir, a.Hash, a.Offset, a.Length)
		if cached, ok := globalTrafficBlobCache.get(blobKey); ok {
			return actool.Text(cached), nil
		}
		data, total, err := t.BlobRange(a.Hash, a.Offset, a.Length)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if len(data) == 0 {
			return actool.Text(fmt.Sprintf("Offset %d is beyond the content length (total %d bytes).", a.Offset, total)), nil
		}
		head := fmt.Sprintf("[offset=%d chunk=%d total=%d]\n", a.Offset, len(data), total)
		rendered := head + truncateUTF8(data, len(data))
		if isBinaryBody("", data) {
			rendered = head + "Binary content; first 512 bytes shown as hex:\n" + hex.EncodeToString(clipBytes(data, 512))
		}
		globalTrafficBlobCache.set(blobKey, rendered)
		return actool.Text(rendered), nil
	})
	messages := build("traffic_messages", "List the messages of one captured WebSocket or SSE (Server-Sent Events) record in order: direction (c2s client→server, s2c server→client), type (text/binary/event, or meta when the recorder dropped messages past its limits), size and a preview of at most 1KB (binary as hex). A payload stored as a blob carries its hash; read the rest with traffic_blob. Set direction to c2s or s2c to list only one side of the conversation (the meta row is kept). Optionally pass contains for a case-insensitive substring filter on payload or SSE event name. Returns 20 messages by default, at most 50; use offset to page.", map[string]any{
		"id":        prop("string", "the record id from traffic_search (a WebSocket status-101 or SSE record)"),
		"direction": map[string]any{"type": "string", "enum": []any{"c2s", "s2c"}, "description": "only messages in this direction: c2s (client→server) or s2c (server→client); omit for both"},
		"contains":  prop("string", "optional case-insensitive substring filter on message payload or SSE event name"),
		"offset":    prop("integer", "number of messages to skip within the (filtered) list, default 0"),
		"limit":     prop("integer", "messages to return, default 20, max 50"),
	}, []any{"id"}, func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
		a, err := decodeToolArgs[struct {
			ID, Direction, Contains string
			Offset, Limit           int
		}](in)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
		}
		if strings.TrimSpace(a.ID) == "" {
			return actool.Errorf("id is a required parameter"), nil
		}
		a.Limit, a.Offset = clampLimitOffset(a.Limit, a.Offset, 20, 50)
		a.Direction = strings.ToLower(strings.TrimSpace(a.Direction))
		a.Contains = strings.TrimSpace(a.Contains)
		msgs, total, err := t.StreamMessagesFiltered(a.ID, a.Direction, a.Contains, a.Offset, a.Limit)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if total == 0 {
			if a.Contains != "" {
				return actool.Text(fmt.Sprintf("No stream messages matching %q recorded for this id.", a.Contains)), nil
			}
			if a.Direction != "" {
				return actool.Text(fmt.Sprintf("No %s stream messages recorded for this id (not a WebSocket/SSE record, or no message was sent in that direction).", a.Direction)), nil
			}
			return actool.Text("No stream messages recorded for this id (not a WebSocket/SSE record, or no message was exchanged)."), nil
		}
		type liteMsg struct {
			Seq       int64  `json:"seq"`
			Direction string `json:"direction"`
			Type      string `json:"type"`
			Event     string `json:"event,omitempty"`
			Size      int    `json:"size"`
			Preview   string `json:"preview"`
			Blob      string `json:"blob,omitempty"`
			Truncated bool   `json:"truncated,omitempty"`
		}
		lite := make([]liteMsg, len(msgs))
		for i, m := range msgs {
			l := liteMsg{m.Seq, m.Direction, m.Type, m.Event, m.Size, streamToolPreview(m), "", m.Truncated}
			if m.Blob != "" {
				l.Blob = "@blob sha256:" + m.Blob
			}
			lite[i] = l
		}
		b, _ := json.Marshal(lite)
		return actool.Text(fmt.Sprintf("[messages %d-%d of %d]\n", a.Offset+1, a.Offset+len(msgs), total) + string(b)), nil
	})
	race := t.buildRaceTool(opts)
	wsSend := t.buildWSSendTool(opts)
	entropy := t.buildEntropyTool(opts)
	fuzz := t.buildFuzzTool(opts)
	return []actool.CoreTool{search, sitemap, get, replay, blob, messages, race, wsSend, entropy, fuzz}
}

func SeedToolMetas() []actool.CoreTool { return (&Traffic{}).Tools() }

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + fmt.Sprintf("\n... [truncated, %d bytes total; full content in the traffic file tree] ...", len(s))
}
