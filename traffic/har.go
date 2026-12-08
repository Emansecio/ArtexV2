package traffic

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	HARVersion                         = "1.2"
	DefaultHARMaxImportEntries         = 2000
	DefaultHARMaxImportBytes     int64 = 32 << 20
	DefaultHARMaxExportEntries         = 1000
	DefaultHARMaxExportBytes     int64 = 20 << 20
	DefaultHARMaxExportJSONBytes int64 = 31 << 20
	maxHARImportErrors                 = 50
	maxArtexIDLen                      = 128
	harImportChunkSize                 = 500
)

var (
	ErrInvalidHAR        = errors.New("invalid HAR")
	errHARBudgetExceeded = errors.New("har export byte budget exceeded")
	emptyHARCookies      = []HARCookie{}
	emptyHARParams       = []HARParam{}
)

type HAR struct {
	Log *HARLog `json:"log"`
}

type HARLog struct {
	Version         string     `json:"version"`
	Creator         HARCreator `json:"creator"`
	Entries         []HAREntry `json:"entries"`
	Truncated       bool       `json:"_truncated,omitempty"`
	TruncatedReason string     `json:"_truncatedReason,omitempty"`
	TotalMatched    int        `json:"_totalMatched,omitempty"`
}

type HARCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type HARCache struct{}

type HARTimings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

type HAREntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         HARRequest  `json:"request"`
	Response        HARResponse `json:"response"`
	Cache           HARCache    `json:"cache"`
	Timings         HARTimings  `json:"timings"`
	ArtexExchangeID string      `json:"_artexExchangeId,omitempty"`
}

type HARRequest struct {
	Method      string       `json:"method"`
	URL         string       `json:"url"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []HARCookie  `json:"cookies"`
	Headers     []HARHeader  `json:"headers"`
	QueryString []HARParam   `json:"queryString"`
	PostData    *HARPostData `json:"postData,omitempty"`
	HeadersSize int          `json:"headersSize"`
	BodySize    int          `json:"bodySize"`
}

type HARPostData struct {
	MimeType string     `json:"mimeType,omitempty"`
	Params   []HARParam `json:"params,omitempty"`
	Text     string     `json:"text,omitempty"`
	Encoding string     `json:"encoding,omitempty"`
}

type HARParam struct {
	Name        string `json:"name"`
	Value       string `json:"value"`
	FileName    string `json:"fileName,omitempty"`
	ContentType string `json:"contentType,omitempty"`
}

type HARCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Path     string `json:"path,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Expires  string `json:"expires,omitempty"`
	HTTPOnly bool   `json:"httpOnly,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
}

type HARResponse struct {
	Status      int         `json:"status"`
	StatusText  string      `json:"statusText"`
	HTTPVersion string      `json:"httpVersion"`
	Cookies     []HARCookie `json:"cookies"`
	Headers     []HARHeader `json:"headers"`
	Content     HARContent  `json:"content"`
	RedirectURL string      `json:"redirectURL"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int         `json:"bodySize"`
}

type HARContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type HARHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type HARImportOptions struct {
	MaxEntries    int
	MaxTotalBytes int64
}

type HARImportError struct {
	Index  int    `json:"index"`
	URL    string `json:"url,omitempty"`
	Reason string `json:"reason"`
}

type HARImportResult struct {
	Imported  int              `json:"imported"`
	Skipped   int              `json:"skipped"`
	Failed    int              `json:"failed"`
	Truncated bool             `json:"truncated,omitempty"`
	Errors    []HARImportError `json:"errors,omitempty"`
}

type HARExportOptions struct {
	CreatorVersion              string
	MaxEntries                  int
	MaxTotalBytes, MaxJSONBytes int64
}

type HARExportMeta struct {
	Exported, TotalMatched int
	TotalBytes             int64
	Truncated              bool
	TruncatedReason        string
}

func (t *Traffic) ImportHAR(raw []byte, opts HARImportOptions) (HARImportResult, error) {
	if t == nil {
		return HARImportResult{}, errors.New("traffic store is not available")
	}
	opts.MaxEntries = defaultOr(opts.MaxEntries, DefaultHARMaxImportEntries)
	opts.MaxTotalBytes = defaultOr(opts.MaxTotalBytes, DefaultHARMaxImportBytes)

	doc, err := decodeHARDocument(raw)
	if err != nil {
		return HARImportResult{}, err
	}
	if len(doc.Log.Entries) > opts.MaxEntries {
		return HARImportResult{}, fmt.Errorf("%w: HAR contains %d entries, exceeding limit of %d", ErrInvalidHAR, len(doc.Log.Entries), opts.MaxEntries)
	}

	var res HARImportResult
	addErr := func(idx int, rawURL, reason string) {
		if len(res.Errors) < maxHARImportErrors {
			res.Errors = append(res.Errors, HARImportError{Index: idx, URL: redactURLUserinfo(rawURL), Reason: reason})
		}
	}

	seenIDs := make(map[string]struct{}, len(doc.Log.Entries))
	var totalBytes int64
	entries := doc.Log.Entries
	for start := 0; start < len(entries); start += harImportChunkSize {
		end := min(start+harImportChunkSize, len(entries))
		chunk := make([]harChunkItem, end-start)
		for i := start; i < end; i++ {
			entry := entries[i]
			item := harChunkItem{origIdx: i, rawURL: entry.Request.URL}
			if parsed, perr := parseHAREntry(entry); perr != nil {
				item.parseErr = perr
			} else {
				item.parsed = parsed
				item.entryBytes = int64(len(parsed.reqHead) + len(parsed.reqBody) + len(parsed.respHead) + len(parsed.respBody))
			}
			chunk[i-start] = item
		}
		truncated, err := t.insertHARChunk(chunk, len(entries), opts.MaxTotalBytes, seenIDs, &totalBytes, &res, addErr)
		if err != nil {
			return res, err
		}
		if truncated {
			break
		}
	}
	return res, nil
}

func decodeHARDocument(raw []byte) (HAR, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return HAR{}, fmt.Errorf("%w: empty HAR document", ErrInvalidHAR)
	}
	var doc HAR
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		if strings.Contains(err.Error(), "after top-level value") {
			return HAR{}, fmt.Errorf("%w: malformed JSON: trailing content after HAR object", ErrInvalidHAR)
		}
		return HAR{}, fmt.Errorf("%w: malformed JSON: %v", ErrInvalidHAR, err)
	}
	switch {
	case doc.Log == nil:
		return HAR{}, fmt.Errorf("%w: missing log object", ErrInvalidHAR)
	case strings.TrimSpace(doc.Log.Version) != HARVersion:
		return HAR{}, fmt.Errorf("%w: unsupported HAR version %q (expected %s)", ErrInvalidHAR, doc.Log.Version, HARVersion)
	case doc.Log.Entries == nil:
		return HAR{}, fmt.Errorf("%w: missing log.entries", ErrInvalidHAR)
	}
	return doc, nil
}

type parsedHARExchange struct {
	id, host, method, urlTemplate, rawURL string
	ts                                    int64
	status                                int
	reqCT, respCT, reqHead, respHead      string
	reqBody, respBody                     []byte
}

func parseHAREntry(entry HAREntry) (parsedHARExchange, error) {
	tsStr := strings.TrimSpace(entry.StartedDateTime)
	if tsStr == "" {
		return parsedHARExchange{}, errors.New("missing startedDateTime")
	}
	parsedTS, err := time.Parse(time.RFC3339Nano, tsStr)
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid startedDateTime %q", entry.StartedDateTime)
	}
	ts := parsedTS.UTC().Unix()

	u, err := url.Parse(strings.TrimSpace(entry.Request.URL))
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return parsedHARExchange{}, fmt.Errorf("invalid request url %q", redactURLUserinfo(entry.Request.URL))
	}
	u.User = nil

	method := strings.ToUpper(strings.TrimSpace(entry.Request.Method))
	if method == "" || !validHeaderName(method) {
		return parsedHARExchange{}, fmt.Errorf("invalid request method %q", entry.Request.Method)
	}
	if entry.Response.Status < 0 || entry.Response.Status > 999 {
		return parsedHARExchange{}, fmt.Errorf("invalid response status %d", entry.Response.Status)
	}

	reqHeaderText, reqCT, err := formatHARHeaderBlock(entry.Request.Headers, entry.Request.Cookies, "Cookie", "request", formatHARRequestCookies)
	if err != nil {
		return parsedHARExchange{}, err
	}
	respHeaderText, respHeaderCT, err := formatHARHeaderBlock(entry.Response.Headers, entry.Response.Cookies, "Set-Cookie", "response", formatHARResponseCookies)
	if err != nil {
		return parsedHARExchange{}, err
	}

	var reqBody []byte
	if pd := entry.Request.PostData; pd != nil {
		if pd.Text != "" || len(pd.Params) == 0 {
			if reqBody, err = decodeHARBody(pd.Text, pd.Encoding); err != nil {
				return parsedHARExchange{}, fmt.Errorf("invalid request postData: %w", err)
			}
			if reqCT == "" {
				reqCT = strings.TrimSpace(pd.MimeType)
			}
		} else {
			reqBody = encodeHARFormParams(pd.Params)
			if reqCT == "" {
				if reqCT = strings.TrimSpace(pd.MimeType); reqCT == "" {
					reqCT = "application/x-www-form-urlencoded"
				}
			}
		}
	}
	respBody, err := decodeHARBody(entry.Response.Content.Text, entry.Response.Content.Encoding)
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid response content: %w", err)
	}
	respCT := strings.TrimSpace(entry.Response.Content.MimeType)
	if respCT == "" {
		respCT = respHeaderCT
	}

	reqProto, respProto, reqURI := sanitizeHARProto(entry.Request.HTTPVersion), sanitizeHARProto(entry.Response.HTTPVersion), u.RequestURI()
	var headBuf strings.Builder
	writeJoined(&headBuf, method, " ", reqURI, " ", reqProto, "\n", reqHeaderText)
	reqHead := headBuf.String()

	statusText := strings.TrimSpace(entry.Response.StatusText)
	if strings.ContainsAny(statusText, "\r\n\x00") {
		return parsedHARExchange{}, errors.New("response statusText contains control characters")
	}
	headBuf.Reset()
	statusStr := strconv.Itoa(entry.Response.Status)
	if statusText != "" {
		writeJoined(&headBuf, respProto, " ", statusStr, " ", statusText, "\n", respHeaderText)
	} else {
		writeJoined(&headBuf, respProto, " ", statusStr, "\n", respHeaderText)
	}
	respHead := headBuf.String()

	canonicalURL := u.String()
	id := strings.TrimSpace(entry.ArtexExchangeID)
	if !validArtexExchangeID(id) {
		id = harExchangeID(ts, method, canonicalURL, entry.Response.Status, reqBody, respBody)
	}
	return parsedHARExchange{
		id: id, ts: ts, host: u.Hostname(), method: method,
		urlTemplate: db.TemplatePath(u.EscapedPath()), rawURL: canonicalURL,
		status: entry.Response.Status, reqCT: reqCT, respCT: respCT,
		reqHead: reqHead, reqBody: reqBody, respHead: respHead, respBody: respBody,
	}, nil
}

func harExchangeID(ts int64, method, rawURL string, status int, reqBody, respBody []byte) string {
	reqSum, respSum := sha256.Sum256(reqBody), sha256.Sum256(respBody)
	h := sha256.New()
	var buf [256]byte
	b := append(append(strconv.AppendInt(buf[:0], ts, 10), 0), method...)
	h.Write(append(b, 0))
	h.Write([]byte(rawURL))
	var hexBuf [64]byte
	b = append(strconv.AppendInt(append(buf[:0], 0), int64(status), 10), 0)
	hex.Encode(hexBuf[:], reqSum[:])
	b = append(append(b, hexBuf[:]...), 0)
	hex.Encode(hexBuf[:], respSum[:])
	h.Write(append(b, hexBuf[:]...))
	var final [sha256.Size]byte
	h.Sum(final[:0])
	var out [4 + 64]byte
	copy(out[:4], "har-")
	hex.Encode(out[4:], final[:])
	return string(out[:])
}

func validArtexExchangeID(id string) bool {
	if id == "" || len(id) > maxArtexIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

func redactURLUserinfo(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.IndexByte(s, '@') < 0 {
		return s
	}
	if u, err := url.Parse(s); err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	schemeEnd := strings.Index(s, "://")
	if schemeEnd < 0 {
		return s
	}
	rest := s[schemeEnd+3:]
	auth, tail := rest, ""
	if authEnd := strings.IndexAny(rest, "/?#"); authEnd >= 0 {
		auth, tail = rest[:authEnd], rest[authEnd:]
	}
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		return s[:schemeEnd+3] + auth[at+1:] + tail
	}
	return s
}

func formatHARHeaders(headers []HARHeader, checkHeader string) (formatted, contentType string, hasChecked bool, err error) {
	var b strings.Builder
	for _, h := range headers {
		name := strings.TrimSpace(h.Name)
		if name == "" {
			return "", "", false, errors.New("empty header name")
		}
		if strings.HasPrefix(name, ":") {
			continue
		}
		if !validHeaderName(name) {
			return "", "", false, fmt.Errorf("invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return "", "", false, fmt.Errorf("header %s contains a line break or NUL byte", name)
		}
		if contentType == "" && strings.EqualFold(name, "Content-Type") {
			contentType = strings.TrimSpace(h.Value)
		}
		if checkHeader != "" && strings.EqualFold(name, checkHeader) {
			hasChecked = true
		}
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteByte('\n')
	}
	return b.String(), contentType, hasChecked, nil
}

func writeJoined(b *strings.Builder, parts ...string) {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b.Grow(n)
	for _, p := range parts {
		b.WriteString(p)
	}
}

func formatHARHeaderBlock(headers []HARHeader, cookies []HARCookie, cookieHdr, side string, fmtCookies func([]HARCookie) (string, error)) (string, string, error) {
	text, ct, hasCookie, err := formatHARHeaders(headers, cookieHdr)
	if err != nil {
		return "", "", fmt.Errorf("invalid %s headers: %w", side, err)
	}
	if !hasCookie && len(cookies) > 0 {
		ch, err := fmtCookies(cookies)
		if err != nil {
			return "", "", fmt.Errorf("invalid %s cookies: %w", side, err)
		}
		text += ch
	}
	return text, ct, nil
}

func validateHARCookie(c HARCookie) (string, error) {
	name := strings.TrimSpace(c.Name)
	if name == "" {
		return "", errors.New("empty cookie name")
	}
	if strings.ContainsAny(name, " \t;=\r\n\x00") || strings.ContainsAny(c.Value, "\r\n\x00") {
		return "", fmt.Errorf("invalid cookie %q", name)
	}
	return name, nil
}

func formatHARRequestCookies(cookies []HARCookie) (string, error) {
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		name, err := validateHARCookie(c)
		if err != nil {
			return "", err
		}
		parts = append(parts, name+"="+c.Value)
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "Cookie: " + strings.Join(parts, "; ") + "\n", nil
}

func formatHARResponseCookies(cookies []HARCookie) (string, error) {
	var b strings.Builder
	for _, c := range cookies {
		name, err := validateHARCookie(c)
		if err != nil {
			return "", err
		}
		if strings.ContainsAny(c.Path, ";\r\n\x00") || strings.ContainsAny(c.Domain, ";\r\n\x00") || strings.ContainsAny(c.Expires, ";\r\n\x00") {
			return "", fmt.Errorf("invalid response cookie %q", name)
		}
		writeJoined(&b, "Set-Cookie: ", name, "=", c.Value)
		for _, attr := range [][2]string{{"; Path=", c.Path}, {"; Domain=", c.Domain}, {"; Expires=", c.Expires}} {
			if attr[1] != "" {
				b.WriteString(attr[0])
				b.WriteString(attr[1])
			}
		}
		if c.Secure {
			b.WriteString("; Secure")
		}
		if c.HTTPOnly {
			b.WriteString("; HttpOnly")
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func encodeHARFormParams(params []HARParam) []byte {
	parts := make([]string, 0, len(params))
	for _, p := range params {
		parts = append(parts, url.QueryEscape(p.Name)+"="+url.QueryEscape(p.Value))
	}
	return []byte(strings.Join(parts, "&"))
}

func decodeHARBody(text, encoding string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "":
		if text == "" {
			return nil, nil
		}
		return []byte(text), nil
	case "base64":
		if text == "" {
			return nil, nil
		}
		decoded, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 body: %w", err)
		}
		return decoded, nil
	default:
		return nil, fmt.Errorf("unsupported body encoding %q", encoding)
	}
}

func sanitizeHARProto(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, " \t\r\n\x00") || !strings.HasPrefix(strings.ToUpper(v), "HTTP/") {
		return "HTTP/1.1"
	}
	return v
}

type harChunkItem struct {
	origIdx    int
	rawURL     string
	parsed     parsedHARExchange
	entryBytes int64
	parseErr   error
}

func (t *Traffic) insertHARChunk(
	chunk []harChunkItem, totalEntries int, maxTotalBytes int64,
	seenIDs map[string]struct{}, totalBytes *int64, res *HARImportResult,
	addErr func(idx int, rawURL, reason string),
) (truncated bool, err error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		return false, fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	stmtEx, err := tx.Prepare(`INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,'')`)
	if err != nil {
		return false, fmt.Errorf("preparing index insert: %w", err)
	}
	defer stmtEx.Close()
	stmtBody, err := tx.Prepare(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob) VALUES(?,?,?,?,?,?,?)`)
	if err != nil {
		return false, fmt.Errorf("preparing body insert: %w", err)
	}
	defer stmtBody.Close()
	var stmtBlob, stmtFTS *sql.Stmt
	defer func() {
		if stmtBlob != nil {
			_ = stmtBlob.Close()
		}
		if stmtFTS != nil {
			_ = stmtFTS.Close()
		}
	}()
	if t.fts {
		if stmtFTS, err = tx.Prepare(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`); err != nil {
			return false, fmt.Errorf("preparing fts insert: %w", err)
		}
	}

	var ftsBuf strings.Builder
	var chunkInserted int64
	for i := range chunk {
		item := &chunk[i]
		if item.parseErr != nil {
			res.Failed++
			addErr(item.origIdx, item.rawURL, item.parseErr.Error())
			continue
		}
		if *totalBytes+item.entryBytes > maxTotalBytes {
			remaining := totalEntries - item.origIdx
			res.Truncated = true
			res.Skipped += remaining
			addErr(item.origIdx, item.rawURL, fmt.Sprintf("decoded byte cap (%d bytes) reached; %d remaining entries skipped", maxTotalBytes, remaining))
			truncated = true
			break
		}
		ex := &item.parsed
		if _, dup := seenIDs[ex.id]; dup {
			res.Skipped++
			continue
		}
		sqlRes, execErr := stmtEx.Exec(ex.id, ex.ts, ex.host, ex.method, ex.urlTemplate, ex.rawURL, ex.status, ex.respCT, len(ex.reqBody), len(ex.respBody))
		if execErr != nil {
			return false, fmt.Errorf("writing index: %w", execErr)
		}
		if n, _ := sqlRes.RowsAffected(); n == 0 {
			seenIDs[ex.id] = struct{}{}
			res.Skipped++
			continue
		}
		rowid, rowErr := sqlRes.LastInsertId()
		if rowErr != nil {
			return false, fmt.Errorf("fetching rowid: %w", rowErr)
		}
		reqB, respB := t.spill(ex.reqBody, ex.reqCT), t.spill(ex.respBody, ex.respCT)
		if _, err := stmtBody.Exec(ex.id, ex.reqHead, reqB.inline, nullIfZero(reqB.hash), ex.respHead, respB.inline, nullIfZero(respB.hash)); err != nil {
			return false, fmt.Errorf("writing body: %w", err)
		}
		if reqB.hash != "" || respB.hash != "" {
			if stmtBlob == nil {
				if stmtBlob, err = tx.Prepare(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`); err != nil {
					return false, fmt.Errorf("preparing blob ref insert: %w", err)
				}
			}
			for _, h := range []string{reqB.hash, respB.hash} {
				if h != "" {
					if _, err := stmtBlob.Exec(h, ex.id); err != nil {
						return false, fmt.Errorf("registering blob reference: %w", err)
					}
				}
			}
		}
		if stmtFTS != nil {
			ftsBuf.Reset()
			writeJoined(&ftsBuf, ex.rawURL, "\n", ex.reqHead, "\n", reqB.index, "\n", ex.respHead, "\n", respB.index)
			if _, err := stmtFTS.Exec(rowid, ftsBuf.String()); err != nil {
				return false, fmt.Errorf("writing full-text index: %w", err)
			}
		}
		seenIDs[ex.id] = struct{}{}
		*totalBytes += item.entryBytes
		chunkInserted++
		res.Imported++
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("committing: %w", err)
	}
	if chunkInserted > 0 {
		t.exchangeCount.Add(chunkInserted)
		t.indexGen.Add(1)
	}
	return truncated, nil
}

func (t *Traffic) ExportHAR(f PageQuery, opts HARExportOptions) (HAR, HARExportMeta, error) {
	if t == nil {
		return HAR{}, HARExportMeta{}, errors.New("traffic store is not available")
	}
	t.flushPending()
	opts.MaxEntries = defaultOr(opts.MaxEntries, DefaultHARMaxExportEntries)
	opts.MaxTotalBytes = defaultOr(opts.MaxTotalBytes, DefaultHARMaxExportBytes)
	opts.MaxJSONBytes = defaultOr(opts.MaxJSONBytes, DefaultHARMaxExportJSONBytes)
	creatorVer := strings.TrimSpace(opts.CreatorVersion)
	if creatorVer == "" {
		creatorVer = "dev"
	}

	where, args := t.pageWhere(f)
	var totalMatched int
	if where == "" && !t.rawDBUsed.Load() {
		totalMatched = max(int(t.exchangeCount.Load()), 0)
	} else if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&totalMatched); err != nil {
		return HAR{}, HARExportMeta{}, err
	}

	sel := `SELECT e.id,e.ts,e.host,e.method,e.url,e.status,e.content_type,e.path,
       b.id IS NOT NULL,COALESCE(b.req_head,''),b.req_body,b.req_blob,COALESCE(b.resp_head,''),b.resp_body,b.resp_blob
FROM (SELECT id,ts,host,method,url,status,content_type,path FROM exchanges` +
		where + ` ORDER BY ts ASC, id ASC LIMIT ?) e
LEFT JOIN exchange_bodies b ON b.id=e.id
ORDER BY e.ts ASC, e.id ASC`
	rows, err := t.db.Query(sel, append(append([]any{}, args...), opts.MaxEntries+1)...)
	if err != nil {
		return HAR{}, HARExportMeta{}, err
	}
	defer rows.Close()

	meta := HARExportMeta{TotalMatched: totalMatched}
	const harEnvelopeMargin int64 = 512
	var upperJSONBytes, encodedJSONBytes int64 = harEnvelopeMargin, harEnvelopeMargin
	hitEntryCap, exactJSONMode := false, false

	initCap := opts.MaxEntries
	if totalMatched > 0 && totalMatched < initCap {
		initCap = totalMatched
	}
	entries := make([]HAREntry, 0, initCap)
	seen := 0
	var lastTS int64 = -1
	var lastTSFormatted string
	for rows.Next() {
		if seen >= opts.MaxEntries {
			hitEntryCap = true
			break
		}
		seen++
		var (
			id, host, method, rawURL, contentType, legacyPath, reqHead, respHead string
			ts                                                                   int64
			status                                                               int
			hasBody                                                              bool
			reqBody, respBody                                                    []byte
			reqBlob, respBlob                                                    sql.NullString
		)
		if err := rows.Scan(&id, &ts, &host, &method, &rawURL, &status, &contentType, &legacyPath,
			&hasBody, &reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob); err != nil {
			return HAR{}, HARExportMeta{}, err
		}
		reqHead, reqBytes, respHead, respBytes, err := t.resolveJoinedExchange(
			hasBody, legacyPath, reqHead, reqBody, reqBlob, respHead, respBody, respBlob, opts.MaxTotalBytes-meta.TotalBytes,
		)
		if errors.Is(err, errHARBudgetExceeded) {
			meta.Truncated, meta.TruncatedReason = true, "max_bytes"
			break
		}
		if err != nil {
			return HAR{}, HARExportMeta{}, err
		}
		entryRawBytes := int64(len(reqHead) + len(reqBytes) + len(respHead) + len(respBytes))
		if meta.TotalBytes+entryRawBytes > opts.MaxTotalBytes {
			meta.Truncated, meta.TruncatedReason = true, "max_bytes"
			break
		}

		reqProto, reqHeaders := parseStoredRequestHead(reqHead)
		respProto, respStatusText, respHeaders := parseStoredResponseHead(respHead)
		harReq := HARRequest{
			Method: method, URL: redactURLUserinfo(rawURL), HTTPVersion: reqProto,
			Cookies: emptyHARCookies, Headers: reqHeaders, QueryString: emptyHARParams,
			HeadersSize: -1, BodySize: len(reqBytes),
		}
		if len(reqBytes) > 0 {
			text, enc := encodeHARBody(reqBytes)
			harReq.PostData = &HARPostData{MimeType: findHeaderValue(reqHeaders, "Content-Type"), Text: text, Encoding: enc}
		}
		harContent := HARContent{Size: len(respBytes), MimeType: contentType}
		if len(respBytes) > 0 {
			harContent.Text, harContent.Encoding = encodeHARBody(respBytes)
		}
		if ts != lastTS {
			lastTS, lastTSFormatted = ts, time.Unix(ts, 0).UTC().Format(time.RFC3339)
		}
		entry := HAREntry{
			StartedDateTime: lastTSFormatted, Request: harReq,
			Response: HARResponse{
				Status: status, StatusText: respStatusText, HTTPVersion: respProto,
				Cookies: emptyHARCookies, Headers: respHeaders, Content: harContent,
				HeadersSize: -1, BodySize: len(respBytes),
			},
			Timings: HARTimings{Send: -1, Wait: -1, Receive: -1}, ArtexExchangeID: id,
		}
		if !exactJSONMode {
			if maxEntry := estimateHAREntryMaxJSON(&entry); upperJSONBytes+maxEntry+1 <= opts.MaxJSONBytes {
				upperJSONBytes += maxEntry + 1
			} else {
				exactJSONMode = true
				for i := range entries {
					rawE, merr := json.Marshal(entries[i])
					if merr != nil {
						return HAR{}, HARExportMeta{}, merr
					}
					encodedJSONBytes += int64(len(rawE)) + 1
				}
			}
		}
		if exactJSONMode {
			entryJSON, err := json.Marshal(entry)
			if err != nil {
				return HAR{}, HARExportMeta{}, err
			}
			if encodedJSONBytes+int64(len(entryJSON))+1 > opts.MaxJSONBytes {
				meta.Truncated, meta.TruncatedReason = true, "max_bytes"
				break
			}
			encodedJSONBytes += int64(len(entryJSON)) + 1
		}
		meta.TotalBytes += entryRawBytes
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return HAR{}, HARExportMeta{}, err
	}
	if !meta.Truncated && hitEntryCap {
		meta.Truncated, meta.TruncatedReason = true, "max_entries"
	}
	meta.Exported = len(entries)
	doc := HAR{Log: &HARLog{
		Version: HARVersion, Creator: HARCreator{Name: "ARTEX", Version: creatorVer},
		Entries: entries, Truncated: meta.Truncated, TruncatedReason: meta.TruncatedReason,
	}}
	if meta.Truncated {
		doc.Log.TotalMatched = meta.TotalMatched
	}
	return doc, meta, nil
}

func estimateHAREntryMaxJSON(e *HAREntry) int64 {
	est := int64(512 + (len(e.Request.Method)+len(e.Request.URL)+len(e.Request.HTTPVersion)+
		len(e.Response.StatusText)+len(e.Response.HTTPVersion)+len(e.Response.Content.MimeType)+
		len(e.Response.Content.Text)+len(e.Response.Content.Encoding)+len(e.ArtexExchangeID))*6)
	for _, hs := range [][]HARHeader{e.Request.Headers, e.Response.Headers} {
		for i := range hs {
			est += int64(24 + (len(hs[i].Name)+len(hs[i].Value))*6)
		}
	}
	if e.Request.PostData != nil {
		est += int64(64 + (len(e.Request.PostData.MimeType)+len(e.Request.PostData.Text)+len(e.Request.PostData.Encoding))*6)
	}
	return est
}

func (t *Traffic) resolveJoinedExchange(
	hasBody bool, legacyPath string,
	reqHead string, reqBody []byte, reqBlob sql.NullString,
	respHead string, respBody []byte, respBlob sql.NullString,
	maxBytes int64,
) (string, []byte, string, []byte, error) {
	if !hasBody {
		if strings.TrimSpace(legacyPath) != "" {
			return t.loadLegacyExchange(legacyPath, maxBytes)
		}
		return "", nil, "", nil, sql.ErrNoRows
	}
	return t.finalizeExchangeBodies(reqHead, reqBody, reqBlob, respHead, respBody, respBlob, maxBytes)
}

func readOptionalFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return b, err
}

func (t *Traffic) loadLegacyExchange(legacyPath string, maxBytes int64) (reqHead string, reqBody []byte, respHead string, respBody []byte, err error) {
	reqFile, respFile := filepath.Join(t.dir, legacyPath, "request.http"), filepath.Join(t.dir, legacyPath, "response.http")
	var legacyMin int64
	for _, p := range []string{reqFile, respFile} {
		fi, statErr := os.Stat(p)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				continue
			}
			return "", nil, "", nil, statErr
		}
		minBytes := max(fi.Size()-4, 0)
		if maxBytes >= 0 && (minBytes > maxBytes || legacyMin > maxBytes-minBytes) {
			return "", nil, "", nil, errHARBudgetExceeded
		}
		legacyMin += minBytes
	}
	rb, err := readOptionalFile(reqFile)
	if err != nil {
		return "", nil, "", nil, err
	}
	pb, err := readOptionalFile(respFile)
	if err != nil {
		return "", nil, "", nil, err
	}
	reqHead, reqBody = splitLegacyHTTP(rb)
	respHead, respBody = splitLegacyHTTP(pb)
	if maxBytes >= 0 && int64(len(reqHead)+len(reqBody)+len(respHead)+len(respBody)) > maxBytes {
		return "", nil, "", nil, errHARBudgetExceeded
	}
	return reqHead, reqBody, respHead, respBody, nil
}

func (t *Traffic) finalizeExchangeBodies(
	reqHead string, reqBody []byte, reqBlob sql.NullString,
	respHead string, respBody []byte, respBlob sql.NullString,
	maxBytes int64,
) (string, []byte, string, []byte, error) {
	var used int64
	charge := func(add int64) error {
		if maxBytes >= 0 && (add > maxBytes || used > maxBytes-add) {
			return errHARBudgetExceeded
		}
		used += add
		return nil
	}
	if err := charge(int64(len(reqHead)) + int64(len(respHead))); err != nil {
		return "", nil, "", nil, err
	}
	parts := [2]struct {
		body *[]byte
		blob sql.NullString
		path string
	}{{body: &reqBody, blob: reqBlob}, {body: &respBody, blob: respBlob}}
	for i := range parts {
		sz := int64(len(*parts[i].body))
		if parts[i].blob.Valid && parts[i].blob.String != "" {
			p, err := t.blobPath(parts[i].blob.String)
			if err != nil {
				return "", nil, "", nil, err
			}
			fi, err := os.Stat(p)
			if err != nil {
				return "", nil, "", nil, err
			}
			parts[i].path, sz = p, fi.Size()
		}
		if err := charge(sz); err != nil {
			return "", nil, "", nil, err
		}
	}
	for i := range parts {
		if parts[i].path != "" {
			b, err := os.ReadFile(parts[i].path)
			if err != nil {
				return "", nil, "", nil, err
			}
			*parts[i].body = b
		}
	}
	return reqHead, reqBody, respHead, respBody, nil
}

func (t *Traffic) loadFullExchange(id, legacyPath string, maxBytes int64) (reqHead string, reqBody []byte, respHead string, respBody []byte, err error) {
	var reqBlob, respBlob sql.NullString
	err = t.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacyPath) != "" {
		return t.loadLegacyExchange(legacyPath, maxBytes)
	}
	if err != nil {
		return "", nil, "", nil, err
	}
	return t.finalizeExchangeBodies(reqHead, reqBody, reqBlob, respHead, respBody, respBlob, maxBytes)
}

func splitLegacyHTTP(raw []byte) (string, []byte) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return string(raw[:idx]), raw[idx+4:]
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return string(raw[:idx]), raw[idx+2:]
	}
	return string(raw), nil
}

func encodeHARBody(body []byte) (text, encoding string) {
	if utf8.Valid(body) && bytes.IndexByte(body, 0) < 0 {
		return string(body), ""
	}
	return base64.StdEncoding.EncodeToString(body), "base64"
}

func hasHTTPPrefixFold(s string, slash bool) bool {
	if slash {
		return len(s) >= 5 && strings.EqualFold(s[:5], "HTTP/")
	}
	return len(s) >= 4 && strings.EqualFold(s[:4], "HTTP")
}

func splitStoredHead(raw string) (first string, headers []HARHeader) {
	if raw == "" {
		return "", []HARHeader{}
	}
	f, rest, hasRest := strings.Cut(raw, "\n")
	first = strings.TrimSpace(strings.TrimSuffix(f, "\r"))
	if !hasRest {
		return first, []HARHeader{}
	}
	return first, appendParsedHeadersRaw(make([]HARHeader, 0, 4), rest)
}

func parseStoredRequestHead(raw string) (httpVersion string, headers []HARHeader) {
	first, headers := splitStoredHead(raw)
	if _, afterMethod, ok := strings.Cut(first, " "); ok {
		if _, proto, ok := strings.Cut(afterMethod, " "); ok && hasHTTPPrefixFold(proto, true) {
			httpVersion = strings.TrimSpace(proto)
		}
	}
	return httpVersion, headers
}

func parseStoredResponseHead(raw string) (httpVersion, statusText string, headers []HARHeader) {
	first, headers := splitStoredHead(raw)
	if proto, afterProto, ok := strings.Cut(first, " "); ok && hasHTTPPrefixFold(proto, false) {
		if hasHTTPPrefixFold(proto, true) {
			httpVersion = strings.TrimSpace(proto)
		}
		if _, st, ok := strings.Cut(afterProto, " "); ok {
			statusText = strings.TrimSpace(st)
		}
	}
	return httpVersion, statusText, headers
}

func appendParsedHeadersRaw(dst []HARHeader, rest string) []HARHeader {
	for len(rest) > 0 {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		line = strings.TrimSuffix(line, "\r")
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		if name := strings.TrimSpace(line[:colon]); name != "" && validHeaderName(name) {
			dst = append(dst, HARHeader{Name: name, Value: strings.TrimSpace(line[colon+1:])})
		}
	}
	return dst
}

func findHeaderValue(headers []HARHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}
