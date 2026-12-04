package traffic

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ExternalExchange is one captured request/response pair handed in from
// outside the MITM proxy (currently the browser-extension ingest endpoint).
// Header maps are lowercased-name oriented on the extension side but any
// casing is accepted; bodies are raw text (binary capture is skipped by the
// extension, not handled here).
type ExternalExchange struct {
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Status          int               `json:"status"`
	TaskID          string            `json:"taskId,omitempty"`
	RequestHeaders  map[string]string `json:"requestHeaders"`
	RequestBody     string            `json:"requestBody"`
	ResponseHeaders map[string]string `json:"responseHeaders"`
	ResponseBody    string            `json:"responseBody"`
}

// RecordExternal stores an externally captured exchange through the same
// spill/blob/index path as proxy traffic, so ingested entries are
// indistinguishable from proxy-captured ones on the Traffic page and in
// full-text search.
func (t *Traffic) RecordExternal(e ExternalExchange) error {
	u, err := url.Parse(e.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid url %q", e.URL)
	}
	method := strings.ToUpper(strings.TrimSpace(e.Method))
	if method == "" {
		return fmt.Errorf("empty method for %q", e.URL)
	}
	if !validHeaderName(method) {
		return fmt.Errorf("invalid method %q", e.Method)
	}
	if err := validateExternalHeaders(e.RequestHeaders); err != nil {
		return err
	}
	if err := validateExternalHeaders(e.ResponseHeaders); err != nil {
		return err
	}
	status := e.Status
	if status == 0 {
		status = 200
	}

	host := u.Hostname()
	tmpl := db.TemplatePath(u.EscapedPath())
	rawURL := u.String()
	reqHdr := toHeaderMap(e.RequestHeaders)
	respHdr := toHeaderMap(e.ResponseHeaders)
	reqHead := fmt.Sprintf("%s %s %s\n%s", method, u.RequestURI(), "HTTP/1.1", headerLines(reqHdr))
	respHead := fmt.Sprintf("HTTP %d\n%s", status, headerLines(respHdr))
	respCT := http.Header(respHdr).Get("Content-Type")
	reqCT := http.Header(reqHdr).Get("Content-Type")
	taskID := sanitizeTaskIDAttr(e.TaskID)

	id, ts, err := t.recordExternalTx(e, host, method, tmpl, rawURL, status, reqCT, respCT, reqHead, respHead, taskID)
	if err != nil {
		return err
	}
	if t.hasObserver() {
		t.emitObserved(ObservedExchange{
			ID:          id,
			TS:          ts,
			Host:        host,
			Method:      method,
			URLTemplate: tmpl,
			URL:         rawURL,
			Status:      status,
			ContentType: respCT,
			TaskID:      taskID,
			ReqHeader:   reqHdr,
			ReqBody:     boundedBodyCopy([]byte(e.RequestBody), maxObserverReqBody),
			RespHeader:  respHdr,
			RespBody:    boundedBodyCopy([]byte(e.ResponseBody), maxObserverRespBody),
		})
	}
	return nil
}

func (t *Traffic) recordExternalTx(e ExternalExchange, host, method, tmpl, rawURL string, status int, reqCT, respCT, reqHead, respHead, taskID string) (string, int64, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()

	// Bodies are spilled before the transaction opens, matching record().
	reqB := t.spill([]byte(e.RequestBody), reqCT)
	respB := t.spill([]byte(e.ResponseBody), respCT)

	n := t.seq.Add(1)
	now := time.Now()
	id := fmt.Sprintf("%d-%04d", now.Unix(), n%10000)

	if err := t.insertExchangeWithTask(id, now.Unix(), host, method, tmpl, rawURL, status, respCT, len(e.RequestBody), len(e.ResponseBody), taskID, reqHead, reqB, respHead, respB); err != nil {
		log.Printf("[traffic] failed to ingest %s: %v", rawURL, err)
		return "", 0, err
	}
	return id, now.Unix(), nil
}

// insertExchange writes the index row, the body row, blob references and the
// FTS entry inside one transaction. record() and RecordExternal share it so
// both capture paths stay byte-identical in storage layout.
func (t *Traffic) insertExchange(id string, ts int64, host, method, urlTemplate, rawURL string, status int, contentType string, reqLen, respLen int, reqHead string, reqB storedBody, respHead string, respB storedBody) error {
	return t.insertExchangeWithTask(id, ts, host, method, urlTemplate, rawURL, status, contentType, reqLen, respLen, "", reqHead, reqB, respHead, respB)
}

func (t *Traffic) insertExchangeWithTask(id string, ts int64, host, method, urlTemplate, rawURL string, status int, contentType string, reqLen, respLen int, taskID, reqHead string, reqB storedBody, respHead string, respB storedBody) error {
	tx, err := t.db.Begin()
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	// An id can repeat (seconds plus a rolling counter); the trace of the
	// exchange it replaces must not stay attached to this one.
	if _, err := tx.Exec(`DELETE FROM exchange_rewrites WHERE exchange_id=?`, id); err != nil {
		return fmt.Errorf("clearing rewrite trace: %w", err)
	}
	if t.fts {
		var oldRowID int64
		if err := tx.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, id).Scan(&oldRowID); err == nil {
			_, _ = tx.Exec(`DELETE FROM ex_fts WHERE rowid=?`, oldRowID)
		}
	}
	res, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,is_replay)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,0)`,
		id, ts, host, method, urlTemplate, rawURL, status, contentType, reqLen, respLen, taskID)
	if err != nil {
		return fmt.Errorf("writing index: %w", err)
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("fetching rowid: %w", err)
	}

	if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		return fmt.Errorf("writing body: %w", err)
	}

	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			return fmt.Errorf("registering blob reference: %w", err)
		}
	}

	if t.fts {
		idx := strings.Join([]string{rawURL, reqHead, reqB.index, respHead, respB.index}, "\n")
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
			return fmt.Errorf("writing full-text index: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	t.exchangeCount.Add(1)
	return nil
}

func validateExternalHeaders(h map[string]string) error {
	for k, v := range h {
		if !validHeaderName(k) {
			return fmt.Errorf("invalid header name %q", k)
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("header %s contains a line break", k)
		}
	}
	return nil
}

func toHeaderMap(flat map[string]string) map[string][]string {
	h := make(http.Header, len(flat))
	for k, v := range flat {
		h.Add(k, v)
	}
	return h
}
