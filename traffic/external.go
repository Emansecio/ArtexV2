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
	status := defaultOr(e.Status, 200)
	host, tmpl, rawURL := u.Hostname(), db.TemplatePath(u.EscapedPath()), u.String()
	reqHdr, respHdr := toHeaderMap(e.RequestHeaders), toHeaderMap(e.ResponseHeaders)
	reqHead := fmt.Sprintf("%s %s HTTP/1.1\n%s", method, u.RequestURI(), headerLines(reqHdr))
	respHead := fmt.Sprintf("HTTP %d\n%s", status, headerLines(respHdr))
	reqCT, respCT := http.Header(reqHdr).Get("Content-Type"), http.Header(respHdr).Get("Content-Type")
	taskID := sanitizeTaskIDAttr(e.TaskID)

	id, ts, err := t.recordExternalTx(e, host, method, tmpl, rawURL, status, reqCT, respCT, reqHead, respHead, taskID)
	if err != nil {
		return err
	}
	if t.hasObserver() {
		t.emitObserved(ObservedExchange{
			ID: id, TS: ts, Host: host, Method: method, URLTemplate: tmpl, URL: rawURL,
			Status: status, ContentType: respCT, TaskID: taskID,
			ReqHeader: reqHdr, ReqBody: boundedBodyCopy([]byte(e.RequestBody), maxObserverReqBody),
			RespHeader: respHdr, RespBody: boundedBodyCopy([]byte(e.ResponseBody), maxObserverRespBody),
		})
	}
	return nil
}

func (t *Traffic) recordExternalTx(e ExternalExchange, host, method, tmpl, rawURL string, status int, reqCT, respCT, reqHead, respHead, taskID string) (string, int64, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	reqB, respB := t.spill([]byte(e.RequestBody), reqCT), t.spill([]byte(e.ResponseBody), respCT)
	now := time.Now()
	id := t.newExchangeID(now)
	if err := t.insertExchangeWithTask(id, now.Unix(), host, method, tmpl, rawURL, status, respCT, len(e.RequestBody), len(e.ResponseBody), taskID, reqHead, reqB, respHead, respB); err != nil {
		log.Printf("[traffic] failed to ingest %s: %v", rawURL, err)
		return "", 0, err
	}
	return id, now.Unix(), nil
}

func (t *Traffic) insertExchange(id string, ts int64, host, method, urlTemplate, rawURL string, status int, contentType string, reqLen, respLen int, reqHead string, reqB storedBody, respHead string, respB storedBody) error {
	return t.insertExchangeWithTask(id, ts, host, method, urlTemplate, rawURL, status, contentType, reqLen, respLen, "", reqHead, reqB, respHead, respB)
}

func (t *Traffic) insertExchangeWithTask(id string, ts int64, host, method, urlTemplate, rawURL string, status int, contentType string, reqLen, respLen int, taskID, reqHead string, reqB storedBody, respHead string, respB storedBody) error {
	if step, err := t.commitOnePrepared(preparedRecord{
		id: id, ts: ts, host: host, method: method, tmpl: urlTemplate, url: rawURL,
		status: status, ct: contentType, reqLen: reqLen, respLen: respLen, taskID: taskID,
		reqHead: reqHead, respHead: respHead, reqB: reqB, respB: respB,
	}); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	t.exchangeCount.Add(1)
	t.indexGen.Add(1)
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
