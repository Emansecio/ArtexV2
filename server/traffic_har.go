package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/Autumn-27/artex/traffic"
)

func parseTrafficPageQuery(q url.Values) traffic.PageQuery {
	return traffic.PageQuery{
		Host: q.Get("host"), Method: q.Get("method"), Query: q.Get("q"), Body: q.Get("body"),
		Path: q.Get("path"), Status: q.Get("status"), Rewritten: q.Get("rewritten"),
		RespMin: int64(atoiDefault(q.Get("resp_min"), -1)), RespMax: int64(atoiDefault(q.Get("resp_max"), -1)),
		Sort: q.Get("sort"), Order: q.Get("order"),
	}
}

func (s *Server) importTrafficHAR(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	body := r.Body
	if _, already := body.(*limitedBody); !already {
		body = http.MaxBytesReader(w, body, decodeMaxBytes)
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "HAR payload exceeds 32 MiB limit")
		} else {
			writeErr(w, http.StatusBadRequest, "failed to read HAR body: "+err.Error())
		}
		return
	}
	res, err := tr.ImportHAR(raw, traffic.HARImportOptions{})
	if errors.Is(err, traffic.ErrInvalidHAR) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSONOrErr(w, http.StatusOK, res, err)
}

func (s *Server) exportTrafficHAR(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	doc, meta, err := tr.ExportHAR(parseTrafficPageQuery(r.URL.Query()), traffic.HARExportOptions{CreatorVersion: BuildVersion})
	if checkErr(w, err) {
		return
	}
	payload, err := json.Marshal(doc)
	if checkErr(w, err) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="artex-traffic.har"`)
	w.Header().Set("X-ARTEX-HAR-Truncated", strconv.FormatBool(meta.Truncated))
	w.Header().Set("X-ARTEX-HAR-Exported", strconv.Itoa(meta.Exported))
	w.Header().Set("X-ARTEX-HAR-Matched", strconv.Itoa(meta.TotalMatched))
	if meta.Truncated {
		w.Header().Set("X-ARTEX-HAR-Truncated-Reason", meta.TruncatedReason)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}
