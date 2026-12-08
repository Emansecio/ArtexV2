package server

import (
	"net/http"

	"github.com/Autumn-27/artex/traffic"
)

const (
	maxIngestBatch    = 50
	maxIngestBodySize = 256 << 10
)

func (s *Server) ingestTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic store is not available")
		return
	}
	req, ok := decodeJSON[struct {
		Exchanges []traffic.ExternalExchange `json:"exchanges"`
	}](w, r, 32<<20)
	if !ok {
		return
	}
	if len(req.Exchanges) == 0 {
		writeErr(w, 400, "empty exchanges")
		return
	}
	if len(req.Exchanges) > maxIngestBatch {
		writeErr(w, 400, "too many exchanges in one batch")
		return
	}
	ingested, failed := 0, 0
	for _, e := range req.Exchanges {
		e.RequestBody, e.ResponseBody = truncateBody(e.RequestBody), truncateBody(e.ResponseBody)
		if tr.RecordExternal(e) != nil {
			failed++
		} else {
			ingested++
		}
	}
	writeJSON(w, 200, map[string]any{"ingested": ingested, "failed": failed})
}

func truncateBody(s string) string {
	if len(s) <= maxIngestBodySize {
		return s
	}
	return s[:maxIngestBodySize] + "\n... [truncated by ingest]"
}
