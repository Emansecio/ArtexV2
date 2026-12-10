package server

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
)

const (
	reproducerMaxRawBodyBytes = 16 << 10 // 16 KiB cap for sanitized RawHTTP rendering
	reproducerCurlBodyCap     = 4 << 10  // 4 KiB cap for inline curl --data-raw / --data-binary
)

// DeterministicReproducer is a pure-Go, secret-redacted curl + RawHTTP
// reproduction artifact rendered on demand from traffic evidence snapshots
// outside the evidence lock.
type DeterministicReproducer struct {
	BindingID       int64  `json:"binding_id,omitempty"`
	Role            string `json:"role,omitempty"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Curl            string `json:"curl"`
	RawHTTPRequest  string `json:"raw_http_request"`
	RawHTTPResponse string `json:"raw_http_response,omitempty"`
	BodyTruncated   bool   `json:"body_truncated,omitempty"`
	BinaryBody      bool   `json:"binary_body,omitempty"`
	Multipart       bool   `json:"multipart,omitempty"`
	RedactedCount   int    `json:"redacted_count,omitempty"`
}

// posixShellQuote escapes s for safe evaluation in any POSIX shell (/bin/sh, bash, zsh).
func posixShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func readSnapshotBodyCapped(store *evidence.Store, snap db.TrafficEvidenceSnapshot, side string, capBytes int64) (raw []byte, total int64, truncated bool, binary bool) {
	if store == nil {
		if side == "request" {
			return nil, snap.ReqLen, false, false
		}
		return nil, snap.RespLen, false, false
	}
	f, sz, err := store.OpenBody(snap, side)
	if err != nil {
		return nil, 0, false, false
	}
	defer f.Close()
	total = sz
	if capBytes <= 0 {
		capBytes = reproducerMaxRawBodyBytes
	}
	data, err := io.ReadAll(io.LimitReader(f, capBytes+1))
	if err != nil {
		return nil, total, false, false
	}
	if int64(len(data)) > capBytes {
		truncated = true
		data = data[:capBytes]
	}
	if side == "response" && len(data) > 0 {
		if decoded, cut, derr := decodeEvidenceBody(snap.RespHead, data, int(capBytes)); derr == nil {
			data = decoded
			if cut {
				truncated = true
			}
		}
	}
	if truncated {
		for i := 0; i < utf8.UTFMax-1 && !utf8.Valid(data) && len(data) > 0; i++ {
			data = data[:len(data)-1]
		}
	}
	binary = bytes.IndexByte(data, 0) >= 0 || (len(data) > 0 && !utf8.Valid(data))
	return data, total, truncated, binary
}

func sanitizeReproducerHeaders(head string) (sanitizedHead string, headers []traffic.ReplayHeader, redactedCount int) {
	if strings.TrimSpace(head) == "" {
		return "", nil, 0
	}
	redacted, st := redactFindingReport(strings.ReplaceAll(head, "\r\n", "\n"))
	redactedCount += st.Total
	headers = parseRawHTTPHeaders(redacted)
	return strings.TrimRight(redacted, "\n"), headers, redactedCount
}

func isHopByHopCurlHeader(lowName string) bool {
	switch lowName {
	case "", "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection", "te", "upgrade":
		return true
	default:
		return false
	}
}

func synthesizeRequestHead(method, rawURL string, hdrs []traffic.ReplayHeader) string {
	u, err := url.Parse(rawURL)
	path := "/"
	host := ""
	if err == nil {
		if reqURI := u.RequestURI(); reqURI != "" {
			path = reqURI
		}
		host = u.Host
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\n", method, path)
	if host != "" {
		fmt.Fprintf(&b, "Host: %s\n", host)
	}
	for _, h := range hdrs {
		if strings.EqualFold(h.Name, "Host") {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", h.Name, h.Value)
	}
	return strings.TrimRight(b.String(), "\n")
}

// RenderDeterministicReproducer builds a sanitized curl command and sanitized
// RawHTTP request/response from a traffic evidence binding, reading blobs on
// demand from store outside the evidence lock.
func RenderDeterministicReproducer(store *evidence.Store, b db.FindingTrafficBinding) DeterministicReproducer {
	snap := b.Snapshot
	method := strings.ToUpper(strings.TrimSpace(snap.Method))
	if method == "" {
		method = http.MethodGet
	}
	rawURL, urlStats := redactFindingReport(strings.TrimSpace(snap.URL))
	redactedTotal := urlStats.Total

	reqHead, reqHdrs, reqHdrRedacted := sanitizeReproducerHeaders(snap.ReqHead)
	redactedTotal += reqHdrRedacted
	if reqHead == "" && rawURL != "" {
		reqHead = synthesizeRequestHead(method, rawURL, reqHdrs)
	}

	reqRaw, reqTotal, reqTrunc, reqBin := readSnapshotBodyCapped(store, snap, "request", reproducerMaxRawBodyBytes)
	ct := strings.ToLower(headerValue(reqHdrs, "Content-Type"))
	if ct == "" {
		ct = strings.ToLower(snap.ContentType)
	}
	isMultipart := strings.Contains(ct, "multipart/form-data")

	var reqBodySanitized string
	if len(reqRaw) > 0 && !reqBin {
		s, st := redactFindingReport(string(reqRaw))
		reqBodySanitized = s
		redactedTotal += st.Total
	}

	// Build RawHTTPRequest
	var rawReqBuf strings.Builder
	rawReqBuf.WriteString(reqHead)
	rawReqBuf.WriteString("\n\n")
	if reqBin {
		fmt.Fprintf(&rawReqBuf, "[binary request body, %d bytes]", reqTotal)
	} else if reqBodySanitized != "" {
		rawReqBuf.WriteString(reqBodySanitized)
		if reqTrunc {
			fmt.Fprintf(&rawReqBuf, "\n... [truncated, total %d bytes]", reqTotal)
		}
	} else if reqTotal > 0 {
		fmt.Fprintf(&rawReqBuf, "[request body unavailable, %d bytes]", reqTotal)
	}

	// Build RawHTTPResponse (optional, best-effort)
	var rawRespStr string
	respHead, _, respHdrRedacted := sanitizeReproducerHeaders(snap.RespHead)
	redactedTotal += respHdrRedacted
	respRaw, respTotal, respTrunc, respBin := readSnapshotBodyCapped(store, snap, "response", reproducerMaxRawBodyBytes)
	if respHead != "" || len(respRaw) > 0 {
		var respBuf strings.Builder
		if respHead != "" {
			respBuf.WriteString(respHead)
			respBuf.WriteString("\n\n")
		}
		if respBin {
			fmt.Fprintf(&respBuf, "[binary response body, %d bytes]", respTotal)
		} else if len(respRaw) > 0 {
			s, st := redactFindingReport(string(respRaw))
			redactedTotal += st.Total
			respBuf.WriteString(s)
			if respTrunc {
				fmt.Fprintf(&respBuf, "\n... [truncated, total %d bytes]", respTotal)
			}
		}
		rawRespStr = respBuf.String()
	}

	// Build POSIX-safe curl command
	var curlParts []string
	curlParts = append(curlParts, "curl", "-i", "-sS", "-k")
	if method != http.MethodGet {
		curlParts = append(curlParts, "-X", posixShellQuote(method))
	}
	urlHost := ""
	if pu, err := url.Parse(rawURL); err == nil {
		urlHost = strings.ToLower(pu.Host)
	}
	for _, h := range reqHdrs {
		low := strings.ToLower(strings.TrimSpace(h.Name))
		if isHopByHopCurlHeader(low) {
			continue
		}
		if low == "host" && strings.ToLower(strings.TrimSpace(h.Value)) == urlHost {
			continue
		}
		curlParts = append(curlParts, "-H", posixShellQuote(h.Name+": "+h.Value))
	}

	bodyTruncated := reqTrunc
	curlComment := ""
	switch {
	case reqBin:
		if isMultipart {
			curlParts = append(curlParts, "--data-binary", "'@multipart.bin'")
			curlComment = fmt.Sprintf("# Binary multipart body (%d bytes); supply saved multipart.bin\n", reqTotal)
		} else {
			curlParts = append(curlParts, "--data-binary", "'@payload.bin'")
			curlComment = fmt.Sprintf("# Binary request body (%d bytes); supply saved payload.bin\n", reqTotal)
		}
	case len(reqBodySanitized) > 0:
		curlBody := reqBodySanitized
		if len(curlBody) > reproducerCurlBodyCap {
			curlBody = truncateValidUTF8(curlBody, reproducerCurlBodyCap)
			bodyTruncated = true
			curlComment = fmt.Sprintf("# Request body truncated to %d of %d bytes\n", len(curlBody), reqTotal)
		}
		if isMultipart {
			curlParts = append(curlParts, "--data-binary", posixShellQuote(curlBody))
		} else {
			curlParts = append(curlParts, "--data-raw", posixShellQuote(curlBody))
		}
	case reqTotal > 0:
		curlParts = append(curlParts, "--data-binary", "'@payload.bin'")
		curlComment = fmt.Sprintf("# Request body (%d bytes) not inline; supply saved payload.bin\n", reqTotal)
	}
	curlParts = append(curlParts, posixShellQuote(rawURL))
	curlCmd := curlComment + strings.Join(curlParts, " ")

	return DeterministicReproducer{
		BindingID:       b.ID,
		Role:            b.Role,
		Method:          method,
		URL:             rawURL,
		Curl:            curlCmd,
		RawHTTPRequest:  rawReqBuf.String(),
		RawHTTPResponse: rawRespStr,
		BodyTruncated:   bodyTruncated,
		BinaryBody:      reqBin,
		Multipart:       isMultipart,
		RedactedCount:   redactedTotal,
	}
}

func truncateValidUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0 && !utf8.Valid(b); i++ {
		b = b[:len(b)-1]
	}
	return string(b)
}

func reproducerRolePriority(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "proof":
		return 0
	case "verification":
		return 1
	case "baseline":
		return 2
	default:
		return 3
	}
}

// RenderFindingReproducers renders up to maxItems sanitized reproducers from a
// finding's bindings, prioritizing proof and verification bindings first.
func RenderFindingReproducers(store *evidence.Store, bindings []db.FindingTrafficBinding, maxItems int) []DeterministicReproducer {
	if len(bindings) == 0 {
		return nil
	}
	ordered := append([]db.FindingTrafficBinding(nil), bindings...)
	// Stable priority sort: proof -> verification -> baseline -> supporting.
	for i := 1; i < len(ordered); i++ {
		cur := ordered[i]
		curP := reproducerRolePriority(cur.Role)
		j := i - 1
		for j >= 0 && reproducerRolePriority(ordered[j].Role) > curP {
			ordered[j+1] = ordered[j]
			j--
		}
		ordered[j+1] = cur
	}
	if maxItems > 0 && len(ordered) > maxItems {
		ordered = ordered[:maxItems]
	}
	out := make([]DeterministicReproducer, 0, len(ordered))
	for _, b := range ordered {
		if strings.TrimSpace(b.Snapshot.URL) == "" {
			continue
		}
		out = append(out, RenderDeterministicReproducer(store, b))
	}
	return out
}
