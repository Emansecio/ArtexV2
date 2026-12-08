package server

import (
	"bufio"
	"compress/gzip"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
)

const gzipMinBytes = 1024

var (
	gzipWriterPool = sync.Pool{New: func() any { w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed); return w }}
	gzipBypassCTs  = []string{"text/event-stream", "image/", "video/", "audio/", "font/", "application/font-", "application/zip", "application/gzip"}
)

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !acceptsGzip(r) || shouldSkipGzipPath(r) {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipResponseWriter{w: w, status: http.StatusOK}
		defer gw.close()
		next.ServeHTTP(gw, r)
	})
}

func acceptsGzip(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")
}
func shouldSkipGzipPath(r *http.Request) bool {
	p := r.URL.Path
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		strings.Contains(r.Header.Get("Accept"), "text/event-stream") ||
		p == "/api/ws" || strings.HasSuffix(p, "/stream") || strings.HasSuffix(p, "/events")
}

type gzipResponseWriter struct {
	w                        http.ResponseWriter
	gz                       *gzip.Writer
	buf                      []byte
	status                   int
	wroteH, decided, useGzip bool
}

func (g *gzipResponseWriter) Header() http.Header         { return g.w.Header() }
func (g *gzipResponseWriter) Unwrap() http.ResponseWriter { return g.w }

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteH {
		return
	}
	g.status, g.wroteH = code, true
	if code < 200 || code == http.StatusNoContent || code == http.StatusPartialContent || code == http.StatusNotModified || g.shouldBypassHeaders() {
		g.commitRaw()
	}
}

func (g *gzipResponseWriter) shouldBypassHeaders() bool {
	h := g.w.Header()
	if h.Get("Content-Encoding") != "" || h.Get("Content-Range") != "" {
		return true
	}
	ct := strings.ToLower(h.Get("Content-Type"))
	return slices.ContainsFunc(gzipBypassCTs, func(p string) bool { return strings.HasPrefix(ct, p) })
}

func (g *gzipResponseWriter) commitRaw() {
	if g.decided {
		return
	}
	g.decided, g.useGzip = true, false
	if g.wroteH {
		g.w.WriteHeader(g.status)
	}
	if len(g.buf) > 0 {
		_, _ = g.w.Write(g.buf)
		g.buf = nil
	}
}

func (g *gzipResponseWriter) commitGzip() {
	if g.decided {
		return
	}
	if g.shouldBypassHeaders() {
		g.commitRaw()
		return
	}
	g.decided, g.useGzip = true, true
	h := g.w.Header()
	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	if v := h.Get("Vary"); v == "" {
		h.Set("Vary", "Accept-Encoding")
	} else if !strings.Contains(v, "Accept-Encoding") {
		h.Set("Vary", v+", Accept-Encoding")
	}
	if g.wroteH {
		g.w.WriteHeader(g.status)
	} else {
		g.w.WriteHeader(http.StatusOK)
	}
	g.gz = gzipWriterPool.Get().(*gzip.Writer)
	g.gz.Reset(g.w)
	if len(g.buf) > 0 {
		_, _ = g.gz.Write(g.buf)
		g.buf = nil
	}
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if g.decided {
		if g.useGzip {
			return g.gz.Write(p)
		}
		return g.w.Write(p)
	}
	if g.shouldBypassHeaders() {
		g.commitRaw()
		return g.w.Write(p)
	}
	if g.buf = append(g.buf, p...); len(g.buf) >= gzipMinBytes {
		g.commitGzip()
	}
	return len(p), nil
}

func (g *gzipResponseWriter) Flush() {
	if !g.decided {
		g.commitRaw()
	} else if g.useGzip && g.gz != nil {
		_ = g.gz.Flush()
	}
	if f, ok := g.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	g.decided = true
	if h, ok := g.w.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijack unsupported")
}

func (g *gzipResponseWriter) close() {
	if !g.decided {
		g.commitRaw()
		return
	}
	if g.useGzip && g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipWriterPool.Put(g.gz)
		g.gz = nil
	}
}
