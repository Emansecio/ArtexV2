package egress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func TestDecodeWAFBodyPreviewFormats(t *testing.T) {
	plain := []byte("<html><title>Attention Required! | Cloudflare</title></html>")

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(plain)
	_ = gw.Close()
	if got := DecodeWAFBodyPreview(http.Header{"Content-Encoding": {"gzip"}}, gzBuf.Bytes()); !bytes.Equal(got, plain) {
		t.Fatalf("gzip decode = %q, want %q", got, plain)
	}

	var zlibBuf bytes.Buffer
	zw := zlib.NewWriter(&zlibBuf)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	if got := DecodeWAFBodyPreview(http.Header{"Content-Encoding": {"deflate"}}, zlibBuf.Bytes()); !bytes.Equal(got, plain) {
		t.Fatalf("zlib deflate decode = %q, want %q", got, plain)
	}

	var rawFlateBuf bytes.Buffer
	fw, _ := flate.NewWriter(&rawFlateBuf, flate.DefaultCompression)
	_, _ = fw.Write(plain)
	_ = fw.Close()
	if got := DecodeWAFBodyPreview(http.Header{"Content-Encoding": {"deflate"}}, rawFlateBuf.Bytes()); !bytes.Equal(got, plain) {
		t.Fatalf("raw deflate decode = %q, want %q", got, plain)
	}

	var brBuf bytes.Buffer
	bw := brotli.NewWriter(&brBuf)
	_, _ = bw.Write(plain)
	_ = bw.Close()
	if got := DecodeWAFBodyPreview(http.Header{"Content-Encoding": {"br"}}, brBuf.Bytes()); !bytes.Equal(got, plain) {
		t.Fatalf("br decode = %q, want %q", got, plain)
	}

	var zstBuf bytes.Buffer
	zsw, _ := zstd.NewWriter(&zstBuf)
	_, _ = zsw.Write(plain)
	_ = zsw.Close()
	if got := DecodeWAFBodyPreview(http.Header{"Content-Encoding": {"zstd"}}, zstBuf.Bytes()); !bytes.Equal(got, plain) {
		t.Fatalf("zstd decode = %q, want %q", got, plain)
	}
}

func TestEgressTransportDecodesCompressedWAFBodyAndPreservesStream(t *testing.T) {
	t.Setenv("ARTEX_EGRESS_ADAPTIVE", "1")
	prev := CurrentProfile()
	t.Cleanup(func() { SetProfile(prev) })
	SetProfile(Profile{Name: "test", RPS: 100, Burst: 10, MaxPerHost: 4, MaxGlobal: 16})
	Current().SetAIMDCooldownForTest(0)

	plain := []byte("<html><title>Attention Required! | Cloudflare</title></html>")
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(plain)
	_ = gw.Close()
	compressed := gzBuf.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(compressed)
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: Current().Transport("active", &http.Transport{DisableCompression: true}),
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(srv.URL + "/waf")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if !bytes.Equal(gotBody, compressed) {
		t.Fatalf("caller body altered: got %d bytes, want %d bytes", len(gotBody), len(compressed))
	}
	host := HostKey(resp.Request.URL)
	if got := Current().HostLimit(host); got != 2 {
		t.Fatalf("HostLimit(%s) = %d, want 2 after compressed Cloudflare 403", host, got)
	}
	var vendor string
	for _, h := range Current().Snapshot() {
		if h.Host == host {
			vendor = h.WAFVendor
		}
	}
	if vendor != "cloudflare" {
		t.Fatalf("WAFVendor = %q, want cloudflare", vendor)
	}
}
