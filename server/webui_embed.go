//go:build embedui

package server

import (
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

func embeddedAssetETag(fsys fs.FS, resolvedName string) string {
	f, err := fsys.Open(resolvedName)
	if err != nil {
		ver := BuildVersion
		if ver == "" {
			ver = "dev"
		}
		return `W/"` + ver + `"`
	}
	defer f.Close()
	h := sha256.New()
	_, _ = io.Copy(h, f)
	return `W/"` + hex.EncodeToString(h.Sum(nil)[:8]) + `"`
}

//go:embed all:webui/dist
var webuiDist embed.FS

func (s *Server) webuiHandler() http.Handler {
	root, err := fs.Sub(webuiDist, "webui/dist")
	if err != nil {
		panic(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		for _, cand := range []string{p, p + "/index.html", p + ".html"} {
			if serveFileIfExists(w, r, root, cand) {
				return
			}
		}
		serveFileIfExists(w, r, root, "index.html")
	})
}

func acceptsEncoding(r *http.Request, enc string) bool {
	return strings.Contains(r.Header.Get("Accept-Encoding"), enc)
}

func openRegular(fsys fs.FS, name string) (fs.File, bool) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, false
	}
	if st, err := f.Stat(); err != nil || st.IsDir() {
		_ = f.Close()
		return nil, false
	}
	return f, true
}

func serveFileIfExists(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) bool {
	var (
		f                      fs.File
		resolvedName, encoding string
		gunzip, ok             bool
	)
	if acceptsEncoding(r, "br") {
		if f, ok = openRegular(fsys, name+".br"); ok {
			resolvedName, encoding = name+".br", "br"
		}
	}
	if !ok && acceptsEncoding(r, "gzip") {
		if f, ok = openRegular(fsys, name+".gz"); ok {
			resolvedName, encoding = name+".gz", "gzip"
		}
	}
	if !ok {
		if f, ok = openRegular(fsys, name); ok {
			resolvedName = name
		} else if f, ok = openRegular(fsys, name+".gz"); ok {
			resolvedName, gunzip = name+".gz", true
		}
	}
	if !ok {
		return false
	}
	defer f.Close()
	if strings.HasPrefix(name, "_next/static/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		etag := embeddedAssetETag(fsys, resolvedName)
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", etag)
		if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, etag) {
			w.WriteHeader(http.StatusNotModified)
			return true
		}
	}
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if encoding != "" {
		w.Header().Add("Vary", "Accept-Encoding")
		w.Header().Set("Content-Encoding", encoding)
	} else if gunzip {
		w.Header().Add("Vary", "Accept-Encoding")
		zr, err := gzip.NewReader(f)
		if err != nil {
			http.Error(w, "corrupt embedded asset", http.StatusInternalServerError)
			return true
		}
		defer zr.Close()
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, zr)
		return true
	}
	if rs, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, path.Base(name), time.Time{}, rs)
		return true
	}
	http.ServeFileFS(w, r, fsys, name)
	return true
}
