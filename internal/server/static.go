package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// staticHandler serves the embedded single-page dashboard. Asset URLs in
// index.html carry a version query string, so assets can be cached
// aggressively while index.html is always revalidated.
func (s *Server) staticHandler() http.Handler {
	index, err := fs.ReadFile(s.Static, "index.html")
	if err != nil {
		s.Log.Error("dashboard index.html missing from embedded assets", "err", err)
	}
	index = bytes.ReplaceAll(index, []byte("{{VERSION}}"), []byte(assetHash(s.Static)))
	files := http.FileServerFS(s.Static)
	started := time.Now()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean("/" + r.URL.Path)
		if p == "/" || p == "/index.html" {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeContent(w, r, "index.html", started, bytes.NewReader(index))
			return
		}
		if _, err := fs.Stat(s.Static, strings.TrimPrefix(p, "/")); err != nil {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("v") != "" {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
		files.ServeHTTP(w, r)
	})
}

// assetHash fingerprints the embedded assets so cache-busting works for
// every build, including development builds that share a version string.
func assetHash(fsys fs.FS) string {
	h := sha256.New()
	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err == nil {
			h.Write([]byte(p))
			h.Write(b)
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:12]
}
