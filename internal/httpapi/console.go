package httpapi

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// consoleCSP lets the console run its own scripts and styles and talk to
// this origin only. Nothing inline runs, nothing is framed, and forms may
// post only here.
const consoleCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// maxConsoleFile bounds one console file in memory.
const maxConsoleFile = 8 << 20

var consoleTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".ico":   "image/x-icon",
	".woff2": "font/woff2",
}

// consolePath reports whether a request is for the console's files: the
// page itself, or a file directly under /assets/. Everything else,
// including /v1/ and /auth/, goes to the API.
func consolePath(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := r.URL.Path
	return p == "/" || p == "/index.html" || strings.HasPrefix(p, "/assets/")
}

// serveConsole serves one console file. Only index.html and regular files
// directly under assets/ with a known type are served; anything else is
// the API's JSON 404. Built asset names carry a content hash, so they are
// cached for good; the page is revalidated on every load.
func serveConsole(w http.ResponseWriter, r *http.Request, assets fs.FS, id string) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	dir, base := path.Split(name)
	ctype, known := consoleTypes[path.Ext(base)]
	if !fs.ValidPath(name) || (name != "index.html" && dir != "assets/") || base == "" || strings.HasPrefix(base, ".") || !known || r.URL.RawQuery != "" {
		writeError(w, http.StatusNotFound, "not_found", id)
		return
	}
	data, ok := readConsoleFile(assets, name)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", id)
		return
	}
	h := w.Header()
	h.Set("Content-Type", ctype)
	if name == "index.html" {
		h.Set("Content-Security-Policy", consoleCSP)
		h.Set("Cache-Control", "no-cache")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
	} else {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}

func readConsoleFile(assets fs.FS, name string) ([]byte, bool) {
	f, err := assets.Open(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxConsoleFile {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConsoleFile+1))
	if err != nil || len(data) > maxConsoleFile {
		return nil, false
	}
	return data, true
}
