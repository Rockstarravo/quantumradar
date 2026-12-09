package httpapi_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
)

func consoleServer(t *testing.T) *httptest.Server {
	t.Helper()
	assets := fstest.MapFS{
		"index.html":           {Data: []byte("<!doctype html><title>QuantumRadar</title>")},
		"assets/app-1a2b.js":   {Data: []byte("console.log(1)")},
		"assets/app-1a2b.css":  {Data: []byte("body{}")},
		"assets/notes.txt":     {Data: []byte("unknown type")},
		"assets/.hidden.js":    {Data: []byte("hidden")},
		"assets/deeper/x.js":   {Data: []byte("nested")},
		"secret.js":            {Data: []byte("outside assets")},
		"assets/directory.js":  {Mode: 0o755 | 1<<31},
		"assets/too-large.css": {Data: make([]byte, 8<<20+1)},
	}
	v := fakeVerifier{"viewer": {Subject: "v", Role: oidc.RoleViewer}}
	srv := httptest.NewTLSServer(httpapi.OperatorHandler(&fakeOperatorService{}, v, slog.New(slog.NewTextHandler(io.Discard, nil)),
		httpapi.DefaultLimits(nil), &httpapi.BrowserLogin{Flow: &fakeFlow{}, Origin: uiOrigin, Assets: assets}))
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, srv *httptest.Server, method, path string, headers ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestConsoleFilesAreServedWithTheirOwnPolicy(t *testing.T) {
	srv := consoleServer(t)
	for _, path := range []string{"/", "/index.html"} {
		resp, body := get(t, srv, http.MethodGet, path)
		h := resp.Header
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "QuantumRadar") || h.Get("Content-Type") != "text/html; charset=utf-8" ||
			h.Get("Cache-Control") != "no-cache" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cross-Origin-Opener-Policy") != "same-origin" {
			t.Fatalf("%s: %d %v", path, resp.StatusCode, h)
		}
		csp := h.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
			if !strings.Contains(csp, want) {
				t.Fatalf("%s: policy %q lacks %q", path, csp, want)
			}
		}
		if strings.Contains(csp, "unsafe") {
			t.Fatalf("%s: policy %q allows unsafe sources", path, csp)
		}
	}
	for path, ctype := range map[string]string{"/assets/app-1a2b.js": "text/javascript; charset=utf-8", "/assets/app-1a2b.css": "text/css; charset=utf-8"} {
		resp, _ := get(t, srv, http.MethodGet, path)
		h := resp.Header
		if resp.StatusCode != http.StatusOK || h.Get("Content-Type") != ctype || !strings.Contains(h.Get("Cache-Control"), "immutable") ||
			h.Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
			t.Fatalf("%s: %d %v", path, resp.StatusCode, h)
		}
	}
	if resp, body := get(t, srv, http.MethodHead, "/"); resp.StatusCode != http.StatusOK || body != "" {
		t.Fatalf("HEAD: %d %q", resp.StatusCode, body)
	}
}

func TestConsoleServesNothingElse(t *testing.T) {
	srv := consoleServer(t)
	for _, path := range []string{
		"/assets/notes.txt", "/assets/.hidden.js", "/assets/deeper/x.js", "/secret.js", "/assets/missing.js",
		"/assets/", "/assets/directory.js", "/assets/too-large.css", "/assets/../secret.js", "/assets/%2e%2e/secret.js",
		"/assets//app-1a2b.js", "/index.html?x=1", "/favicon.ico",
	} {
		resp, body := get(t, srv, http.MethodGet, path)
		if resp.StatusCode == http.StatusOK || strings.Contains(body, "outside assets") || strings.Contains(body, "nested") || strings.Contains(body, "hidden") {
			t.Errorf("%s: %d %q", path, resp.StatusCode, body)
		}
	}
	// Writes to console paths and every API route still need credentials.
	if resp, _ := get(t, srv, http.MethodPost, "/"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /: %d", resp.StatusCode)
	}
	if resp, _ := get(t, srv, http.MethodGet, "/v1/coverage"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("API without credentials: %d", resp.StatusCode)
	}
	if resp, _ := get(t, srv, http.MethodGet, "/v1/coverage", "Authorization", "Bearer viewer"); resp.StatusCode != http.StatusOK ||
		resp.Header.Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
		t.Fatalf("API with credentials: %d %v", resp.StatusCode, resp.Header)
	}
}

func TestConsoleIsOffWithoutAssets(t *testing.T) {
	srv := operatorServer(t, &fakeOperatorService{})
	if r := call(t, srv, http.MethodGet, "/"); r.status != http.StatusUnauthorized {
		t.Fatalf("/ without a console: %d", r.status)
	}
}
