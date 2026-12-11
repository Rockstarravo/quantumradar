package httpapi_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/httpapi"
)

func TestOperatorResponsesCarryTransportAndFeaturePolicies(t *testing.T) {
	srv := consoleServer(t)
	// The page, an asset, an API refusal and security.txt all carry them.
	for _, path := range []string{"/", "/assets/app-1a2b.js", "/v1/coverage", "/.well-known/security.txt"} {
		resp, _ := get(t, srv, http.MethodGet, path)
		h := resp.Header
		if h.Get("Strict-Transport-Security") != "max-age=31536000" {
			t.Fatalf("%s: HSTS %q", path, h.Get("Strict-Transport-Security"))
		}
		pp := h.Get("Permissions-Policy")
		for _, off := range []string{"camera=()", "microphone=()", "geolocation=()", "payment=()", "usb=()"} {
			if !strings.Contains(pp, off) {
				t.Fatalf("%s: Permissions-Policy %q leaves %s on", path, pp, off)
			}
		}
		if strings.Contains(pp, "clipboard-write") {
			t.Fatalf("%s: Permissions-Policy %q blocks copy buttons", path, pp)
		}
	}
}

func TestSecurityTxtNamesTheProjectContact(t *testing.T) {
	now := time.Date(2026, 12, 11, 21, 30, 0, 0, time.FixedZone("x", 3600))
	defer httpapi.SetSecurityTxtNow(func() time.Time { return now })()
	srv := consoleServer(t)

	resp, body := get(t, srv, http.MethodGet, "/.well-known/security.txt")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("security.txt: %d %v", resp.StatusCode, resp.Header)
	}
	for _, want := range []string{
		"\nContact: https://github.com/Rockstarravo/quantumradar/security/advisories/new\n",
		"\nPolicy: https://github.com/Rockstarravo/quantumradar/blob/main/SECURITY.md\n",
		"\nExpires: 2027-06-09T00:00:00Z\n",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("security.txt lacks %q:\n%s", want, body)
		}
	}
	// RFC 9116: Expires is required, unique, and less than a year away.
	if strings.Count(body, "Expires:") != 1 || strings.Count(body, "Contact:") < 1 {
		t.Fatalf("security.txt fields:\n%s", body)
	}

	if resp, body := get(t, srv, http.MethodHead, "/.well-known/security.txt"); resp.StatusCode != http.StatusOK || body != "" {
		t.Fatalf("HEAD: %d %q", resp.StatusCode, body)
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/.well-known/security.txt"},
		{http.MethodGet, "/.well-known/security.txt?x=1"},
		{http.MethodGet, "/.well-known/other.txt"},
	} {
		resp, _ := get(t, srv, c.method, c.path)
		if c.path == "/.well-known/other.txt" {
			// Not a public file: it goes through authentication first.
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s %s: %d", c.method, c.path, resp.StatusCode)
			}
			continue
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s: %d", c.method, c.path, resp.StatusCode)
		}
	}
}
