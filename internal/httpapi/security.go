package httpapi

import (
	"net/http"
	"strings"
	"time"
)

// permissionsPolicy turns off browser features the console never uses, so
// a script that somehow ran in its origin could not reach them either.
// Clipboard writing stays on for copy buttons.
const permissionsPolicy = "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), " +
	"fullscreen=(), geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), " +
	"midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), " +
	"usb=(), xr-spatial-tracking=()"

// securityTxtPath is where RFC 9116 places a site's security contact.
const securityTxtPath = "/.well-known/security.txt"

// securityTxtValidity is how far ahead the Expires field points. RFC 9116
// asks for less than a year; the file is rendered per request, so it
// never goes stale on a long-running server.
const securityTxtValidity = 180 * 24 * time.Hour

// securityTxtNow is the clock for the Expires field; tests replace it.
var securityTxtNow = time.Now

// securityTxt says how to report a vulnerability in this software. It
// names the project, not the deployment, and says so.
func securityTxt(now time.Time) string {
	expires := now.UTC().Add(securityTxtValidity).Truncate(24 * time.Hour)
	return strings.Join([]string{
		"# Vulnerabilities in the QuantumRadar software. For problems with this",
		"# deployment, contact the people who run it.",
		"Contact: https://github.com/Rockstarravo/quantumradar/security/advisories/new",
		"Policy: https://github.com/Rockstarravo/quantumradar/blob/main/SECURITY.md",
		"Preferred-Languages: en",
		"Expires: " + expires.Format(time.RFC3339),
		"",
	}, "\n")
}

// serveSecurityTxt serves the security contact to anyone, before
// authentication: it holds nothing about the deployment.
func serveSecurityTxt(w http.ResponseWriter, r *http.Request, id string) {
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.URL.RawQuery != "" {
		writeError(w, http.StatusNotFound, "not_found", id)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "public, max-age=86400")
	// The server drops the body of a HEAD reply.
	_, _ = w.Write([]byte(securityTxt(securityTxtNow())))
}
