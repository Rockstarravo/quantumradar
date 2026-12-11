package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

func TestAdminCommandsRegisterScopeAndEnroll(t *testing.T) {
	pool := pgtest.New(t)
	url := pool.Config().ConnString()
	ctx := context.Background()
	asset := "aaaaaaaa-0000-4000-8000-000000000001"
	steps := [][]string{
		{"admin", "register-asset", "-database-url", url, "-id", asset, "-kind", "host", "-namespace", "site", "-external-id", "h1", "-display", "h1"},
		{"admin", "put-scope", "-database-url", url, "-asset", asset, "-scope", "bbbbbbbb-0000-4000-8000-000000000001", "-revision", "1", "-detectors", "x509,dpkg", "-selectors", "root"},
	}
	for _, args := range steps {
		var out, errOut bytes.Buffer
		if code := run(ctx, args, &out, &errOut); code != 0 {
			t.Fatalf("%v: exit %d: %s", args[:2], code, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run(ctx, []string{"admin", "create-enrollment", "-database-url", url, "-asset", asset}, &out, &errOut); code != 0 {
		t.Fatalf("create-enrollment: %d %s", code, errOut.String())
	}
	var grant map[string]string
	if err := json.Unmarshal(out.Bytes(), &grant); err != nil || len(grant["authorization"]) < 40 || grant["enrollmentId"] == "" {
		t.Fatalf("grant output %q: %v", out.String(), err)
	}
	var stored int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_event WHERE principal_kind = 'local_admin'`).Scan(&stored); err != nil || stored != 3 {
		t.Fatalf("audit events %d: %v", stored, err)
	}
	errOut.Reset()
	if code := run(ctx, []string{"admin", "collector-status", "-database-url", url, "-collector", "cccccccc-0000-4000-8000-000000000001", "-status", "revoked"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "collector_not_found") {
		t.Fatalf("unknown collector: %d %s", code, errOut.String())
	}
	errOut.Reset()
	if code := run(ctx, []string{"admin", "retry-projection", "-database-url", url, "-scan", "cccccccc-0000-4000-8000-000000000001"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "projection_not_failed") {
		t.Fatalf("retry of a projection that has not failed: %d %s", code, errOut.String())
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"admin"}, {"serve", "-tls-cert", "x"}, {"serve", "-oidc-issuer", "https://idp.test/realms/qr"}, {"admin", "register-asset", "-nope"},
		{"serve", "-oidc-client-id", "quantumradar-web"},
		{"serve", "-oidc-client-id", "w", "-oidc-client-secret-file", "f", "-public-origin", "https://qr.test"}, // without the verifier flags
		{"serve", "-web-root", "/srv/console"},                                                                  // without browser login
		{"serve", "-oidc-token-url", "https://keycloak:8843/token"},                                             // without browser login
	} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestTokenURLNeedsBrowserLogin(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"serve", "-oidc-token-url", "https://keycloak:8843/token"}, &out, &errOut); code != 2 ||
		!strings.Contains(errOut.String(), "-oidc-token-url need browser login") {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
}

func TestBrowserLoginConfiguration(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good", "s3cret\n", 0o600)
	const issuer, origin = "https://idp.test/realms/qr", "https://qr.test:10443"
	b, err := newBrowserLogin(issuer, "quantumradar-web", good, origin, "", http.DefaultClient)
	if err != nil || b.Origin != origin {
		t.Fatalf("valid configuration: %v", err)
	}
	for name, secretFile := range map[string]string{
		"group readable": write("group", "s3cret", 0o640),
		"world readable": write("world", "s3cret", 0o604),
		"empty":          write("empty", "\n", 0o600),
		"two words":      write("two", "s3cret other", 0o600),
		"too long":       write("long", strings.Repeat("s", maxClientSecretBytes+1), 0o600),
		"missing":        filepath.Join(dir, "missing"),
		"directory":      dir,
	} {
		if _, err := newBrowserLogin(issuer, "quantumradar-web", secretFile, origin, "", http.DefaultClient); err == nil {
			t.Errorf("%s secret file accepted", name)
		}
	}
	if _, err := newBrowserLogin(issuer, "quantumradar-web", good, origin, "http://idp.internal/token", http.DefaultClient); err == nil {
		t.Error("a plain-http token URL was accepted")
	}
	if _, err := newBrowserLogin(issuer, "quantumradar-web", good, origin, "https://keycloak:8843/realms/qr/protocol/openid-connect/token", http.DefaultClient); err != nil {
		t.Errorf("token URL: %v", err)
	}
	for _, o := range []string{"http://qr.test", "https://qr.test/", "https://qr.test/ui", "https://u@qr.test", "qr.test", "https://qr.test?x=1"} {
		if _, err := newBrowserLogin(issuer, "quantumradar-web", good, o, "", http.DefaultClient); err == nil {
			t.Errorf("origin %q accepted", o)
		}
	}
}

func TestConsoleAssets(t *testing.T) {
	dir := t.TempDir()
	if _, err := consoleAssets(dir); err == nil {
		t.Fatal("a directory without index.html was accepted")
	}
	if err := os.Mkdir(filepath.Join(dir, "index.html"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := consoleAssets(dir); err == nil {
		t.Fatal("a directory named index.html was accepted")
	}
	built := t.TempDir()
	if err := os.WriteFile(filepath.Join(built, "index.html"), []byte("<!doctype html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := consoleAssets("relative/dist"); err == nil {
		t.Fatal("a relative directory was accepted")
	}
	assets, err := consoleAssets(built)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := fs.ReadFile(assets, "index.html"); err != nil || string(data) != "<!doctype html>" {
		t.Fatalf("index.html: %q %v", data, err)
	}
}
