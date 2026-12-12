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
	"syscall"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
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
		{"serve", "-collector-host", "qr.test"},                                                                 // without browser login
		{"serve", "-collector-release", "v1.0.0"},                                                               // without browser login
	} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestTokenURLAndInstallSettingsNeedBrowserLogin(t *testing.T) {
	for _, flag := range []string{"-oidc-token-url", "-collector-host", "-collector-ca", "-collector-release"} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), []string{"serve", flag, "x"}, &out, &errOut); code != 2 ||
			!strings.Contains(errOut.String(), "need browser login") {
			t.Fatalf("%s: exit %d: %s", flag, code, errOut.String())
		}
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

func TestInstallSettings(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cert := string(identitytest.New(t).IntermediatePEM)
	got, err := installSettings("https://qr.test:10443", "", "", "")
	if err != nil || got != (httpapi.InstallSettings{Server: "qr.test"}) {
		t.Fatalf("defaults: %+v %v", got, err)
	}
	got, err = installSettings("https://[::1]:10443", "", "", "")
	if err != nil || got.Server != "[::1]" {
		t.Fatalf("IPv6 origin: %+v %v", got, err)
	}
	// Text around the certificates is dropped, not passed on.
	got, err = installSettings("https://qr.test", "collectors.qr.test", write("ca.pem", "comment\n"+cert+cert), "v1.2.3")
	if err != nil || got.Server != "collectors.qr.test" || got.Release != "v1.2.3" || got.CA != cert+cert {
		t.Fatalf("all set: %+v %v", got, err)
	}
	key := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	// A block that parses as a certificate but is labelled otherwise.
	relabelled := strings.ReplaceAll(cert, "CERTIFICATE", "PRIVATE KEY")
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][3]string{
		"host with port":   {"qr.test:8443", "", ""},
		"host with a path": {"qr.test/x", "", ""},
		"host with spaces": {"qr test", "", ""},
		"release":          {"", "", "1.2.3"},
		"release suffix":   {"", "", "v1.2.3-rc1"},
		"missing CA":       {"", filepath.Join(dir, "missing"), ""},
		"CA directory":     {"", dir, ""},
		"CA with a key":    {"", write("key.pem", cert+key), ""},
		"CA relabelled":    {"", write("relabelled.pem", cert+relabelled), ""},
		"CA from a pipe":   {"", fifo, ""},
		"CA trailing junk": {"", write("junk.pem", cert+"junk"), ""},
		"CA bad DER":       {"", write("bad.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), ""},
		"CA empty":         {"", write("empty.pem", ""), ""},
		"CA too large":     {"", write("large.pem", cert+strings.Repeat(" ", maxCollectorCABytes)), ""},
	} {
		if _, err := installSettings("https://qr.test", args[0], args[1], args[2]); err == nil {
			t.Errorf("%s accepted", name)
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

// The doctor's checks are tested in internal/doctor; here, how the server
// command reports them: a healthy report exits 0, a failed one exits 1 with
// nothing more than the report, and bad flags are a usage error.
func TestDoctorExitStatus(t *testing.T) {
	pool := pgtest.New(t)
	files := serveFiles(t, identitytest.New(t))
	var stdout, stderr bytes.Buffer
	args := append(append([]string{"doctor"}, files...), "-database-url", pool.Config().ConnString())
	if code := run(context.Background(), args, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("healthy: %d %q %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	bad := append(append([]string{"doctor"}, files...), "-database-url", "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if code := run(context.Background(), bad, &stdout, &stderr); code != 1 || stderr.Len() != 0 ||
		!strings.Contains(stdout.String(), "FAIL  database: cannot connect") || !strings.HasSuffix(stdout.String(), "\n1 problem to fix.\n") {
		t.Fatalf("failing: %d %q %q", code, stdout.String(), stderr.String())
	}
	if code := run(context.Background(), []string{"doctor", "-nonsense"}, &stdout, &stderr); code != 2 ||
		!strings.Contains(stderr.String(), "invalid doctor arguments") {
		t.Fatalf("usage: %d %q", code, stderr.String())
	}
}
