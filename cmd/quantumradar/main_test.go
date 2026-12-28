package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

func runCmd(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionAndUsage(t *testing.T) {
	if code, out, errOut := runCmd("version"); code != 0 || out != "dev\n" || errOut != "" {
		t.Fatalf("version: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := runCmd("version", "extra"); code != 2 || !strings.HasPrefix(errOut, "version takes no arguments\n\nusage:") {
		t.Fatalf("version with arguments: %d %q", code, errOut)
	}
	if code, _, errOut := runCmd(); code != 2 || !strings.HasPrefix(errOut, "usage:") {
		t.Fatalf("no command: %d %q", code, errOut)
	}
	if code, _, errOut := runCmd("serve"); code != 2 || !strings.HasPrefix(errOut, `unknown command "serve"`) {
		t.Fatalf("unknown command: %d %q", code, errOut)
	}
	if code, out, _ := runCmd("help"); code != 0 || !strings.Contains(out, "quantumradar doctor [serve flags]") {
		t.Fatalf("help: %d %q", code, out)
	}
}

// The checks themselves are tested in internal/doctor; here, how the
// command reports them: a healthy report exits 0, a failed one exits 1 with
// nothing more than the report, and bad flags exit 2.
func TestDoctorExitStatus(t *testing.T) {
	pool := pgtest.New(t)
	files := serveFiles(t, identitytest.New(t))
	healthy := append(append([]string{"doctor"}, files...), "-database-url", pool.Config().ConnString())
	if code, out, errOut := runCmd(healthy...); code != 0 || errOut != "" {
		t.Fatalf("healthy: %d %q %q", code, out, errOut)
	}
	bad := append(append([]string{"doctor"}, files...), "-database-url", "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if code, out, errOut := runCmd(bad...); code != 1 || errOut != "" ||
		!strings.Contains(out, "FAIL  database: cannot connect") || !strings.HasSuffix(out, "\n1 problem to fix.\n") {
		t.Fatalf("failing: %d %q %q", code, out, errOut)
	}
	code, out, errOut := runCmd("doctor", "-database-url", "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if code != 1 || errOut != "" || !strings.Contains(out, "FAIL  collector issuer: -issuer-chain and -issuer-key are required") ||
		!strings.Contains(out, "FAIL  database: cannot connect") {
		t.Fatalf("failing: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := runCmd("doctor", "-nonsense"); code != 2 || !strings.Contains(errOut, "invalid doctor arguments") {
		t.Fatalf("usage: %d %q", code, errOut)
	}
}

// serveFiles writes the PEM files the server reads and returns the flags
// that name them, as cmd/server's tests do.
func serveFiles(t *testing.T, pki *identitytest.PKI) []string {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(pki.ServerCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return []string{
		"-issuer-chain", write("issuer.pem", pki.IntermediatePEM),
		"-issuer-key", write("issuer.key", pki.IntermediateKey),
		"-tls-cert", write("tls.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.ServerCert.Certificate[0]})),
		"-tls-key", write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		"-client-ca", write("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.Root.Raw})),
	}
}
