package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

// serveFiles writes the PEM files serve reads and returns its base flags.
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

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// lockedBuffer collects serve's log output from its goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestServeStartsListenersAndShutsDownCleanly(t *testing.T) {
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	enroll, collector := freeAddr(t), freeAddr(t)
	args := append(serveFiles(t, pki), "-database-url", pool.Config().ConnString(), "-enroll-addr", enroll, "-collector-addr", collector)

	ctx, cancel := context.WithCancel(context.Background())
	var logs lockedBuffer
	done := make(chan error, 1)
	go func() { done <- serve(ctx, args, &logs) }()

	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pki.RootPool, MinVersion: tls.VersionTLS13}}}
	var resp *http.Response
	var err error
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if resp, err = client.Post("https://"+enroll+"/v1/collectors/enroll", "application/json", strings.NewReader(`{}`)); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("enrollment listener never answered: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("enrollment with an empty body: %d", resp.StatusCode)
	}
	// The collector listener demands a client certificate at the handshake.
	if _, err := client.Get("https://" + collector + "/v1/collector/plans"); err == nil {
		t.Fatal("collector listener served a request without a client certificate")
	}
	if !strings.Contains(logs.String(), `"msg":"listening"`) {
		t.Fatalf("no listening log: %s", logs.String())
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve after cancel: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("serve did not stop after cancellation")
	}
}

func TestServeReportsAListenerThatCannotStart(t *testing.T) {
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	args := append(serveFiles(t, pki), "-database-url", pool.Config().ConnString(), "-enroll-addr", busy.Addr().String(), "-collector-addr", freeAddr(t))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := serve(ctx, args, discard{}); err == nil || ctx.Err() != nil {
		t.Fatalf("serve with a taken port: %v", err)
	}
}

func TestServeRefusesBadInputs(t *testing.T) {
	pki := identitytest.New(t)
	base := serveFiles(t, pki)
	with := func(flag, value string) []string {
		out := append([]string(nil), base...)
		for i := 0; i+1 < len(out); i += 2 {
			if out[i] == flag {
				out[i+1] = value
				return out
			}
		}
		return append(out, flag, value)
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"missing chain":   with("-issuer-chain", "/nonexistent"),
		"missing key":     with("-issuer-key", "/nonexistent"),
		"bad issuer":      with("-issuer-chain", empty),
		"bad tls":         with("-tls-cert", empty),
		"missing CA":      with("-client-ca", "/nonexistent"),
		"empty CA":        with("-client-ca", empty),
		"missing OIDC CA": append(with("-oidc-ca", "/nonexistent"), "-oidc-issuer", "https://kc", "-oidc-audience", "a", "-oidc-jwks-url", "https://kc/certs"),
		"no database url": append(base, "-database-url", ""),
	} {
		t.Setenv("QR_DATABASE_URL", "")
		if err := serve(context.Background(), args, discard{}); err == nil {
			t.Errorf("%s: serve accepted bad input", name)
		}
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func TestOIDCHTTPClientTrustsOnlyItsRootsAndNeverRedirects(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://elsewhere.invalid/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	plain, err := oidcHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Get(srv.URL); err == nil {
		t.Fatal("a server outside the trusted roots was accepted")
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	trusted, err := oidcHTTPClient(caFile)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := trusted.Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect was followed: %d", resp.StatusCode)
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(bad, []byte("nope"), 0o600)
	if _, err := oidcHTTPClient(bad); err == nil {
		t.Fatal("CA bundle without certificates accepted")
	}
	if _, err := oidcHTTPClient(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing CA bundle accepted")
	}
}
