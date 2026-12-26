package doctor

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

func runDoctor(t *testing.T, now time.Time, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := Run(context.Background(), args, &out, now)
	return out.String(), err
}

// flag returns the value after name in args.
func flagValue(args []string, name string) string {
	for i := range args {
		if args[i] == name {
			return args[i+1]
		}
	}
	return ""
}

func TestDoctorReportsAHealthyServer(t *testing.T) {
	pool := pgtest.New(t)
	files := serveFiles(t, identitytest.New(t))
	args := append(slices.Clone(files), "-database-url", pool.Config().ConnString(), "-worker=false")

	// The test server certificate lives a day, so it is reported as due.
	out, err := runDoctor(t, time.Now(), args...)
	want := []string{
		"ok    collector issuer: valid until ",
		"warn  TLS certificate: expires on ",
		"ok    client CA: trusts the collector issuer",
		"ok    database: connected, schema version ",
		"ok    worker: keeping up",
		"ok    collectors: none yet; add a host in the console (Fleet)",
		"ok    sign-in: not configured; the console and operator API are off",
		"",
		"Healthy, with 1 warning.",
	}
	got := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if err != nil || len(got) != len(want) {
		t.Fatalf("healthy: %v %q", err, out)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Fatalf("line %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestDoctorFindsCertificateProblems(t *testing.T) {
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	files := serveFiles(t, pki)
	args := append(slices.Clone(files), "-database-url", pool.Config().ConnString())

	out, err := runDoctor(t, time.Now().Add(48*time.Hour), args...)
	if err != ErrFailed || !strings.Contains(out, "FAIL  TLS certificate: expired on ") || !strings.HasSuffix(out, "\n1 problem to fix.\n") {
		t.Fatalf("expired: %v %q", err, out)
	}
	out, _ = runDoctor(t, time.Now().Add(-48*time.Hour), args...)
	if !strings.Contains(out, "FAIL  TLS certificate: not valid until ") || !strings.Contains(out, "FAIL  collector issuer: not valid until ") {
		t.Fatalf("clock behind: %q", out)
	}
	if out, _ = runDoctor(t, time.Now(), args...); !strings.Contains(out, "warn  TLS certificate: expires on ") || !strings.Contains(out, ", within a day; replace it soon") {
		t.Fatalf("TLS due: %q", out)
	}
	out, _ = runDoctor(t, time.Now().Add(179*24*time.Hour-30*time.Minute), args...)
	if !strings.Contains(out, ", in 1 day; replace it soon") {
		t.Fatalf("one day: %q", out)
	}
	out, _ = runDoctor(t, time.Now().Add(170*24*time.Hour), args...)
	if !strings.Contains(out, "warn  collector issuer: expires on ") || !strings.Contains(out, "in 9 days") {
		t.Fatalf("issuer due: %q", out)
	}

	// A client CA from another root would turn every collector away.
	other := filepath.Join(t.TempDir(), "other.pem")
	if err := os.WriteFile(other, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identitytest.New(t).Root.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	mismatched := append(append([]string{}, args...), "-client-ca", other)
	out, err = runDoctor(t, time.Now(), mismatched...)
	if err != ErrFailed || !strings.Contains(out, "FAIL  client CA: does not trust the collector issuer") {
		t.Fatalf("mismatched client CA: %v %q", err, out)
	}

	// Keys others can read are worth a warning.
	for _, name := range []string{"-issuer-key", "-tls-key"} {
		if err := os.Chmod(flagValue(files, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, _ = runDoctor(t, time.Now(), args...)
	if !strings.Contains(out, "warn  collector issuer: the key file can be read by group or others") ||
		!strings.Contains(out, "warn  TLS certificate: the key file can be read by group or others") {
		t.Fatalf("open keys: %q", out)
	}

	// Files that are missing or do not belong together.
	broken := []string{"-issuer-chain", flagValue(files, "-tls-cert"), "-issuer-key", flagValue(files, "-issuer-key"),
		"-tls-cert", flagValue(files, "-tls-cert"), "-tls-key", flagValue(files, "-issuer-key"), "-client-ca", filepath.Join(t.TempDir(), "none"),
		"-database-url", pool.Config().ConnString()}
	out, _ = runDoctor(t, time.Now(), broken...)
	for _, line := range []string{"FAIL  collector issuer: the chain and key do not make an issuer", "FAIL  TLS certificate: the certificate and key cannot be loaded together",
		"FAIL  client CA: cannot read -client-ca"} {
		if !strings.Contains(out, line) {
			t.Fatalf("broken files: missing %q in %q", line, out)
		}
	}
	out, _ = runDoctor(t, time.Now(), "-database-url", pool.Config().ConnString())
	for _, line := range []string{"FAIL  collector issuer: -issuer-chain and -issuer-key are required", "FAIL  TLS certificate: -tls-cert and -tls-key are required",
		"FAIL  client CA: -client-ca is required"} {
		if !strings.Contains(out, line) {
			t.Fatalf("no files: missing %q in %q", line, out)
		}
	}
}

func TestDoctorReadsTheDatabaseWithoutChangingIt(t *testing.T) {
	files := serveFiles(t, identitytest.New(t))

	empty := pgtest.Empty(t)
	out, err := runDoctor(t, time.Now(), append(files, "-database-url", empty.Config().ConnString())...)
	if err != nil || !strings.Contains(out, "warn  database: schema version 0 of ") || strings.Contains(out, "worker:") {
		t.Fatalf("unmigrated: %v %q", err, out)
	}
	var migrated bool
	if err := empty.QueryRow(context.Background(), "SELECT to_regclass('schema_migration') IS NOT NULL").Scan(&migrated); err != nil || migrated {
		t.Fatalf("doctor migrated the database: %v %v", migrated, err)
	}

	pool := pgtest.New(t)
	args := append(slices.Clone(files), "-database-url", pool.Config().ConnString())
	ctx := context.Background()
	now := time.Now()
	if _, err := pool.Exec(ctx, `INSERT INTO job (id, kind, dedupe_key, state, attempts, next_attempt_at, created_at) VALUES
		('00000000-0000-4000-8000-000000000001', 'project_scan', 'a', 'pending', 0, $1, $1),
		('00000000-0000-4000-8000-000000000002', 'project_scan', 'b', 'pending', 0, $2, $2),
		('00000000-0000-4000-8000-000000000003', 'project_scan', 'c', 'failed', 5, $2, $2),
		('00000000-0000-4000-8000-000000000004', 'project_scan', 'd', 'pending', 0, $3, $3)`,
		now.Add(-10*time.Minute), now, now.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO collector (id, status, version, last_heartbeat, created_at) VALUES
		('00000000-0000-4000-8000-0000000000a1', 'active', '1', $1, $1),
		('00000000-0000-4000-8000-0000000000a2', 'active', '1', $2, $2),
		('00000000-0000-4000-8000-0000000000a3', 'active', '1', NULL, $1),
		('00000000-0000-4000-8000-0000000000a4', 'revoked', '1', NULL, $2)`,
		now, now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	out, err = runDoctor(t, now, args...)
	for _, line := range []string{
		"warn  worker: 1 job waiting for more than 5 minutes; check that the worker is running",
		"warn  findings: 1 scan could not update the findings; retry them from the scan's page in the console",
		"warn  collectors: 1 collector not heard from in a day: collector 00000000. Open Collectors in the console.",
		"warn  collectors: 1 collector enrolled but never reported: collector 00000000. Open Collectors in the console.",
	} {
		if err != nil || !strings.Contains(out, line) {
			t.Fatalf("missing %q: %v %q", line, err, out)
		}
	}
	if _, err := pool.Exec(ctx, "DELETE FROM job"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE collector SET last_heartbeat = $1", now); err != nil {
		t.Fatal(err)
	}
	out, _ = runDoctor(t, now, args...)
	if !strings.Contains(out, "ok    worker: keeping up") || strings.Contains(out, "findings:") ||
		!strings.Contains(out, "ok    collectors: 3 active, all heard from in the last 30 minutes with nothing stuck") {
		t.Fatalf("all well: %q", out)
	}

	if _, err := pool.Exec(ctx, "INSERT INTO schema_migration (version, name) VALUES (9999, 'future')"); err != nil {
		t.Fatal(err)
	}
	out, err = runDoctor(t, now, args...)
	if err != ErrFailed || !strings.Contains(out, "FAIL  database: schema version 9999 is newer than this server") {
		t.Fatalf("newer schema: %v %q", err, out)
	}

	t.Setenv("QR_DATABASE_URL", "")
	t.Setenv("QR_DATABASE_URL_FILE", "")
	if out, _ = runDoctor(t, now, files...); !strings.Contains(out, "FAIL  database: no URL") {
		t.Fatalf("no URL: %q", out)
	}
	if out, _ = runDoctor(t, now, append(files, "-database-url", "::nonsense")...); !strings.Contains(out, "FAIL  database: the URL is not valid") {
		t.Fatalf("bad URL: %q", out)
	}
}

func TestDoctorAsksKeycloakForItsKeys(t *testing.T) {
	pool := pgtest.New(t)
	keys := `{"keys":[{"kty":"EC"}]}`
	jwks := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(keys)) }))
	t.Cleanup(jwks.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "keycloak-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: jwks.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := append(serveFiles(t, identitytest.New(t)), "-database-url", pool.Config().ConnString(),
		"-oidc-issuer", "https://kc.example/realms/qr", "-oidc-audience", "quantumradar", "-oidc-jwks-url", jwks.URL)
	withCA := append(append([]string{}, base...), "-oidc-ca", ca, "-oidc-client-secret-file", secret)

	if out, _ := runDoctor(t, time.Now(), withCA...); !strings.Contains(out, "ok    sign-in: Keycloak's key set answers with 1 key") || strings.Contains(out, "FAIL") {
		t.Fatalf("keys: %q", out)
	}
	if out, _ := runDoctor(t, time.Now(), base...); !strings.Contains(out, "FAIL  sign-in: cannot reach the key set at -oidc-jwks-url; check the address and -oidc-ca") {
		t.Fatalf("untrusted: %q", out)
	}
	if err := os.Chmod(secret, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, _ := runDoctor(t, time.Now(), withCA...); !strings.Contains(out, "FAIL  sign-in: -oidc-client-secret-file can be read by group or others") {
		t.Fatalf("open secret: %q", out)
	}
	if out, _ := runDoctor(t, time.Now(), append(withCA[:len(withCA)-2:len(withCA)-2], "-oidc-client-secret-file", filepath.Join(dir, "none"))...); !strings.Contains(out, "FAIL  sign-in: cannot read -oidc-client-secret-file") {
		t.Fatalf("missing secret: %q", out)
	}
	keys = `{"keys":[]}`
	if out, _ := runDoctor(t, time.Now(), withCA...); !strings.Contains(out, "FAIL  sign-in: -oidc-jwks-url answered 200 without signing keys") {
		t.Fatalf("no keys: %q", out)
	}
	if out, _ := runDoctor(t, time.Now(), append(append([]string{}, base...), "-oidc-ca", filepath.Join(dir, "none"))...); !strings.Contains(out, "FAIL  sign-in: cannot read OIDC CA bundle") {
		t.Fatalf("missing CA: %q", out)
	}
}

// An issuer two steps below the root: the client CA holds only the root,
// so the middle certificate must come from the issuer chain.
func TestDoctorFollowsAnIssuerChainThroughItsMiddle(t *testing.T) {
	newCA := func(name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, key
	}
	root, rootKey := newCA("root", nil, nil)
	middle, middleKey := newCA("middle", root, rootKey)
	issuer, issuerKey := newCA("issuer", middle, middleKey)
	keyDER, err := x509.MarshalPKCS8PrivateKey(issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, blocks ...*pem.Block) string {
		var data []byte
		for _, b := range blocks {
			data = append(data, pem.EncodeToMemory(b)...)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	rootFile := write("root.pem", &pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	keyFile := write("issuer.key", &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	full := write("chain.pem", &pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw}, &pem.Block{Type: "CERTIFICATE", Bytes: middle.Raw})
	alone := write("alone.pem", &pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw})

	for chain, trusted := range map[string]bool{full: true, alone: false} {
		r := &doctorReport{out: &bytes.Buffer{}}
		certs := doctorIssuer(r, chain, keyFile, time.Now())
		doctorClientCA(r, rootFile, certs)
		out := r.out.(*bytes.Buffer).String()
		if trusted != strings.Contains(out, "ok    client CA: trusts the collector issuer") {
			t.Fatalf("chain of %d: %q", len(certs), out)
		}
	}
}

func TestDoctorBorrowsTheRunningServersFlags(t *testing.T) {
	pool := pgtest.New(t)
	files := serveFiles(t, identitytest.New(t))
	cmdline := filepath.Join(t.TempDir(), "cmdline")
	t.Cleanup(func() { PID1Cmdline = "/proc/1/cmdline" })
	PID1Cmdline = cmdline

	write := func(args ...string) {
		if err := os.WriteFile(cmdline, []byte(strings.Join(args, "\x00")+"\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(append([]string{"/usr/local/bin/server", "serve", "-database-url", pool.Config().ConnString()}, files...)...)
	out, err := runDoctor(t, time.Now())
	if err != nil || !strings.HasPrefix(out, "Using the flags of the server running in this container.\nok    collector issuer:") {
		t.Fatalf("borrowed: %v %q", err, out)
	}

	for name, args := range map[string][]string{
		"another program":   {"/sbin/init"},
		"another command":   {"/usr/local/bin/server", "admin"},
		"no command at all": {"/usr/local/bin/server"},
	} {
		write(args...)
		if _, err := runDoctor(t, time.Now()); err == nil || !strings.Contains(err.Error(), "give doctor the flags") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	PID1Cmdline = filepath.Join(t.TempDir(), "none")
	if _, err := runDoctor(t, time.Now()); err == nil {
		t.Fatal("no process 1 to read, yet doctor ran")
	}
}
