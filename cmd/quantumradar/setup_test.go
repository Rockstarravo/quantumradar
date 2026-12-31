package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/deploy/production"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

const testName = "radar.example.test"

// fixture is a complete, valid set of setup inputs: files on disk, a real
// database and a fake Keycloak.
type fixture struct {
	dir      string
	flags    map[string]string
	keycloak *httptest.Server
	issuer   string
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func keyPEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// tlsPKI makes a root and a server certificate for names, valid from
// notBefore for life.
func tlsPKI(t *testing.T, names []string, notBefore time.Time, life time.Duration) (rootPEM, leafPEM, leafKey []byte) {
	t.Helper()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test TLS root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: notBefore, NotAfter: notBefore.Add(life),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM(rootDER), certPEM(leafDER), keyPEM(t, key)
}

// fakeKeycloak answers discovery for /realms/qr with issuer, and a key set.
func fakeKeycloak(t *testing.T, issuer func(*http.Request) string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/qr/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": issuer(r), "jwks_uri": srv.URL + "/realms/qr/protocol/openid-connect/certs",
			})
		case "/realms/qr/protocol/openid-connect/certs":
			_, _ = w.Write([]byte(`{"keys":[{"kty":"EC"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	in := t.TempDir()
	pool := pgtest.New(t)
	tlsRoot, leaf, leafKey := tlsPKI(t, []string{testName}, time.Now().Add(-time.Hour), 90*24*time.Hour)
	pki := identitytest.New(t)

	// The database as the containers will reach it on this machine.
	u, err := url.Parse(pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	u.Host = "host.docker.internal:" + u.Port()

	f := &fixture{dir: filepath.Join(t.TempDir(), "qr")}
	f.keycloak = fakeKeycloak(t, func(*http.Request) string { return f.issuer })
	f.issuer = f.keycloak.URL + "/realms/qr"
	f.flags = map[string]string{
		"public-name":             testName,
		"tls-cert":                writeFile(t, in, "tls.pem", leaf),
		"tls-key":                 writeFile(t, in, "tls.key", leafKey),
		"tls-ca":                  writeFile(t, in, "tls-ca.pem", tlsRoot),
		"issuer-chain":            writeFile(t, in, "issuer.pem", pki.IntermediatePEM),
		"issuer-key":              writeFile(t, in, "issuer.key", pki.IntermediateKey),
		"collector-root":          writeFile(t, in, "root.pem", certPEM(pki.Root.Raw)),
		"database-url-file":       writeFile(t, in, "db-url", []byte(u.String()+"\n")),
		"oidc-issuer":             f.issuer,
		"oidc-ca":                 writeFile(t, in, "kc-ca.pem", certPEM(f.keycloak.Certificate().Raw)),
		"oidc-client-secret-file": writeFile(t, in, "secret", []byte("s3cret-value\n")),
		"release":                 "v1.2.3",
	}
	return f
}

func (f *fixture) args(overrides ...string) []string {
	flags := map[string]string{}
	for k, v := range f.flags {
		flags[k] = v
	}
	for i := 0; i+1 < len(overrides); i += 2 {
		flags[overrides[i]] = overrides[i+1]
	}
	args := []string{"setup", "-dir", f.dir, "-no-input"}
	for k, v := range flags {
		if v != "" {
			args = append(args, "-"+k, v)
		}
	}
	return args
}

func runSetup(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestSetupWritesACheckedPrivateConfiguration(t *testing.T) {
	f := newFixture(t)
	code, out, errOut := runSetup(t, "", f.args()...)
	if code != 0 || errOut != "" {
		t.Fatalf("setup: %d\n%s\n%s", code, out, errOut)
	}
	for _, want := range []string{
		"Wrote the configuration to " + f.dir + ", readable only by you.",
		"ok    TLS certificate: valid until ",
		"ok    client CA: trusts the collector issuer",
		"ok    database: connected, schema version ",
		"ok    sign-in: Keycloak's key set answers with 1 key",
		"\nHealthy.\n",
		"https://" + testName + ":10443/auth/callback",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "s3cret-value") || strings.Contains(out, "postgres://") {
		t.Fatalf("a secret reached the output:\n%s", out)
	}

	// Every directory 0700, every file 0600, and nothing more than expected.
	var files []string
	err := filepath.WalkDir(f.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, _ := d.Info()
		want := os.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		} else {
			rel, _ := filepath.Rel(f.dir, path)
			files = append(files, rel)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", path, info.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := ".env compose.yaml server/client-ca.pem server/database-url server/issuer.key server/issuer.pem server/oidc-ca.pem " +
		"server/tls-ca.pem server/tls.key server/tls.pem server/web-client-secret"
	if got := strings.Join(files, " "); got != want {
		t.Fatalf("files:\n got %s\nwant %s", got, want)
	}

	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(f.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if read("compose.yaml") != string(production.Compose) {
		t.Fatal("compose.yaml is not the production Compose file")
	}
	env := read(".env")
	for _, line := range []string{
		"QR_VERSION=v1.2.3", "QR_PUBLIC_NAME=" + testName, "QR_OIDC_ISSUER=" + f.issuer,
		"QR_OIDC_AUDIENCE=quantumradar-api", "QR_OIDC_CLIENT_ID=quantumradar-web",
		"QR_OIDC_JWKS_URL=" + f.keycloak.URL + "/realms/qr/protocol/openid-connect/certs",
		"QR_UID=" + strconv.Itoa(os.Getuid()), "QR_GID=" + strconv.Itoa(os.Getgid()),
	} {
		if !strings.Contains(env, "\n"+line+"\n") {
			t.Fatalf(".env lacks %q:\n%s", line, env)
		}
	}
	// The database URL keeps the containers' host name; secrets lose only
	// their newline.
	if db := read("server/database-url"); !strings.Contains(db, "@host.docker.internal:") || strings.HasSuffix(db, "\n") {
		t.Fatalf("database URL: %q", db)
	}
	if read("server/web-client-secret") != "s3cret-value" {
		t.Fatal("client secret not copied exactly")
	}

	// An existing empty directory is used, and made private.
	empty := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	g := newFixture(t)
	g.dir = empty
	if code, out, _ := runSetup(t, "", g.args()...); code != 0 {
		t.Fatalf("existing empty directory: %d\n%s", code, out)
	}
	if info, err := os.Stat(empty); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("existing directory mode: %v %v", err, info.Mode().Perm())
	}

	// Setup never writes over a configuration.
	if code, _, errOut := runSetup(t, "", f.args()...); code != 1 || !strings.Contains(errOut, "is not empty; setup never writes over a configuration") {
		t.Fatalf("second run: %d %q", code, errOut)
	}
}

func TestSetupRefusesWhatWouldNotWork(t *testing.T) {
	f := newFixture(t)
	in := t.TempDir()
	otherRoot, otherLeaf, otherKey := tlsPKI(t, []string{"elsewhere.example.test"}, time.Now().Add(-time.Hour), 90*24*time.Hour)
	_, expiredLeaf, expiredKey := tlsPKI(t, []string{testName}, time.Now().Add(-48*time.Hour), 24*time.Hour)
	other := identitytest.New(t)

	for name, tc := range map[string]struct {
		overrides []string
		want      string
	}{
		"localhost as the name":     {[]string{"public-name", "localhost"}, "-public-name: collectors on other hosts cannot reach localhost"},
		"a name that is not one":    {[]string{"public-name", "radar example"}, "-public-name: give a host name"},
		"a key for another cert":    {[]string{"tls-key", writeFile(t, in, "k1", otherKey)}, "-tls-key: this key does not belong to the certificate"},
		"a cert for another name":   {[]string{"tls-cert", writeFile(t, in, "c2", otherLeaf), "tls-key", writeFile(t, in, "k2", otherKey)}, "-tls-key: the certificate does not cover " + testName},
		"an expired cert":           {[]string{"tls-cert", writeFile(t, in, "c3", expiredLeaf), "tls-key", writeFile(t, in, "k3", expiredKey)}, "-tls-key: the certificate expired on "},
		"another TLS root":          {[]string{"tls-ca", writeFile(t, in, "r4", otherRoot)}, "-tls-ca: the server certificate does not chain to this CA"},
		"an issuer key mismatch":    {[]string{"issuer-key", writeFile(t, in, "k5", other.IntermediateKey)}, "-issuer-key: the certificate and key do not make a collector issuer"},
		"another collector root":    {[]string{"collector-root", writeFile(t, in, "r6", certPEM(other.Root.Raw))}, "-collector-root: the collector issuer does not chain to this CA, so no collector could connect"},
		"not a PEM file":            {[]string{"tls-ca", writeFile(t, in, "r7", []byte("hello"))}, "-tls-ca: this file holds no PEM block"},
		"a missing file":            {[]string{"issuer-chain", filepath.Join(in, "missing")}, "-issuer-chain: cannot read this file"},
		"a localhost database":      {[]string{"database-url-file", writeFile(t, in, "d8", []byte("postgres://u:p@localhost:5432/qr"))}, "-database-url-file: inside the containers, localhost is the container itself"},
		"not a database URL":        {[]string{"database-url-file", writeFile(t, in, "d9", []byte("mysql://u:p@db/qr"))}, "-database-url-file: this is not a PostgreSQL URL"},
		"a two-line secret":         {[]string{"oidc-client-secret-file", writeFile(t, in, "s10", []byte("a\nb\n"))}, "-oidc-client-secret-file: the file must hold the secret on one line"},
		"plain HTTP Keycloak":       {[]string{"oidc-issuer", "http://sso.example.test/realms/qr"}, "-oidc-issuer: give the realm's address"},
		"a URL that is not a realm": {[]string{"oidc-issuer", f.keycloak.URL + "/admin"}, "-oidc-issuer: give the realm's address"},
		"another realm's name":      {[]string{"oidc-issuer", f.keycloak.URL + "/realms/other"}, "-oidc-issuer: the Keycloak realm answered 404 without a discovery document"},
		"a bad client ID":           {[]string{"oidc-client-id", "web client"}, "-oidc-client-id: a client ID is"},
		"a bad release":             {[]string{"release", "latest"}, "-release: a release looks like v1.2.3"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runSetup(t, "", f.args(tc.overrides...)...)
			if code != 1 || !strings.Contains(errOut, tc.want) {
				t.Fatalf("%d %q\n%s", code, errOut, out)
			}
			if _, err := os.Stat(f.dir); err == nil {
				t.Fatal("a refused setup wrote the configuration")
			}
		})
	}

	// Keycloak naming the realm differently is refused, with its name.
	f.issuer = "https://sso.example.test/realms/qr"
	if code, _, errOut := runSetup(t, "", f.args("oidc-issuer", f.keycloak.URL+"/realms/qr")...); code != 1 ||
		!strings.Contains(errOut, `the Keycloak realm calls itself "https://sso.example.test/realms/qr"; give exactly that`) {
		t.Fatalf("issuer mismatch: %d %q", code, errOut)
	}

	// A file over the size limit is refused before it is read in full.
	f.issuer = f.keycloak.URL + "/realms/qr"
	big := writeFile(t, in, "big", []byte(strings.Repeat("x", 4097)))
	if code, _, errOut := runSetup(t, "", f.args("oidc-client-secret-file", big)...); code != 1 || !strings.Contains(errOut, "this file is too large") {
		t.Fatalf("large: %d %q", code, errOut)
	}

	// A missing value without a terminal is a usage error.
	if code, _, errOut := runSetup(t, "", f.args("tls-ca", "")...); code != 2 || !strings.HasPrefix(errOut, "-tls-ca is required") {
		t.Fatalf("missing: %d %q", code, errOut)
	}
	if code, _, errOut := runSetup(t, "", "setup"); code != 2 || !strings.HasPrefix(errOut, "-dir is required") {
		t.Fatalf("no dir: %d %q", code, errOut)
	}
	if code, out, _ := runSetup(t, "", "setup", "-h"); code != 0 || !strings.Contains(out, "-collector-root FILE") {
		t.Fatalf("help: %d %q", code, out)
	}
}

func TestSetupAsksAtTheTerminalAndExplainsWrongAnswers(t *testing.T) {
	f := newFixture(t)
	saved := interactive
	interactive = func() bool { return true }
	t.Cleanup(func() { interactive = saved })

	args := []string{"setup", "-dir", f.dir}
	for k, v := range f.flags {
		if k != "public-name" && k != "tls-ca" {
			args = append(args, "-"+k, v)
		}
	}
	// A wrong name, then the right one; then the TLS root.
	stdin := "localhost\n" + testName + "\n" + f.flags["tls-ca"] + "\n"
	code, out, errOut := runSetup(t, stdin, args...)
	if code != 0 || errOut != "" {
		t.Fatalf("%d %q\n%s", code, errOut, out)
	}
	for _, want := range []string{
		"Server name that hosts and browsers use (e.g. radar.example.com): ",
		"  collectors on other hosts cannot reach localhost; give the server's network name\n",
		"The root CA that signed it (collectors will trust it): ",
		"\nHealthy.\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}

	// Three wrong answers end it.
	if code, _, errOut := runSetup(t, "localhost\nlocalhost\nlocalhost\n", "setup", "-dir", filepath.Join(t.TempDir(), "x")); code != 1 ||
		!strings.Contains(errOut, "-public-name: no usable answer") {
		t.Fatalf("three wrong: %d %q", code, errOut)
	}
}

func TestSetupWarnsAboutWhatOnlyTheServerMayReach(t *testing.T) {
	f := newFixture(t)
	in := t.TempDir()
	f.keycloak.Close()
	// A database nobody listens for, and a Keycloak that is gone: setup
	// still writes the configuration, warns, and doctor's failures make it
	// exit 1 with the explanation.
	code, out, _ := runSetup(t, "", f.args("database-url-file", writeFile(t, in, "db", []byte("postgres://u:p@host.docker.internal:1/qr?connect_timeout=1")))...)
	for _, want := range []string{
		"warn  database: cannot connect from this machine; that is fine if only the server's network reaches it",
		"warn  sign-in: cannot reach Keycloak from this machine; the key set address was assumed",
		"FAIL  database: cannot connect",
		"A database or Keycloak that only the server's network reaches can fail here and still work",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	env, err := os.ReadFile(filepath.Join(f.dir, ".env"))
	if err != nil || !strings.Contains(string(env), "QR_OIDC_JWKS_URL="+f.issuer+"/protocol/openid-connect/certs\n") {
		t.Fatalf("assumed key set address: %v %q", err, env)
	}
}

func TestOnThisMachine(t *testing.T) {
	for in, want := range map[string]string{
		"postgres://u:p@host.docker.internal:5433/qr?sslmode=require": "postgres://u:p@127.0.0.1:5433/qr?sslmode=require",
		"postgres://u:p@host.docker.internal/qr":                      "postgres://u:p@127.0.0.1/qr",
		"postgres://u:p@db.example.test:5432/qr":                      "postgres://u:p@db.example.test:5432/qr",
	} {
		if got := onThisMachine(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

// A released tool runs its own release unless told otherwise.
func TestSetupDefaultsToItsOwnRelease(t *testing.T) {
	saved := version
	version = "1.4.0"
	t.Cleanup(func() { version = saved })
	f := newFixture(t)
	if code, out, errOut := runSetup(t, "", f.args("release", "")...); code != 0 {
		t.Fatalf("%d %q\n%s", code, errOut, out)
	}
	env, err := os.ReadFile(filepath.Join(f.dir, ".env"))
	if err != nil || !strings.Contains(string(env), "\nQR_VERSION=v1.4.0\n") {
		t.Fatalf("%v %q", err, env)
	}
}

func TestSetupCollectorCA(t *testing.T) {
	f := newFixture(t)
	flags := []string{"issuer-key", "issuer-chain", "collector-root"}
	for mask := 1; mask < 7; mask++ {
		var omit []string
		for i, k := range flags {
			if mask&(1<<i) != 0 {
				omit = append(omit, k, "")
			}
		}
		if code, _, msg := runSetup(t, "", f.args(omit...)...); code == 0 || !strings.Contains(msg, "all three") {
			t.Fatalf("partial %d: %d %q", mask, code, msg)
		}
	}
	for _, k := range flags {
		delete(f.flags, k)
	}
	code, out, msg := runSetup(t, "", f.args()...)
	if code != 0 || !strings.Contains(out, "collector-root.key") || strings.Contains(out+msg, "PRIVATE KEY") {
		t.Fatalf("generated setup: exit %d", code)
	}
	read := func(name string) []byte {
		path := filepath.Join(f.dir, name)
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("unsafe or missing %s", name)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	root := read("server/client-ca.pem")
	if _, err := tls.X509KeyPair(root, read("collector-root.key")); err != nil {
		t.Fatal(err)
	}
	issuer, err := identity.NewIssuer(read("server/issuer.pem"), read("server/issuer.key"))
	if err != nil {
		t.Fatal(err)
	}
	_, request := identitytest.CSR(t, nil)
	csr, err := identity.ParseCSR(request)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := issuer.Issue(csr, "aaaaaaaa-0000-4000-8000-000000000001", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var chain [][]byte
	for _, c := range certificates([]byte(strings.Join(cert.Chain, "\n"))) {
		chain = append(chain, c.Raw)
	}
	if err := verifyChain(chain, root, x509.ExtKeyUsageClientAuth); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseForms(t *testing.T) {
	for _, v := range []string{"v0.1.0", "v0.1.0-rc.1", "v12.34.56-rc.78"} {
		if !release.MatchString(v) {
			t.Errorf("refused %q", v)
		}
	}
	for _, v := range []string{"v0.1", "v0.1.0-beta", "v0.1.0-rc", "v0.1.0-rc.1x", "v0.1.0-rc.", "v0.1.0\n", "v0.1.0+test", "0.1.0"} {
		if release.MatchString(v) {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestSetupCandidate(t *testing.T) {
	f := newFixture(t)
	if code, _, errOut := runSetup(t, "", f.args("release", "v0.1.0-rc.1")...); code != 0 {
		t.Fatalf("candidate setup: %d %s", code, errOut)
	}
	env, err := os.ReadFile(filepath.Join(f.dir, ".env"))
	// The console accepts a trial release, so it is passed on as it is
	// for a stable one: the compose file gives the server QR_VERSION.
	if err != nil || !strings.Contains(string(env), "\nQR_VERSION=v0.1.0-rc.1\n") || strings.Contains(string(env), "QR_COLLECTOR_RELEASE") {
		t.Fatal("a candidate must select the image and reach the console's install command")
	}
}
