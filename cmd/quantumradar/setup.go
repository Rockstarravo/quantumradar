package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/deploy/production"
	"github.com/Rockstarravo/quantumradar/internal/doctor"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/serverconfig"
)

const setupUsage = `usage: quantumradar setup -dir DIR [flags]

Writes a production configuration into DIR, which must be new or empty:
the Compose file, .env, and each service's own files, private to you.
Every input is checked as it is given. Missing values are asked for at
the terminal, unless -no-input. Secrets are read from files, never typed
or given on the command line. Setup generates the collector CA unless you
provide all three of -issuer-chain, -issuer-key and -collector-root.

  -public-name HOST           the name hosts and browsers use for the server
  -tls-cert FILE              the server's certificate, with intermediates
  -tls-key FILE               its private key
  -tls-ca FILE                the root that signs it; collectors trust this
  -issuer-chain FILE          the intermediate CA that issues collector
                              certificates, with any chain above it
  -issuer-key FILE            its private key
  -collector-root FILE        the root the issuer chains to
  -database-url-file FILE     a file holding the PostgreSQL URL
  -oidc-issuer URL            your Keycloak realm, https://HOST/realms/NAME
  -oidc-ca FILE               a private CA for Keycloak (default: -tls-ca)
  -oidc-client-id ID          the console's client (default quantumradar-web)
  -oidc-client-secret-file F  a file holding that client's secret
  -oidc-audience AUD          the API's audience (default quantumradar-api)
  -release vX.Y.Z             or vX.Y.Z-rc.N (default: this tool's release)
  -no-input                   never ask; fail on a missing value
`

// setupTimeout bounds each network check.
const setupTimeout = 5 * time.Second

var (
	hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	release  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$`)
	clientID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// realmPath is Keycloak's issuer path.
	realmPath = regexp.MustCompile(`^/realms/[A-Za-z0-9._-]{1,64}$`)
)

// interactive reports whether setup may ask at the terminal; tests replace it.
var interactive = func() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// currentIDs is the user the containers run as; tests replace it.
var currentIDs = func() (int, int) { return os.Getuid(), os.Getgid() }

// setupInputs is everything setup gathers, after checking.
type setupInputs struct {
	rootKey                                                     []byte // never mounted in the server
	publicName, oidcIssuer, oidcAudience, oidcClientID, release string
	jwksURL                                                     string
	files                                                       map[string][]byte // name in server/ -> content
	databaseURL                                                 []byte
}

// asker reads answers at the terminal.
type asker struct {
	in      *bufio.Reader
	out     io.Writer
	enabled bool
}

// value returns the flag's value, or asks for it until check accepts it.
// check returns the cleaned value or a sentence saying what is wrong.
func (a *asker) value(flagValue, flagName, question string, check func(string) (string, error)) (string, error) {
	v := strings.TrimSpace(flagValue)
	if v != "" {
		got, err := check(v)
		if err != nil {
			return "", fmt.Errorf("-%s: %w", flagName, err)
		}
		return got, nil
	}
	if !a.enabled {
		return "", doctor.UsageError(fmt.Sprintf("-%s is required", flagName))
	}
	for range 3 {
		fmt.Fprintf(a.out, "%s: ", question)
		line, err := a.in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			got, cerr := check(line)
			if cerr == nil {
				return got, nil
			}
			fmt.Fprintf(a.out, "  %v\n", cerr)
		}
		if err != nil {
			break
		}
	}
	return "", fmt.Errorf("-%s: no usable answer", flagName)
}

//nolint:gocognit // the command's steps, in the order it runs them; each step reports its own error.
func setup(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "")
	publicName := fs.String("public-name", "", "")
	tlsCert := fs.String("tls-cert", "", "")
	tlsKey := fs.String("tls-key", "", "")
	tlsCA := fs.String("tls-ca", "", "")
	issuerChain := fs.String("issuer-chain", "", "")
	issuerKey := fs.String("issuer-key", "", "")
	collectorRoot := fs.String("collector-root", "", "")
	dbFile := fs.String("database-url-file", "", "")
	oidcIssuer := fs.String("oidc-issuer", "", "")
	oidcCA := fs.String("oidc-ca", "", "")
	oidcClient := fs.String("oidc-client-id", "quantumradar-web", "")
	oidcSecret := fs.String("oidc-client-secret-file", "", "")
	oidcAudience := fs.String("oidc-audience", "quantumradar-api", "")
	rel := fs.String("release", "", "")
	noInput := fs.Bool("no-input", false, "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, setupUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 {
		return doctor.UsageError("invalid setup arguments; see quantumradar setup -h")
	}
	generate := *issuerChain == "" && *issuerKey == "" && *collectorRoot == ""
	if !generate && (*issuerChain == "" || *issuerKey == "" || *collectorRoot == "") {
		return doctor.UsageError("supply all three of -issuer-chain, -issuer-key and -collector-root or omit all three to generate a CA")
	}
	if *dir == "" {
		return doctor.UsageError("-dir is required")
	}
	if err := emptyDir(*dir); err != nil {
		return err
	}
	if *rel == "" && release.MatchString("v"+version) {
		*rel = "v" + version
	}
	a := &asker{in: bufio.NewReader(stdin), out: stdout, enabled: !*noInput && interactive()}
	in := setupInputs{files: map[string][]byte{}}
	now := time.Now()
	var err error

	fmt.Fprintf(stdout, "Setup will create a private Compose configuration in %s.\n", *dir)
	if generate {
		fmt.Fprintln(stdout, "It will generate a collector root and issuing CA, including their private keys.")
	}
	fmt.Fprintln(stdout, "Each answer is checked before the next question.")
	if in.publicName, err = a.value(*publicName, "public-name", "Server name that hosts and browsers use (e.g. radar.example.com)", checkHostName); err != nil {
		return err
	}

	// The server's TLS certificate, its key and the root collectors trust.
	var leaf *tls.Certificate
	if _, err = a.value(*tlsCert, "tls-cert", "Server certificate file (PEM, with intermediates)", func(p string) (string, error) {
		data, err := readPEM(p)
		in.files["tls.pem"] = data
		return p, err
	}); err != nil {
		return err
	}
	if _, err = a.value(*tlsKey, "tls-key", "Its private key file", func(p string) (string, error) {
		key, err := readPEM(p)
		if err != nil {
			return "", err
		}
		pair, err := tls.X509KeyPair(in.files["tls.pem"], key)
		if err != nil {
			return "", errors.New("this key does not belong to the certificate")
		}
		if err := pair.Leaf.VerifyHostname(in.publicName); err != nil {
			return "", fmt.Errorf("the certificate does not cover %s", in.publicName)
		}
		if err := current(pair.Leaf, now); err != nil {
			return "", err
		}
		in.files["tls.key"], leaf = key, &pair
		return p, nil
	}); err != nil {
		return err
	}
	if _, err = a.value(*tlsCA, "tls-ca", "The root CA that signed it (collectors will trust it)", func(p string) (string, error) {
		data, err := readPEM(p)
		if err != nil {
			return "", err
		}
		if err := verifyChain(leaf.Certificate, data, x509.ExtKeyUsageServerAuth); err != nil {
			return "", fmt.Errorf("the server certificate does not chain to this CA (%w)", err)
		}
		in.files["tls-ca.pem"] = data
		return p, nil
	}); err != nil {
		return err
	}

	if generate {
		if err := in.generateCollectorCA(now); err != nil {
			return fmt.Errorf("cannot generate collector CA: %w", err)
		}
	} else {
		if _, err = a.value(*issuerChain, "issuer-chain", "Collector-issuing CA certificate file (with any chain above it)", func(p string) (string, error) {
			data, err := readPEM(p)
			in.files["issuer.pem"] = data
			return p, err
		}); err != nil {
			return err
		}
		if _, err = a.value(*issuerKey, "issuer-key", "Its private key file", func(p string) (string, error) {
			key, err := readPEM(p)
			if err != nil {
				return "", err
			}
			if _, err := identity.NewIssuer(in.files["issuer.pem"], key); err != nil {
				return "", fmt.Errorf("the certificate and key do not make a collector issuer (%w)", err)
			}
			in.files["issuer.key"] = key
			return p, nil
		}); err != nil {
			return err
		}
		if _, err = a.value(*collectorRoot, "collector-root", "The root CA the collector issuer chains to", func(p string) (string, error) {
			data, err := readPEM(p)
			if err != nil {
				return "", err
			}
			var raw [][]byte
			for _, c := range certificates(in.files["issuer.pem"]) {
				raw = append(raw, c.Raw)
			}
			if err := verifyChain(raw, data, x509.ExtKeyUsageAny); err != nil {
				return "", fmt.Errorf("the collector issuer does not chain to this CA, so no collector could connect (%w)", err)
			}
			if err := current(certificates(in.files["issuer.pem"])[0], now); err != nil {
				return "", err
			}
			in.files["client-ca.pem"] = data
			return p, nil
		}); err != nil {
			return err
		}

	}
	// The database: the URL must parse; reaching it from here is reported.
	var dbWarning string
	if _, err = a.value(*dbFile, "database-url-file", "File holding the PostgreSQL URL (postgres://USER:PASSWORD@HOST:5432/DB)", func(p string) (string, error) {
		data, err := readSecret(p)
		if err != nil {
			return "", err
		}
		cfg, err := pgxpool.ParseConfig(string(data))
		if err != nil || !strings.HasPrefix(string(data), "postgres") {
			return "", errors.New("this is not a PostgreSQL URL")
		}
		if h := cfg.ConnConfig.Host; h == "localhost" || strings.HasPrefix(h, "127.") || h == "::1" {
			return "", errors.New("inside the containers, localhost is the container itself; for a database on this machine use " + dockerHost)
		}
		local, err := pgxpool.ParseConfig(onThisMachine(string(data)))
		if err != nil {
			return "", errors.New("this is not a PostgreSQL URL")
		}
		dbWarning = reachDatabase(ctx, local)
		in.databaseURL = data
		return p, nil
	}); err != nil {
		return err
	}

	// Keycloak: its discovery document must name the same issuer.
	if in.oidcClientID, err = a.value(*oidcClient, "oidc-client-id", "The console's Keycloak client ID", func(v string) (string, error) {
		if !clientID.MatchString(v) {
			return "", errors.New("a client ID is letters, digits, dots, dashes and underscores")
		}
		return v, nil
	}); err != nil {
		return err
	}
	if in.oidcAudience, err = a.value(*oidcAudience, "oidc-audience", "The API's audience in Keycloak", func(v string) (string, error) {
		if !clientID.MatchString(v) {
			return "", errors.New("an audience is letters, digits, dots, dashes and underscores")
		}
		return v, nil
	}); err != nil {
		return err
	}
	if *oidcCA != "" {
		data, err := readPEM(*oidcCA)
		if err != nil {
			return fmt.Errorf("-oidc-ca: %w", err)
		}
		in.files["oidc-ca.pem"] = data
	} else {
		in.files["oidc-ca.pem"] = in.files["tls-ca.pem"]
	}
	caFile, err := tempPEM(in.files["oidc-ca.pem"])
	if err != nil {
		return err
	}
	defer os.Remove(caFile)
	var oidcWarning string
	if in.oidcIssuer, err = a.value(*oidcIssuer, "oidc-issuer", "Your Keycloak realm URL (https://HOST/realms/NAME)", func(v string) (string, error) {
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Host == "" || !realmPath.MatchString(u.Path) || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return "", errors.New("give the realm's address, like https://sso.example.com/realms/quantumradar")
		}
		jwks, warning, err := discover(ctx, v, caFile)
		if err != nil {
			return "", err
		}
		in.jwksURL, oidcWarning = jwks, warning
		return v, nil
	}); err != nil {
		return err
	}
	if _, err = a.value(*oidcSecret, "oidc-client-secret-file", "File holding the console client's secret", func(p string) (string, error) {
		data, err := readSecret(p)
		if err != nil {
			return "", err
		}
		in.files["web-client-secret"] = data
		return p, nil
	}); err != nil {
		return err
	}
	if in.release, err = a.value(*rel, "release", "Release to run (e.g. v1.2.3 or v1.2.3-rc.1)", func(v string) (string, error) {
		if !release.MatchString(v) {
			return "", errors.New("a release looks like v1.2.3 or v1.2.3-rc.1")
		}
		return v, nil
	}); err != nil {
		return err
	}

	if err := writeConfig(*dir, in); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\nWrote the configuration to %s, readable only by you.\n", *dir)
	fmt.Fprintln(stdout, "Back up server/client-ca.pem, server/issuer.pem and server/issuer.key securely. Losing the issuer key stops enrollment and renewal until the issuer is replaced.")
	if generate {
		fmt.Fprintln(stdout, "Move collector-root.key to secure offline storage and back it up with server/client-ca.pem. Without the root key you cannot replace the issuer under this root. Losing both keys requires a new trust chain and collector re-enrollment.")
	}
	for _, w := range []string{dbWarning, oidcWarning} {
		if w != "" {
			fmt.Fprintf(stdout, "warn  %s\n", w)
		}
	}

	// The same checks the running server will get.
	fmt.Fprintln(stdout, "\nChecking it as the server will see it:")
	server := filepath.Join(*dir, "server")
	checkArgs := []string{
		"-issuer-chain", filepath.Join(server, "issuer.pem"), "-issuer-key", filepath.Join(server, "issuer.key"),
		"-tls-cert", filepath.Join(server, "tls.pem"), "-tls-key", filepath.Join(server, "tls.key"),
		"-client-ca", filepath.Join(server, "client-ca.pem"), "-database-url", onThisMachine(string(in.databaseURL)),
		"-oidc-issuer", in.oidcIssuer, "-oidc-audience", in.oidcAudience, "-oidc-jwks-url", in.jwksURL,
		"-oidc-ca", filepath.Join(server, "oidc-ca.pem"), "-oidc-client-id", in.oidcClientID,
		"-oidc-client-secret-file", filepath.Join(server, "web-client-secret"),
	}
	derr := doctor.Run(ctx, checkArgs, stdout, now)
	fmt.Fprintf(stdout, `
Next:
  1. In Keycloak, give the client %q the redirect URI
     https://%s:10443/auth/callback
  2. cd %s && docker compose up -d
  3. docker compose exec server quantumradar doctor
  4. Sign in at https://%s:10443/ and add hosts from Fleet.
`, in.oidcClientID, in.publicName, *dir, in.publicName)
	if derr != nil {
		fmt.Fprintln(stdout, "Some checks failed above. A database or Keycloak that only the server's network reaches can fail here and still work; run step 3 to be sure.")
	}
	return derr
}

func checkHostName(v string) (string, error) {
	if net.ParseIP(v) == nil && !hostName.MatchString(v) {
		return "", errors.New("give a host name like radar.example.com, or an IP address")
	}
	if v == "localhost" || strings.HasPrefix(v, "127.") {
		return "", errors.New("collectors on other hosts cannot reach localhost; give the server's network name")
	}
	return v, nil
}

// emptyDir refuses to write over anything: DIR must be new or empty.
func emptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("-dir: cannot read %s", dir)
	case len(entries) > 0:
		return fmt.Errorf("-dir: %s is not empty; setup never writes over a configuration", dir)
	}
	return nil
}

// readPEM reads a PEM file of at most 1 MiB.
func readPEM(path string) ([]byte, error) {
	data, err := readLimited(path, 1<<20)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block == nil {
		return nil, errors.New("this file holds no PEM block")
	}
	return data, nil
}

// readSecret reads a one-line secret file, without its trailing newline.
func readSecret(path string) ([]byte, error) {
	data, err := readLimited(path, 4096)
	if err != nil {
		return nil, err
	}
	data = []byte(strings.TrimRight(string(data), "\r\n"))
	if len(data) == 0 || strings.ContainsAny(string(data), "\r\n") {
		return nil, errors.New("the file must hold the secret on one line")
	}
	return data, nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read this file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.New("cannot read this file")
	}
	if int64(len(data)) > limit {
		return nil, errors.New("this file is too large")
	}
	return data, nil
}

func certificates(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// verifyChain checks that chain[0], with the rest as intermediates, chains
// to a root in rootsPEM.
func verifyChain(chain [][]byte, rootsPEM []byte, usage x509.ExtKeyUsage) error {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootsPEM) {
		return errors.New("the CA file holds no certificate")
	}
	if len(chain) == 0 {
		return errors.New("no certificate")
	}
	certs := make([]*x509.Certificate, 0, len(chain))
	for _, raw := range chain {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return errors.New("a certificate does not parse")
		}
		certs = append(certs, c)
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage}})
	return err
}

// current refuses a certificate outside its validity.
func current(c *x509.Certificate, now time.Time) error {
	switch {
	case now.After(c.NotAfter):
		return fmt.Errorf("the certificate expired on %s", c.NotAfter.Format("2006-01-02"))
	case now.Before(c.NotBefore):
		return fmt.Errorf("the certificate is not valid until %s; check this machine's clock", c.NotBefore.Format("2006-01-02"))
	}
	return nil
}

// dockerHost is how the containers reach this machine.
const dockerHost = "host.docker.internal"

// onThisMachine rewrites a database URL for setup's own checks, which run
// on this machine rather than in a container: host.docker.internal is then
// this machine itself.
func onThisMachine(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() != dockerHost {
		return raw
	}
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort("127.0.0.1", port)
	} else {
		u.Host = "127.0.0.1"
	}
	return u.String()
}

// reachDatabase returns a warning when the database cannot be reached from
// here; the server may still reach it from its own network.
func reachDatabase(ctx context.Context, cfg *pgxpool.Config) string {
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err == nil {
		defer pool.Close()
		err = pool.Ping(ctx)
	}
	if err != nil {
		return "database: cannot connect from this machine; that is fine if only the server's network reaches it"
	}
	return ""
}

// discover reads Keycloak's discovery document and returns its key set
// URL. A realm that answers with another issuer is refused; one that cannot
// be reached from here gives a warning and the usual key set path.
func discover(ctx context.Context, issuer, caFile string) (jwks, warning string, err error) {
	fallback := issuer + "/protocol/openid-connect/certs"
	client, err := serverconfig.OIDCHTTPClient(caFile)
	if err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", "", errors.New("this is not a URL")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fallback, "sign-in: cannot reach Keycloak from this machine; the key set address was assumed", nil
	}
	defer resp.Body.Close()
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc) != nil {
		return "", "", fmt.Errorf("the Keycloak realm answered %s without a discovery document; check the realm name", strconv.Itoa(resp.StatusCode))
	}
	if doc.Issuer != issuer {
		return "", "", fmt.Errorf("the Keycloak realm calls itself %q; give exactly that", doc.Issuer)
	}
	if u, err := url.Parse(doc.JWKSURI); err != nil || u.Scheme != "https" || u.Host == "" {
		return "", "", errors.New("the Keycloak discovery document has no usable key set address")
	}
	return doc.JWKSURI, "", nil
}

// tempPEM writes a CA bundle for the Keycloak client to read.
func tempPEM(data []byte) (string, error) {
	f, err := os.CreateTemp("", "quantumradar-ca-*.pem")
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// envValue is what .env may hold: nothing that Compose would interpret.
var envValue = regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)

// writeConfig writes DIR: the Compose file, .env, and each service's own
// files, every one readable only by the user running setup.
func writeConfig(dir string, in setupInputs) error {
	uid, gid := currentIDs()
	env := [][2]string{
		{"QR_VERSION", in.release},
		{"QR_PUBLIC_NAME", in.publicName},
		{"QR_OIDC_ISSUER", in.oidcIssuer},
		{"QR_OIDC_AUDIENCE", in.oidcAudience},
		{"QR_OIDC_JWKS_URL", in.jwksURL},
		{"QR_OIDC_CLIENT_ID", in.oidcClientID},
		{"QR_UID", strconv.Itoa(uid)},
		{"QR_GID", strconv.Itoa(gid)},
	}
	var b strings.Builder
	b.WriteString("# Written by quantumradar setup. To upgrade, change QR_VERSION, then\n# docker compose pull && docker compose up -d\n")
	// The console can only suggest stable collector downloads. Keep the
	// candidate image, but leave the optional install suggestion unset.
	if strings.Contains(in.release, "-rc.") {
		b.WriteString("# Remove this override when switching to a stable release.\nQR_COLLECTOR_RELEASE=\n")
	}
	for _, kv := range env {
		if !envValue.MatchString(kv[1]) {
			return fmt.Errorf("refusing to write %s: unexpected characters", kv[0])
		}
		fmt.Fprintf(&b, "%s=%s\n", kv[0], kv[1])
	}
	for _, d := range []string{dir, filepath.Join(dir, "server")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("cannot create %s", d)
		}
		if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // a directory needs its search bit; 0700 is owner-only.
			return err
		}
	}
	files := map[string][]byte{
		"compose.yaml":        production.Compose,
		".env":                []byte(b.String()),
		"server/database-url": in.databaseURL,
	}
	if in.rootKey != nil {
		files["collector-root.key"] = in.rootKey
	}
	for name, data := range in.files {
		files["server/"+name] = data
	}
	for name, data := range files {
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("cannot write %s", path)
		}
		_, werr := f.Write(data)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return fmt.Errorf("cannot write %s", path)
		}
	}
	return nil
}

func (in *setupInputs) generateCollectorCA(now time.Time) error {
	root, key, err := identity.NewCA("QuantumRadar collector root", nil, nil, now, identity.RootValidity)
	if err != nil {
		return err
	}
	issuer, issuerKey, err := identity.NewCA("QuantumRadar collector issuer", root, key, now, identity.IssuerValidity)
	if err != nil {
		return err
	}
	in.files["client-ca.pem"] = identity.CertPEM(root)
	in.files["issuer.pem"] = identity.CertPEM(issuer)
	if in.rootKey, err = identity.KeyPEM(key); err != nil {
		return err
	}
	in.files["issuer.key"], err = identity.KeyPEM(issuerKey)
	return err
}
