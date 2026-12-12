package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/postgres"
)

// expiryWarning is how long before a certificate expires doctor warns.
const expiryWarning = 30 * 24 * time.Hour

// doctorTimeout bounds each network check.
const doctorTimeout = 5 * time.Second

// Doctor's thresholds for a worker that is not keeping up and for a
// collector that has gone quiet.
const (
	jobOverdue     = 5 * time.Minute
	collectorQuiet = 24 * time.Hour
)

// doctorReport prints one line per check, "ok", "warn" or "FAIL", in the
// same form as the collector's check.
type doctorReport struct {
	out      io.Writer
	failures int
	warnings int
}

func (r *doctorReport) ok(format string, args ...any) {
	fmt.Fprintf(r.out, "ok    "+format+"\n", args...)
}

func (r *doctorReport) warn(format string, args ...any) {
	r.warnings++
	fmt.Fprintf(r.out, "warn  "+format+"\n", args...)
}

func (r *doctorReport) fail(format string, args ...any) {
	r.failures++
	fmt.Fprintf(r.out, "FAIL  "+format+"\n", args...)
}

// doctor checks a server's configuration, given the flags serve takes,
// without starting it or changing anything: it reads the files, connects
// to the database without migrating it, and asks Keycloak for its keys.
// It returns errDoctorFailed when a check fails.
func doctor(ctx context.Context, args []string, stdout io.Writer, now time.Time) error {
	if len(args) == 0 {
		running, ok := runningServeArgs()
		if !ok {
			return usageError("give doctor the flags serve is started with")
		}
		fmt.Fprintln(stdout, "Using the flags of the server running in this container.")
		args = running
	}
	fs, c := newServeFlags("doctor")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usageError("invalid doctor arguments: give the flags serve is started with")
	}
	r := &doctorReport{out: stdout}

	chain := doctorIssuer(r, *c.issuerChain, *c.issuerKey, now)
	doctorTLS(r, *c.tlsCert, *c.tlsKey, now)
	doctorClientCA(r, *c.clientCA, chain)
	doctorDatabase(ctx, r, *c.dbURL, now)
	doctorOIDC(ctx, r, c)

	switch {
	case r.failures > 0:
		fmt.Fprintf(stdout, "\n%s to fix.\n", count(r.failures, "problem", "problems"))
		return errDoctorFailed
	case r.warnings > 0:
		fmt.Fprintf(stdout, "\nHealthy, with %s.\n", count(r.warnings, "warning", "warnings"))
	default:
		fmt.Fprintln(stdout, "\nHealthy.")
	}
	return nil
}

// pid1Cmdline is where a container's server command line is read from.
var pid1Cmdline = "/proc/1/cmdline"

// runningServeArgs returns serve's flags when this runs beside the server
// as process 1, as in a container: `docker compose exec server server
// doctor` then needs no flags.
func runningServeArgs() ([]string, bool) {
	data, err := os.ReadFile(pid1Cmdline)
	if err != nil {
		return nil, false
	}
	parts := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
	if len(parts) < 2 || filepath.Base(parts[0]) != "server" || parts[1] != "serve" {
		return nil, false
	}
	return parts[2:], true
}

// errDoctorFailed makes the command exit 1 after its report, which already
// said what failed.
var errDoctorFailed = doctorFailed{}

type doctorFailed struct{}

func (doctorFailed) Error() string { return "" }

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// expiry reports a certificate's validity: expired fails, soon warns.
func expiry(r *doctorReport, what string, cert *x509.Certificate, now time.Time) {
	switch until := cert.NotAfter.Format("2006-01-02"); {
	case now.After(cert.NotAfter):
		r.fail("%s: expired on %s; replace it", what, until)
	case now.Before(cert.NotBefore):
		r.fail("%s: not valid until %s; check this machine's clock", what, cert.NotBefore.Format("2006-01-02"))
	case cert.NotAfter.Sub(now) < expiryWarning:
		r.warn("%s: expires on %s, %s; replace it soon", what, until, within(cert.NotAfter.Sub(now)))
	default:
		r.ok("%s: valid until %s", what, until)
	}
}

func within(d time.Duration) string {
	if days := int(d.Hours() / 24); days >= 1 {
		return "in " + count(days, "day", "days")
	}
	return "within a day"
}

func doctorIssuer(r *doctorReport, chainFile, keyFile string, now time.Time) []*x509.Certificate {
	if chainFile == "" || keyFile == "" {
		r.fail("collector issuer: -issuer-chain and -issuer-key are required")
		return nil
	}
	chainPEM, err := os.ReadFile(chainFile)
	if err != nil {
		r.fail("collector issuer: cannot read -issuer-chain")
		return nil
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		r.fail("collector issuer: cannot read -issuer-key")
		return nil
	}
	if info, err := os.Stat(keyFile); err == nil && info.Mode().Perm()&0o077 != 0 {
		r.warn("collector issuer: the key file can be read by group or others; chmod 600 it")
	}
	if _, err := identity.NewIssuer(chainPEM, keyPEM); err != nil {
		r.fail("collector issuer: the chain and key do not make an issuer (%v)", err)
		return nil
	}
	chain := certificates(chainPEM)
	expiry(r, "collector issuer", chain[0], now)
	return chain
}

func doctorTLS(r *doctorReport, certFile, keyFile string, now time.Time) {
	if certFile == "" || keyFile == "" {
		r.fail("TLS certificate: -tls-cert and -tls-key are required")
		return
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		r.fail("TLS certificate: the certificate and key cannot be loaded together")
		return
	}
	if info, err := os.Stat(keyFile); err == nil && info.Mode().Perm()&0o077 != 0 {
		r.warn("TLS certificate: the key file can be read by group or others; chmod 600 it")
	}
	expiry(r, "TLS certificate", pair.Leaf, now)
}

// doctorClientCA checks that collectors' certificates, issued under the
// issuer chain, will verify against the client CA bundle.
func doctorClientCA(r *doctorReport, file string, chain []*x509.Certificate) {
	if file == "" {
		r.fail("client CA: -client-ca is required")
		return
	}
	data, err := os.ReadFile(file)
	if err != nil {
		r.fail("client CA: cannot read -client-ca")
		return
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		r.fail("client CA: the bundle holds no certificate")
		return
	}
	if chain == nil {
		r.ok("client CA: read; not matched to the issuer until the issuer is fixed")
		return
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		r.fail("client CA: does not trust the collector issuer, so no collector could connect; give the root the issuer chains to")
		return
	}
	r.ok("client CA: trusts the collector issuer")
}

func doctorDatabase(ctx context.Context, r *doctorReport, flagValue string, now time.Time) {
	url, err := databaseURL(flagValue)
	if err != nil || url == "" {
		r.fail("database: no URL; give -database-url, QR_DATABASE_URL or QR_DATABASE_URL_FILE")
		return
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		r.fail("database: the URL is not valid")
		return
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(ctx, doctorTimeout)
	defer cancel()
	if err := pool.Ping(ctx); err != nil {
		r.fail("database: cannot connect; check the address, credentials and that PostgreSQL is running")
		return
	}
	current, latest, err := postgres.SchemaVersions(ctx, pool)
	switch {
	case err != nil:
		r.fail("database: connected, but cannot read the schema version")
		return
	case current > latest:
		r.fail("database: schema version %d is newer than this server (%d); run the newer server", current, latest)
		return
	case current < latest:
		r.warn("database: schema version %d of %d; serve applies the rest when it starts", current, latest)
		return
	}
	r.ok("database: connected, schema version %d", current)

	var overdue, failed int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state = 'pending' AND next_attempt_at < $1),
		count(*) FILTER (WHERE state = 'failed') FROM job`, now.Add(-jobOverdue)).Scan(&overdue, &failed); err != nil {
		r.fail("worker: cannot read the job queue")
		return
	}
	switch {
	case overdue > 0:
		r.warn("worker: %s waiting for more than %d minutes; check that the worker is running", count(overdue, "job", "jobs"), int(jobOverdue.Minutes()))
	default:
		r.ok("worker: keeping up")
	}
	if failed > 0 {
		r.warn("findings: %s could not update the findings; retry them from the scan's page in the console", count(failed, "scan", "scans"))
	}

	var active, quiet int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status = 'active'),
		count(*) FILTER (WHERE status = 'active' AND (last_heartbeat IS NULL OR last_heartbeat < $1)) FROM collector`,
		now.Add(-collectorQuiet)).Scan(&active, &quiet); err != nil {
		r.fail("collectors: cannot read them")
		return
	}
	switch {
	case active == 0:
		r.ok("collectors: none yet; add a host in the console (Fleet)")
	case quiet > 0:
		r.warn("collectors: %d of %d active not heard from in a day; see Collectors in the console", quiet, active)
	default:
		r.ok("collectors: %s, all heard from in the last day", count(active, "active", "active"))
	}
}

func doctorOIDC(ctx context.Context, r *doctorReport, c *serveFlags) {
	if *c.oidcJWKS == "" {
		r.ok("sign-in: not configured; the console and operator API are off")
		return
	}
	client, err := oidcHTTPClient(*c.oidcCA)
	if err != nil {
		r.fail("sign-in: %v", err)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, doctorTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *c.oidcJWKS, nil)
	if err != nil {
		r.fail("sign-in: -oidc-jwks-url is not a URL")
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		r.fail("sign-in: cannot reach the key set at -oidc-jwks-url; check the address and -oidc-ca")
		return
	}
	defer resp.Body.Close()
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set) != nil || len(set.Keys) == 0 {
		r.fail("sign-in: -oidc-jwks-url answered %d without signing keys", resp.StatusCode)
		return
	}
	r.ok("sign-in: Keycloak's key set answers with %s", count(len(set.Keys), "key", "keys"))
	if *c.clientSecretFile != "" {
		if info, err := os.Stat(*c.clientSecretFile); err != nil || !info.Mode().IsRegular() {
			r.fail("sign-in: cannot read -oidc-client-secret-file")
		} else if info.Mode().Perm()&0o077 != 0 {
			r.fail("sign-in: -oidc-client-secret-file can be read by group or others; chmod 600 it")
		}
	}
}

// certificates decodes every CERTIFICATE block; NewIssuer has already
// checked that the first one parses.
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
