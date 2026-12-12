// Command server runs the QuantumRadar collector listeners, the operator
// read API behind Keycloak bearer tokens, and local administration commands.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
	"github.com/Rockstarravo/quantumradar/internal/postgres"
)

const usage = `usage:
  server serve  -database-url URL -issuer-chain FILE -issuer-key FILE -tls-cert FILE -tls-key FILE -client-ca FILE [-enroll-addr ADDR] [-collector-addr ADDR]
                [-oidc-issuer URL -oidc-audience AUD -oidc-jwks-url URL [-oidc-ca FILE] [-oidc-roles-claim PATH] [-oidc-role-prefix P] [-operator-addr ADDR]
                 [-oidc-client-id ID -oidc-client-secret-file FILE -public-origin https://HOST[:PORT] [-oidc-token-url URL] [-web-root DIR]
                  [-collector-host HOST] [-collector-ca FILE] [-collector-release vX.Y.Z]]]
  server doctor [the flags serve takes; none beside a server running as process 1]
  server init -dir DIR [-realm FILE] [-public-origin https://HOST[:PORT]] [-database-host HOST] [-host NAME]...
  server admin register-asset -id UUID -kind host|repository -namespace NS -external-id ID -display HANDLE
  server admin put-scope -asset UUID -scope UUID -revision N -detectors a,b [-selectors a,b] [-freshness-hours N]
  server admin create-enrollment -asset UUID
  server admin collector-status -collector UUID -status active|suspended|revoked
  server admin retry-projection -scan UUID

doctor checks a configuration without starting the server or changing
anything: the issuer, TLS and client CA files and their expiry, whether the
client CA trusts the issuer, the database and its schema version, whether
the worker keeps up, collectors that have gone quiet, and Keycloak's key
set. Each line starts with ok, warn or FAIL; it exits 1 if any check failed.
Without flags, it uses those of the server running as process 1, as in a
container: docker compose exec server server doctor.

init writes a development configuration to DIR, for local evaluation only:
TLS certificates for the server and Keycloak signed by a new root
(public/ca.pem), a collector-issuing CA, and generated secrets. With -realm
it renders that Keycloak realm with the web client's secret and a first
administrator, "admin", whose password must be changed at first sign-in.
-host adds names or addresses to the server's certificate. The roots' keys
are not kept. init does nothing when DIR was initialized before.

The database URL may also come from QR_DATABASE_URL, or from the file named
by QR_DATABASE_URL_FILE, which group and others must not be able to read.
Admin commands act as
the local_admin principal and are audited. The operator listener starts only
when the -oidc-* flags are given; -oidc-ca trusts a private CA for the
Keycloak key set endpoint in addition to the system roots. The three
browser-login flags enable interactive login on the operator listener; the
client secret file must not be readable by group or others. -oidc-token-url
replaces the token endpoint derived from the issuer, for a server that reaches
Keycloak under another name than browsers do.
`

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = serve(ctx, args[1:], stderr)
	case "admin":
		err = admin(ctx, args[1:], stdout)
	case "init":
		err = initDev(args[1:], stdout)
	case "doctor":
		err = doctor(ctx, args[1:], stdout, time.Now())
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	var usageErr usageError
	if errors.As(err, &usageErr) {
		fmt.Fprintf(stderr, "%s\n%s", usageErr, usage)
		return 2
	}
	if errors.Is(err, errDoctorFailed) {
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

type usageError string

func (u usageError) Error() string { return string(u) }

// databaseURL is the flag's value, else QR_DATABASE_URL, else the file
// named by QR_DATABASE_URL_FILE.
func databaseURL(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	return postgres.URLFromEnv()
}

func openDatabase(ctx context.Context, flagValue string) (*pgxpool.Pool, error) {
	url, err := databaseURL(flagValue)
	if err != nil {
		return nil, err
	}
	if url == "" {
		return nil, usageError("a database URL is required")
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, errors.New("invalid database URL")
	}
	if _, err := postgres.Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// serveFlags are serve's settings; doctor reads the same ones.
type serveFlags struct {
	dbURL            *string
	issuerChain      *string
	issuerKey        *string
	tlsCert          *string
	tlsKey           *string
	clientCA         *string
	enrollAddr       *string
	collectorAddr    *string
	operatorAddr     *string
	oidcIssuer       *string
	oidcAudience     *string
	oidcJWKS         *string
	oidcCA           *string
	oidcRoles        *string
	oidcPrefix       *string
	clientID         *string
	clientSecretFile *string
	publicOrigin     *string
	webRoot          *string
	tokenURL         *string
	collectorHost    *string
	collectorCA      *string
	collectorRelease *string
}

func newServeFlags(name string) (*flag.FlagSet, *serveFlags) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs, &serveFlags{
		dbURL:            fs.String("database-url", "", ""),
		issuerChain:      fs.String("issuer-chain", "", ""),
		issuerKey:        fs.String("issuer-key", "", ""),
		tlsCert:          fs.String("tls-cert", "", ""),
		tlsKey:           fs.String("tls-key", "", ""),
		clientCA:         fs.String("client-ca", "", ""),
		enrollAddr:       fs.String("enroll-addr", ":8443", ""),
		collectorAddr:    fs.String("collector-addr", ":9443", ""),
		operatorAddr:     fs.String("operator-addr", ":10443", ""),
		oidcIssuer:       fs.String("oidc-issuer", "", ""),
		oidcAudience:     fs.String("oidc-audience", "", ""),
		oidcJWKS:         fs.String("oidc-jwks-url", "", ""),
		oidcCA:           fs.String("oidc-ca", "", ""),
		oidcRoles:        fs.String("oidc-roles-claim", "", ""),
		oidcPrefix:       fs.String("oidc-role-prefix", "", ""),
		clientID:         fs.String("oidc-client-id", "", ""),
		clientSecretFile: fs.String("oidc-client-secret-file", "", ""),
		publicOrigin:     fs.String("public-origin", "", ""),
		webRoot:          fs.String("web-root", "", ""),
		tokenURL:         fs.String("oidc-token-url", "", ""),
		collectorHost:    fs.String("collector-host", "", ""),
		collectorCA:      fs.String("collector-ca", "", ""),
		collectorRelease: fs.String("collector-release", "", ""),
	}
}

func serve(ctx context.Context, args []string, stderr io.Writer) error {
	fs, c := newServeFlags("serve")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usageError("invalid serve arguments")
	}
	if oidcSet := []bool{*c.oidcIssuer != "", *c.oidcAudience != "", *c.oidcJWKS != ""}; oidcSet[0] != oidcSet[1] || oidcSet[1] != oidcSet[2] {
		return usageError("-oidc-issuer, -oidc-audience and -oidc-jwks-url go together")
	}
	if browserSet := []bool{*c.clientID != "", *c.clientSecretFile != "", *c.publicOrigin != ""}; browserSet[0] != browserSet[1] || browserSet[1] != browserSet[2] ||
		(browserSet[0] && *c.oidcIssuer == "") {
		return usageError("-oidc-client-id, -oidc-client-secret-file and -public-origin go together, with the -oidc-* verifier flags")
	}
	if (*c.webRoot != "" || *c.tokenURL != "" || *c.collectorHost != "" || *c.collectorCA != "" || *c.collectorRelease != "") && *c.clientID == "" {
		return usageError("-web-root, -oidc-token-url and -collector-* need browser login: -oidc-client-id, -oidc-client-secret-file and -public-origin")
	}
	for _, required := range []string{*c.issuerChain, *c.issuerKey, *c.tlsCert, *c.tlsKey, *c.clientCA} {
		if required == "" {
			return usageError("serve requires issuer, TLS and client CA files")
		}
	}
	chainPEM, err := os.ReadFile(*c.issuerChain)
	if err != nil {
		return errors.New("cannot read issuer chain")
	}
	keyPEM, err := os.ReadFile(*c.issuerKey)
	if err != nil {
		return errors.New("cannot read issuer key")
	}
	issuer, err := identity.NewIssuer(chainPEM, keyPEM)
	if err != nil {
		return err
	}
	serverCert, err := tls.LoadX509KeyPair(*c.tlsCert, *c.tlsKey)
	if err != nil {
		return errors.New("cannot load TLS certificate")
	}
	rootsPEM, err := os.ReadFile(*c.clientCA)
	if err != nil {
		return errors.New("cannot read client CA bundle")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootsPEM) {
		return errors.New("client CA bundle holds no certificates")
	}
	var verifier *oidc.Verifier
	var browser *httpapi.BrowserLogin
	if *c.oidcIssuer != "" || *c.oidcAudience != "" || *c.oidcJWKS != "" {
		client, err := oidcHTTPClient(*c.oidcCA)
		if err != nil {
			return err
		}
		if verifier, err = oidc.New(oidc.Config{Issuer: *c.oidcIssuer, Audience: *c.oidcAudience, JWKSURL: *c.oidcJWKS,
			RolesClaim: *c.oidcRoles, RolePrefix: *c.oidcPrefix, HTTPClient: client}); err != nil {
			return err
		}
		if *c.clientID != "" {
			if browser, err = newBrowserLogin(*c.oidcIssuer, *c.clientID, *c.clientSecretFile, *c.publicOrigin, *c.tokenURL, client); err != nil {
				return err
			}
			if browser.Install, err = installSettings(*c.publicOrigin, *c.collectorHost, *c.collectorCA, *c.collectorRelease); err != nil {
				return err
			}
			if *c.webRoot != "" {
				if browser.Assets, err = consoleAssets(*c.webRoot); err != nil {
					return err
				}
			}
		}
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := openDatabase(ctx, *c.dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	store := inventory.New(pool, issuer, nil)
	limits := httpapi.DefaultLimits(nil)

	servers := []*http.Server{
		newServer(*c.enrollAddr, httpapi.EnrollmentHandler(store, logger, limits), httpapi.EnrollmentTLS(serverCert)),
		newServer(*c.collectorAddr, httpapi.CollectorHandler(store, logger, limits), httpapi.CollectorTLS(serverCert, roots)),
	}
	listening := []any{"enroll", *c.enrollAddr, "collector", *c.collectorAddr}
	if verifier != nil {
		servers = append(servers, newServer(*c.operatorAddr, httpapi.OperatorHandler(store, verifier, logger, limits, browser), httpapi.OperatorTLS(serverCert)))
		listening = append(listening, "operator", *c.operatorAddr)
	}
	errs := make(chan error, len(servers))
	for _, s := range servers {
		go func() {
			if err := s.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}()
	}
	go expireLoop(ctx, store, logger)
	logger.Info("listening", listening...)
	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errs:
	}
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
	return runErr
}

// oidcHTTPClient talks to Keycloak: system roots plus an optional private
// CA, TLS 1.2 or newer, and no redirects.
func oidcHTTPClient(caFile string) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, errors.New("cannot read OIDC CA bundle")
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("OIDC CA bundle holds no certificates")
		}
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// maxClientSecretBytes bounds the client secret file.
const maxClientSecretBytes = 512

func newBrowserLogin(issuer, clientID, secretFile, origin, tokenURL string, client *http.Client) (*httpapi.BrowserLogin, error) {
	info, err := os.Stat(secretFile)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("cannot read OIDC client secret file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("OIDC client secret file must not be readable by group or others")
	}
	raw, err := os.ReadFile(secretFile)
	if err != nil || len(raw) > maxClientSecretBytes {
		return nil, errors.New("cannot read OIDC client secret file")
	}
	secret := strings.TrimRight(string(raw), "\r\n")
	if secret == "" || strings.ContainsAny(secret, " \t\r\n") {
		return nil, errors.New("OIDC client secret file must hold one secret")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.String() != origin {
		return nil, usageError("-public-origin must be an https origin such as https://host:10443")
	}
	flow, err := oidc.NewLogin(oidc.LoginConfig{Issuer: issuer, ClientID: clientID, ClientSecret: secret,
		RedirectURL: origin + "/auth/callback", TokenURL: tokenURL, HTTPClient: client})
	if err != nil {
		return nil, err
	}
	return &httpapi.BrowserLogin{Flow: flow, Origin: origin}, nil
}

// Install-setting checks: the same forms deploy/collector/install.sh accepts.
var (
	installHost    = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$|^\[[0-9A-Fa-f:]{2,39}\]$`)
	installRelease = regexp.MustCompile(`^v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)
)

// maxCollectorCABytes bounds -collector-ca, which the console shows.
const maxCollectorCABytes = 64 << 10

// installSettings checks what the console puts in its collector install
// command. The host defaults to the public origin's host name.
func installSettings(origin, host, caFile, release string) (httpapi.InstallSettings, error) {
	var out httpapi.InstallSettings
	if host == "" {
		if u, err := url.Parse(origin); err == nil {
			host = u.Hostname()
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
		}
	}
	if !installHost.MatchString(host) {
		return out, usageError("-collector-host must be a host name or address, without a port")
	}
	out.Server = host
	if release != "" && !installRelease.MatchString(release) {
		return out, usageError("-collector-release must look like v1.2.3")
	}
	out.Release = release
	if caFile == "" {
		return out, nil
	}
	info, err := os.Stat(caFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCollectorCABytes {
		return out, errors.New("cannot read -collector-ca, or it is over 64 KiB")
	}
	raw, err := os.ReadFile(caFile)
	if err != nil {
		return out, errors.New("cannot read -collector-ca")
	}
	// Only certificates, re-encoded, so nothing else in the file (a private
	// key by mistake, comments, PEM headers) can reach a browser.
	var b strings.Builder
	for rest := raw; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) != 0 {
				return out, errors.New("-collector-ca must hold only PEM certificates")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return out, errors.New("-collector-ca must hold only PEM certificates")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return out, errors.New("-collector-ca holds a certificate that does not parse")
		}
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))
	}
	if b.Len() == 0 {
		return out, errors.New("-collector-ca holds no certificates")
	}
	out.CA = b.String()
	return out, nil
}

// consoleAssets opens the built console. The directory must hold index.html.
func consoleAssets(dir string) (iofs.FS, error) {
	if !filepath.IsAbs(dir) {
		return nil, usageError("-web-root must be an absolute directory")
	}
	if info, err := os.Stat(filepath.Join(dir, "index.html")); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("-web-root holds no index.html; build the console with npm run build in web/")
	}
	return os.DirFS(dir), nil
}

func newServer(addr string, h http.Handler, cfg *tls.Config) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h, TLSConfig: cfg,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
}

func expireLoop(ctx context.Context, store *inventory.Store, logger *slog.Logger) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if n, err := store.ExpireOpenScans(ctx); err != nil && ctx.Err() == nil {
			logger.Error("expire open scans failed")
		} else if n > 0 {
			logger.Info("expired open scans", "count", n)
		}
		if n, err := store.PurgeSessions(ctx); err != nil && ctx.Err() == nil {
			logger.Error("purge operator sessions failed")
		} else if n > 0 {
			logger.Info("purged operator sessions", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func splitList(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

func admin(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return usageError("missing admin command")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbURL := fs.String("database-url", "", "")
	id := fs.String("id", "", "")
	kind := fs.String("kind", "", "")
	namespace := fs.String("namespace", "", "")
	externalID := fs.String("external-id", "", "")
	display := fs.String("display", "", "")
	asset := fs.String("asset", "", "")
	scope := fs.String("scope", "", "")
	scan := fs.String("scan", "", "")
	revision := fs.Int64("revision", -1, "")
	detectors := fs.String("detectors", "", "")
	selectors := fs.String("selectors", "", "")
	freshness := fs.Int("freshness-hours", 24, "")
	collector := fs.String("collector", "", "")
	status := fs.String("status", "", "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return usageError("invalid admin arguments")
	}
	pool, err := openDatabase(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	store := inventory.New(pool, nil, nil)
	principal := inventory.Principal{Kind: "local_admin", ID: "cli"}
	switch args[0] {
	case "register-asset":
		err = store.PutAsset(ctx, principal, *id, inventory.AssetInput{Kind: *kind, Namespace: *namespace, ExternalIdentity: *externalID, DisplayHandle: *display})
	case "put-scope":
		err = store.PutScope(ctx, principal, *asset, *scope, inventory.ScopeInput{
			Revision: *revision, SelectorHandles: splitList(*selectors), Detectors: splitList(*detectors), FreshnessHours: *freshness, Origin: "manual"})
	case "create-enrollment":
		var grant inventory.Grant
		grant, err = store.CreateEnrollment(ctx, principal, *asset)
		if err == nil {
			// The authorization is shown once; deliver it out of band.
			return json.NewEncoder(stdout).Encode(map[string]string{
				"enrollmentId": grant.EnrollmentID, "authorization": grant.Authorization, "expiresAt": grant.ExpiresAt.Format(time.RFC3339)})
		}
	case "collector-status":
		err = store.SetCollectorStatus(ctx, principal, *collector, *status)
	case "retry-projection":
		err = store.RetryProjection(ctx, principal, *scan)
	default:
		return usageError("unknown admin command")
	}
	if e, ok := inventory.AsError(err); ok {
		return errors.New(e.Code)
	}
	return err
}
