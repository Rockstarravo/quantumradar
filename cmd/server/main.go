// Command server runs the QuantumRadar collector listeners, the operator
// read API behind Keycloak bearer tokens, and local administration commands.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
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
                [-oidc-issuer URL -oidc-audience AUD -oidc-jwks-url URL [-oidc-ca FILE] [-oidc-roles-claim PATH] [-oidc-role-prefix P] [-operator-addr ADDR]]
  server admin register-asset -id UUID -kind host|repository -namespace NS -external-id ID -display HANDLE
  server admin put-scope -asset UUID -scope UUID -revision N -detectors a,b [-selectors a,b] [-freshness-hours N]
  server admin create-enrollment -asset UUID
  server admin collector-status -collector UUID -status active|suspended|revoked

The database URL may also come from QR_DATABASE_URL. Admin commands act as
the local_admin principal and are audited. The operator listener starts only
when the -oidc-* flags are given; -oidc-ca trusts a private CA for the
Keycloak key set endpoint in addition to the system roots.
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
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	var usageErr usageError
	if errors.As(err, &usageErr) {
		fmt.Fprintf(stderr, "%s\n%s", usageErr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

type usageError string

func (u usageError) Error() string { return string(u) }

func databaseURL(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("QR_DATABASE_URL")
}

func openDatabase(ctx context.Context, url string) (*pgxpool.Pool, error) {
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

func serve(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbURL := fs.String("database-url", "", "")
	issuerChain := fs.String("issuer-chain", "", "")
	issuerKey := fs.String("issuer-key", "", "")
	tlsCert := fs.String("tls-cert", "", "")
	tlsKey := fs.String("tls-key", "", "")
	clientCA := fs.String("client-ca", "", "")
	enrollAddr := fs.String("enroll-addr", ":8443", "")
	collectorAddr := fs.String("collector-addr", ":9443", "")
	operatorAddr := fs.String("operator-addr", ":10443", "")
	oidcIssuer := fs.String("oidc-issuer", "", "")
	oidcAudience := fs.String("oidc-audience", "", "")
	oidcJWKS := fs.String("oidc-jwks-url", "", "")
	oidcCA := fs.String("oidc-ca", "", "")
	oidcRoles := fs.String("oidc-roles-claim", "", "")
	oidcPrefix := fs.String("oidc-role-prefix", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usageError("invalid serve arguments")
	}
	if oidcSet := []bool{*oidcIssuer != "", *oidcAudience != "", *oidcJWKS != ""}; oidcSet[0] != oidcSet[1] || oidcSet[1] != oidcSet[2] {
		return usageError("-oidc-issuer, -oidc-audience and -oidc-jwks-url go together")
	}
	for _, required := range []string{*issuerChain, *issuerKey, *tlsCert, *tlsKey, *clientCA} {
		if required == "" {
			return usageError("serve requires issuer, TLS and client CA files")
		}
	}
	chainPEM, err := os.ReadFile(*issuerChain)
	if err != nil {
		return errors.New("cannot read issuer chain")
	}
	keyPEM, err := os.ReadFile(*issuerKey)
	if err != nil {
		return errors.New("cannot read issuer key")
	}
	issuer, err := identity.NewIssuer(chainPEM, keyPEM)
	if err != nil {
		return err
	}
	serverCert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
	if err != nil {
		return errors.New("cannot load TLS certificate")
	}
	rootsPEM, err := os.ReadFile(*clientCA)
	if err != nil {
		return errors.New("cannot read client CA bundle")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootsPEM) {
		return errors.New("client CA bundle holds no certificates")
	}
	var verifier *oidc.Verifier
	if *oidcIssuer != "" || *oidcAudience != "" || *oidcJWKS != "" {
		if verifier, err = newVerifier(*oidcIssuer, *oidcAudience, *oidcJWKS, *oidcCA, *oidcRoles, *oidcPrefix); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := openDatabase(ctx, databaseURL(*dbURL))
	if err != nil {
		return err
	}
	defer pool.Close()
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	store := inventory.New(pool, issuer, nil)
	limits := httpapi.DefaultLimits(nil)

	servers := []*http.Server{
		newServer(*enrollAddr, httpapi.EnrollmentHandler(store, logger, limits), httpapi.EnrollmentTLS(serverCert)),
		newServer(*collectorAddr, httpapi.CollectorHandler(store, logger, limits), httpapi.CollectorTLS(serverCert, roots)),
	}
	listening := []any{"enroll", *enrollAddr, "collector", *collectorAddr}
	if verifier != nil {
		servers = append(servers, newServer(*operatorAddr, httpapi.OperatorHandler(store, verifier, logger, limits), httpapi.OperatorTLS(serverCert)))
		listening = append(listening, "operator", *operatorAddr)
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

// newVerifier builds the operator token verifier. The key set client trusts
// the system roots plus an optional private CA, never skips verification and
// does not follow redirects off the configured endpoint.
func newVerifier(issuer, audience, jwksURL, caFile, rolesClaim, rolePrefix string) (*oidc.Verifier, error) {
	if issuer == "" || audience == "" || jwksURL == "" {
		return nil, usageError("-oidc-issuer, -oidc-audience and -oidc-jwks-url go together")
	}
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
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return oidc.New(oidc.Config{Issuer: issuer, Audience: audience, JWKSURL: jwksURL,
		RolesClaim: rolesClaim, RolePrefix: rolePrefix, HTTPClient: client})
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
	revision := fs.Int64("revision", -1, "")
	detectors := fs.String("detectors", "", "")
	selectors := fs.String("selectors", "", "")
	freshness := fs.Int("freshness-hours", 24, "")
	collector := fs.String("collector", "", "")
	status := fs.String("status", "", "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return usageError("invalid admin arguments")
	}
	pool, err := openDatabase(ctx, databaseURL(*dbURL))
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
	default:
		return usageError("unknown admin command")
	}
	if e, ok := inventory.AsError(err); ok {
		return errors.New(e.Code)
	}
	return err
}
