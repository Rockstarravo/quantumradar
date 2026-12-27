// Package serverconfig holds the server's settings as flags, shared by
// serve, doctor and setup so that each accepts exactly the same ones.
package serverconfig

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/postgres"
)

// Flags are serve's settings; doctor and setup read the same ones.
type Flags struct {
	Worker           *bool
	DatabaseURL      *string
	IssuerChain      *string
	IssuerKey        *string
	TLSCert          *string
	TLSKey           *string
	ClientCA         *string
	EnrollAddr       *string
	CollectorAddr    *string
	OperatorAddr     *string
	OIDCIssuer       *string
	OIDCAudience     *string
	OIDCJWKS         *string
	OIDCCA           *string
	OIDCRoles        *string
	OIDCPrefix       *string
	ClientID         *string
	ClientSecretFile *string
	PublicOrigin     *string
	WebRoot          *string
	TokenURL         *string
	CollectorHost    *string
	CollectorCA      *string
	CollectorRelease *string
}

// New defines serve's flags on a new flag set named name.
func New(name string) (*flag.FlagSet, *Flags) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs, &Flags{
		Worker:           fs.Bool("worker", true, "run one worker in this server"),
		DatabaseURL:      fs.String("database-url", "", ""),
		IssuerChain:      fs.String("issuer-chain", "", ""),
		IssuerKey:        fs.String("issuer-key", "", ""),
		TLSCert:          fs.String("tls-cert", "", ""),
		TLSKey:           fs.String("tls-key", "", ""),
		ClientCA:         fs.String("client-ca", "", ""),
		EnrollAddr:       fs.String("enroll-addr", ":8443", ""),
		CollectorAddr:    fs.String("collector-addr", ":9443", ""),
		OperatorAddr:     fs.String("operator-addr", ":10443", ""),
		OIDCIssuer:       fs.String("oidc-issuer", "", ""),
		OIDCAudience:     fs.String("oidc-audience", "", ""),
		OIDCJWKS:         fs.String("oidc-jwks-url", "", ""),
		OIDCCA:           fs.String("oidc-ca", "", ""),
		OIDCRoles:        fs.String("oidc-roles-claim", "", ""),
		OIDCPrefix:       fs.String("oidc-role-prefix", "", ""),
		ClientID:         fs.String("oidc-client-id", "", ""),
		ClientSecretFile: fs.String("oidc-client-secret-file", "", ""),
		PublicOrigin:     fs.String("public-origin", "", ""),
		WebRoot:          fs.String("web-root", "", ""),
		TokenURL:         fs.String("oidc-token-url", "", ""),
		CollectorHost:    fs.String("collector-host", "", ""),
		CollectorCA:      fs.String("collector-ca", "", ""),
		CollectorRelease: fs.String("collector-release", "", ""),
	}
}

// OIDCHTTPClient talks to Keycloak: system roots plus an optional private
// CA, TLS 1.2 or newer, and no redirects.
func OIDCHTTPClient(caFile string) (*http.Client, error) {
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

// DatabaseURL is the flag's value, else QR_DATABASE_URL, else the file
// named by QR_DATABASE_URL_FILE.
func DatabaseURL(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	return postgres.URLFromEnv()
}
