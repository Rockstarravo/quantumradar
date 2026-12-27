package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"

	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity"
)

// Lifetimes of the development certificates. The roots' keys are discarded
// once their certificates are signed, so a leaked configuration directory
// cannot mint more.
const (
	// devLeafValidity stays within the 825 days some browsers accept for
	// any TLS certificate.
	devLeafValidity = 825 * 24 * time.Hour
	initMarker      = ".initialized"
)

// hostName is a DNS name or IP address accepted by -host.
var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

type hostList []string

func (h *hostList) String() string { return strings.Join(*h, ",") }

func (h *hostList) Set(v string) error {
	if net.ParseIP(v) == nil && !hostName.MatchString(v) {
		return errors.New("not a host name or IP address")
	}
	*h = append(*h, v)
	return nil
}

// initDev writes a development configuration: TLS and collector-issuing
// certificates, generated secrets and, with -realm, a Keycloak realm with
// the web client's secret and a first administrator. It is for local
// evaluation only. It does nothing when dir was initialized before.
//
//nolint:gocognit // the command's steps, in the order it runs them; each step reports its own error.
func initDev(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "")
	realm := fs.String("realm", "", "")
	origin := fs.String("public-origin", "https://localhost:10443", "")
	dbHost := fs.String("database-host", "postgres", "")
	var hosts hostList
	fs.Var(&hosts, "host", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *dir == "" || !filepath.IsAbs(*dir) {
		return usageError("init needs -dir with an absolute directory")
	}
	if !hostName.MatchString(*dbHost) {
		return usageError("-database-host must be a host name")
	}
	if u, err := url.Parse(*origin); err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" ||
		u.Fragment != "" || u.User != nil || u.String() != *origin {
		return usageError("-public-origin must be an https origin such as https://host:10443")
	}
	if _, err := os.Stat(filepath.Join(*dir, initMarker)); err == nil {
		fmt.Fprintln(stdout, "already initialized:", *dir)
		return nil
	}
	if entries, err := os.ReadDir(*dir); err == nil && len(entries) > 0 {
		return errors.New("the directory holds files but was not initialized; empty it and run init again")
	}
	var template []byte
	if *realm != "" {
		var err error
		if template, err = os.ReadFile(*realm); err != nil {
			return errors.New("cannot read the realm template")
		}
	}
	files, err := devFiles(hosts, *origin, *dbHost, template)
	if err != nil {
		return err
	}
	for _, sub := range []string{"public", "server", "keycloak", "postgres"} {
		if err := os.MkdirAll(filepath.Join(*dir, sub), 0o700); err != nil {
			return errors.New("cannot create the configuration directory")
		}
	}
	for name, content := range files {
		mode := os.FileMode(0o600)
		if strings.HasPrefix(name, "public/") {
			mode = 0o644
		}
		if err := writeNew(filepath.Join(*dir, name), content, mode); err != nil {
			return err
		}
	}
	if err := writeNew(filepath.Join(*dir, initMarker), nil, 0o600); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "initialized:", *dir)
	return nil
}

// writeNew creates a file that must not exist yet, with exactly mode.
func writeNew(name string, content []byte, mode os.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("cannot create %s", filepath.Base(name))
	}
	_, werr := f.Write(content)
	cerr := f.Close()
	if werr != nil || cerr != nil || os.Chmod(name, mode) != nil {
		return fmt.Errorf("cannot write %s", filepath.Base(name))
	}
	return nil
}

// devFiles builds every file of a development configuration, keyed by its
// path under the configuration directory.
func devFiles(hosts []string, origin, dbHost string, realm []byte) (map[string][]byte, error) {
	now := time.Now()
	files := map[string][]byte{}

	// TLS: a root that signs the server's and Keycloak's certificates.
	tlsRoot, tlsRootKey, err := identity.NewCA("QuantumRadar development TLS root", nil, nil, now, identity.RootValidity)
	if err != nil {
		return nil, err
	}
	files["public/ca.pem"] = identity.CertPEM(tlsRoot)
	serverHosts := append([]string{"localhost", "127.0.0.1", "::1", "server"}, hosts...)
	if files["server/tls.pem"], files["server/tls.key"], err = devLeaf("QuantumRadar server", serverHosts, tlsRoot, tlsRootKey, now); err != nil {
		return nil, err
	}
	if files["keycloak/tls.pem"], files["keycloak/tls.key"], err = devLeaf("QuantumRadar Keycloak", []string{"localhost", "keycloak"}, tlsRoot, tlsRootKey, now); err != nil {
		return nil, err
	}

	// Collector identity: an offline root and the intermediate the server
	// issues collector certificates with.
	collectorRoot, collectorRootKey, err := identity.NewCA("QuantumRadar development collector root", nil, nil, now, identity.RootValidity)
	if err != nil {
		return nil, err
	}
	issuer, issuerKey, err := identity.NewCA("QuantumRadar development collector issuer", collectorRoot, collectorRootKey, now, identity.IssuerValidity)
	if err != nil {
		return nil, err
	}
	files["server/client-ca.pem"] = identity.CertPEM(collectorRoot)
	files["server/issuer.pem"] = identity.CertPEM(issuer)
	if files["server/issuer.key"], err = identity.KeyPEM(issuerKey); err != nil {
		return nil, err
	}

	dbPassword, webSecret, adminPassword := randomSecret(), randomSecret(), randomSecret()
	files["postgres/password"] = []byte(dbPassword + "\n")
	files["server/database-url"] = []byte((&url.URL{Scheme: "postgres", User: url.UserPassword("quantumradar", dbPassword),
		Host: dbHost + ":5432", Path: "/quantumradar", RawQuery: "sslmode=disable"}).String() + "\n")
	files["server/web-client-secret"] = []byte(webSecret + "\n")
	if realm != nil {
		rendered, err := renderRealm(realm, webSecret, origin, adminPassword)
		if err != nil {
			return nil, err
		}
		files["keycloak/quantumradar-realm.json"] = rendered
		files["server/admin-initial-password"] = []byte(adminPassword + "\n")
	}
	return files, nil
}

func randomSecret() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // crypto/rand.Read never fails.
	return base64.RawURLEncoding.EncodeToString(b)
}

// devLeaf makes a TLS server certificate for hosts, signed by ca.
func devLeaf(name string, hosts []string, ca *x509.Certificate, caKey crypto.Signer, now time.Time) (certOut, keyOut []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sn, err := identity.NewSerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(devLeafValidity),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	keyOut, err = identity.KeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyOut, nil
}

// renderRealm sets the web client's secret and redirect URI and adds a first
// administrator, "admin", whose generated password must be changed at the
// first sign-in.
func renderRealm(template []byte, webSecret, origin, adminPassword string) ([]byte, error) {
	var realm map[string]any
	if err := json.Unmarshal(template, &realm); err != nil {
		return nil, errors.New("the realm template is not valid JSON")
	}
	clients, _ := realm["clients"].([]any)
	found := false
	for _, c := range clients {
		client, ok := c.(map[string]any)
		if ok && client["clientId"] == "quantumradar-web" {
			client["secret"] = webSecret
			client["redirectUris"] = []string{origin + "/auth/callback"}
			found = true
		}
	}
	if !found {
		return nil, errors.New("the realm template has no quantumradar-web client")
	}
	if _, ok := realm["users"]; ok {
		return nil, errors.New("the realm template already defines users")
	}
	realm["users"] = []map[string]any{{
		"username": "admin", "enabled": true,
		"firstName": "QuantumRadar", "lastName": "Administrator",
		"email": "admin@quantumradar.invalid", "emailVerified": true,
		"credentials": []map[string]any{{"type": "password", "value": adminPassword, "temporary": true}},
		"realmRoles":  []string{"quantumradar-administrator"},
		// Keycloak's import does not act on "temporary" by itself.
		"requiredActions": []string{"UPDATE_PASSWORD"},
	}}
	out, err := json.MarshalIndent(realm, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
