package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
)

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseCert(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode(pemBytes)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("want one PEM block, got %q", pemBytes)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestInitWritesAUsableDevelopmentConfiguration(t *testing.T) {
	dir := t.TempDir()
	realm := filepath.Join(dir, "realm.json")
	if err := os.WriteFile(realm, readFile(t, "../../deploy/keycloak/quantumradar-realm.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "conf")
	var out, errOut bytes.Buffer
	args := []string{"init", "-dir", conf, "-realm", realm, "-host", "qr.example.test", "-host", "192.0.2.7",
		"-public-origin", "https://qr.example.test:10443", "-database-host", "db"}
	if code := run(context.Background(), args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}

	// Modes: secrets 0600, public files 0644, directories 0700.
	err := filepath.Walk(conf, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		want := os.FileMode(0o600)
		switch {
		case info.IsDir():
			want = 0o700
		case strings.Contains(p, string(filepath.Separator)+"public"+string(filepath.Separator)):
			want = 0o644
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", p, info.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// The server's certificate chains to the public root and names every host.
	root := parseCert(t, readFile(t, filepath.Join(conf, "public/ca.pem")))
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if root.NotAfter.Sub(root.NotBefore) < 9*365*24*time.Hour || !root.IsCA {
		t.Fatalf("root: %v to %v, CA %v", root.NotBefore, root.NotAfter, root.IsCA)
	}
	for file, hosts := range map[string][]string{
		"server":   {"localhost", "127.0.0.1", "::1", "server", "qr.example.test", "192.0.2.7"},
		"keycloak": {"localhost", "keycloak"},
	} {
		pair, err := tls.LoadX509KeyPair(filepath.Join(conf, file, "tls.pem"), filepath.Join(conf, file, "tls.key"))
		if err != nil {
			t.Fatalf("%s key pair: %v", file, err)
		}
		leaf := pair.Leaf
		if leaf.IsCA || leaf.NotAfter.Sub(leaf.NotBefore) > (825*24+1)*time.Hour {
			t.Errorf("%s: CA %v, validity %v", file, leaf.IsCA, leaf.NotAfter.Sub(leaf.NotBefore))
		}
		for _, h := range hosts {
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: h, Roots: roots}); err != nil {
				t.Errorf("%s for %s: %v", file, h, err)
			}
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "other.test", Roots: roots}); err == nil {
			t.Errorf("%s verifies for an unlisted host", file)
		}
	}

	// The issuer loads, issues collector certificates that chain to the
	// client CA, and is not the client CA itself.
	issuer, err := identity.NewIssuer(readFile(t, filepath.Join(conf, "server/issuer.pem")), readFile(t, filepath.Join(conf, "server/issuer.key")))
	if err != nil {
		t.Fatal(err)
	}
	_, csr := identitytest.CSR(t, nil)
	parsed, err := identity.ParseCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Issue(parsed, "11111111-1111-4111-8111-111111111111", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AppendCertsFromPEM(readFile(t, filepath.Join(conf, "server/client-ca.pem")))
	inter := x509.NewCertPool()
	inter.AppendCertsFromPEM([]byte(strings.Join(issued.Chain[1:], "")))
	if _, err := parseCert(t, []byte(issued.Chain[0])).Verify(x509.VerifyOptions{Roots: clientRoots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("collector certificate: %v", err)
	}
	if bytes.Equal(readFile(t, filepath.Join(conf, "server/client-ca.pem")), readFile(t, filepath.Join(conf, "server/issuer.pem"))) {
		t.Fatal("the issuer is the root")
	}
	if _, err := os.Stat(filepath.Join(conf, "public/ca.key")); err == nil {
		t.Fatal("a root key was kept")
	}

	// Secrets: the database URL and the realm carry the generated values.
	password := strings.TrimSpace(string(readFile(t, filepath.Join(conf, "postgres/password"))))
	u, err := url.Parse(strings.TrimSpace(string(readFile(t, filepath.Join(conf, "server/database-url")))))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := u.User.Password(); got != password || len(password) < 32 || u.Host != "db:5432" || u.User.Username() != "quantumradar" {
		t.Fatalf("database URL %s does not match the password", u.Redacted())
	}
	var rendered struct {
		Clients []struct {
			ClientID     string   `json:"clientId"`
			Secret       string   `json:"secret"`
			RedirectURIs []string `json:"redirectUris"`
		} `json:"clients"`
		Users []struct {
			Username        string   `json:"username"`
			RealmRoles      []string `json:"realmRoles"`
			RequiredActions []string `json:"requiredActions"`
			Credentials     []struct {
				Value     string `json:"value"`
				Temporary bool   `json:"temporary"`
			} `json:"credentials"`
		} `json:"users"`
	}
	if err := json.Unmarshal(readFile(t, filepath.Join(conf, "keycloak/quantumradar-realm.json")), &rendered); err != nil {
		t.Fatal(err)
	}
	webSecret := strings.TrimSpace(string(readFile(t, filepath.Join(conf, "server/web-client-secret"))))
	for _, c := range rendered.Clients {
		if c.ClientID == "quantumradar-web" && (c.Secret != webSecret || len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != "https://qr.example.test:10443/auth/callback") {
			t.Fatalf("web client: %+v", c.RedirectURIs)
		} else if c.ClientID != "quantumradar-web" && c.Secret != "" {
			t.Fatalf("%s got a secret", c.ClientID)
		}
	}
	admin := strings.TrimSpace(string(readFile(t, filepath.Join(conf, "server/admin-initial-password"))))
	if len(rendered.Users) != 1 || rendered.Users[0].Username != "admin" || len(rendered.Users[0].Credentials) != 1 ||
		rendered.Users[0].Credentials[0].Value != admin || !rendered.Users[0].Credentials[0].Temporary ||
		len(rendered.Users[0].RealmRoles) != 1 || rendered.Users[0].RealmRoles[0] != "quantumradar-administrator" ||
		len(rendered.Users[0].RequiredActions) != 1 || rendered.Users[0].RequiredActions[0] != "UPDATE_PASSWORD" {
		t.Fatalf("admin user: %+v", rendered.Users)
	}
	if admin == webSecret || admin == password || webSecret == password {
		t.Fatal("secrets repeat")
	}

	// A second run changes nothing.
	before := readFile(t, filepath.Join(conf, "server/issuer.key"))
	out.Reset()
	if code := run(context.Background(), args, &out, &errOut); code != 0 || !strings.Contains(out.String(), "already initialized") {
		t.Fatalf("second run: exit %d, %q", code, out.String())
	}
	if !bytes.Equal(before, readFile(t, filepath.Join(conf, "server/issuer.key"))) {
		t.Fatal("the second run replaced the issuer key")
	}
}

func TestInitWithoutRealm(t *testing.T) {
	conf := t.TempDir()
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"init", "-dir", conf}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, name := range []string{"keycloak/quantumradar-realm.json", "server/admin-initial-password"} {
		if _, err := os.Stat(filepath.Join(conf, name)); err == nil {
			t.Errorf("%s written without a realm", name)
		}
	}
	u, err := url.Parse(strings.TrimSpace(string(readFile(t, filepath.Join(conf, "server/database-url")))))
	if err != nil || u.Host != "postgres:5432" || u.Query().Get("sslmode") != "disable" {
		t.Fatalf("default database URL host %v", err)
	}
}

func TestInitRefusals(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	dirty := filepath.Join(dir, "dirty")
	if err := os.Mkdir(dirty, 0o700); err != nil {
		t.Fatal(err)
	}
	write("dirty/leftover", "x")
	noWeb := write("noweb.json", `{"realm":"quantumradar","clients":[{"clientId":"quantumradar-cli"}]}`)
	withUsers := write("users.json", `{"clients":[{"clientId":"quantumradar-web"}],"users":[]}`)
	notJSON := write("bad.json", `{`)
	fresh := func() string { return filepath.Join(t.TempDir(), "conf") }
	for name, tc := range map[string]struct {
		args []string
		code int
	}{
		"no dir":               {[]string{"init"}, 2},
		"relative dir":         {[]string{"init", "-dir", "conf"}, 2},
		"bad host":             {[]string{"init", "-dir", fresh(), "-host", "bad host"}, 2},
		"bad database host":    {[]string{"init", "-dir", fresh(), "-database-host", "db/x"}, 2},
		"http origin":          {[]string{"init", "-dir", fresh(), "-public-origin", "http://localhost:10443"}, 2},
		"origin with path":     {[]string{"init", "-dir", fresh(), "-public-origin", "https://localhost/ui"}, 2},
		"extra argument":       {[]string{"init", "-dir", fresh(), "x"}, 2},
		"leftover files":       {[]string{"init", "-dir", dirty}, 1},
		"missing realm":        {[]string{"init", "-dir", fresh(), "-realm", filepath.Join(dir, "missing.json")}, 1},
		"realm without web":    {[]string{"init", "-dir", fresh(), "-realm", noWeb}, 1},
		"realm with users":     {[]string{"init", "-dir", fresh(), "-realm", withUsers}, 1},
		"realm not JSON":       {[]string{"init", "-dir", fresh(), "-realm", notJSON}, 1},
		"directory not usable": {[]string{"init", "-dir", write("file", "x")}, 1},
	} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), tc.args, &out, &errOut); code != tc.code {
			t.Errorf("%s: exit %d, want %d (%s)", name, code, tc.code, errOut.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dirty, initMarker)); err == nil {
		t.Fatal("a refused directory was marked initialized")
	}
}
