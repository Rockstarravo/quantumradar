package agent

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func privateState(t *testing.T) *State {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Damaged credentials are refused when loaded, never half used.
func TestDamagedCredentialsAreRefused(t *testing.T) {
	ecKey, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	ecPEM, err := encodeKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "no identity"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	noURI, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ecKey.Public(), ecKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
	for name, data := range map[string][]byte{
		"no key":                []byte("nothing here\n"),
		"another block type":    pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1}}),
		"an unparseable key":    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"an RSA key":            pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}),
		"no certificate":        ecPEM,
		"a broken certificate":  append(append([]byte{}, ecPEM...), certPEM([]byte{1, 2, 3})...),
		"no collector identity": append(append([]byte{}, ecPEM...), certPEM(noURI)...),
	} {
		s := privateState(t)
		if err := s.writePrivate(credentialsFile, data); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Credentials(); err == nil || errors.Is(err, ErrNotEnrolled) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLocatorSecretMustBeWhole(t *testing.T) {
	s := privateState(t)
	if _, err := s.LocatorKey("a", "b"); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("before enrollment: %v", err)
	}
	if err := s.writePrivate(locatorFile, []byte("short")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LocatorKey("a", "b"); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("a short secret: %v", err)
	}
	// An existing secret, even a damaged one, is never replaced silently.
	if err := s.ensureLocatorSecret(); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.readPrivate(locatorFile); string(got) != "short" {
		t.Fatalf("the secret was replaced: %q", got)
	}
}

func TestBuildCredentialsBoundsTheChain(t *testing.T) {
	key, _ := newKey()
	chain := make([]string, 9)
	for i := range chain {
		chain[i] = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
	}
	if _, err := buildCredentials(key, chain, "x"); err == nil {
		t.Fatal("a chain of nine accepted")
	}
	if _, err := buildCredentials(key, []string{"not pem"}, "x"); err == nil {
		t.Fatal("a chain that is not PEM accepted")
	}
	if _, err := buildCredentials(key, []string{"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"}, "x"); err == nil {
		t.Fatal("an unparseable certificate accepted")
	}
}
