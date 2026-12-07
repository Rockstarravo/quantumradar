// Package identitytest builds throwaway PKI material for tests only.
package identitytest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// PKI is a test root, collector issuing intermediate and server identity.
type PKI struct {
	Root            *x509.Certificate
	RootPool        *x509.CertPool
	IntermediatePEM []byte
	IntermediateKey []byte
	ServerCert      tls.Certificate
}

var serial int64

func mustKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(t testing.TB, tmpl, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) *x509.Certificate {
	t.Helper()
	serial++
	tmpl.SerialNumber = big.NewInt(serial)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// New creates a fresh PKI valid around now.
func New(t testing.TB) *PKI {
	t.Helper()
	now := time.Now()
	rootKey := mustKey(t)
	rootTmpl := &x509.Certificate{
		Subject: pkix.Name{CommonName: "test root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	root := sign(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	interKey := mustKey(t)
	inter := sign(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "test collector issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(180 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
	}, root, &interKey.PublicKey, rootKey)
	keyDER, err := x509.MarshalPKCS8PrivateKey(interKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKey := mustKey(t)
	server := sign(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, root, &serverKey.PublicKey, rootKey)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &PKI{
		Root: root, RootPool: pool,
		IntermediatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.Raw}),
		IntermediateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		ServerCert:      tls.Certificate{Certificate: [][]byte{server.Raw}, PrivateKey: serverKey, Leaf: server},
	}
}

// CSR returns a fresh P-256 key and a PEM CSR for it.
func CSR(t testing.TB, extra func(*x509.CertificateRequest)) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key := mustKey(t)
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "requested-name-is-ignored"}}
	if extra != nil {
		extra(tmpl)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// ClientCertificate assembles a TLS client certificate from an issued chain.
func ClientCertificate(t testing.TB, key crypto.Signer, chainPEM []string) tls.Certificate {
	t.Helper()
	var out tls.Certificate
	for _, p := range chainPEM {
		block, _ := pem.Decode([]byte(p))
		if block == nil {
			t.Fatal("bad chain PEM")
		}
		out.Certificate = append(out.Certificate, block.Bytes)
	}
	out.PrivateKey = key
	return out
}
