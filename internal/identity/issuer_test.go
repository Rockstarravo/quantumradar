package identity_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
)

const collectorID = "33333333-3333-4333-8333-333333333333"

func TestIssuedCertificateIsScopedClientIdentity(t *testing.T) {
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	_, csrPEM := identitytest.CSR(t, nil)
	csr, err := identity.ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issued, err := issuer.Issue(csr, collectorID, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(issued.Chain) != 2 || issued.IssuerID != issuer.ID() || issued.Serial == "" {
		t.Fatalf("unexpected issued metadata: %+v", issued)
	}
	block, _ := pem.Decode([]byte(issued.Chain[0]))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != collectorID || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "urn:uuid:"+collectorID {
		t.Fatalf("server-chosen identity missing: %v %v", leaf.Subject, leaf.URIs)
	}
	if got := leaf.NotAfter.Sub(now); got > identity.CertificateValidity || got < identity.CertificateValidity-time.Second {
		t.Fatalf("unexpected validity %v", got)
	}
	inter := x509.NewCertPool()
	block, _ = pem.Decode(pki.IntermediatePEM)
	interCert, _ := x509.ParseCertificate(block.Bytes)
	inter.AddCert(interCert)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: pki.RootPool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatalf("issued certificate does not verify for client auth: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pki.RootPool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("collector certificate is usable for server auth")
	}
	peer, ok := identity.PeerFromChain(chains[0])
	if !ok || peer.IssuerID != issuer.ID() || peer.Serial != issued.Serial {
		t.Fatalf("peer identity mismatch: %+v", peer)
	}
	if issued.PublicKeyDigest != identity.PublicKeyDigest(csr) {
		t.Fatal("public key digest mismatch")
	}
}

func TestCSRRejections(t *testing.T) {
	_, withSAN := identitytest.CSR(t, func(r *x509.CertificateRequest) { r.DNSNames = []string{"evil.example"} })
	_, good := identitytest.CSR(t, nil)
	block, _ := pem.Decode([]byte(good))
	tampered := append([]byte(nil), block.Bytes...)
	tampered[len(tampered)-5] ^= 0xff
	weakKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	weakDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, weakKey)
	for name, input := range map[string]string{
		"requested extension": withSAN,
		"bad signature":       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tampered})),
		"weak RSA":            string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: weakDER})),
		"wrong PEM type":      strings.Replace(good, "CERTIFICATE REQUEST", "CERTIFICATE", 2),
		"trailing data":       good + "junk",
		"two blocks":          good + good,
		"not PEM":             "hello",
	} {
		if _, err := identity.ParseCSR(input); !errors.Is(err, identity.ErrBadCSR) {
			t.Errorf("%s: expected ErrBadCSR, got %v", name, err)
		}
	}
}

func TestIssuerConfigurationChecks(t *testing.T) {
	pki := identitytest.New(t)
	other := identitytest.New(t)
	if _, err := identity.NewIssuer(pki.IntermediatePEM, other.IntermediateKey); err == nil {
		t.Error("mismatched issuer key accepted")
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.ServerCert.Certificate[0]})
	if _, err := identity.NewIssuer(leafPEM, pki.IntermediateKey); err == nil {
		t.Error("non-CA issuing certificate accepted")
	}
	if _, err := identity.NewIssuer(nil, pki.IntermediateKey); err == nil {
		t.Error("empty chain accepted")
	}
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	_, csrPEM := identitytest.CSR(t, nil)
	csr, _ := identity.ParseCSR(csrPEM)
	if _, err := issuer.Issue(csr, collectorID, issuer.NotAfter().Add(-time.Hour)); err == nil {
		t.Error("issued a certificate outliving its issuer")
	}
}

func TestAuthorizationsAreUniqueAndStoredAsDigest(t *testing.T) {
	a, da, err := identity.NewAuthorization()
	if err != nil {
		t.Fatal(err)
	}
	b, db, _ := identity.NewAuthorization()
	if a == b || da == db || len(a) < 40 {
		t.Fatal("authorizations are not unique high-entropy values")
	}
	if identity.AuthorizationDigest(a) != da {
		t.Fatal("digest mismatch")
	}
}
