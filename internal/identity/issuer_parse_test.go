package identity_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
)

func TestNewIssuerRefusesDamagedInput(t *testing.T) {
	pki := identitytest.New(t)
	block, _ := pem.Decode(pki.IntermediateKey)
	if block == nil {
		t.Fatal("test key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	}
	if err != nil {
		t.Fatal(err)
	}
	ecKey := parsed.(*ecdsa.PrivateKey)
	sec1, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(typ string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}) }

	// Both EC encodings of the right key are accepted.
	for name, key := range map[string][]byte{"sec1": enc("EC PRIVATE KEY", sec1), "pkcs8": enc("PRIVATE KEY", pkcs8)} {
		if _, err := identity.NewIssuer(pki.IntermediatePEM, key); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyCases := map[string][]byte{
		"not PEM":            []byte("not a key"),
		"trailing data":      append(enc("EC PRIVATE KEY", sec1), []byte("junk")...),
		"unsupported type":   enc("OPENSSH PRIVATE KEY", sec1),
		"broken PKCS#8":      enc("PRIVATE KEY", []byte{1, 2, 3}),
		"broken SEC 1":       enc("EC PRIVATE KEY", []byte{1, 2, 3}),
		"broken PKCS#1":      enc("RSA PRIVATE KEY", []byte{1, 2, 3}),
		"RSA key, EC issuer": enc("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)),
	}
	for name, key := range keyCases {
		if _, err := identity.NewIssuer(pki.IntermediatePEM, key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	chainCases := map[string][]byte{
		"non-certificate block": enc("PUBLIC KEY", []byte{1}),
		"invalid certificate":   enc("CERTIFICATE", []byte{1, 2, 3}),
		"five certificates":     bytesRepeat(pki.IntermediatePEM, 5),
		"trailing data":         append(append([]byte{}, pki.IntermediatePEM...), []byte("junk")...),
	}
	for name, chain := range chainCases {
		if _, err := identity.NewIssuer(chain, pki.IntermediateKey); err == nil {
			t.Errorf("chain %s: accepted", name)
		}
	}
}

func bytesRepeat(b []byte, n int) []byte {
	var out []byte
	for range n {
		out = append(out, b...)
	}
	return out
}

func TestCSRKeyTypes(t *testing.T) {
	csrFor := func(key any) string {
		t.Helper()
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		key  any
		ok   bool
	}{
		{"Ed25519", edKey, true},
		{"P-384", p384, true},
		{"P-224", p224, false},
		{"RSA 2048", small, false},
	}
	for _, c := range cases {
		if _, err := identity.ParseCSR(csrFor(c.key)); (err == nil) != c.ok {
			t.Errorf("%s: err %v, want accepted=%v", c.name, err, c.ok)
		}
	}
}

func TestPeerFromChainNeedsAnIssuer(t *testing.T) {
	if _, ok := identity.PeerFromChain(nil); ok {
		t.Error("empty chain gave a peer")
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1)}
	if _, ok := identity.PeerFromChain([]*x509.Certificate{leaf}); ok {
		t.Error("leaf alone gave a peer")
	}
	peer, ok := identity.PeerFromChain([]*x509.Certificate{leaf, {Raw: []byte("issuer")}})
	if !ok || peer.Serial != "01" || len(peer.IssuerID) != 64 {
		t.Errorf("peer %+v ok %v", peer, ok)
	}
}
