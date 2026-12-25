package host

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

func certificateFixture(t testing.TB) ([]byte, []byte) {
	t.Helper()
	return makeCertificateFixture(t, elliptic.P256(), 1)
}

func makeCertificateFixture(t testing.TB, curve elliptic.Curve, serial int64) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "synthetic-sensitive-subject"},
		DNSNames:     []string{"synthetic-sensitive-host.example"},
		NotBefore:    time.Unix(1_700_000_000, 0),
		NotAfter:     time.Unix(1_800_000_000, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestInspectCertificatesAllowlistedMetadata(t *testing.T) {
	der, armored := certificateFixture(t)
	for _, tc := range []struct {
		name  string
		input []byte
		count int
	}{
		{"DER", der, 1},
		{"PEM", armored, 1},
		{"CRLF PEM bundle", bytes.ReplaceAll(bytes.Repeat(armored, 2), []byte("\n"), []byte("\r\n")), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InspectCertificates(bytes.NewReader(tc.input))
			if err != nil || len(got) != tc.count {
				t.Fatalf("got %d certificates, %v", len(got), err)
			}
			for _, f := range got {
				if f.Algorithm != "ECDSA" || f.KeyBits == nil || *f.KeyBits != 256 ||
					f.Curve == nil || *f.Curve != "P-256" || f.NotBefore.Unix() != 1_700_000_000 || f.NotAfter.Unix() != 1_800_000_000 {
					t.Fatalf("unexpected facts: %+v", f)
				}
			}
			output, err := json.Marshal(got)
			if err != nil || bytes.Contains(output, []byte("synthetic-sensitive")) {
				t.Fatalf("unexpected serialized metadata: %s (%v)", output, err)
			}
		})
	}
}

func TestInspectCertificatesRejectsWholeAmbiguousInput(t *testing.T) {
	der, armored := certificateFixture(t)
	for name, input := range map[string][]byte{
		"empty":                             nil,
		"malformed DER":                     der[:5],
		"DER trailing data":                 append(bytes.Clone(der), 0),
		"malformed PEM before good PEM":     append([]byte("-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"), armored...),
		"unfinished PEM":                    []byte("-----BEGIN CERTIFICATE-----\nAAAA\n"),
		"fixture secret before certificate": append([]byte("-----BEGIN PRIVATE KEY-----\nsynthetic-token\n-----END PRIVATE KEY-----\n"), armored...),
		"fixture secret after certificate":  append(bytes.Clone(armored), []byte("synthetic-password")...),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := InspectCertificates(bytes.NewReader(input))
			if got != nil || err != ErrCertificateFormat {
				t.Fatalf("unexpected metadata or diagnostic: %v, %v", got, err)
			}
		})
	}
}

type failingCertificateReader struct{}

func (failingCertificateReader) Read([]byte) (int, error) { return 0, errors.New("synthetic-token") }

func TestInspectCertificatesBoundsAndRedacts(t *testing.T) {
	input := strings.NewReader(strings.Repeat("A", MaxCertificateInput+100))
	got, err := InspectCertificates(input)
	if got != nil || err != ErrCertificateSize || input.Len() != 99 {
		t.Fatalf("unexpected quota outcome: %v, %v, %d bytes remaining", got, err, input.Len())
	}
	got, err = InspectCertificates(failingCertificateReader{})
	if got != nil || err != ErrCertificateRead {
		t.Fatalf("unexpected reader diagnostic: %v, %v", got, err)
	}
}

func TestCertificateMetadataKeyTypes(t *testing.T) {
	rsaKey := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 2047), E: 65537}
	rsaFacts := certificateMetadata(&x509.Certificate{PublicKeyAlgorithm: x509.RSA, PublicKey: rsaKey})
	if rsaFacts.Algorithm != "RSA" || rsaFacts.KeyBits == nil || *rsaFacts.KeyBits != 2048 || rsaFacts.Curve != nil {
		t.Fatalf("unexpected RSA metadata: %+v", rsaFacts)
	}
	edFacts := certificateMetadata(&x509.Certificate{PublicKeyAlgorithm: x509.Ed25519, PublicKey: ed25519.PublicKey{}})
	if edFacts.Algorithm != "Ed25519" || edFacts.KeyBits != nil || edFacts.Curve != nil {
		t.Fatalf("unexpected Ed25519 metadata: %+v", edFacts)
	}
}

func FuzzInspectCertificates(f *testing.F) {
	der, armored := certificateFixture(f)
	f.Add(der)
	f.Add(armored)
	f.Add([]byte("synthetic-password"))
	f.Fuzz(func(t *testing.T, input []byte) {
		facts, err := InspectCertificates(bytes.NewReader(input))
		switch err {
		case nil:
			if len(facts) == 0 || len(input) > MaxCertificateInput {
				t.Fatal("unexpected successful parse")
			}
		case ErrCertificateFormat, ErrCertificateSize:
			if facts != nil {
				t.Fatal("failed parse returned metadata")
			}
		default:
			t.Fatalf("unexpected diagnostic: %v", err)
		}
	})
}

func TestCertificateLabeledFixtures(t *testing.T) {
	curves := []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()}
	positives, negatives := 0, 0
	for i := 1; i <= 15; i++ {
		der, armored := makeCertificateFixture(t, curves[(i-1)%len(curves)], int64(i))
		for _, input := range [][]byte{der, armored} {
			got, err := InspectCertificates(bytes.NewReader(input))
			if err != nil || len(got) != 1 {
				t.Errorf("positive fixture %d: %v, %v", i, got, err)
			} else {
				positives++
			}
		}
		for _, input := range [][]byte{
			append(bytes.Clone(der), byte(i)),
			append(bytes.Clone(armored), fmt.Appendf(nil, "synthetic-password-%d", i)...),
		} {
			got, err := InspectCertificates(bytes.NewReader(input))
			if err != ErrCertificateFormat || len(got) != 0 {
				t.Errorf("negative fixture %d: %v, %v", i, got, err)
			} else {
				negatives++
			}
		}
	}
	t.Logf("recognized %d/30 positive fixtures, rejected %d/30 negative fixtures", positives, negatives)
}

func TestSubjectKeyAndIssuerSignatureAreIndependent(t *testing.T) {
	subject, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(5), SignatureAlgorithm: x509.SHA256WithRSA}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "synthetic-private-issuer"}}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &subject.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := InspectCertificates(bytes.NewReader(der))
	if err != nil || len(facts) != 1 {
		t.Fatalf("certificate: %v, %v", facts, err)
	}
	f := facts[0]
	if f.Algorithm != "ECDSA" || f.IssuerSignature != "SHA256-RSA" || !ValidIssuerSignature(f.IssuerSignature) {
		t.Fatalf("mixed roles: %+v", f)
	}
	if issuerSignature(x509.UnknownSignatureAlgorithm) != "" || !ValidIssuerSignature("") || ValidIssuerSignature("synthetic-private-issuer") {
		t.Fatal("unknown signature metadata escaped the allowlist")
	}
}

// Go 1.27 gave ML-DSA keys and signatures names of their own. The collector's
// report is unchanged until ML-DSA is added on purpose: the key stays unknown
// and the signature absent, and the bundle's other certificates are still read.
func TestMLDSACertificatesAreReportedAsUnknown(t *testing.T) {
	_, known := certificateFixture(t)
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(7)}
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			facts, err := InspectCertificates(bytes.NewReader(append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), known...)))
			if err != nil || len(facts) != 2 {
				t.Fatalf("bundle: %v, %v", facts, err)
			}
			if f := facts[0]; f.Algorithm != "0" || f.IssuerSignature != "" || f.KeyBits != nil || f.Curve != nil {
				t.Errorf("ML-DSA certificate: %+v", f)
			}
			if facts[1].Algorithm != "ECDSA" {
				t.Errorf("certificate after it: %+v", facts[1])
			}
		})
	}
}
