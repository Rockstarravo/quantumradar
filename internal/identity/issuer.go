// Package identity issues and recognizes collector client certificates and
// one-use enrollment authorizations (ADR-003, built-in issuer).
package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"
)

const (
	// CertificateValidity is the proposed collector certificate lifetime.
	CertificateValidity = 7 * 24 * time.Hour
	// backdate tolerates modest clock skew between server and collector.
	backdate = 5 * time.Minute
)

// ErrBadCSR reports an unacceptable certificate signing request. It carries
// no request content.
var ErrBadCSR = errors.New("certificate signing request rejected")

// Issuer signs collector client certificates with an operator-provided
// intermediate CA. The root stays offline.
type Issuer struct {
	cert  *x509.Certificate
	key   crypto.Signer
	chain []string // PEM issuing chain, intermediate first, root excluded
	id    string
}

// NewIssuer loads the issuing chain (intermediate first, optional further
// intermediates, no root) and the intermediate's private key in PEM form.
func NewIssuer(chainPEM, keyPEM []byte) (*Issuer, error) {
	var certs []*x509.Certificate
	var chain []string
	rest := chainPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("issuer chain contains a non-certificate block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("issuer chain contains an invalid certificate")
		}
		certs = append(certs, cert)
		chain = append(chain, string(pem.EncodeToMemory(block)))
	}
	if len(certs) == 0 || len(certs) > 4 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("issuer chain must hold 1 to 4 certificates")
	}
	issuing := certs[0]
	if !issuing.BasicConstraintsValid || !issuing.IsCA || issuing.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("issuing certificate is not a signing CA")
	}
	keyBlock, keyRest := pem.Decode(keyPEM)
	if keyBlock == nil || len(bytes.TrimSpace(keyRest)) != 0 {
		return nil, errors.New("issuer key must be one PEM block")
	}
	key, err := parsePrivateKey(keyBlock)
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(key.Public(), issuing.PublicKey) {
		return nil, errors.New("issuer key does not match the issuing certificate")
	}
	return &Issuer{cert: issuing, key: key, chain: chain, id: IssuerID(issuing)}, nil
}

func parsePrivateKey(block *pem.Block) (crypto.Signer, error) {
	var parsed any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, errors.New("unsupported issuer key encoding")
	}
	if err != nil {
		return nil, errors.New("invalid issuer key")
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("issuer key cannot sign")
	}
	return signer, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	e, ok := a.(equaler)
	return ok && e.Equal(b)
}

// IssuerID is the stable identifier of an issuing certificate.
func IssuerID(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// ID returns this issuer's identifier.
func (i *Issuer) ID() string { return i.id }

// NotAfter returns the issuing certificate's expiry.
func (i *Issuer) NotAfter() time.Time { return i.cert.NotAfter }

// Certificate returns the issuing certificate. Callers must not change it.
func (i *Issuer) Certificate() *x509.Certificate { return i.cert }

// Issued is a newly signed collector certificate.
type Issued struct {
	IssuerID        string
	Serial          string
	NotBefore       time.Time
	NotAfter        time.Time
	PublicKeyDigest [32]byte
	Chain           []string // leaf PEM, then the issuing chain
}

// ParseCSR decodes and checks a PEM CSR: one block, valid self-signature,
// an accepted key type and no requested extensions. Identity comes from the
// server, so any subject in the request is ignored.
func ParseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrBadCSR
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, ErrBadCSR
	}
	if len(csr.Extensions) != 0 {
		return nil, fmt.Errorf("%w: extensions are not accepted", ErrBadCSR)
	}
	if !acceptedKey(csr.PublicKey) {
		return nil, fmt.Errorf("%w: key type or size not accepted", ErrBadCSR)
	}
	return csr, nil
}

func acceptedKey(key crypto.PublicKey) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() || k.Curve == elliptic.P384()
	case ed25519.PublicKey:
		return true
	case *rsa.PublicKey:
		return k.N.BitLen() >= 3072
	}
	return false
}

// PublicKeyDigest identifies the key in a CSR for retry binding.
func PublicKeyDigest(csr *x509.CertificateRequest) [32]byte {
	return sha256.Sum256(csr.RawSubjectPublicKeyInfo)
}

// Issue signs a client-auth certificate for collectorID over the CSR key.
func (i *Issuer) Issue(csr *x509.CertificateRequest, collectorID string, now time.Time) (Issued, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return Issued{}, errors.New("could not allocate serial")
	}
	serial.Add(serial, big.NewInt(1))
	notBefore := now.Add(-backdate).UTC().Truncate(time.Second)
	notAfter := now.Add(CertificateValidity).UTC().Truncate(time.Second)
	if notAfter.After(i.cert.NotAfter) || now.Before(i.cert.NotBefore) {
		return Issued{}, errors.New("issuing certificate validity does not cover a new certificate")
	}
	identity := &url.URL{Scheme: "urn", Opaque: "uuid:" + collectorID}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: collectorID},
		URIs:                  []*url.URL{identity},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, i.cert, csr.PublicKey, i.key)
	if err != nil {
		return Issued{}, errors.New("could not sign certificate")
	}
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return Issued{
		IssuerID:        i.id,
		Serial:          SerialString(serial),
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		PublicKeyDigest: PublicKeyDigest(csr),
		Chain:           append([]string{leaf}, i.chain...),
	}, nil
}

// SerialString is the canonical stored form of a certificate serial.
func SerialString(serial *big.Int) string { return hex.EncodeToString(serial.Bytes()) }

// Peer is the authenticated collector certificate identity from a verified
// TLS chain. Application checks against stored state still apply.
type Peer struct {
	IssuerID string
	Serial   string
}

// PeerFromChain extracts the identity from a verified chain (leaf first).
func PeerFromChain(chain []*x509.Certificate) (Peer, bool) {
	if len(chain) < 2 {
		return Peer{}, false
	}
	return Peer{IssuerID: IssuerID(chain[1]), Serial: SerialString(chain[0].SerialNumber)}, true
}

// NewAuthorization creates a high-entropy one-use enrollment secret and the
// digest that is the only form stored.
func NewAuthorization() (string, [32]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, errors.New("could not create authorization")
	}
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	return secret, AuthorizationDigest(secret), nil
}

// AuthorizationDigest is the stored form of an enrollment secret.
func AuthorizationDigest(secret string) [32]byte { return sha256.Sum256([]byte(secret)) }
