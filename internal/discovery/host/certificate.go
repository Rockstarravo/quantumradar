package host

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"time"
)

const MaxCertificateInput = 256 << 10

var (
	ErrCertificateRead   = errors.New("cannot read certificate candidate")
	ErrCertificateSize   = errors.New("certificate candidate exceeds byte budget")
	ErrCertificateFormat = errors.New("invalid or unsupported certificate candidate")
)

// CertificateMetadata contains only allowlisted facts. Certificate presence
// does not establish deployment, trust or runtime use.
type CertificateMetadata struct {
	Algorithm string    `json:"algorithm"`
	KeyBits   *int      `json:"keyBits"`
	Curve     *string   `json:"curve"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
}

// InspectCertificates parses a bounded certificate-only input. It returns no
// metadata for mixed or malformed bundles and never returns parser input.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func InspectCertificates(input io.Reader) ([]CertificateMetadata, error) {
	data, err := io.ReadAll(io.LimitReader(input, MaxCertificateInput+1))
	if err != nil {
		return nil, ErrCertificateRead
	}
	if len(data) > MaxCertificateInput {
		return nil, ErrCertificateSize
	}
	if len(data) > 0 && data[0] == 0x30 {
		cert, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, ErrCertificateFormat
		}
		return []CertificateMetadata{certificateMetadata(cert)}, nil
	}

	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	var result []CertificateMetadata
	for rest := bytes.TrimSpace(data); len(rest) > 0; rest = bytes.TrimSpace(rest) {
		first, remainder, found := bytes.Cut(rest, []byte("\n"))
		if !found || string(bytes.TrimSuffix(first, []byte("\r"))) != begin {
			return nil, ErrCertificateFormat
		}
		var encoded []byte
		for {
			line, next, hasNext := bytes.Cut(remainder, []byte("\n"))
			line = bytes.TrimSuffix(line, []byte("\r"))
			if string(line) == end {
				rest = next
				break
			}
			if !hasNext || len(line) == 0 || line[0] == '-' {
				return nil, ErrCertificateFormat
			}
			encoded = append(encoded, line...)
			remainder = next
		}
		der := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
		n, err := base64.StdEncoding.Strict().Decode(der, encoded)
		if err != nil {
			return nil, ErrCertificateFormat
		}
		cert, err := x509.ParseCertificate(der[:n])
		if err != nil {
			return nil, ErrCertificateFormat
		}
		result = append(result, certificateMetadata(cert))
	}
	if len(result) == 0 {
		return nil, ErrCertificateFormat
	}
	return result, nil
}

func certificateMetadata(cert *x509.Certificate) CertificateMetadata {
	facts := CertificateMetadata{
		Algorithm: cert.PublicKeyAlgorithm.String(),
		NotBefore: cert.NotBefore.UTC(),
		NotAfter:  cert.NotAfter.UTC(),
	}
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := key.N.BitLen()
		facts.KeyBits = &bits
	case *ecdsa.PublicKey:
		bits, curve := key.Params().BitSize, key.Params().Name
		facts.KeyBits, facts.Curve = &bits, &curve
	}
	return facts
}
