package host

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"
)

const MaxPublicKeyInput = 16 << 10

var (
	ErrPublicKeyRead   = errors.New("cannot read public key candidate")
	ErrPublicKeySize   = errors.New("public key candidate exceeds byte budget")
	ErrPublicKeyFormat = errors.New("invalid or unsupported public key candidate")
)

type PublicKeyMetadata struct {
	Algorithm string  `json:"algorithm"`
	KeyBits   *int    `json:"keyBits"`
	Curve     *string `json:"curve"`
}

// InspectPublicKey accepts one public key. OpenSSH comments are discarded.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func InspectPublicKey(input io.Reader) (PublicKeyMetadata, error) {
	data, err := io.ReadAll(io.LimitReader(input, MaxPublicKeyInput+1))
	if err != nil {
		return PublicKeyMetadata{}, ErrPublicKeyRead
	}
	if len(data) > MaxPublicKeyInput {
		return PublicKeyMetadata{}, ErrPublicKeySize
	}
	data = bytes.TrimSpace(data)
	var key any
	if bytes.HasPrefix(data, []byte("-----BEGIN PUBLIC KEY-----")) {
		if bytes.Count(data, []byte("-----BEGIN ")) != 1 {
			return PublicKeyMetadata{}, ErrPublicKeyFormat
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return PublicKeyMetadata{}, ErrPublicKeyFormat
		}
		key, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return PublicKeyMetadata{}, ErrPublicKeyFormat
		}
	} else {
		// This format is a single public key line, without authorized_keys
		// options or additional records. Only allow known public key forms.
		if bytes.ContainsAny(data, "\r\n") {
			return PublicKeyMetadata{}, ErrPublicKeyFormat
		}
		kind, _, _ := bytes.Cut(data, []byte(" "))
		switch string(kind) {
		case "ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		default:
			return PublicKeyMetadata{}, ErrPublicKeyFormat
		}
		public, _, options, rest, err := ssh.ParseAuthorizedKey(data)
		if err != nil || public.Type() != string(kind) || len(options) != 0 || len(rest) != 0 {
			return PublicKeyMetadata{}, ErrPublicKeyFormat
		}
		cryptoKey, ok := public.(ssh.CryptoPublicKey)
		if !ok {
			return PublicKeyMetadata{}, ErrPublicKeyFormat
		}
		key = cryptoKey.CryptoPublicKey()
	}
	switch key := key.(type) {
	case *rsa.PublicKey:
		bits := key.N.BitLen()
		return PublicKeyMetadata{Algorithm: publicKeyRSA, KeyBits: &bits}, nil
	case *ecdsa.PublicKey:
		bits, curve := key.Params().BitSize, key.Params().Name
		return PublicKeyMetadata{Algorithm: publicKeyECDSA, KeyBits: &bits, Curve: &curve}, nil
	case ed25519.PublicKey:
		return PublicKeyMetadata{Algorithm: publicKeyEd25519}, nil
	default:
		return PublicKeyMetadata{}, ErrPublicKeyFormat
	}
}
