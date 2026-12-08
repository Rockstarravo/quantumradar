// Package agent is the managed collector's side of the protocol: its
// on-disk identity, enrollment, renewal and replay-safe uploads.
//
// All state lives in one directory that only the collector's user may
// access. Credentials (private key and certificate chain) are one file that
// is replaced atomically, so a crash never pairs a key with the wrong
// certificate.
package agent

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	credentialsFile = "credentials.pem"
	pendingKeyFile  = "renewal-key.pem"
	locatorFile     = "locator.key"
	maxStateFile    = 64 << 10
)

// ErrNotEnrolled reports a state directory without credentials.
var ErrNotEnrolled = errors.New("agent: not enrolled")

// State is the collector's state directory.
type State struct{ dir string }

// OpenState checks that dir is a directory owned by this user with no
// group or other access, and returns it.
func OpenState(dir string) (*State, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, errors.New("agent: state directory missing")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("agent: state directory must not be accessible to group or others")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, errors.New("agent: state directory must be owned by the collector's user")
	}
	return &State{dir: dir}, nil
}

func (s *State) path(name string) string { return filepath.Join(s.dir, name) }

// readPrivate reads a state file, refusing links, other owners' files and
// files others can read.
func (s *State) readPrivate(name string) ([]byte, error) {
	f, err := os.OpenFile(s.path(name), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxStateFile {
		return nil, fmt.Errorf("agent: %s must be a private regular file", name)
	}
	data := make([]byte, info.Size())
	if _, err := f.ReadAt(data, 0); err != nil && info.Size() > 0 {
		return nil, err
	}
	return data, nil
}

// writePrivate replaces name atomically with a 0600 file.
func (s *State) writePrivate(name string, data []byte) error {
	tmp, err := os.CreateTemp(s.dir, "."+name+".*")
	if err != nil {
		return err
	}
	// CreateTemp makes the file 0600; it is removed if anything below fails.
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path(name)); err != nil {
		return err
	}
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *State) remove(name string) error {
	if err := os.Remove(s.path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

func encodeKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func decodeKey(data []byte) (*ecdsa.PrivateKey, []byte, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, nil, errors.New("agent: credentials hold no private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("agent: unsupported private key")
	}
	return key, rest, nil
}

func csrFor(key crypto.Signer) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// Credentials are the collector's current mTLS identity.
type Credentials struct {
	CollectorID string
	Key         *ecdsa.PrivateKey
	Chain       []*x509.Certificate
	TLS         tls.Certificate
}

// Leaf is the collector's own certificate.
func (c *Credentials) Leaf() *x509.Certificate { return c.Chain[0] }

// RenewalDue reports whether half the certificate's lifetime has passed.
func (c *Credentials) RenewalDue(now time.Time) bool {
	leaf := c.Leaf()
	return !now.Before(leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2))
}

// collectorIDOf returns the urn:uuid identity of an issued leaf.
func collectorIDOf(leaf *x509.Certificate) (string, bool) {
	if len(leaf.URIs) != 1 || leaf.URIs[0].Scheme != "urn" || !strings.HasPrefix(leaf.URIs[0].Opaque, "uuid:") {
		return "", false
	}
	return strings.TrimPrefix(leaf.URIs[0].Opaque, "uuid:"), true
}

// buildCredentials checks that chainPEM was issued for key and collectorID.
func buildCredentials(key *ecdsa.PrivateKey, chainPEM []string, collectorID string) (*Credentials, error) {
	if len(chainPEM) == 0 || len(chainPEM) > 8 {
		return nil, errors.New("agent: certificate chain out of bounds")
	}
	c := &Credentials{CollectorID: collectorID, Key: key}
	for _, p := range chainPEM {
		block, rest := pem.Decode([]byte(p))
		if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
			return nil, errors.New("agent: malformed certificate in chain")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		c.Chain = append(c.Chain, cert)
		c.TLS.Certificate = append(c.TLS.Certificate, block.Bytes)
	}
	leaf := c.Chain[0]
	if !leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(key.Public()) {
		return nil, errors.New("agent: certificate does not match the collector's key")
	}
	if id, ok := collectorIDOf(leaf); !ok || id != collectorID {
		return nil, errors.New("agent: certificate names a different collector")
	}
	c.TLS.PrivateKey = key
	c.TLS.Leaf = leaf
	return c, nil
}

func (s *State) saveCredentials(c *Credentials) error {
	keyPEM, err := encodeKey(c.Key)
	if err != nil {
		return err
	}
	out := keyPEM
	for _, der := range c.TLS.Certificate {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return s.writePrivate(credentialsFile, out)
}

// Credentials loads the current identity.
func (s *State) Credentials() (*Credentials, error) {
	data, err := s.readPrivate(credentialsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	key, rest, err := decodeKey(data)
	if err != nil {
		return nil, err
	}
	var chain []string
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		chain = append(chain, string(pem.EncodeToMemory(block)))
	}
	if len(chain) == 0 {
		return nil, errors.New("agent: credentials hold no certificate")
	}
	block, _ := pem.Decode([]byte(chain[0]))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	id, ok := collectorIDOf(leaf)
	if !ok {
		return nil, errors.New("agent: certificate has no collector identity")
	}
	return buildCredentials(key, chain, id)
}

// LocatorKey returns the locator key for one asset scope. Keys are derived
// from a secret kept only in the state directory, so the same file keeps
// its opaque locator across scans of a scope, while different scopes (and
// different collectors) cannot be linked by locator.
func (s *State) LocatorKey(assetID, scopeID string) ([32]byte, error) {
	secret, err := s.readPrivate(locatorFile)
	if errors.Is(err, os.ErrNotExist) {
		return [32]byte{}, ErrNotEnrolled
	}
	if err != nil {
		return [32]byte{}, err
	}
	if len(secret) != 32 {
		return [32]byte{}, errors.New("agent: locator secret is malformed")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("qr-locator-v1\x00" + assetID + "\x00" + scopeID))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out, nil
}

// ensureLocatorSecret creates the locator secret once. Re-enrolling keeps
// it, so locators survive a new collector identity on the same host.
func (s *State) ensureLocatorSecret() error {
	if _, err := s.readPrivate(locatorFile); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	return s.writePrivate(locatorFile, secret)
}
