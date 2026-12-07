package host

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func publicKeyFixtures(t *testing.T, curve elliptic.Curve) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshKey, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	line := bytes.TrimSpace(ssh.MarshalAuthorizedKey(sshKey))
	line = append(line, []byte(" synthetic-password-or-comment")...)
	return line, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestPublicKeyLabeledFixtures(t *testing.T) {
	curves := []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()}
	for i := range 15 {
		curve := curves[i%len(curves)]
		line, armor := publicKeyFixtures(t, curve)
		for _, data := range [][]byte{line, armor} {
			facts, err := InspectPublicKey(bytes.NewReader(data))
			raw, marshalErr := json.Marshal(facts)
			if err != nil || marshalErr != nil || facts.Algorithm != "ECDSA" ||
				facts.KeyBits == nil || *facts.KeyBits != curve.Params().BitSize ||
				bytes.Contains(raw, []byte("synthetic")) {
				t.Fatalf("public fixture %d returned %s, %v", i, raw, err)
			}
		}
		for _, data := range [][]byte{
			append(bytes.Clone(line), []byte("\nsynthetic-token")...),
			append(bytes.Clone(armor), []byte("-----BEGIN PRIVATE KEY-----\nsynthetic-token\n-----END PRIVATE KEY-----")...),
		} {
			facts, err := InspectPublicKey(bytes.NewReader(data))
			if err != ErrPublicKeyFormat || facts != (PublicKeyMetadata{}) {
				t.Fatalf("mixed fixture %d returned %+v, %v", i, facts, err)
			}
		}
	}
}

func TestPublicKeyRedactsReadErrorsAndBounds(t *testing.T) {
	facts, err := InspectPublicKey(failingCertificateReader{})
	if err != ErrPublicKeyRead || facts != (PublicKeyMetadata{}) {
		t.Fatalf("unexpected read result: %+v, %v", facts, err)
	}
	data := strings.NewReader(strings.Repeat("A", MaxPublicKeyInput+100))
	facts, err = InspectPublicKey(data)
	if err != ErrPublicKeySize || facts != (PublicKeyMetadata{}) || data.Len() != 99 {
		t.Fatalf("unexpected size result: %+v, %v, %d remaining", facts, err, data.Len())
	}
}
