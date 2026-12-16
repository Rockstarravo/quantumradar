package source

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestEvidenceSeparatesImportsAndCalls(t *testing.T) {
	input := []byte(`package fixture
import c "crypto/aes"
import _ "crypto/sha1"
// c.NewCipher([]byte("synthetic-forbidden"))
func inspect() {
  c.NewCipher([]byte("synthetic-forbidden"))
  c := struct{ NewCipher func([]byte) }{}
  c.NewCipher(nil)
}
`)
	facts, err := InspectGoSource("keys_test.go", input)
	want := []Evidence{
		{Kind: "import", Algorithm: "AES", Line: 2, Test: true},
		{Kind: "import", Algorithm: "SHA-1", Line: 3, Test: true},
		{Kind: "static_call", Algorithm: "AES", Purpose: "encryption", Line: 6, Test: true},
	}
	if err != nil || !reflect.DeepEqual(facts, want) {
		t.Fatalf("unexpected evidence: %+v, %v", facts, err)
	}
	report, err := json.Marshal(facts)
	if err != nil || strings.Contains(string(report), "synthetic-forbidden") {
		t.Fatalf("unexpected serialized evidence: %s, %v", report, err)
	}
}

// F3: each call carries the purpose it shows. RSA-OAEP is encryption,
// PSS and PKCS #1 v1.5 are signatures; key generation and the import show
// none, and stay unknown.
func TestCallsCarryTheirPurpose(t *testing.T) {
	input := []byte(`package fixture
import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
)
func use() {
	rsa.EncryptOAEP(nil, nil, nil, nil, nil)
	rsa.SignPSS(nil, nil, 0, nil, nil)
	rsa.GenerateKey(nil, 2048)
	rsa.DecryptOAEP(nil, nil, nil, nil, nil)
	rsa.SignPKCS1v15(nil, nil, 0, nil)
	rsa.VerifyPSS(nil, 0, nil, nil, nil)
	ecdsa.SignASN1(nil, nil, nil)
	ecdsa.GenerateKey(nil, nil)
	sha1.Sum(nil)
}
`)
	facts, err := InspectGoSource("keys.go", input)
	want := []Evidence{
		{Kind: "import", Algorithm: "ECDSA", Line: 3},
		{Kind: "import", Algorithm: "RSA", Line: 4},
		{Kind: "import", Algorithm: "SHA-1", Line: 5},
		{Kind: "static_call", Algorithm: "RSA", Purpose: "encryption", Line: 8},
		{Kind: "static_call", Algorithm: "RSA", Purpose: "signature", Line: 9},
		{Kind: "static_call", Algorithm: "RSA", Line: 10},
		{Kind: "static_call", Algorithm: "RSA", Purpose: "encryption", Line: 11},
		{Kind: "static_call", Algorithm: "RSA", Purpose: "signature", Line: 12},
		{Kind: "static_call", Algorithm: "RSA", Purpose: "signature", Line: 13},
		{Kind: "static_call", Algorithm: "ECDSA", Purpose: "signature", Line: 14},
		{Kind: "static_call", Algorithm: "ECDSA", Line: 15},
		{Kind: "static_call", Algorithm: "SHA-1", Purpose: "digest", Line: 16},
	}
	if err != nil || !reflect.DeepEqual(facts, want) {
		t.Fatalf("got %+v, %v", facts, err)
	}
}

func TestEvidenceRedactsParseErrorsAndBoundsInput(t *testing.T) {
	if facts, err := InspectGoSource("fixture.go", []byte("synthetic-forbidden")); facts != nil || err != ErrGoSource {
		t.Fatalf("unexpected parse outcome: %+v, %v", facts, err)
	}
	if facts, err := InspectGoSource("fixture.go", make([]byte, (1<<20)+1)); facts != nil || err != ErrGitLimit {
		t.Fatalf("unexpected size outcome: %+v, %v", facts, err)
	}
}
