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
		{Kind: "static_call", Algorithm: "AES", Line: 6, Test: true},
	}
	if err != nil || !reflect.DeepEqual(facts, want) {
		t.Fatalf("unexpected evidence: %+v, %v", facts, err)
	}
	report, err := json.Marshal(facts)
	if err != nil || strings.Contains(string(report), "synthetic-forbidden") {
		t.Fatalf("unexpected serialized evidence: %s, %v", report, err)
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
