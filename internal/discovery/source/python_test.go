package source

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPythonDiscoveryReportsStaticEvidenceWithoutRunningCode(t *testing.T) {
	data := []byte(`import hashlib as hashing
import ssl as transport
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as cipher
raise RuntimeError("synthetic-forbidden")
# hashing.md5(b"synthetic-forbidden")
hashing.new("sha256", b"synthetic-forbidden")
transport.create_default_context()
cipher(b"synthetic-forbidden")
`)
	facts, err := InspectPythonSource(context.Background(), "test_fixture.py", data)
	want := []Evidence{
		{Kind: "import", Library: "hashlib", Line: 1, Test: true},
		{Kind: "import", Library: "ssl", Line: 2, Test: true},
		{Kind: "import", Algorithm: "AES", Line: 3, Test: true},
		{Kind: "static_call", Algorithm: "SHA-256", Line: 6, Test: true},
		{Kind: "static_call", Algorithm: "TLS", Line: 7, Test: true},
		{Kind: "static_call", Algorithm: "AES", Line: 8, Test: true},
	}
	if err != nil || !reflect.DeepEqual(facts, want) {
		t.Fatalf("unexpected evidence: %+v, %v", facts, err)
	}
	wire, err := json.Marshal(facts)
	if err != nil || strings.Contains(string(wire), "synthetic-forbidden") {
		t.Fatalf("unexpected serialized evidence: %s, %v", wire, err)
	}
}

func TestPythonDiscoverySkipsShadowedAliasesAndMalformedInput(t *testing.T) {
	data := []byte("import hashlib as digest\ndef f(digest):\n    digest.sha256(b'value')\n")
	facts, err := InspectPythonSource(context.Background(), "fixture.py", data)
	if err != nil || len(facts) != 1 || facts[0].Kind != "import" {
		t.Fatalf("unexpected shadowed import result: %+v, %v", facts, err)
	}
	if facts, err := InspectPythonSource(context.Background(), "fixture.py", []byte("synthetic-forbidden (")); facts != nil || err != ErrPythonSource {
		t.Fatalf("unexpected malformed syntax result: %+v, %v", facts, err)
	}
}
