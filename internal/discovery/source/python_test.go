package source

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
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
		{Kind: "static_call", Algorithm: "SHA-256", Purpose: "digest", Line: 6, Test: true},
		{Kind: "static_call", Algorithm: "TLS", Line: 7, Test: true},
		{Kind: "static_call", Algorithm: "AES", Purpose: "encryption", Line: 8, Test: true},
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

func TestPythonCommandNamesTheResolvedInterpreter(t *testing.T) {
	want, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	cmd := pythonCommand(t.Context(), "manifest")
	if cmd.Path != want || cmd.Args[0] != want || !filepath.IsAbs(cmd.Args[0]) {
		t.Fatalf("interpreter path %q, argv[0] %q, want both %q", cmd.Path, cmd.Args[0], want)
	}
	if got := cmd.Args[1:]; len(got) != 6 || got[0] != "-I" || got[1] != "-S" || got[2] != "-B" || got[3] != "-c" || got[4] != pythonAST || got[5] != "manifest" {
		t.Fatalf("arguments %q", got)
	}
	if len(cmd.Env) != 1 || cmd.Env[0] != "LC_ALL=C" {
		t.Fatalf("environment %q", cmd.Env)
	}
}
