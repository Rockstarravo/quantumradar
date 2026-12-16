package source

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestJavaASTDirectCallsAndShadowing(t *testing.T) {
	data := []byte(`import javax.crypto.Cipher;
import java.security.MessageDigest;
class Example {
    void example() {
        Cipher.getInstance("AES/GCM/NoPadding");
        String synthetic = "synthetic-forbidden";
        MessageDigest.getInstance(synthetic);
        // MessageDigest.getInstance("MD5");
        java.security.Signature.getInstance("SHA256withRSA");
    }
    void shadowed(Object MessageDigest) { MessageDigest.getInstance("MD5"); }
}
`)
	facts, err := InspectJavaSource(context.Background(), "src/test/java/Example.java", data)
	want := []Evidence{
		{Kind: "import", Library: "JCE", Line: 1, Test: true},
		{Kind: "import", Library: "JCA", Line: 2, Test: true},
		{Kind: "static_call", Algorithm: "AES", Purpose: "encryption", Line: 5, Test: true},
		{Kind: "static_call", Algorithm: "RSA", Purpose: "signature", Line: 9, Test: true},
	}
	if err != nil || !reflect.DeepEqual(facts, want) {
		t.Fatalf("unexpected Java evidence: %+v, %v", facts, err)
	}
	if facts, err := InspectJavaSource(context.Background(), "Fixture.java", []byte("class synthetic-forbidden")); facts != nil || err != ErrJavaSource {
		t.Fatalf("unexpected malformed source: %+v, %v", facts, err)
	}
}

func TestJavaLabeledSyntaxFixtures(t *testing.T) {
	var input strings.Builder
	input.WriteString("import javax.crypto.Cipher;\nclass Fixture { void run() {\n")
	expected := make(map[int]string)
	for i := range 30 {
		ciphers := []string{"AES/GCM/NoPadding", "RSA", "DESede"}
		algorithms := []string{"AES", "RSA", "3DES"}
		fmt.Fprintf(&input, "Cipher.getInstance(%q);\n", ciphers[i%3])
		fmt.Fprintf(&input, "// Cipher.getInstance(%q);\n", ciphers[i%3])
		expected[3+i*2] = algorithms[i%3]
	}
	input.WriteString("} }\n")
	facts, err := InspectJavaSource(context.Background(), "Fixture.java", []byte(input.String()))
	if err != nil || len(facts) != 31 || facts[0].Kind != "import" {
		t.Fatalf("unexpected Java label result: %d facts, %v", len(facts), err)
	}
	for _, fact := range facts[1:] {
		if fact.Kind != "static_call" || fact.Algorithm != expected[fact.Line] {
			t.Errorf("unexpected static call at %d: %+v", fact.Line, fact)
		}
		delete(expected, fact.Line)
	}
	if len(expected) != 0 {
		t.Fatalf("missing %d positive fixture calls", len(expected))
	}
}

// F3: the Java parser reports the purpose each API shows: Cipher
// encrypts, Signature signs, MessageDigest hashes, KeyPairGenerator shows
// none. A reply with any other purpose, or an import with one, is refused.
func TestJavaReplyPurposes(t *testing.T) {
	data := []byte("a\nb\nc\nd\n")
	facts, err := decodeJavaEvidence("A.java", data, []byte(
		"import\tJCA\t-\t1\nstatic_call\tRSA\tencryption\t2\nstatic_call\tRSA\tsignature\t3\nstatic_call\tRSA\t-\t4\nstatic_call\tSHA-1\tdigest\t4\n"))
	want := []Evidence{
		{Kind: "import", Library: "JCA", Line: 1},
		{Kind: "static_call", Algorithm: "RSA", Purpose: "encryption", Line: 2},
		{Kind: "static_call", Algorithm: "RSA", Purpose: "signature", Line: 3},
		{Kind: "static_call", Algorithm: "RSA", Line: 4},
		{Kind: "static_call", Algorithm: "SHA-1", Purpose: "digest", Line: 4},
	}
	if err != nil || !reflect.DeepEqual(facts, want) {
		t.Fatalf("got %+v, %v", facts, err)
	}
	for _, reply := range []string{
		"static_call\tRSA\tkey_agreement\t1\n",
		"import\tJCA\tsignature\t1\n",
		"static_call\tRSA\t1\n",
	} {
		if facts, err := decodeJavaEvidence("A.java", data, []byte(reply)); facts != nil || err != ErrJavaSource {
			t.Errorf("%q: %+v, %v", reply, facts, err)
		}
	}
}
