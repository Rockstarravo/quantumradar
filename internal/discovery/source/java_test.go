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
		{Kind: "static_call", Algorithm: "AES", Line: 5, Test: true},
		{Kind: "static_call", Algorithm: "RSA", Line: 9, Test: true},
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
