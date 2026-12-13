package source

import (
	"slices"
	"testing"
)

func TestVocabularyHoldsWhatTheDetectorsReport(t *testing.T) {
	algorithms, libraries := Vocabulary()
	for _, want := range []string{"MD5", "SHA-224", "TLS", "3DES", "EC", "ChaCha20-Poly1305", "curve25519-sha256"} {
		if !slices.Contains(algorithms, want) {
			t.Errorf("algorithm %q missing", want)
		}
	}
	for _, want := range []string{"golang.org/x/crypto", "JCE", "hashlib", "PyNaCl", "org.bouncycastle:bctls-jdk18on", "com.google.crypto.tink:tink"} {
		if !slices.Contains(libraries, want) {
			t.Errorf("library %q missing", want)
		}
	}
	// What requirements.txt reports is in the list too.
	for _, name := range []string{"cryptography", "pycryptodome", "PyNaCl"} {
		facts := InspectManifest("requirements.txt", []byte(name+"\n"))
		if len(facts) != 1 || !slices.Contains(libraries, facts[0].Library) {
			t.Errorf("requirements.txt %s: %+v", name, facts)
		}
	}
	if !slices.IsSorted(algorithms) || !slices.IsSorted(libraries) {
		t.Error("not sorted")
	}
}
