package host

import (
	"slices"
	"testing"
)

func TestVocabularyHoldsWhatTheDetectorsReport(t *testing.T) {
	algorithms, libraries := Vocabulary()
	for _, want := range []string{"RSA", "ECDSA", "Ed25519", "DSA", "0", "TLSv1.1", "aes256-gcm:openssh.com", "mlkem768x25519-sha256"} {
		if !slices.Contains(algorithms, want) {
			t.Errorf("algorithm %q missing from %v", want, algorithms)
		}
	}
	for _, want := range []string{"openssl", "openssh-server", "libcrypto.so.3", "libmbedcrypto.so.7"} {
		if !slices.Contains(libraries, want) {
			t.Errorf("library %q missing from %v", want, libraries)
		}
	}
	for _, list := range [][]string{algorithms, libraries} {
		if !slices.IsSorted(list) || len(slices.Compact(slices.Clone(list))) != len(list) {
			t.Errorf("not sorted and unique: %v", list)
		}
	}
	for _, a := range algorithms {
		for _, c := range a {
			if c == '@' {
				t.Errorf("%q is not in wire form", a)
			}
		}
	}
}
