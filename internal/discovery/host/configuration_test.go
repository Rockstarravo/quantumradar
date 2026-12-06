package host

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestConfigurationLiteralMetadata(t *testing.T) {
	for _, c := range []struct {
		dialect, text, expected string
		count                   int
	}{
		{"nginx", "ssl_protocols TLSv1.2 TLSv1.3;\nproxy_pass synthetic-secret;", "ssl_protocols", 2},
		{"openssh", "Ciphers\taes256-ctr,aes128-ctr # synthetic-secret\n", "Ciphers", 2},
		{"openssl", "MinProtocol = TLSv1.3\nSecret = synthetic-secret\n", "MinProtocol", 1},
	} {
		t.Run(c.dialect, func(t *testing.T) {
			got, partial, err := InspectConfiguration(strings.NewReader(c.text), c.dialect)
			wire, marshalErr := json.Marshal(got)
			if err != nil || marshalErr != nil || partial || len(got) != c.count ||
				got[0].Directive != c.expected || strings.Contains(string(wire), "synthetic") {
				t.Fatalf("unexpected output: %s, partial %v, %v", wire, partial, err)
			}
		})
	}
}

func TestConfigurationDoesNotFollowIncludesOrExpandVariables(t *testing.T) {
	for _, c := range []struct{ dialect, text string }{
		{"nginx", "include synthetic-secret;\nssl_protocols $synthetic_token;"},
		{"openssh", "Include synthetic-secret\nKexAlgorithms +synthetic-token"},
		{"openssl", ".include synthetic-secret\nMaxProtocol = $synthetic_token"},
	} {
		got, partial, err := InspectConfiguration(strings.NewReader(c.text), c.dialect)
		if len(got) != 0 || !partial || err != nil {
			t.Fatalf("unexpected dynamic configuration outcome: %+v, %v, %v", got, partial, err)
		}
	}
}

func TestConfigurationBudgetsAndReadErrors(t *testing.T) {
	got, _, err := InspectConfiguration(strings.NewReader(strings.Repeat("A", MaxConfigurationInput+1)), "nginx")
	if got != nil || err != ErrConfigurationSize {
		t.Fatalf("unexpected budget outcome: %+v, %v", got, err)
	}
	got, _, err = InspectConfiguration(failingCertificateReader{}, "nginx")
	if got != nil || err != ErrConfigurationRead {
		t.Fatalf("unexpected read outcome: %+v, %v", got, err)
	}
}
