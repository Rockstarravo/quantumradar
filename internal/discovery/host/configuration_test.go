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

// Legacy settings are what a scan exists to find: an allowlist that only
// holds modern values would report a weak sshd_config as merely partial.
func TestConfigurationReportsLegacySettings(t *testing.T) {
	for _, c := range []struct {
		dialect, text string
		want          []string
	}{
		{"openssh", "KexAlgorithms diffie-hellman-group1-sha1\nCiphers arcfour\n", []string{"diffie-hellman-group1-sha1", "arcfour"}},
		{"openssh", "Ciphers 3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc,arcfour128,arcfour256\n",
			[]string{"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour128", "arcfour256"}},
		{"openssh", "KexAlgorithms diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group-exchange-sha256,rsa1024-sha1,rsa2048-sha256,mlkem768nistp256-sha256,mlkem1024nistp384-sha384\n",
			[]string{"diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256", "rsa1024-sha1", "rsa2048-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}},
		{"nginx", "ssl_protocols SSLv2 SSLv3 TLSv1;\n", []string{"SSLv2", "SSLv3", "TLSv1"}},
		{"openssl", "MinProtocol = SSLv3\nMaxProtocol = SSLv2\n", []string{"SSLv3", "SSLv2"}},
	} {
		got, partial, err := InspectConfiguration(strings.NewReader(c.text), c.dialect)
		if err != nil || partial || len(got) != len(c.want) {
			t.Fatalf("%s: unexpected outcome %+v, partial %v, %v", c.dialect, got, partial, err)
		}
		for i, v := range c.want {
			if got[i].Value != v || !KnownConfiguration(c.dialect, got[i]) {
				t.Errorf("%s: value %d is %+v, want %s", c.dialect, i, got[i], v)
			}
		}
	}
}

// The allowlist stays an allowlist: an unknown or mangled name is never
// echoed back, it only marks the file partial.
func TestConfigurationStillRefusesUnknownNames(t *testing.T) {
	got, partial, err := InspectConfiguration(strings.NewReader("Ciphers arcfour-synthetic,SSLv3\nKexAlgorithms diffie-hellman-group1-sha1-x\n"), "openssh")
	if len(got) != 0 || !partial || err != nil {
		t.Fatalf("unexpected outcome %+v, %v, %v", got, partial, err)
	}
}
