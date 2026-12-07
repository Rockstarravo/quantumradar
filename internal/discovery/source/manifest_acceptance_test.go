package source

import (
	"context"
	"fmt"
	"testing"
)

func TestLabeledManifestEvidence(t *testing.T) {
	cases := []struct {
		name     string
		input    func(int, string) string
		expected string
		negative string
		inspect  func([]byte) ([]Evidence, error)
	}{
		{"Go", func(i int, library string) string {
			return fmt.Sprintf("module fixture.invalid\nrequire %s v1.0.%d\n", library, i)
		}, "golang.org/x/crypto", "example.invalid/crypto", func(data []byte) ([]Evidence, error) {
			return InspectManifest("go.mod", data), nil
		}},
		{"requirements", func(i int, library string) string {
			return fmt.Sprintf("# fixture %d\n%s==1.0.%d\n", i, library, i)
		}, "cryptography", "unrelated-crypto", func(data []byte) ([]Evidence, error) {
			return InspectManifest("requirements.txt", data), nil
		}},
		{"Maven", func(i int, library string) string {
			return fmt.Sprintf("<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>%s</artifactId><version>1.0.%d</version></dependency></dependencies></project>", library, i)
		}, "org.bouncycastle:bcprov-jdk18on", "unrelated-crypto", InspectMavenManifest},
		{"Gradle", func(i int, library string) string {
			return fmt.Sprintf("dependencies {\nimplementation(\"%s:1.0.%d\")\n}\n", library, i)
		}, "com.google.crypto.tink:tink", "unrelated.crypto:tink", InspectGradleManifest},
		{"pyproject", func(i int, library string) string {
			return fmt.Sprintf("[project]\nname = 'fixture-%d'\ndependencies = ['%s==1.0.%d']\n", i, library, i)
		}, "pycryptodome", "unrelated-crypto", func(data []byte) ([]Evidence, error) {
			return InspectPyProject(context.Background(), data)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			positive := tc.expected
			if tc.name == "Maven" {
				positive = "bcprov-jdk18on"
			}
			for i := range 30 {
				got, err := tc.inspect([]byte(tc.input(i, positive)))
				if err != nil || len(got) != 1 || got[0].Kind != "manifest" || got[0].Library != tc.expected {
					t.Errorf("positive fixture %d: %+v, %v", i, got, err)
				}
				got, err = tc.inspect([]byte(tc.input(i, tc.negative)))
				if err != nil || len(got) != 0 {
					t.Errorf("negative fixture %d: %+v, %v", i, got, err)
				}
			}
		})
	}
}

func TestLabeledSourceConfigurationEvidence(t *testing.T) {
	for _, tc := range []struct {
		dialect   string
		directive string
	}{
		{"nginx", "ssl_protocols TLSv1.3;"},
		{"openssh", "Ciphers aes256-ctr"},
		{"openssl", "MinProtocol = TLSv1.3"},
	} {
		t.Run(tc.dialect, func(t *testing.T) {
			for i := range 30 {
				positive := fmt.Sprintf("# fixture %d\n%s\n", i, tc.directive)
				negative := fmt.Sprintf("# fixture %d\n# %s\n", i, tc.directive)
				facts, partial, err := InspectSourceConfiguration(tc.dialect, []byte(positive))
				if err != nil || partial || len(facts) != 1 || facts[0].Kind != "config" || facts[0].Line != 2 {
					t.Errorf("positive fixture %d: %+v, partial=%t, %v", i, facts, partial, err)
				}
				facts, partial, err = InspectSourceConfiguration(tc.dialect, []byte(negative))
				if err != nil || partial || len(facts) != 0 {
					t.Errorf("negative fixture %d: %+v, partial=%t, %v", i, facts, partial, err)
				}
			}
		})
	}
}
