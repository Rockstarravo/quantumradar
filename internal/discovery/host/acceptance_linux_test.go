//go:build linux

package host

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// This measures binary presence detection for the supported literal fixture
// slices. It does not estimate recall across real servers.
func TestRemainingDetectorAccuracyFixtures(t *testing.T) {
	detectors := []struct {
		name  string
		check func(int, bool) bool
	}{
		{"configuration", func(i int, positive bool) bool {
			dialects := []string{"nginx", "openssh", "openssl"}
			directives := []string{"ssl_protocols TLSv1.3;", "Ciphers aes256-ctr", "MinProtocol = TLSv1.2"}
			directive := directives[i%3]
			if !positive {
				directive = "# " + directive
			}
			data := fmt.Sprintf("# fixture %d\n%s\n", i, directive)
			facts, _, err := InspectConfiguration(strings.NewReader(data), dialects[i%3])
			return err == nil && len(facts) == expectedFixtureCount(positive)
		}},
		{"dpkg", func(i int, positive bool) bool {
			names := []string{"openssl", "libssl3", "libgcrypt20", "openssh-server", "libsodium23"}
			status := "install ok installed"
			if !positive {
				status = "deinstall ok config-files"
			}
			data := fmt.Sprintf("Package: %s\nStatus: %s\nDescription: fixture %d\n", names[i%5], status, i)
			facts, err := InspectDPKGStatus(strings.NewReader(data))
			return err == nil && len(facts) == expectedFixtureCount(positive)
		}},
		{"ELF", func(i int, positive bool) bool {
			names := []string{"libssl.so.3", "libcrypto.so.3", "libgcrypt.so.20", "libsodium.so.23"}
			name := names[i%4]
			if !positive {
				name = fmt.Sprintf("libfixture-%d.so", i)
			}
			var order binary.ByteOrder = binary.LittleEndian
			if i%2 != 0 {
				order = binary.BigEndian
			}
			facts, err := InspectELFLibraries(strings.NewReader(string(elfFixture(order, name))))
			return err == nil && len(facts) == expectedFixtureCount(positive)
		}},
		{"process maps", func(i int, positive bool) bool {
			names := []string{"libssl.so.3", "libcrypto.so.3", "libgcrypt.so.20", "libsodium.so.23"}
			name := names[i%4]
			if !positive {
				name = fmt.Sprintf("libfixture-%d.so", i)
			}
			data := fmt.Sprintf("1000-2000 r-xp 00000000 08:01 %d /fixture/%s\n", i+1, name)
			facts, err := InspectProcessMaps(strings.NewReader(data))
			return err == nil && len(facts) == expectedFixtureCount(positive)
		}},
	}
	for _, detector := range detectors {
		t.Run(detector.name, func(t *testing.T) {
			for i := range 30 {
				if !detector.check(i, true) {
					t.Errorf("positive fixture %d misclassified", i)
				}
				if !detector.check(i, false) {
					t.Errorf("negative fixture %d misclassified", i)
				}
			}
		})
	}
}

func expectedFixtureCount(positive bool) int {
	if positive {
		return 1
	}
	return 0
}
