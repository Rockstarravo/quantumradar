package host

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDPKGStatusSeparatesInstalledFromOtherStatuses(t *testing.T) {
	data := "Package: openssl\nStatus: install ok installed\nVersion: synthetic-token\n Description continuation\n\n" +
		"Package: openssh-server\nStatus: deinstall ok config-files\n\n" +
		"Package: synthetic-password\nStatus: install ok installed\n\n" +
		"Package: libgcrypt20\nStatus: install ok installed\nStatus: install ok installed\n\n" +
		"Package: libsodium23\r\nStatus: install ok installed"
	facts, err := InspectDPKGStatus(strings.NewReader(data))
	wire, marshalErr := json.Marshal(facts)
	if err != nil || marshalErr != nil || string(wire) != `[{"name":"openssl"},{"name":"libsodium23"}]` {
		t.Fatalf("unexpected installed evidence: %s, %v", wire, err)
	}
}

func TestDPKGStatusLimitsAndRedactsReadErrors(t *testing.T) {
	facts, err := InspectDPKGStatus(failingCertificateReader{})
	if facts != nil || err != ErrPackageDatabaseRead {
		t.Fatalf("unexpected reader output: %+v, %v", facts, err)
	}
	input := strings.NewReader(strings.Repeat("a", MaxPackageDatabaseInput+2))
	facts, err = InspectDPKGStatus(input)
	if facts != nil || err != ErrPackageDatabaseSize || input.Len() != 1 {
		t.Fatalf("unexpected bounded output: %+v, %v, %d bytes left", facts, err, input.Len())
	}
}
