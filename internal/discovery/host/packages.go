package host

import (
	"bytes"
	"errors"
	"io"
	"strings"
)

const MaxPackageDatabaseInput = 8 << 20

var (
	ErrPackageDatabaseRead = errors.New("cannot read dpkg package database")
	ErrPackageDatabaseSize = errors.New("dpkg package database exceeds byte budget")
)

var cryptoPackages = map[string]string{
	"openssl": "openssl", "libssl3": "libssl3", "libssl3t64": "libssl3t64",
	"libgnutls30": "libgnutls30", "libgnutls30t64": "libgnutls30t64",
	"libgcrypt20": "libgcrypt20", "libsodium23": "libsodium23",
	"openssh-client": "openssh-client", "openssh-server": "openssh-server",
}

type PackageMetadata struct {
	Name string `json:"name"`
}

// InspectDPKGStatus reads the installed status only. Names are emitted from the
// allowlist. Package versions and other free-form fields remain unavailable.
func InspectDPKGStatus(input io.Reader) ([]PackageMetadata, error) {
	data, err := io.ReadAll(io.LimitReader(input, MaxPackageDatabaseInput+1))
	if err != nil {
		return nil, ErrPackageDatabaseRead
	}
	if len(data) > MaxPackageDatabaseInput {
		return nil, ErrPackageDatabaseSize
	}

	var facts []PackageMetadata
	var name, status string
	var packageFields, statusFields int
	record := func() {
		if packageFields == 1 && statusFields == 1 && name != "" && status == "install ok installed" {
			facts = append(facts, PackageMetadata{Name: name})
		}
		name, status, packageFields, statusFields = "", "", 0, 0
	}
	for raw := range bytes.SplitSeq(data, []byte("\n")) {
		line := strings.TrimSuffix(string(raw), "\r")
		if line == "" {
			record()
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		switch field {
		case "Package":
			name = cryptoPackages[strings.TrimSpace(value)]
			packageFields++
		case "Status":
			status = strings.TrimSpace(value)
			statusFields++
		}
	}
	record()
	return facts, nil
}

// KnownPackageName checks the canonical installed-package allowlist.
func KnownPackageName(name string) bool {
	safe, ok := cryptoPackages[name]
	return ok && safe == name
}
