package source

import (
	"bytes"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

func sourceConfigDialect(name string) string {
	switch name {
	case "nginx.conf":
		return "nginx"
	case "ssh_config", "sshd_config":
		return "openssh"
	case "openssl.cnf":
		return "openssl"
	}
	return ""
}

// InspectSourceConfiguration preserves the line of each recognized literal.
func InspectSourceConfiguration(dialect string, data []byte) ([]Evidence, bool, error) {
	if len(data) > host.MaxConfigurationInput {
		return nil, false, ErrGitLimit
	}
	var results []Evidence
	line := 0
	partial := false
	for raw := range bytes.SplitSeq(data, []byte{'\n'}) {
		line++
		facts, unsupported, err := host.InspectConfiguration(bytes.NewReader(raw), dialect)
		if err != nil {
			return nil, false, err
		}
		partial = partial || unsupported
		for _, fact := range facts {
			results = append(results, Evidence{Kind: "config", Library: fact.Dialect,
				Setting: fact.Directive, Value: fact.Value, Line: line})
		}
	}
	return results, partial, nil
}
