package host

import (
	"bytes"
	"errors"
	"io"
	"strings"
)

const MaxConfigurationInput = 64 << 10

var (
	ErrConfigurationRead = errors.New("cannot read configuration candidate")
	ErrConfigurationSize = errors.New("configuration candidate exceeds byte budget")
)

type ConfigurationMetadata struct {
	Dialect   string `json:"dialect"`
	Directive string `json:"directive"`
	Value     string `json:"value"`
}

type configurationRule struct {
	directive string
	values    string
}

var configurationRules = map[string]map[string]configurationRule{
	"nginx": {
		"ssl_protocols": {"ssl_protocols", "SSLv2 SSLv3 TLSv1 TLSv1.1 TLSv1.2 TLSv1.3"},
	},
	"openssh": {
		"ciphers": {"Ciphers", "aes128-ctr aes192-ctr aes256-ctr aes128-gcm@openssh.com aes256-gcm@openssh.com chacha20-poly1305@openssh.com" +
			" aes128-cbc aes192-cbc aes256-cbc 3des-cbc arcfour arcfour128 arcfour256"},
		"kexalgorithms": {"KexAlgorithms", "curve25519-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384 diffie-hellman-group14-sha256 sntrup761x25519-sha512@openssh.com mlkem768x25519-sha256" +
			" diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha1 diffie-hellman-group-exchange-sha256" +
			" rsa1024-sha1 rsa2048-sha256 mlkem768nistp256-sha256 mlkem1024nistp384-sha384"},
	},
	"openssl": {
		"minprotocol": {"MinProtocol", "SSLv2 SSLv3 TLSv1 TLSv1.1 TLSv1.2 TLSv1.3"},
		"maxprotocol": {"MaxProtocol", "SSLv2 SSLv3 TLSv1 TLSv1.1 TLSv1.2 TLSv1.3"},
	},
}

// configurationPurposes classifies the allowlisted configuration directives.
var configurationPurposes = map[string]string{
	"Ciphers":       "encryption",
	"KexAlgorithms": "key_establishment",
}

// ConfigurationPurpose is the protocol purpose of an allowlisted directive.
func ConfigurationPurpose(directive string) string {
	if p, known := configurationPurposes[directive]; known {
		return p
	}
	return "other"
}

// InspectConfiguration handles a bounded subset of literal, single-line
// declarations. Returned values come only from the detector allowlist.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func InspectConfiguration(input io.Reader, dialect string) ([]ConfigurationMetadata, bool, error) {
	data, err := io.ReadAll(io.LimitReader(input, MaxConfigurationInput+1))
	if err != nil {
		return nil, false, ErrConfigurationRead
	}
	if len(data) > MaxConfigurationInput {
		return nil, false, ErrConfigurationSize
	}
	var facts []ConfigurationMetadata
	incomplete := false
	for raw := range bytes.SplitSeq(data, []byte("\n")) {
		line, _, _ := strings.Cut(string(raw), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		head, value, hasValue := strings.Cut(line, "=")
		if dialect != "openssl" {
			head, value, hasValue = strings.Cut(line, " ")
			if tab := strings.IndexByte(head, '\t'); tab >= 0 {
				head, value, hasValue = line[:tab], line[tab+1:], true
			}
		}
		name := strings.ToLower(strings.TrimSpace(head))
		if name == "include" || name == ".include" || strings.HasPrefix(name, ".include ") {
			incomplete = true
			continue
		}
		rule, ok := configurationRules[dialect][name]
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if dialect == "nginx" {
			if !strings.HasSuffix(value, ";") {
				incomplete = true
				continue
			}
			value = strings.TrimSuffix(value, ";")
		}
		values := strings.Fields(strings.ReplaceAll(value, ",", " "))
		if !hasValue || len(values) == 0 {
			incomplete = true
			continue
		}
		allowed := strings.Fields(rule.values)
		for _, candidate := range values {
			matched := false
			for _, safe := range allowed {
				if candidate == safe {
					facts = append(facts, ConfigurationMetadata{Dialect: dialect, Directive: rule.directive, Value: safe})
					matched = true
					break
				}
			}
			incomplete = incomplete || !matched
		}
	}
	return facts, incomplete, nil
}

// KnownConfiguration checks that a worker response contains only supported
// canonical settings for the dialect selected by the parent.
func KnownConfiguration(dialect string, fact ConfigurationMetadata) bool {
	if fact.Dialect != dialect {
		return false
	}
	rule, ok := configurationRules[dialect][strings.ToLower(fact.Directive)]
	if !ok || rule.directive != fact.Directive {
		return false
	}
	for _, value := range strings.Fields(rule.values) {
		if value == fact.Value {
			return true
		}
	}
	return false
}
