package host

import (
	"crypto/x509"
	"slices"
	"strings"
)

// The algorithm names InspectPublicKey reports.
const (
	publicKeyRSA     = "RSA"
	publicKeyECDSA   = "ECDSA"
	publicKeyEd25519 = "Ed25519"
)

// lastKeyAlgorithm is the last of crypto/x509's key algorithms that a
// certificate is reported with.
const lastKeyAlgorithm = x509.Ed25519

// Vocabulary lists, sorted and without repeats, every algorithm and every
// library name this package's detectors can report, in their wire form
// (configuration values with '@' as ':'). It is built from the same tables
// the detectors use, so the rules' completeness test sees a new value as
// soon as a detector can emit it.
func Vocabulary() (algorithms, libraries []string) {
	algorithms = []string{publicKeyRSA, publicKeyECDSA, publicKeyEd25519}
	// Certificates report crypto/x509's name for the key algorithm, which
	// is a number for a key it does not know.
	for a := x509.UnknownPublicKeyAlgorithm; a <= lastKeyAlgorithm; a++ {
		algorithms = append(algorithms, a.String())
	}
	for _, rules := range configurationRules {
		for _, rule := range rules {
			for _, value := range strings.Fields(rule.values) {
				algorithms = append(algorithms, strings.ReplaceAll(value, "@", ":"))
			}
		}
	}
	for _, name := range cryptoPackages {
		libraries = append(libraries, name)
	}
	for _, name := range cryptoLibraries {
		libraries = append(libraries, name)
	}
	slices.Sort(algorithms)
	slices.Sort(libraries)
	return slices.Compact(algorithms), slices.Compact(libraries)
}
