// Package host discovers cryptographic evidence on a Linux host: X.509
// certificates, public keys, crypto configuration, installed packages,
// linked ELF libraries and process maps under an authorized root. It
// reports sanitized facts with opaque locators and per-detector coverage,
// never paths or key material.
package host
