package knowledge_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// The expected values below are written by hand from the owner's spec
// "rules from four sources" (2026-12-16), items N1-N5, I1-I8, RC2 and DES,
// never from the code's output.
func TestMultiSourceRatings(t *testing.T) {
	r := baseline(t)
	type badge struct{ authority, classical string }
	cases := []struct {
		name, kind, algorithm, purpose string
		bits                           int64
		rule                           string
		headline                       knowledge.Classical
		by                             string
		badges                         []badge
	}{
		// N1: 3DES encryption disallowed; decryption is legacy use.
		{"3des encryption", "source", "3DES", "encryption", 0, "3des", dis, "NIST", []badge{{"NIST", "disallowed"}, {"BSI", "deprecated"}}},
		{"3des decryption", "source", "3DES", "decryption", 0, "3des-decryption", dep, "NIST", []badge{{"NIST", "deprecated"}, {"BSI", "deprecated"}}},
		{"3des-cbc", "config", "3des-cbc", "", 0, "3des", dis, "NIST", []badge{{"NIST", "disallowed"}, {"BSI", "deprecated"}}},
		// N2: under 112 bits is disallowed.
		{"rsa 1024", "certificate", "RSA", "", 1024, "rsa-below-2048", dis, "NIST", []badge{{"NIST", "disallowed"}, {"BSI", "deprecated"}}},
		{"dsa 1024", "certificate", "DSA", "", 1024, "dsa-below-2048", dis, "NIST", []badge{{"NIST", "disallowed"}, {"BSI", "deprecated"}}},
		{"dh 1024", "config", "DH", "", 1024, "dh-below-2048", dis, "NIST", []badge{{"NIST", "disallowed"}, {"BSI", "deprecated"}}},
		{"ecdsa 192", "certificate", "ECDSA", "", 192, "ecdsa-below-224", dis, "NIST", []badge{{"NIST", "disallowed"}, {"BSI", "deprecated"}}},
		{"ec 192", "public_key", "EC", "", 192, "ec-below-224", dis, "NIST", []badge{{"NIST", "disallowed"}, {"BSI", "deprecated"}}},
		{"ecdh 192", "config", "ECDH", "", 192, "ecdh-below-224", dis, "NIST", []badge{{"NIST", "disallowed"}, {"BSI", "deprecated"}}},
		// N3: SHA-1 by purpose.
		{"sha-1 signature generation", "source", "SHA-1", "signature_generation", 0, "sha-1-signature-generation", dis, "NIST", []badge{{"NIST", "disallowed"}, {"BSI", "disallowed"}}},
		{"sha-1 signature verification", "source", "SHA-1", "signature_verification", 0, "sha-1-signature-verification", dis, "BSI", []badge{{"NIST", "deprecated"}, {"BSI", "disallowed"}}},
		{"sha-1 digest", "source", "SHA-1", "digest", 0, "sha-1", dis, "BSI", []badge{{"NIST", "acceptable"}, {"BSI", "disallowed"}}},
		{"sha-1 hmac", "source", "SHA-1", "authentication", 0, "sha-1-authentication", dep, "BSI", []badge{{"NIST", "acceptable"}, {"BSI", "deprecated"}}},
		{"sha-1 use unknown", "certificate", "SHA-1", "", 0, "sha-1-use-unknown", cunk, "", []badge{{"NIST", "unknown"}, {"BSI", "unknown"}}},
		{"sha-1 signature, direction unknown", "source", "SHA-1", "signature", 0, "sha-1-signature", dis, "BSI", []badge{{"NIST", "unknown"}, {"BSI", "disallowed"}}},
		// N5: the 224-bit hashes are acceptable on the final Rev. 2.
		{"sha-224", "source", "SHA-224", "digest", 0, "sha-224", ok, "NIST", []badge{{"NIST", "acceptable"}}},
		{"sha-512/224", "source", "SHA-512/224", "digest", 0, "sha-512-224", ok, "NIST", []badge{{"NIST", "acceptable"}}},
		{"sha3-224", "source", "SHA3-224", "digest", 0, "sha3-224", ok, "NIST", []badge{{"NIST", "acceptable"}}},
		// I1: RC4 broken by the IETF only.
		{"rc4", "source", "RC4", "", 0, "rc4", brk, "IETF", []badge{{"IETF", "broken"}, {"BSI", "deprecated"}}},
		{"arcfour", "config", "arcfour", "", 0, "rc4", brk, "IETF", []badge{{"IETF", "broken"}, {"BSI", "deprecated"}}},
		{"arcfour128", "config", "arcfour128", "", 0, "rc4", brk, "IETF", []badge{{"IETF", "broken"}, {"BSI", "deprecated"}}},
		{"arcfour256", "config", "arcfour256", "", 0, "rc4", brk, "IETF", []badge{{"IETF", "broken"}, {"BSI", "deprecated"}}},
		// I2: MD5 broken and HMAC-MD5 deprecated, by the IETF.
		{"md5", "source", "MD5", "", 0, "md5", brk, "IETF", []badge{{"IETF", "broken"}}},
		{"hmac-md5", "config", "hmac-md5", "", 0, "hmac-md5", dep, "IETF", []badge{{"IETF", "deprecated"}}},
		// I3, I4: TLS and SSL versions.
		{"tlsv1", "config", "TLSv1", "", 0, "tlsv1", dis, "NIST", []badge{{"NIST", "disallowed"}, {"IETF", "disallowed"}, {"NCSC", "disallowed"}}},
		{"tlsv1.1", "config", "TLSv1.1", "", 0, "tlsv1-1", dis, "IETF", []badge{{"NIST", "deprecated"}, {"IETF", "disallowed"}, {"NCSC", "disallowed"}}},
		{"sslv2", "config", "SSLv2", "", 0, "sslv2", dis, "NIST", []badge{{"NIST", "disallowed"}, {"IETF", "disallowed"}, {"NCSC", "disallowed"}}},
		{"sslv3", "config", "SSLv3", "", 0, "sslv3", dis, "NIST", []badge{{"NIST", "disallowed"}, {"IETF", "disallowed"}, {"NCSC", "disallowed"}}},
		// BSI does not rate ChaCha20.
		{"chacha20", "source", "ChaCha20", "", 0, "chacha20", ok, "IETF", []badge{{"IETF", "acceptable"}}},
		// I6: RFC 9142 key exchange names.
		{"dh group1 sha1", "config", "diffie-hellman-group1-sha1", "", 0, "ssh-dh-group1-sha1", dis, "NIST", []badge{{"NIST", "disallowed"}, {"IETF", "deprecated"}}},
		{"rsa1024-sha1", "config", "rsa1024-sha1", "", 0, "ssh-rsa1024-sha1", dis, "NIST", []badge{{"NIST", "disallowed"}, {"IETF", "disallowed"}}},
		{"dh gex sha1", "config", "diffie-hellman-group-exchange-sha1", "", 0, "ssh-dh-gex-sha1", dep, "IETF", []badge{{"IETF", "deprecated"}}},
		{"dh group14 sha1", "config", "diffie-hellman-group14-sha1", "", 0, "ssh-dh-group14-sha1", ok, "NIST", []badge{{"NIST", "acceptable"}, {"IETF", "acceptable"}}},
		{"dh gex sha256", "config", "diffie-hellman-group-exchange-sha256", "", 0, "ssh-dh-gex-sha256", ok, "IETF", []badge{{"IETF", "acceptable"}}},
		{"rsa2048-sha256", "config", "rsa2048-sha256", "", 0, "ssh-rsa2048-sha256", ok, "IETF", []badge{{"IETF", "acceptable"}}},
		{"gss gex sha1", "config", "gss-gex-sha1", "", 0, "ssh-gss-gex-sha1", dep, "IETF", []badge{{"IETF", "deprecated"}}},
		{"gss group1 sha1", "config", "gss-group1-sha1", "", 0, "ssh-gss-group1-sha1", dep, "IETF", []badge{{"IETF", "deprecated"}}},
		{"gss group14 sha1", "config", "gss-group14-sha1", "", 0, "ssh-gss-group14-sha1", dep, "IETF", []badge{{"IETF", "deprecated"}}},
		// I7: ML-KEM hybrids, NIST and the IETF.
		{"mlkem768x25519", "config", "mlkem768x25519-sha256", "", 0, "ml-kem-768-x25519", ok, "NIST", []badge{{"NIST", "acceptable"}, {"IETF", "acceptable"}, {"BSI", "acceptable"}}},
		{"mlkem768nistp256", "config", "mlkem768nistp256-sha256", "", 0, "ml-kem-768-p256", ok, "NIST", []badge{{"NIST", "acceptable"}, {"IETF", "acceptable"}, {"BSI", "acceptable"}}},
		{"mlkem1024nistp384", "config", "mlkem1024nistp384-sha384", "", 0, "ml-kem-1024-p384", ok, "NIST", []badge{{"NIST", "acceptable"}, {"IETF", "acceptable"}, {"BSI", "acceptable"}}},
		// I8: sntrup761 by the IETF only.
		{"sntrup761", "config", "sntrup761x25519-sha512", "", 0, "sntrup761-x25519", ok, "IETF", []badge{{"IETF", "acceptable"}}},
		// RC2: BSI excludes non-AES block ciphers. DES: withdrawn.
		{"rc2", "source", "RC2", "", 0, "rc2", dep, "BSI", []badge{{"BSI", "deprecated"}}},
		{"des", "source", "DES", "", 0, "des", brk, "NIST", []badge{{"NIST", "broken"}, {"BSI", "deprecated"}}},
	}
	for _, c := range cases {
		e := knowledge.Evidence{ArtifactKind: c.kind, Algorithm: ptr(c.algorithm)}
		if c.purpose != "" {
			e.Purpose = ptr(c.purpose)
		}
		if c.bits != 0 {
			e.KeyBits = ptr64(c.bits)
		}
		got := r.Lookup(e)
		var badges []badge
		for _, rt := range got.Ratings {
			badges = append(badges, badge{rt.Authority, string(rt.Classical)})
		}
		if got.RuleID != c.rule || got.Classical != c.headline || got.HeadlineAuthority != c.by || !slices.Equal(badges, c.badges) {
			t.Errorf("%s: %s %s by %q %v, want %s %s by %q %v", c.name, got.RuleID, got.Classical, got.HeadlineAuthority, badges,
				c.rule, c.headline, c.by, c.badges)
		}
	}
}

// N4: every quantum-vulnerable use at 112 bits or more says NIST
// deprecates it after 2030; weaker or unsized ones do not.
func TestDeprecatedAfter2030(t *testing.T) {
	r := baseline(t)
	cases := []struct {
		algorithm string
		bits      int64
		want      bool
	}{
		{"RSA", 2048, true}, {"RSA", 1024, false}, {"RSA", 0, false},
		{"DSA", 2048, true}, {"DH", 2048, true}, {"DH-MODP-2048", 0, true},
		{"ECDSA", 256, true}, {"EC", 384, true}, {"ECDH", 256, true},
		{"ECDH-P256", 0, true}, {"ECDH-P384", 0, true}, {"ECDH-P521", 0, true},
		{"Ed25519", 0, true}, {"Ed448", 0, true}, {"EdDSA", 0, true}, {"X25519", 0, true}, {"X448", 0, true},
		{"ECDSA", 192, false}, {"ML-KEM", 0, false}, {"AES", 128, false},
	}
	for _, c := range cases {
		e := knowledge.Evidence{Algorithm: ptr(c.algorithm)}
		if c.bits != 0 {
			e.KeyBits = ptr64(c.bits)
		}
		got := r.Lookup(e)
		if slices.Contains(got.ReasonCodes, "deprecated_after_2030") != c.want {
			t.Errorf("%s %d: %v", c.algorithm, c.bits, got.ReasonCodes)
		}
	}
}

// Every rating's quotes resolve to text, every source a rating quotes is
// of that rating's authority, and no draft decides a rating.
func TestEveryQuoteResolves(t *testing.T) {
	r := baseline(t)
	algorithms, _ := vocabulary()
	extra := []string{"RSA", "DSA", "DH", "EC", "ECDH", "ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "SHA-3", "DES", "3DES", "RC2", "RC4",
		"MD5", "HMAC-MD5", "SHA-1", "SSLv2", "SSLv3", "ChaCha20", "rsa1024-sha1", "diffie-hellman-group1-sha1"}
	for _, a := range append(algorithms, extra...) {
		got := r.Lookup(knowledge.Evidence{Algorithm: ptr(a), KeyBits: ptr64(2048)})
		if got.ExposureBasis != "" {
			if _, found := r.Quote(got.ExposureBasis); !found {
				t.Errorf("%s: exposure basis %s", a, got.ExposureBasis)
			}
		}
		for _, rt := range got.Ratings {
			ids := append([]string{rt.Basis}, rt.Support...)
			for i, id := range ids {
				q, found := r.Quote(id)
				src, known := r.Source(q.Source)
				if !found || !known || src.Authority != rt.Authority || strings.TrimSpace(q.Quote) == "" || (i == 0 && src.Status == knowledge.StatusDraft) {
					t.Errorf("%s %s: quote %s %+v %+v", a, rt.Authority, id, q, src)
				}
			}
		}
	}
}
