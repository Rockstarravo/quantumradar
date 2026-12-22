package knowledge_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
	"github.com/Rockstarravo/quantumradar/internal/discovery/source"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

type golden struct {
	rule      string
	exposure  knowledge.Exposure
	classical knowledge.Classical
}

const (
	vuln = knowledge.ExposureVulnerable
	res  = knowledge.ExposureResistant
	na   = knowledge.ExposureNotApplicable
	unk  = knowledge.ExposureUnknown
	ok   = knowledge.ClassicalAcceptable
	dep  = knowledge.ClassicalDeprecated
	dis  = knowledge.ClassicalDisallowed
	brk  = knowledge.ClassicalBroken
	cunk = knowledge.ClassicalUnknown
)

// goldenAlgorithms is the reviewed answer, with the key size unknown, for
// every algorithm a detector can report. A detector value missing here
// fails the test, so a new one is classified before it ships.
var goldenAlgorithms = map[string]golden{
	"0":                                    {"x509-unknown-key", unk, cunk},
	"3DES":                                 {"3des", na, dis},
	"AES":                                  {"aes-size-unknown", res, ok},
	"ChaCha20-Poly1305":                    {"chacha20-poly1305", res, ok},
	"DSA":                                  {"dsa-size-unknown", vuln, dep},
	"EC":                                   {"ec-size-unknown", vuln, cunk},
	"ECDSA":                                {"ecdsa-size-unknown", vuln, cunk},
	"Ed25519":                              {"ed25519", vuln, ok},
	"MD5":                                  {"md5", na, brk},
	"RSA":                                  {"rsa-size-unknown", vuln, cunk},
	"SHA-1":                                {"sha-1-use-unknown", na, cunk},
	"SHA-224":                              {"sha-224", na, ok},
	"SHA-256":                              {"sha-256", res, ok},
	"SHA-384":                              {"sha-384", res, ok},
	"SHA-512":                              {"sha-512", res, ok},
	"TLS":                                  {"tls-version-unknown", unk, cunk},
	"TLSv1":                                {"tlsv1", na, dis},
	"TLSv1.1":                              {"tlsv1-1", na, dis},
	"TLSv1.2":                              {"tlsv1-2", na, ok},
	"TLSv1.3":                              {"tlsv1-3", na, ok},
	"aes128-ctr":                           {"aes-128-192", res, ok},
	"aes128-gcm:openssh.com":               {"aes-128-192", res, ok},
	"aes192-ctr":                           {"aes-128-192", res, ok},
	"aes256-ctr":                           {"aes-256", res, ok},
	"aes256-gcm:openssh.com":               {"aes-256", res, ok},
	"chacha20-poly1305:openssh.com":        {"chacha20-poly1305", res, ok},
	"curve25519-sha256":                    {"x25519", vuln, ok},
	"diffie-hellman-group14-sha256":        {"dh-modp-2048", vuln, dep},
	"ecdh-sha2-nistp256":                   {"ecdh-p256", vuln, ok},
	"ecdh-sha2-nistp384":                   {"ecdh-p384", vuln, ok},
	"mlkem768x25519-sha256":                {"ml-kem-768-x25519", res, ok},
	"sntrup761x25519-sha512:openssh.com":   {"sntrup761-x25519", res, ok},
	"3des-cbc":                             {"3des", na, dis},
	"SSLv2":                                {"sslv2", na, dis},
	"SSLv3":                                {"sslv3", na, dis},
	"aes128-cbc":                           {"aes-128-192", res, ok},
	"aes192-cbc":                           {"aes-128-192", res, ok},
	"aes256-cbc":                           {"aes-256", res, ok},
	"arcfour":                              {"rc4", na, brk},
	"arcfour128":                           {"rc4", na, brk},
	"arcfour256":                           {"rc4", na, brk},
	"diffie-hellman-group1-sha1":           {"ssh-dh-group1-sha1", vuln, dis},
	"diffie-hellman-group14-sha1":          {"ssh-dh-group14-sha1", vuln, ok},
	"diffie-hellman-group-exchange-sha1":   {"ssh-dh-gex-sha1", vuln, dep},
	"diffie-hellman-group-exchange-sha256": {"ssh-dh-gex-sha256", vuln, ok},
	"mlkem1024nistp384-sha384":             {"ml-kem-1024-p384", res, ok},
	"mlkem768nistp256-sha256":              {"ml-kem-768-p256", res, ok},
	"rsa1024-sha1":                         {"ssh-rsa1024-sha1", vuln, dis},
	"rsa2048-sha256":                       {"ssh-rsa2048-sha256", vuln, ok},
}

func baseline(t testing.TB) *knowledge.Ruleset {
	t.Helper()
	r, err := knowledge.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func vocabulary() (algorithms, libraries []string) {
	ha, hl := host.Vocabulary()
	sa, sl := source.Vocabulary()
	algorithms = slices.Concat(ha, sa)
	libraries = slices.Concat(hl, sl)
	slices.Sort(algorithms)
	slices.Sort(libraries)
	return slices.Compact(algorithms), slices.Compact(libraries)
}

func TestEveryDetectorAlgorithmHasItsReviewedRule(t *testing.T) {
	r := baseline(t)
	algorithms, _ := vocabulary()
	for _, a := range algorithms {
		want, listed := goldenAlgorithms[a]
		if !listed {
			t.Errorf("a detector can report %q, which the golden table does not classify", a)
			continue
		}
		got := r.Lookup(knowledge.Evidence{ArtifactKind: "source", Algorithm: &a})
		if got.RuleID != want.rule || got.Exposure != want.exposure || got.Classical != want.classical {
			t.Errorf("%s: %s %s %s, want %+v", a, got.RuleID, got.Exposure, got.Classical, want)
		}
	}
	for a := range goldenAlgorithms {
		if !slices.Contains(algorithms, a) {
			t.Errorf("the golden table lists %q, which no detector reports", a)
		}
	}
}

// Libraries say nothing about use: every one a detector reports is
// recognized and assessed as unknown until its use is seen.
func TestEveryDetectorLibraryIsKnownAndUnknown(t *testing.T) {
	r := baseline(t)
	_, libraries := vocabulary()
	for _, l := range libraries {
		got := r.Lookup(knowledge.Evidence{ArtifactKind: "package", Library: &l})
		if got.RuleID == "" || got.Kind != knowledge.KindLibrary || got.Exposure != unk || got.Classical != cunk ||
			!slices.Equal(got.ReasonCodes, []string{"library_presence_only"}) || !slices.Equal(got.MissingFacts, []string{"usage"}) {
			t.Errorf("%s: %+v", l, got)
		}
	}
}

func TestKeySizeBands(t *testing.T) {
	r := baseline(t)
	cases := []struct {
		algorithm string
		bits      int64
		rule      string
		exposure  knowledge.Exposure
		classical knowledge.Classical
	}{
		{"RSA", 1024, "rsa-below-2048", vuln, dis},
		{"RSA", 2047, "rsa-below-2048", vuln, dis},
		{"RSA", 2048, "rsa-2048-to-2999", vuln, dep},
		{"rsa", 4096, "rsa-3000-and-up", vuln, ok},
		{"Rsa", 3072, "rsa-3000-and-up", vuln, ok},
		{"DSA", 1024, "dsa-below-2048", vuln, dis},
		{"DSA", 2999, "dsa-2048-to-2999", vuln, dep},
		{"DSA", 3000, "dsa-3000-and-up", vuln, dep},
		{"ECDH", 249, "ecdh-224-to-249", vuln, dep},
		{"ECDH", 250, "ecdh-250-and-up", vuln, ok},
		{"ECDSA", 250, "ecdsa-250-and-up", vuln, ok},
		{"DSA", 3072, "dsa-3000-and-up", vuln, dep},
		{"DH", 1024, "dh-below-2048", vuln, dis},
		{"DH", 2048, "dh-2048-to-2999", vuln, dep},
		{"ECDSA", 192, "ecdsa-below-224", vuln, dis},
		{"ECDSA", 224, "ecdsa-224-to-249", vuln, dep},
		{"EC", 223, "ec-below-224", vuln, dis},
		{"ECDH", 256, "ecdh-250-and-up", vuln, ok},
		// AES has only 128, 192 and 256 bits (FIPS 197); any other size is
		// refused as unknown, never rated (owner's review, F5).
		{"AES", 128, "aes-128-192", res, ok},
		{"AES", 192, "aes-128-192", res, ok},
		{"AES", 255, "", unk, cunk},
		{"AES", 256, "aes-256", res, ok},
		{"AES", 64, "", unk, cunk},
		{"AES", 0, "", unk, cunk},
	}
	for _, c := range cases {
		got := r.Lookup(knowledge.Evidence{ArtifactKind: "certificate", Algorithm: &c.algorithm, KeyBits: &c.bits})
		if got.RuleID != c.rule || got.Exposure != c.exposure || got.Classical != c.classical {
			t.Errorf("%s %d: %s %s %s", c.algorithm, c.bits, got.RuleID, got.Exposure, got.Classical)
		}
	}
}

func TestDefaultPurposesFollowTheArtifact(t *testing.T) {
	r := baseline(t)
	cases := []struct {
		kind, algorithm string
		purpose         *string
		want            []string
		assumed         bool
	}{
		{"certificate", "RSA", nil, []string{"signature", "key_transport"}, true},
		{"certificate", "ECDSA", nil, []string{"signature"}, true},
		{"certificate", "Ed25519", nil, []string{"signature"}, true},
		{"public_key", "RSA", nil, []string{"authentication"}, true},
		{"public_key", "ECDSA", nil, []string{"authentication"}, true},
		{"source", "RSA", nil, []string{"unknown"}, true},
		{"config", "curve25519-sha256", nil, []string{"key_establishment"}, true},
		{"config", "ecdh-sha2-nistp256", nil, []string{"key_establishment"}, true},
		{"config", "DH", nil, []string{"key_establishment"}, true},
		{"config", "curve25519-sha256", ptr("key_establishment"), []string{"key_establishment"}, false},
		{"source", "MD5", nil, []string{"hashing"}, true},
	}
	for _, c := range cases {
		got := r.Lookup(knowledge.Evidence{ArtifactKind: c.kind, Algorithm: &c.algorithm, Purpose: c.purpose})
		if !slices.Equal(got.Purposes, c.want) || got.PurposesAssumed != c.assumed {
			t.Errorf("%s %s: %v assumed=%v", c.kind, c.algorithm, got.Purposes, got.PurposesAssumed)
		}
	}
}

// Every rating and every exposure rests on a quote, so it has a citation,
// and every Shor-vulnerable rule cites NIST IR 8547.
func TestBaselineCitations(t *testing.T) {
	r := baseline(t)
	algorithms, _ := vocabulary()
	for _, a := range append(algorithms, "RSA", "DH", "Ed448", "X448", "ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "SHA-3", "DES", "RC2", "RC4", "ChaCha20") {
		got := r.Lookup(knowledge.Evidence{Algorithm: &a})
		if got.Exposure != vuln && got.Exposure != res && len(got.Ratings) == 0 {
			if len(got.Citations) != 0 {
				t.Errorf("%s: citations with no rating", a)
			}
			continue
		}
		if len(got.Citations) == 0 {
			t.Errorf("%s: no citation", a)
		}
		if got.Exposure == vuln && !slices.Contains(got.Citations, "https://csrc.nist.gov/pubs/ir/8547/final") {
			t.Errorf("%s: vulnerable without IR 8547", a)
		}
	}
}

func ptr(s string) *string { return &s }

// Every rating that is vulnerable, deprecated or broken says what to move
// to, and the advice is the reviewed one.
func TestBaselineRecommendations(t *testing.T) {
	r := baseline(t)
	algorithms, _ := vocabulary()
	extra := []string{"RSA", "DSA", "DH", "EC", "ECDH", "Ed448", "EdDSA", "X448", "DES", "3DES", "RC2", "RC4", "MD5", "SHA-1",
		"SHA-224", "SHA-512/224", "SHA3-224", "TLSv1", "TLSv1.1", "ChaCha20"}
	for _, a := range append(algorithms, extra...) {
		for _, bits := range []*int64{nil, ptr64(1024), ptr64(4096)} {
			got := r.Lookup(knowledge.Evidence{ArtifactKind: "source", Algorithm: &a, KeyBits: bits})
			bad := got.Exposure == vuln || got.Classical == dep || got.Classical == dis || got.Classical == brk
			if bad && len(got.Recommendations) == 0 {
				t.Errorf("%s: %s %s with no recommendation", a, got.Exposure, got.Classical)
			}
		}
	}
	cases := []struct {
		kind, algorithm string
		bits            *int64
		want            string
	}{
		{"certificate", "RSA", ptr64(2048), "replace_with/signature:ML-DSA,SLH-DSA replace_with/key_transport:ML-KEM"},
		{"certificate", "RSA", ptr64(1024), "replace_with/signature:ML-DSA,SLH-DSA replace_with/key_transport:ML-KEM"},
		{"public_key", "RSA", nil, "replace_with/authentication:ML-DSA,SLH-DSA"},
		{"certificate", "DSA", ptr64(1024), "replace_with/:ML-DSA,SLH-DSA"},
		{"certificate", "ECDSA", ptr64(256), "replace_with/:ML-DSA,SLH-DSA"},
		{"certificate", "Ed25519", nil, "replace_with/:ML-DSA,SLH-DSA"},
		{"config", "curve25519-sha256", nil, "replace_with/:ML-KEM,ML-KEM-768+X25519"},
		{"config", "diffie-hellman-group14-sha256", nil, "replace_with/:ML-KEM,ML-KEM-768+X25519"},
		{"public_key", "EC", ptr64(256), "replace_with/authentication:ML-DSA,SLH-DSA"},
		// No source asks to move from AES-128 to AES-256 (owner, 2026-12-16).
		{"source", "AES", ptr64(128), ""},
		{"source", "AES", ptr64(256), ""},
		{"source", "AES", nil, ""},
		{"source", "SHA-224", nil, "replace_with/:SHA-256,SHA-3"},
		{"source", "MD5", nil, "replace_with/:SHA-256,SHA-3"},
		{"source", "3DES", nil, "replace_with/:AES"},
		{"config", "TLSv1.1", nil, "replace_with/:TLSv1.3,TLSv1.2"},
		{"config", "mlkem768x25519-sha256", nil, ""},
	}
	for _, c := range cases {
		got := r.Lookup(knowledge.Evidence{ArtifactKind: c.kind, Algorithm: &c.algorithm, KeyBits: c.bits})
		var parts []string
		for _, rec := range got.Recommendations {
			s := rec.Code + "/" + rec.Purpose + ":" + strings.Join(rec.Algorithms, ",")
			if rec.KeyBits != nil {
				s += "@" + strconv.Itoa(*rec.KeyBits)
			}
			parts = append(parts, s)
		}
		if s := strings.Join(parts, " "); s != c.want {
			t.Errorf("%s %s: %q, want %q", c.kind, c.algorithm, s, c.want)
		}
	}
}

// ChaCha20 is rated by the IETF (RFC 8439) and by no NIST publication, and
// says so (spec I5, 2026-12-16).
func TestChaChaRestsOnRFC8439(t *testing.T) {
	r := baseline(t)
	for _, a := range []string{"ChaCha20-Poly1305", "ChaCha20", "chacha20-poly1305:openssh.com"} {
		got := r.Lookup(knowledge.Evidence{Algorithm: &a})
		if got.Exposure != res || got.Classical != ok || got.HeadlineAuthority != "IETF" || len(got.Ratings) != 1 || len(got.Recommendations) != 0 ||
			!slices.Contains(got.ReasonCodes, "ietf_rfc_8439") || slices.Contains(got.ReasonCodes, "not_covered_by_nist") {
			t.Errorf("%s: %+v", a, got)
		}
	}
}

func ptr64(n int64) *int64 { return &n }

// Every answer names the ruleset that gave it, known or not.
func TestLookupNamesItsRuleset(t *testing.T) {
	r := baseline(t)
	for _, e := range []knowledge.Evidence{{Algorithm: ptr("RSA")}, {Algorithm: ptr("nonsense")}, {}} {
		got := r.Lookup(e)
		if got.RulesetVersion != r.ReleaseVersion() || got.RulesetDigest != r.Digest() || got.RulesetVersion == "" {
			t.Errorf("%+v", got)
		}
	}
}
