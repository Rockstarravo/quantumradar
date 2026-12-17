package knowledge_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// wirePurposes are the purposes a collector may send (contracts
// Observation.purpose), plus none.
var wirePurposes = []*string{nil, ptr("signature"), ptr("key_establishment"), ptr("encryption"), ptr("digest"), ptr("authentication"), ptr("other")}

func show(p *string) string {
	if p == nil {
		return "<none>"
	}
	return *p
}

// F4: the wire's purposes are converted to the rules' purposes by one
// versioned table, so a collector's "digest" reaches the hashing advice
// and RSA "key establishment" is RSA key transport (SP 800-56B).
func TestWirePurposesAreConvertedByOneTable(t *testing.T) {
	r := baseline(t)
	if knowledge.PurposeTableVersion != "2" {
		t.Fatalf("purpose table version %q", knowledge.PurposeTableVersion)
	}
	cases := []struct {
		algorithm, wire string
		want            []string
	}{
		{"SHA-1", "digest", []string{"hashing"}},
		{"MD5", "digest", []string{"hashing"}},
		{"RSA", "key_establishment", []string{"key_transport"}},
		{"curve25519-sha256", "key_establishment", []string{"key_establishment"}},
		{"RSA", "encryption", []string{"encryption"}},
		{"RSA", "signature", []string{"signature"}},
		{"SHA-1", "signature_generation", []string{"signature_generation"}},
		{"SHA-1", "signature_verification", []string{"signature_verification"}},
		{"3DES", "decryption", []string{"decryption"}},
		{"ECDSA", "authentication", []string{"authentication"}},
		{"AES", "other", []string{"other"}},
	}
	for _, c := range cases {
		got := r.Lookup(knowledge.Evidence{ArtifactKind: "source", Algorithm: ptr(c.algorithm), Purpose: ptr(c.wire)})
		if !slices.Equal(got.Purposes, c.want) || got.PurposesAssumed {
			t.Errorf("%s %s: %v assumed=%v, want %v", c.algorithm, c.wire, got.Purposes, got.PurposesAssumed, c.want)
		}
		if got.PurposeTableVersion != "2" {
			t.Errorf("%s %s: purpose table %q", c.algorithm, c.wire, got.PurposeTableVersion)
		}
	}
	// RSA key transport gets the key transport advice, not nothing.
	got := r.Lookup(knowledge.Evidence{ArtifactKind: "source", Algorithm: ptr("RSA"), Purpose: ptr("key_establishment")})
	if len(got.Recommendations) != 1 || got.Recommendations[0].Purpose != "key_transport" {
		t.Errorf("RSA key establishment advice: %+v", got.Recommendations)
	}
	// A purpose outside the table is never guessed.
	got = r.Lookup(knowledge.Evidence{ArtifactKind: "source", Algorithm: ptr("RSA"), Purpose: ptr("teleportation")})
	if got.Exposure != knowledge.ExposureUnknown || !slices.Equal(got.ReasonCodes, []string{knowledge.ReasonUnrecognizedPurpose}) ||
		!slices.Equal(got.MissingFacts, []string{"purpose"}) {
		t.Errorf("unknown wire purpose: %+v", got)
	}
}

// F4: every supported algorithm, with every wire purpose and key size,
// gives reviewed advice, or says why none applies: a rating that needs no
// change, or the fact that is missing. The advice panel is never empty
// without a reason.
func TestEveryAlgorithmAndPurposeHasAdviceOrAReason(t *testing.T) {
	r := baseline(t)
	algorithms, _ := vocabulary()
	extra := []string{"RSA", "DSA", "DH", "EC", "ECDH", "Ed448", "X448", "DES", "3DES", "RC4", "MD5", "SHA-1", "ML-KEM", "ML-DSA"}
	for _, a := range append(algorithms, extra...) {
		for _, p := range wirePurposes {
			for _, bits := range []*int64{nil, ptr64(128), ptr64(256), ptr64(2048)} {
				got := r.Lookup(knowledge.Evidence{ArtifactKind: "source", Algorithm: &a, Purpose: p, KeyBits: bits})
				bad := got.Exposure == vuln || got.Classical == dep || got.Classical == brk
				switch {
				case len(got.ReasonCodes) == 0:
					t.Errorf("%s %s %v: no reason", a, show(p), bits)
				case bad && len(got.Recommendations) == 0 && !slices.Contains(got.MissingFacts, "purpose"):
					t.Errorf("%s %s %v: %s %s with no advice and no missing fact", a, show(p), bits, got.Exposure, got.Classical)
				}
			}
		}
	}
}

// F3: advice matches the purpose. RSA encryption is told about ML-KEM key
// establishment, a signature about ML-DSA and SLH-DSA, and neither gets
// the other's.
func TestRSAAdviceMatchesThePurpose(t *testing.T) {
	r := baseline(t)
	enc := r.Lookup(knowledge.Evidence{ArtifactKind: "source", Algorithm: ptr("RSA"), Purpose: ptr("encryption")})
	sig := r.Lookup(knowledge.Evidence{ArtifactKind: "source", Algorithm: ptr("RSA"), Purpose: ptr("signature")})
	if len(enc.Recommendations) != 1 || enc.Recommendations[0].Purpose != "encryption" ||
		!slices.Equal(enc.Recommendations[0].Algorithms, []string{"ML-KEM"}) {
		t.Errorf("encryption advice: %+v", enc.Recommendations)
	}
	if len(sig.Recommendations) != 1 || sig.Recommendations[0].Purpose != "signature" ||
		!slices.Equal(sig.Recommendations[0].Algorithms, []string{"ML-DSA", "SLH-DSA"}) {
		t.Errorf("signature advice: %+v", sig.Recommendations)
	}
	// With the purpose unknown, all advice is shown and the purpose is
	// named as missing.
	unknown := r.Lookup(knowledge.Evidence{ArtifactKind: "source", Algorithm: ptr("RSA")})
	if !slices.Equal(unknown.Purposes, []string{"unknown"}) || len(unknown.Recommendations) != 4 {
		t.Errorf("unknown purpose: %v %+v", unknown.Purposes, unknown.Recommendations)
	}
}

// F5: AES keeps its key size. A name that carries the size gives it; only
// 128, 192 and 256 are AES sizes; a size the name contradicts is a
// conflict, never a guess.
func TestAESKeySizes(t *testing.T) {
	r := baseline(t)
	cases := []struct {
		name     string
		bits     *int64
		rule     string
		exposure knowledge.Exposure
		reason   string
		want     *int64
		fromName bool
	}{
		{"aes128-ctr", nil, "aes-128-192", res, "", ptr64(128), true},
		{"aes192-ctr", nil, "aes-128-192", res, "", ptr64(192), true},
		{"aes256-ctr", nil, "aes-256", res, "", ptr64(256), true},
		{"aes128-gcm:openssh.com", nil, "aes-128-192", res, "", ptr64(128), true},
		{"aes256-gcm:openssh.com", nil, "aes-256", res, "", ptr64(256), true},
		{"AES-128", nil, "aes-128-192", res, "", ptr64(128), true},
		{"AES-256", nil, "aes-256", res, "", ptr64(256), true},
		{"AES", ptr64(128), "aes-128-192", res, "", ptr64(128), false},
		{"AES", ptr64(192), "aes-128-192", res, "", ptr64(192), false},
		{"AES", ptr64(256), "aes-256", res, "", ptr64(256), false},
		{"AES", nil, "aes-size-unknown", res, "", nil, false},
		{"aes128-ctr", ptr64(128), "aes-128-192", res, "", ptr64(128), false},
		{"AES", ptr64(64), "", unk, knowledge.ReasonUnsupportedKeySize, nil, false},
		{"AES", ptr64(255), "", unk, knowledge.ReasonUnsupportedKeySize, nil, false},
		{"AES", ptr64(0), "", unk, knowledge.ReasonUnsupportedKeySize, nil, false},
		{"aes128-ctr", ptr64(256), "", unk, knowledge.ReasonKeySizeConflict, nil, false},
		{"aes256-ctr", ptr64(64), "", unk, knowledge.ReasonKeySizeConflict, nil, false},
	}
	for _, c := range cases {
		got := r.Lookup(knowledge.Evidence{ArtifactKind: "config", Algorithm: ptr(c.name), KeyBits: c.bits})
		if got.RuleID != c.rule || got.Exposure != c.exposure {
			t.Errorf("%s %v: rule %q %s, want %q %s", c.name, c.bits, got.RuleID, got.Exposure, c.rule, c.exposure)
		}
		if c.reason != "" && (!slices.Equal(got.ReasonCodes, []string{c.reason}) || !slices.Equal(got.MissingFacts, []string{"keyBits"}) || got.Name != "AES") {
			t.Errorf("%s %v: %+v, want reason %s", c.name, c.bits, got, c.reason)
		}
		if (got.KeyBits == nil) != (c.want == nil) || (c.want != nil && *got.KeyBits != *c.want) || got.KeyBitsFromName != c.fromName {
			t.Errorf("%s %v: key bits %v from name %v", c.name, c.bits, got.KeyBits, got.KeyBitsFromName)
		}
	}
	// No source asks to move from AES-128 or AES-192 to AES-256, so no size
	// gets advice (owner, 2026-12-16).
	for _, name := range []string{"aes128-ctr", "aes192-ctr", "aes256-ctr"} {
		if got := r.Lookup(knowledge.Evidence{ArtifactKind: "config", Algorithm: ptr(name)}); len(got.Recommendations) != 0 {
			t.Errorf("%s advice: %+v", name, got.Recommendations)
		}
	}
	got := r.Lookup(knowledge.Evidence{ArtifactKind: "config", Algorithm: ptr("aes128-ctr")})
	got = r.Lookup(knowledge.Evidence{ArtifactKind: "config", Algorithm: ptr("AES")})
	if !slices.Equal(got.MissingFacts, []string{"keyBits"}) {
		t.Errorf("AES of unknown size: missing %v", got.MissingFacts)
	}
}

// F6: a TLS version alone says nothing about the key exchange or the
// authentication; the rules say those still need verifying.
func TestTLSVersionAloneNamesWhatIsMissing(t *testing.T) {
	r := baseline(t)
	for _, v := range []string{"TLSv1.2", "TLSv1.3"} {
		got := r.Lookup(knowledge.Evidence{ArtifactKind: "config", Algorithm: ptr(v)})
		if got.Exposure != na || !slices.Equal(got.MissingFacts, []string{"key_exchange", "authentication"}) {
			t.Errorf("%s: %s missing %v", v, got.Exposure, got.MissingFacts)
		}
	}
}

func TestOpenSSHAESNamesMatchWireAliases(t *testing.T) {
	r := baseline(t)
	for _, cipher := range []string{"aes128-gcm", "aes256-gcm"} {
		for _, bits := range []*int64{nil, ptr64(128), ptr64(256), ptr64(255)} {
			e := knowledge.Evidence{ArtifactKind: "config", Algorithm: ptr(cipher + ":openssh.com"), KeyBits: bits}
			want := r.Lookup(e)
			e.Algorithm = ptr(cipher + "@openssh.com")
			if got := r.Lookup(e); !reflect.DeepEqual(got, want) {
				t.Errorf("%s with %v: got %+v, want %+v", cipher, bits, got, want)
			}
		}
	}
}
