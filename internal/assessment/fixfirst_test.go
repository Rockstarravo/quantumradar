package assessment_test

import (
	"slices"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
)

// F3 acceptance: an internal host, key size unknown. RSA encryption
// (EncryptOAEP) is High once data must stay secret 5 years or more and
// Medium below; an RSA signature (SignPSS) is Medium on an internal host.
// Each gets only the advice for its own purpose. A purpose nobody saw
// stays unknown.
func TestRSAPurposeDecidesTheTierAndTheAdvice(t *testing.T) {
	for _, tc := range []struct {
		years         int
		enc, sig      assessment.Tier
		encReason     string
		encDeadlineOK bool
	}{
		{10, assessment.TierHigh, assessment.TierMedium, assessment.ReasonDecryptableLater, true},
		{5, assessment.TierHigh, assessment.TierMedium, assessment.ReasonDecryptableLater, true},
		{4, assessment.TierMedium, assessment.TierMedium, assessment.ReasonVulnerableShortLived, true},
	} {
		c := ctx(yrs(tc.years), assessment.ReachInternal, assessment.CriticalityUnknown)
		enc := assess(t, evidence("source", "RSA", 0, "encryption"), c)
		sig := assess(t, evidence("source", "RSA", 0, "signature"), c)
		if enc.Priority != tc.enc || enc.ReasonCodes[0] != tc.encReason || !slices.Equal(enc.Purposes, []string{"encryption"}) {
			t.Errorf("%d years, EncryptOAEP: %s %v %v", tc.years, enc.Priority, enc.ReasonCodes, enc.Purposes)
		}
		if sig.Priority != tc.sig || sig.ReasonCodes[0] != assessment.ReasonVulnerableSignature {
			t.Errorf("%d years, SignPSS: %s %v", tc.years, sig.Priority, sig.ReasonCodes)
		}
		if len(enc.Recommendations) != 1 || enc.Recommendations[0].Purpose != "encryption" ||
			len(sig.Recommendations) != 1 || sig.Recommendations[0].Purpose != "signature" {
			t.Errorf("%d years: advice %+v / %+v", tc.years, enc.Recommendations, sig.Recommendations)
		}
		if slices.Contains(enc.AssumedFacts, assessment.FactPurpose) || slices.Contains(sig.AssumedFacts, assessment.FactPurpose) {
			t.Errorf("%d years: a seen purpose is reported as assumed", tc.years)
		}
	}
	imp := assess(t, evidence("source", "RSA", 0, ""), ctx(yrs(10), assessment.ReachInternal, assessment.CriticalityUnknown))
	if !slices.Equal(imp.Purposes, []string{"unknown"}) || !slices.Contains(imp.MissingFacts, assessment.FactPurpose) ||
		len(imp.Recommendations) != 4 {
		t.Errorf("import alone: %v missing %v advice %d", imp.Purposes, imp.MissingFacts, len(imp.Recommendations))
	}
}

// F5: the key size an algorithm's name states is the one assessed and
// shown, with where it came from.
func TestKeySizeFromTheName(t *testing.T) {
	a := assess(t, evidence("config", "aes128-ctr", 0, "encryption"), assessment.HostContext{})
	if a.KeyBits == nil || *a.KeyBits != 128 || !a.KeyBitsFromName || len(a.Recommendations) != 0 {
		t.Errorf("aes128-ctr: %v %v %+v", a.KeyBits, a.KeyBitsFromName, a.Recommendations)
	}
	a = assess(t, evidence("config", "aes128-ctr", 256, "encryption"), assessment.HostContext{})
	if a.Priority != assessment.TierUnknown || a.KeyBits != nil || !slices.Contains(a.ReasonCodes, "key_size_conflict") {
		t.Errorf("conflict: %s %v %v", a.Priority, a.KeyBits, a.ReasonCodes)
	}
	if a.PurposeTableVersion != "2" {
		t.Errorf("purpose table %q", a.PurposeTableVersion)
	}
}

// F6: a TLS version alone is Low with a neutral reason that says the key
// exchange and the authentication still need verifying; never "not
// vulnerable".
func TestTLSVersionAloneIsNotCalledSafe(t *testing.T) {
	for _, v := range []string{"TLSv1.2", "TLSv1.3"} {
		a := assess(t, evidence("config", v, 0, "other"), assessment.HostContext{})
		if a.Priority != assessment.TierLow || a.ReasonCodes[0] != assessment.ReasonVersionOnly ||
			slices.Contains(a.ReasonCodes, assessment.ReasonNotVulnerable) ||
			!slices.Equal(a.MissingFacts, []string{"key_exchange", "authentication"}) {
			t.Errorf("%s: %s %v missing %v", v, a.Priority, a.ReasonCodes, a.MissingFacts)
		}
	}
}

// F6: US federal dates apply only to designated US federal systems. No
// host can be designated yet, so none is shown; NIST's dates remain, and
// deadlines never change the tier.
func TestNoFederalDatesWithoutDesignation(t *testing.T) {
	a := assess(t, evidence("certificate", "RSA", 3072, ""), ctx(yrs(10), assessment.ReachInternet, assessment.CriticalityHigh))
	for _, d := range a.Deadlines {
		if d.Code == "us_federal_move_by" {
			t.Errorf("federal date shown: %+v", d)
		}
	}
	if len(a.Deadlines) != 2 {
		t.Errorf("NIST dates: %+v", a.Deadlines)
	}
}
