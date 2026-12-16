package source

import (
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

func TestGoCallsReachAssessment(t *testing.T) {
	rules, err := knowledge.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	facts, err := InspectGoSource("fixture.go", []byte(`package fixture
import r "crypto/rsa"
func demo() { r.GenerateKey(); r.EncryptOAEP(); r.DecryptOAEP(); r.SignPSS(); r.VerifyPSS() }`))
	if err != nil || len(facts) != 6 {
		t.Fatalf("facts %v, error %v", facts, err)
	}
	for i, purpose := range []string{"", "", "encryption", "encryption", "signature", "signature"} {
		w, ok := wireObservation(Observation{Detector: "go-stdlib@1", Evidence: facts[i]}, "2026-12-16T00:00:00Z")
		if !ok || (purpose == "") != (w.Purpose == nil) || (w.Purpose != nil && *w.Purpose != purpose) {
			t.Fatalf("fact %d: %+v", i, w)
		}
		if purpose == "" {
			continue
		}
		res := rules.Lookup(knowledge.Evidence{ArtifactKind: w.ArtifactKind, Algorithm: w.Algorithm, Purpose: w.Purpose})
		for _, years := range []int{4, 5, 10} {
			ctx := assessment.HostContext{Exposure: assessment.ReachInternal, ConfidentialityYears: &years}
			a, err := assessment.Assess(res, assessment.PolicyV1(), ctx)
			want, target := assessment.TierMedium, "ML-DSA"
			if purpose == "encryption" {
				target = "ML-KEM"
				if years >= 5 {
					want = assessment.TierHigh
				}
			}
			if err != nil || a.Priority != want || len(a.Recommendations) != 1 || a.Recommendations[0].Algorithms[0] != target {
				t.Fatalf("%s at %d years: %+v, error %v", purpose, years, a, err)
			}
		}
	}
}
