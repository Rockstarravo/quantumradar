package assessment_test

import (
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// A disallowed headline ranks High, like deprecated and broken, whatever
// the host, and the policy that says so is version 2.
func TestDisallowedRanksHigh(t *testing.T) {
	p := assessment.PolicyV2()
	if p.Version() != "2" {
		t.Fatalf("policy version %q", p.Version())
	}
	for _, c := range []knowledge.Classical{knowledge.ClassicalDisallowed, knowledge.ClassicalDeprecated, knowledge.ClassicalBroken} {
		for _, exp := range []knowledge.Exposure{knowledge.ExposureNotApplicable, knowledge.ExposureResistant, knowledge.ExposureVulnerable} {
			res := knowledge.Result{RuleID: "r", Exposure: exp, Classical: c, Purposes: []string{"hashing"}, ReasonCodes: []string{"x"}}
			a, err := assessment.Assess(res, p, assessment.HostContext{})
			if err != nil {
				t.Fatal(err)
			}
			if a.Priority != assessment.TierHigh || a.ReasonCodes[0] != assessment.ReasonWeakToday || a.PolicyVersion != "2" {
				t.Errorf("%s %s: %s %v", c, exp, a.Priority, a.ReasonCodes)
			}
		}
	}
}
