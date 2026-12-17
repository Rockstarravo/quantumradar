package golden_test

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/golden"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

func manifest(t testing.TB) golden.Manifest {
	t.Helper()
	m, err := golden.Load()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func rules(t testing.TB) *knowledge.Ruleset {
	t.Helper()
	r, err := knowledge.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The engine: the rules' lookup, then Policy v1, for every case.
func TestEngineGivesTheReviewedAnswers(t *testing.T) {
	m, r := manifest(t), rules(t)
	for _, c := range m.Cases {
		t.Run(c.ID, func(t *testing.T) {
			res := r.Lookup(c.LookupEvidence())
			a, err := assessment.Assess(res, assessment.PolicyV2(), m.Contexts[c.Context].HostContext())
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range append(golden.CompareLookup(c.Expect, res), golden.Compare(c.Expect, a)...) {
				t.Error(d)
			}
		})
	}
}

// Every rule of the baseline has at least one reviewed case, so a new rule
// cannot ship without an answer the owner has checked.
func TestEveryRuleHasAReviewedCase(t *testing.T) {
	m := manifest(t)
	data, err := os.ReadFile("../knowledge/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var baseline struct {
		Rules []struct {
			ID string `json:"id"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(data, &baseline); err != nil || len(baseline.Rules) == 0 {
		t.Fatalf("baseline rules: %v", err)
	}
	covered := map[string]bool{}
	for _, c := range m.Cases {
		covered[c.Rule] = true
	}
	for _, rule := range baseline.Rules {
		id := rule.ID
		if !covered[id] {
			t.Errorf("rule %s has no golden case", id)
		}
		delete(covered, id)
	}
	delete(covered, "") // refusals name no rule
	for id := range covered {
		t.Errorf("golden cases name rule %s, which the baseline does not have", id)
	}
}

// The cases the owner asked for by name are present: OAEP's purpose and
// AES's size must never be dropped silently.
func TestTheNamedCasesArePresent(t *testing.T) {
	m := manifest(t)
	ids := make([]string, len(m.Cases))
	for i, c := range m.Cases {
		ids[i] = c.ID
	}
	for _, id := range []string{"rsa-oaep-encryption", "rsa-pss-signature", "rsa-key-generation", "aes128-ctr-ssh", "aes256-gcm-ssh", "aes-255-refused", "aes128-ctr-with-256-refused"} {
		if !slices.Contains(ids, id) {
			t.Errorf("missing case %s", id)
		}
	}
}
