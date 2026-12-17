package golden

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// validManifest is a minimal manifest that Parse accepts; each refusal test changes
// one thing about it.
func validManifest() map[string]any {
	return map[string]any{
		"manifestVersion": 1,
		"about":           "test",
		"contexts": map[string]any{FixtureContext: map[string]any{
			"sensitivity": "unknown", "confidentialityYears": 10, "exposure": "internal", "criticality": "unknown"}},
		"cases": []any{map[string]any{
			"id": "case-1", "rule": "r", "why": "because", "sources": []any{"s"}, "context": FixtureContext,
			"evidence": map[string]any{"kind": "config", "algorithm": "AES-256", "purpose": "encryption"},
			"fixture":  map[string]any{"file": "f", "line": 1},
			"expect": map[string]any{"ruleId": "r", "exposure": "resistant", "classical": "acceptable", "tier": "low",
				"purposes": []any{"encryption"}, "purposesAssumed": false, "keyBits": 256, "keyBitsFromName": true,
				"advice": []any{}, "missingFacts": []any{}, "assumedFacts": []any{},
				"headline": "NIST", "ratings": []any{map[string]any{"authority": "NIST", "classical": "acceptable"}},
				"reasonsInclude": []any{}},
		}},
	}
}

func caseOf(m map[string]any) map[string]any { return m["cases"].([]any)[0].(map[string]any) }

func TestParseAcceptsAValidManifest(t *testing.T) {
	b, _ := json.Marshal(validManifest())
	m, err := Parse(b)
	if err != nil || len(m.Cases) != 1 {
		t.Fatalf("got %v, %v", m, err)
	}
}

func TestParseRefusesAnIncompleteOrUnsafeManifest(t *testing.T) {
	tests := map[string]func(m map[string]any){
		"unknown field":   func(m map[string]any) { m["extra"] = 1 },
		"version":         func(m map[string]any) { m["manifestVersion"] = 2 },
		"no cases":        func(m map[string]any) { m["cases"] = []any{} },
		"no contexts":     func(m map[string]any) { m["contexts"] = map[string]any{} },
		"bad id":          func(m map[string]any) { caseOf(m)["id"] = "Case 1" },
		"no why":          func(m map[string]any) { caseOf(m)["why"] = "" },
		"no sources":      func(m map[string]any) { caseOf(m)["sources"] = []any{} },
		"rule differs":    func(m map[string]any) { caseOf(m)["rule"] = "other" },
		"kind":            func(m map[string]any) { caseOf(m)["evidence"].(map[string]any)["kind"] = "binary" },
		"purpose":         func(m map[string]any) { caseOf(m)["evidence"].(map[string]any)["purpose"] = "hashing" },
		"both names":      func(m map[string]any) { caseOf(m)["evidence"].(map[string]any)["library"] = "openssl" },
		"no name":         func(m map[string]any) { delete(caseOf(m)["evidence"].(map[string]any), "algorithm") },
		"tier":            func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["tier"] = "critical" },
		"no exposure":     func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["exposure"] = "" },
		"no classical":    func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["classical"] = "" },
		"no purposes":     func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["purposes"] = []any{} },
		"null advice":     func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["advice"] = nil },
		"null missing":    func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["missingFacts"] = nil },
		"null assumed":    func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["assumedFacts"] = nil },
		"fixture no file": func(m map[string]any) { caseOf(m)["fixture"] = map[string]any{"file": "", "line": 1} },
		"fixture no line": func(m map[string]any) { caseOf(m)["fixture"] = map[string]any{"file": "f", "line": 0} },
		"fixture context": func(m map[string]any) { fixtureElsewhere(m) },
		"unknown context": func(m map[string]any) { delete(caseOf(m), "fixture"); caseOf(m)["context"] = "nowhere" },
		"needless reason": func(m map[string]any) { caseOf(m)["engineOnly"] = "why not" },
		"missing reason":  func(m map[string]any) { caseOf(m)["evidence"].(map[string]any)["algorithm"] = "SHA-512/224" },
		"no headline":     func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["headline"] = "" },
		"null ratings":    func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["ratings"] = nil },
		"null reasons":    func(m map[string]any) { caseOf(m)["expect"].(map[string]any)["reasonsInclude"] = nil },
		"engine purpose": func(m map[string]any) {
			caseOf(m)["evidence"].(map[string]any)["purpose"] = "signature_generation"
		},
		"duplicate id":     func(m map[string]any) { m["cases"] = append(m["cases"].([]any), caseOf(validManifest())) },
		"trailing content": nil,
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			m := validManifest()
			var b []byte
			if change == nil {
				b, _ = json.Marshal(m)
				b = append(b, []byte(" {}")...)
			} else {
				change(m)
				b, _ = json.Marshal(m)
			}
			if _, err := Parse(b); !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
		})
	}
}

func fixtureElsewhere(m map[string]any) {
	m["contexts"].(map[string]any)["other"] = m["contexts"].(map[string]any)[FixtureContext]
	caseOf(m)["context"] = "other"
}

func TestCompareNamesEachDifference(t *testing.T) {
	bits, adv := int64(256), 256
	x := Expect{RuleID: "r", Exposure: "resistant", Classical: "acceptable", Tier: "low", Purposes: []string{"encryption"},
		KeyBits: &bits, KeyBitsFromName: true, Advice: []Advice{{Code: "c", Algorithms: []string{"A"}, KeyBits: &adv}},
		MissingFacts: []string{"b", "a"}, AssumedFacts: []string{},
		Headline: "NIST", Ratings: []RatingExpect{{Authority: "IETF", Classical: "acceptable"}, {Authority: "NIST", Classical: "acceptable"}},
		ReasonsInclude: []string{"x"}}
	a := assessment.Assessment{RuleID: "r", Exposure: "resistant", Classical: "acceptable", Priority: "low",
		HeadlineAuthority: "NIST", ReasonCodes: []string{"y", "x"},
		Ratings:  []knowledge.RatingRef{{Authority: "NIST", Classical: "acceptable"}, {Authority: "IETF", Classical: "acceptable"}},
		Purposes: []string{"encryption"}, KeyBits: &bits, KeyBitsFromName: true,
		Recommendations: []knowledge.Recommendation{{Code: "c", Algorithms: []string{"A"}, KeyBits: &adv}},
		MissingFacts:    []string{"a", "b"}, AssumedFacts: []string{}}
	if d := Compare(x, a); d != nil {
		t.Fatalf("same answer differs: %v", d)
	}
	a.Priority, a.KeyBits, a.Recommendations = "high", nil, nil
	a.HeadlineAuthority, a.Ratings, a.ReasonCodes = "", a.Ratings[:1], []string{"y"}
	d := strings.Join(Compare(x, a), "\n")
	for _, want := range []string{
		"tier: want low, got high", "keyBits: want 256, got none", "advice: want [c()=A@256], got []",
		"headline: want NIST, got none", "ratings: want [IETF:acceptable NIST:acceptable], got [NIST:acceptable]",
		"reasonsInclude: want [x], got [y]",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %q in %s", want, d)
		}
	}
}

// A purpose the wire does not carry is an engine-only case.
func TestParseAcceptsAnEngineOnlyPurpose(t *testing.T) {
	m := validManifest()
	delete(caseOf(m), "fixture")
	caseOf(m)["evidence"].(map[string]any)["purpose"] = "signature_generation"
	caseOf(m)["engineOnly"] = "the wire has no signature_generation purpose"
	b, _ := json.Marshal(m)
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
}

func TestCompareLookupChecksWhetherPurposesWereAssumed(t *testing.T) {
	x := Expect{Purposes: []string{"signature"}, PurposesAssumed: true}
	if d := CompareLookup(x, knowledge.Result{Purposes: []string{"signature"}, PurposesAssumed: true}); d != nil {
		t.Fatal(d)
	}
	if d := CompareLookup(x, knowledge.Result{Purposes: []string{"signature"}}); len(d) != 1 {
		t.Fatalf("assumed purposes not checked: %v", d)
	}
}
