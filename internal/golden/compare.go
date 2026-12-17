package golden

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// Compare lists how an assessment differs from the expected answer, one
// line per field, or nothing when it matches. The same check runs on an
// assessment made in memory and on one read back through the API.
func Compare(x Expect, a assessment.Assessment) []string {
	var diffs []string
	field := func(name string, want, got any) {
		if fmt.Sprint(want) != fmt.Sprint(got) {
			diffs = append(diffs, fmt.Sprintf("%s: want %v, got %v", name, want, got))
		}
	}
	field("ruleId", x.RuleID, a.RuleID)
	field("exposure", x.Exposure, a.Exposure)
	field("classical", x.Classical, a.Classical)
	field("tier", x.Tier, a.Priority)
	field("purposes", x.Purposes, a.Purposes)
	field("keyBits", bits(x.KeyBits), bits(a.KeyBits))
	field("keyBitsFromName", x.KeyBitsFromName, a.KeyBitsFromName)
	field("advice", adviceSet(x.Advice), recommendationSet(a.Recommendations))
	field("missingFacts", set(x.MissingFacts), set(a.MissingFacts))
	field("assumedFacts", set(x.AssumedFacts), set(a.AssumedFacts))
	headline := a.HeadlineAuthority
	if headline == "" {
		headline = NoHeadline
	}
	field("headline", x.Headline, headline)
	want := make([]string, len(x.Ratings))
	for i, r := range x.Ratings {
		want[i] = r.Authority + ":" + r.Classical
	}
	got := make([]string, len(a.Ratings))
	for i, r := range a.Ratings {
		got[i] = r.Authority + ":" + string(r.Classical)
	}
	field("ratings", set(want), set(got))
	for _, code := range x.ReasonsInclude {
		if !slices.Contains(a.ReasonCodes, code) {
			field("reasonsInclude", set(x.ReasonsInclude), set(a.ReasonCodes))
			break
		}
	}
	return diffs
}

// CompareLookup checks what the rules alone decide: the purposes and
// whether they were assumed, which an assessment does not carry.
func CompareLookup(x Expect, r knowledge.Result) []string {
	if slices.Equal(x.Purposes, r.Purposes) && x.PurposesAssumed == r.PurposesAssumed {
		return nil
	}
	return []string{fmt.Sprintf("purposes: want %v (assumed %v), got %v (assumed %v)", x.Purposes, x.PurposesAssumed, r.Purposes, r.PurposesAssumed)}
}

func bits(b *int64) string {
	if b == nil {
		return "none"
	}
	return fmt.Sprint(*b)
}

func set(list []string) string {
	s := slices.Clone(list)
	slices.Sort(s)
	return "[" + strings.Join(s, " ") + "]"
}

func adviceSet(list []Advice) string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = advice(a.Code, a.Purpose, a.Algorithms, a.KeyBits)
	}
	return set(out)
}

func recommendationSet(list []knowledge.Recommendation) string {
	out := make([]string, len(list))
	for i, r := range list {
		out[i] = advice(r.Code, r.Purpose, r.Algorithms, r.KeyBits)
	}
	return set(out)
}

func advice(code, purpose string, algorithms []string, keyBits *int) string {
	s := code + "(" + purpose + ")=" + strings.Join(algorithms, ",")
	if keyBits != nil {
		s += fmt.Sprintf("@%d", *keyBits)
	}
	return s
}

// LookupEvidence returns the case's evidence as the rules look it up.
func (c Case) LookupEvidence() knowledge.Evidence {
	e := knowledge.Evidence{ArtifactKind: c.Evidence.Kind, KeyBits: c.Evidence.KeyBits}
	if c.Evidence.Algorithm != "" {
		e.Algorithm = &c.Evidence.Algorithm
	}
	if c.Evidence.Library != "" {
		e.Library = &c.Evidence.Library
	}
	if c.Evidence.Purpose != "" {
		e.Purpose = &c.Evidence.Purpose
	}
	return e
}

// HostContext returns a context as the assessment takes it.
func (c Context) HostContext() assessment.HostContext {
	return assessment.HostContext{
		Sensitivity: assessment.Sensitivity(c.Sensitivity), ConfidentialityYears: c.ConfidentialityYears,
		Exposure: assessment.Reach(c.Exposure), Criticality: assessment.Criticality(c.Criticality),
	}
}
