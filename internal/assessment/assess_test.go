package assessment_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

func rules(t testing.TB) *knowledge.Ruleset {
	t.Helper()
	r, err := knowledge.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// evidence builds one observation: an algorithm (or, with library set, a
// library), a key size (0 for none) and a purpose ("" for none).
func evidence(kind, name string, bits int64, purpose string) knowledge.Evidence {
	e := knowledge.Evidence{ArtifactKind: kind}
	if strings.HasPrefix(name, "lib:") {
		lib := strings.TrimPrefix(name, "lib:")
		e.Library = &lib
	} else {
		e.Algorithm = &name
	}
	if bits != 0 {
		e.KeyBits = &bits
	}
	if purpose != "" {
		e.Purpose = &purpose
	}
	return e
}

func ctx(years *int, reach assessment.Reach, crit assessment.Criticality) assessment.HostContext {
	return assessment.HostContext{ConfidentialityYears: years, Exposure: reach, Criticality: crit}
}

func yrs(n int) *int { return &n }

func assess(t *testing.T, e knowledge.Evidence, c assessment.HostContext) assessment.Assessment {
	t.Helper()
	a, err := assessment.Assess(rules(t).Lookup(e), assessment.PolicyV1(), c)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The owner's acceptance cases, against the embedded rules.
func TestAcceptance(t *testing.T) {
	rsaCert := evidence("certificate", "RSA", 2048, "")
	for _, tc := range []struct {
		name    string
		e       knowledge.Evidence
		c       assessment.HostContext
		tier    assessment.Tier
		assumed []string
		reason  string
	}{
		{"RSA-2048 certificate, host with no context", rsaCert, assessment.HostContext{},
			assessment.TierMedium, []string{"confidentialityYears", "exposure", "purpose"}, assessment.ReasonVulnerableShortLived},
		{"RSA-2048 certificate, 5 years", rsaCert, ctx(yrs(5), "", ""),
			assessment.TierHigh, []string{"purpose"}, assessment.ReasonDecryptableLater},
		{"RSA-2048 certificate, 4 years", rsaCert, ctx(yrs(4), "", ""),
			assessment.TierMedium, []string{"exposure", "purpose"}, assessment.ReasonVulnerableShortLived},
		{"RSA-1024 on a host with no context", evidence("certificate", "RSA", 1024, ""), assessment.HostContext{},
			assessment.TierHigh, []string{}, assessment.ReasonWeakToday},
		{"RSA-1024 on an isolated host", evidence("certificate", "RSA", 1024, ""), ctx(yrs(0), assessment.ReachIsolated, assessment.CriticalityLow),
			assessment.TierHigh, []string{}, assessment.ReasonWeakToday},
		{"AES-256 on a host with no context", evidence("source", "AES", 256, ""), assessment.HostContext{},
			assessment.TierLow, []string{}, assessment.ReasonNotVulnerable},
		{"AES-256 on a critical internet host", evidence("source", "AES", 256, ""), ctx(yrs(50), assessment.ReachInternet, assessment.CriticalityHigh),
			assessment.TierLow, []string{}, assessment.ReasonNotVulnerable},
		{"MD5", evidence("source", "MD5", 0, ""), assessment.HostContext{},
			assessment.TierHigh, []string{}, assessment.ReasonWeakToday},
		{"OpenSSL library", evidence("source", "lib:OpenSSL", 0, ""), assessment.HostContext{},
			assessment.TierUnknown, []string{}, assessment.ReasonNotEnoughToRank},
		{"ECDSA signature, critical internet host", evidence("certificate", "ECDSA", 256, "signature"), ctx(nil, assessment.ReachInternet, assessment.CriticalityHigh),
			assessment.TierHigh, []string{}, assessment.ReasonCriticalInternetSign},
		{"ECDSA signature, internet host, criticality unknown", evidence("certificate", "ECDSA", 256, "signature"), ctx(nil, assessment.ReachInternet, ""),
			assessment.TierMedium, []string{}, assessment.ReasonVulnerableSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := assess(t, tc.e, tc.c)
			if a.Priority != tc.tier {
				t.Fatalf("priority %s, want %s", a.Priority, tc.tier)
			}
			if !slices.Equal(a.AssumedFacts, tc.assumed) || a.Assumed != (len(tc.assumed) > 0) {
				t.Errorf("assumed %v %v, want %v", a.Assumed, a.AssumedFacts, tc.assumed)
			}
			if !slices.Contains(a.ReasonCodes, tc.reason) {
				t.Errorf("reasons %v, want %s", a.ReasonCodes, tc.reason)
			}
			if a.Priority == assessment.TierHigh || a.Priority == assessment.TierMedium {
				if len(a.Recommendations) == 0 && a.Exposure != knowledge.ExposureUnknown {
					t.Errorf("no recommendation for a %s finding", a.Priority)
				}
			}
		})
	}
}

// The no-context RSA certificate says what it rests on and where it comes
// from.
func TestAssessmentRecordsItsSources(t *testing.T) {
	r := rules(t)
	a := assess(t, evidence("certificate", "RSA", 2048, ""), assessment.HostContext{Revision: 7})
	if a.RuleID != "rsa-2048-and-up" || a.RulesetVersion != r.ReleaseVersion() || a.RulesetDigest != r.Digest() ||
		a.PolicyVersion != "1" || a.ContextRevision != 7 {
		t.Errorf("sources: %+v", a)
	}
	if !slices.Equal(a.Purposes, []string{"signature", "key_transport"}) {
		t.Errorf("purposes %v", a.Purposes)
	}
	if *a.Context.ConfidentialityYears != 2 || a.Context.Exposure != assessment.ReachInternet ||
		a.Context.Criticality != assessment.CriticalityUnknown || a.Context.Sensitivity != assessment.SensitivityUnknown {
		t.Errorf("context %+v", a.Context)
	}
	// Both purposes are Medium, so both reasons count, then the rule's.
	if want := []string{assessment.ReasonVulnerableSignature, assessment.ReasonVulnerableShortLived, "shor_factoring"}; !slices.Equal(a.ReasonCodes[:3], want) {
		t.Errorf("reasons %v", a.ReasonCodes)
	}
	if !slices.Contains(a.MissingFacts, "criticality") {
		t.Errorf("missing %v: criticality could make the signature High", a.MissingFacts)
	}
	if len(a.Citations) == 0 {
		t.Error("no citations")
	}
}

// Every policy row, on answers built by hand.
func TestPolicyRows(t *testing.T) {
	type res = knowledge.Result
	vuln, acc := knowledge.ExposureVulnerable, knowledge.ClassicalAcceptable
	for _, tc := range []struct {
		name    string
		r       res
		c       assessment.HostContext
		tier    assessment.Tier
		reason  string
		missing []string
	}{
		{"1 broken", res{Exposure: knowledge.ExposureResistant, Classical: knowledge.ClassicalBroken, Purposes: []string{"encryption"}},
			assessment.HostContext{}, assessment.TierHigh, assessment.ReasonWeakToday, nil},
		{"1 deprecated", res{Exposure: knowledge.ExposureNotApplicable, Classical: knowledge.ClassicalDeprecated, Purposes: []string{"hashing"}},
			assessment.HostContext{}, assessment.TierHigh, assessment.ReasonWeakToday, nil},
		{"2 key establishment at 5 years", res{Exposure: vuln, Classical: acc, Purposes: []string{"key_establishment"}},
			ctx(yrs(5), "", ""), assessment.TierHigh, assessment.ReasonDecryptableLater, nil},
		{"2 encryption at 200 years", res{Exposure: vuln, Classical: acc, Purposes: []string{"encryption"}},
			ctx(yrs(200), assessment.ReachIsolated, ""), assessment.TierHigh, assessment.ReasonDecryptableLater, nil},
		{"3 authentication, critical internet host", res{Exposure: vuln, Classical: acc, Purposes: []string{"authentication"}},
			ctx(nil, assessment.ReachInternet, assessment.CriticalityHigh), assessment.TierHigh, assessment.ReasonCriticalInternetSign, nil},
		{"4 signature, internet, criticality unknown", res{Exposure: vuln, Classical: acc, Purposes: []string{"signature"}},
			ctx(nil, assessment.ReachInternet, ""), assessment.TierMedium, assessment.ReasonVulnerableSignature, []string{"criticality"}},
		{"4 signature, internal critical host", res{Exposure: vuln, Classical: acc, Purposes: []string{"signature"}},
			ctx(nil, assessment.ReachInternal, assessment.CriticalityHigh), assessment.TierMedium, assessment.ReasonVulnerableSignature, nil},
		{"4 signature, internet, moderate", res{Exposure: vuln, Classical: acc, Purposes: []string{"signature"}},
			ctx(nil, assessment.ReachInternet, assessment.CriticalityModerate), assessment.TierMedium, assessment.ReasonVulnerableSignature, nil},
		{"5 key transport at 4 years", res{Exposure: vuln, Classical: acc, Purposes: []string{"key_transport"}},
			ctx(yrs(4), "", ""), assessment.TierMedium, assessment.ReasonVulnerableShortLived, nil},
		{"5 key transport at 0 years", res{Exposure: vuln, Classical: acc, Purposes: []string{"key_transport"}},
			ctx(yrs(0), "", ""), assessment.TierMedium, assessment.ReasonVulnerableShortLived, nil},
		{"6 purpose unknown", res{Exposure: vuln, Classical: knowledge.ClassicalUnknown, Purposes: []string{"unknown"}},
			ctx(yrs(30), "", ""), assessment.TierMedium, assessment.ReasonVulnerableOtherUse, []string{"purpose"}},
		{"6 no purposes at all", res{Exposure: vuln, Classical: acc},
			assessment.HostContext{}, assessment.TierMedium, assessment.ReasonVulnerableOtherUse, []string{"purpose"}},
		{"6 other uses", res{Exposure: vuln, Classical: acc, Purposes: []string{"protocol"}},
			assessment.HostContext{}, assessment.TierMedium, assessment.ReasonVulnerableOtherUse, nil},
		{"7 resistant, classical unknown", res{Exposure: knowledge.ExposureResistant, Classical: knowledge.ClassicalUnknown, Purposes: []string{"encryption"}},
			assessment.HostContext{}, assessment.TierLow, assessment.ReasonNotVulnerable, nil},
		{"7 not applicable and acceptable", res{Exposure: knowledge.ExposureNotApplicable, Classical: acc, Purposes: []string{"protocol"}},
			assessment.HostContext{}, assessment.TierLow, assessment.ReasonVersionOnly, nil},
		{"8 not applicable, classical unknown", res{Exposure: knowledge.ExposureNotApplicable, Classical: knowledge.ClassicalUnknown, Purposes: []string{"hashing"}},
			assessment.HostContext{}, assessment.TierUnknown, assessment.ReasonNotEnoughToRank, nil},
		{"8 unknown", res{Exposure: knowledge.ExposureUnknown, Classical: knowledge.ClassicalUnknown, Purposes: []string{"unknown"}, MissingFacts: []string{"usage"}},
			assessment.HostContext{}, assessment.TierUnknown, assessment.ReasonNotEnoughToRank, []string{"usage"}},
		{"8 values outside the vocabulary", res{Exposure: "", Classical: ""},
			assessment.HostContext{}, assessment.TierUnknown, assessment.ReasonNotEnoughToRank, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := assessment.Assess(tc.r, assessment.PolicyV1(), tc.c)
			if err != nil {
				t.Fatal(err)
			}
			if a.Priority != tc.tier || a.ReasonCodes[0] != tc.reason {
				t.Errorf("got %s %v, want %s %s", a.Priority, a.ReasonCodes, tc.tier, tc.reason)
			}
			if want := tc.missing; !slices.Equal(a.MissingFacts, append([]string{}, want...)) {
				t.Errorf("missing %v, want %v", a.MissingFacts, want)
			}
		})
	}
}

// The finding takes its highest purpose; only that purpose's facts count.
func TestHighestPurposeDecides(t *testing.T) {
	r := knowledge.Result{Exposure: knowledge.ExposureVulnerable, Classical: knowledge.ClassicalAcceptable,
		Purposes: []string{"signature", "key_transport"}, PurposesAssumed: true}
	a, err := assessment.Assess(r, assessment.PolicyV1(), ctx(yrs(10), "", ""))
	if err != nil {
		t.Fatal(err)
	}
	// Key transport is High at 10 years; the signature's assumed exposure
	// and missing criticality do not change that, so they are not listed.
	if a.Priority != assessment.TierHigh || !slices.Equal(a.ReasonCodes, []string{assessment.ReasonDecryptableLater}) ||
		!slices.Equal(a.AssumedFacts, []string{"purpose"}) || len(a.MissingFacts) != 0 {
		t.Errorf("%+v", a)
	}
	// A purpose the evidence gave is not assumed.
	r.PurposesAssumed = false
	if a, _ := assessment.Assess(r, assessment.PolicyV1(), ctx(yrs(10), "", "")); a.Assumed {
		t.Errorf("assumed %v", a.AssumedFacts)
	}
}

func TestRefusesBadInput(t *testing.T) {
	r := knowledge.Result{Exposure: knowledge.ExposureResistant, Classical: knowledge.ClassicalAcceptable}
	if _, err := assessment.Assess(r, assessment.Policy{}, assessment.HostContext{}); !errors.Is(err, assessment.ErrNoPolicy) {
		t.Errorf("zero policy: %v", err)
	}
	for name, c := range map[string]assessment.HostContext{
		"sensitivity":  {Sensitivity: "secret"},
		"exposure":     {Exposure: "Internet"},
		"criticality":  {Criticality: "critical"},
		"years below":  {ConfidentialityYears: yrs(-1)},
		"years above":  {ConfidentialityYears: yrs(201)},
		"revision":     {Revision: -1},
		"control text": {Exposure: "internet\n"},
	} {
		if _, err := assessment.Assess(r, assessment.PolicyV1(), c); !errors.Is(err, assessment.ErrInvalidContext) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := assessment.Assess(r, assessment.PolicyV1(), c); err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error echoes the value", name)
		}
	}
	for name, c := range map[string]assessment.HostContext{
		"years 0": {ConfidentialityYears: yrs(0)}, "years 200": {ConfidentialityYears: yrs(200)},
		"all set": {Sensitivity: assessment.SensitivityHigh, ConfidentialityYears: yrs(1), Exposure: assessment.ReachIsolated, Criticality: assessment.CriticalityLow, Revision: 1 << 40},
	} {
		if _, err := assessment.Assess(r, assessment.PolicyV1(), c); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}

func TestDefaultContext(t *testing.T) {
	d := assessment.DefaultContext()
	if *d.ConfidentialityYears != 2 || d.Exposure != assessment.ReachInternet ||
		d.Criticality != assessment.CriticalityUnknown || d.Sensitivity != assessment.SensitivityUnknown || d.Revision != 0 {
		t.Errorf("%+v", d)
	}
	// The default given explicitly ranks the same, but is not assumed.
	e := evidence("certificate", "RSA", 2048, "")
	given, empty := assess(t, e, d), assess(t, e, assessment.HostContext{})
	if given.Priority != empty.Priority || slices.Contains(given.AssumedFacts, "confidentialityYears") || slices.Contains(given.AssumedFacts, "exposure") {
		t.Errorf("given %+v, empty %+v", given, empty)
	}
}

// Every unknown-context combination is accepted and ranks a vulnerable
// key exchange by its secrecy years alone, with unknown years taken as 2.
func TestEveryContextCombination(t *testing.T) {
	sens := []assessment.Sensitivity{"", "unknown", "low", "moderate", "high"}
	reach := []assessment.Reach{"", "unknown", "internet", "internal", "isolated"}
	crit := []assessment.Criticality{"", "unknown", "low", "moderate", "high"}
	years := []*int{nil, yrs(0), yrs(4), yrs(5), yrs(200)}
	kx := knowledge.Result{Exposure: knowledge.ExposureVulnerable, Classical: knowledge.ClassicalAcceptable, Purposes: []string{"key_establishment"}}
	for _, s := range sens {
		for _, rc := range reach {
			for _, c := range crit {
				for _, y := range years {
					a, err := assessment.Assess(kx, assessment.PolicyV1(), assessment.HostContext{Sensitivity: s, ConfidentialityYears: y, Exposure: rc, Criticality: c})
					if err != nil {
						t.Fatal(err)
					}
					want := assessment.TierMedium
					if y != nil && *y >= 5 {
						want = assessment.TierHigh
					}
					if a.Priority != want || a.Assumed != (y == nil) {
						t.Fatalf("%q %v %q %q: %s assumed=%v", s, y, rc, c, a.Priority, a.Assumed)
					}
				}
			}
		}
	}
}

// Slices are copies: changing the answer after assessing changes nothing.
func TestAssessmentOwnsItsSlices(t *testing.T) {
	bits := 256
	r := knowledge.Result{Exposure: knowledge.ExposureResistant, Classical: knowledge.ClassicalAcceptable,
		Purposes: []string{"encryption"}, Citations: []string{"c"}, ReasonCodes: []string{"r"},
		Recommendations: []knowledge.Recommendation{{Code: "prefer_for_long_term_secrecy", Algorithms: []string{"AES"}, KeyBits: &bits}}}
	a, err := assessment.Assess(r, assessment.PolicyV1(), assessment.HostContext{})
	if err != nil {
		t.Fatal(err)
	}
	r.Purposes[0], r.Citations[0], r.Recommendations[0].Algorithms[0], bits = "x", "x", "x", 1
	if a.Purposes[0] != "encryption" || a.Citations[0] != "c" || a.Recommendations[0].Algorithms[0] != "AES" || *a.Recommendations[0].KeyBits != 256 {
		t.Errorf("%+v", a)
	}
}

// Nothing is nil, so the JSON never says null.
func TestJSONHasNoNulls(t *testing.T) {
	a, err := assessment.Assess(knowledge.Result{}, assessment.PolicyV1(), assessment.HostContext{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("%s", b)
	}
}

func TestDeadlines(t *testing.T) {
	type d = assessment.Deadline
	nist := []d{{Code: "nist_deprecated_after", Date: "2030-12-31"}, {Code: "nist_disallowed_after", Date: "2035-12-31"}}
	for _, tc := range []struct {
		name string
		e    knowledge.Evidence
		want []d
	}{
		{"RSA-2048 certificate signs and carries keys", evidence("certificate", "RSA", 2048, ""), nist},
		{"X25519 exchanges keys", evidence("source", "X25519", 0, ""), nist},
		{"Ed25519 signs", evidence("source", "Ed25519", 0, ""), nist},
		{"RSA in source, purpose unknown", evidence("source", "RSA", 3072, ""), nist},
		{"RSA-1024 is already weak", evidence("certificate", "RSA", 1024, ""), []d{}},
		{"RSA of unknown size is not known to be acceptable", evidence("certificate", "RSA", 0, ""), []d{}},
		{"AES is not vulnerable", evidence("source", "AES", 128, ""), []d{}},
		{"OpenSSL is unknown", evidence("source", "lib:OpenSSL", 0, ""), []d{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := assess(t, tc.e, assessment.HostContext{}).Deadlines; !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
	// Deadlines never change the priority: the same finding ranks the same
	// with or without them, on any day, because nothing reads a clock.
}

func TestPolicyVersion(t *testing.T) {
	if v := assessment.PolicyV1().Version(); v != "1" {
		t.Errorf("version %q", v)
	}
	if v := (assessment.Policy{}).Version(); v != "" {
		t.Errorf("zero policy version %q", v)
	}
}

func TestValidate(t *testing.T) {
	if err := (assessment.HostContext{}).Validate(); err != nil {
		t.Error(err)
	}
	if err := (assessment.HostContext{Exposure: "space"}).Validate(); !errors.Is(err, assessment.ErrInvalidContext) {
		t.Error(err)
	}
}

func TestDisallowedHeadlineIsHigh(t *testing.T) {
	res := knowledge.Result{Classical: knowledge.ClassicalDisallowed, HeadlineSource: "IETF", Ratings: []knowledge.Rating{{Source: "IETF", Classical: knowledge.ClassicalDisallowed}}}
	got, err := assessment.Assess(res, assessment.PolicyV1(), assessment.HostContext{})
	if err != nil || got.Priority != assessment.TierHigh || got.HeadlineSource != "IETF" || len(got.Ratings) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
}
