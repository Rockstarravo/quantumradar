package assessment_test

import (
	"slices"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

func bits64(n int64) *int64 { return &n }

// Each sort field, from the first to the last, orders two findings that
// agree on every field before it.
func TestCompareOrder(t *testing.T) {
	base := assessment.SortKey{Priority: assessment.TierMedium, Reach: assessment.ReachInternal,
		Criticality: assessment.CriticalityModerate, KeyBits: bits64(2048), HostName: "b", Fingerprint: "b"}
	with := func(f func(*assessment.SortKey)) assessment.SortKey { k := base; f(&k); return k }
	for _, tc := range []struct {
		name          string
		first, second assessment.SortKey
	}{
		{"high before medium", with(func(k *assessment.SortKey) { k.Priority = assessment.TierHigh }), base},
		{"medium before low", base, with(func(k *assessment.SortKey) { k.Priority = assessment.TierLow })},
		{"low before unknown", with(func(k *assessment.SortKey) { k.Priority = assessment.TierLow }), with(func(k *assessment.SortKey) { k.Priority = assessment.TierUnknown })},
		{"internet before internal", with(func(k *assessment.SortKey) { k.Reach = assessment.ReachInternet }), base},
		{"internal before isolated", base, with(func(k *assessment.SortKey) { k.Reach = assessment.ReachIsolated })},
		{"isolated before unknown", with(func(k *assessment.SortKey) { k.Reach = assessment.ReachIsolated }), with(func(k *assessment.SortKey) { k.Reach = assessment.ReachUnknown })},
		{"high criticality first", with(func(k *assessment.SortKey) { k.Criticality = assessment.CriticalityHigh }), base},
		{"moderate before low", base, with(func(k *assessment.SortKey) { k.Criticality = assessment.CriticalityLow })},
		{"low before unknown criticality", with(func(k *assessment.SortKey) { k.Criticality = assessment.CriticalityLow }), with(func(k *assessment.SortKey) { k.Criticality = assessment.CriticalityUnknown })},
		{"key exchange before signing", with(func(k *assessment.SortKey) { k.KeyExchange = true }), base},
		{"smaller key first", with(func(k *assessment.SortKey) { k.KeyBits = bits64(1024) }), base},
		{"unknown size last", base, with(func(k *assessment.SortKey) { k.KeyBits = nil })},
		{"host name", with(func(k *assessment.SortKey) { k.HostName = "a" }), base},
		{"fingerprint", with(func(k *assessment.SortKey) { k.Fingerprint = "a" }), base},
	} {
		if assessment.Compare(tc.first, tc.second) >= 0 || assessment.Compare(tc.second, tc.first) <= 0 {
			t.Errorf("%s: not ordered", tc.name)
		}
	}
	if assessment.Compare(base, base) != 0 || assessment.Compare(with(func(k *assessment.SortKey) { k.KeyBits = nil }), with(func(k *assessment.SortKey) { k.KeyBits = nil })) != 0 {
		t.Error("equal keys do not compare equal")
	}
}

// The key comes from the assessment's context and purposes, and owns its
// key size.
func TestSortKeyFromAssessment(t *testing.T) {
	r := knowledge.Result{Exposure: knowledge.ExposureVulnerable, Classical: knowledge.ClassicalAcceptable, Purposes: []string{"signature", "key_transport"}}
	a, err := assessment.Assess(r, assessment.PolicyV2(), assessment.HostContext{Criticality: assessment.CriticalityHigh})
	if err != nil {
		t.Fatal(err)
	}
	size := int64(2048)
	k := a.SortKey(&size, "web-1", "sha256:ab")
	size = 1
	want := assessment.SortKey{Priority: a.Priority, Reach: assessment.ReachInternet, Criticality: assessment.CriticalityHigh,
		KeyExchange: true, HostName: "web-1", Fingerprint: "sha256:ab"}
	if *k.KeyBits != 2048 || (func() assessment.SortKey { k.KeyBits = nil; return k })() != want {
		t.Errorf("%+v", k)
	}
	r.Purposes = []string{"signature"}
	a, _ = assessment.Assess(r, assessment.PolicyV2(), assessment.HostContext{})
	if k := a.SortKey(nil, "", ""); k.KeyExchange || k.KeyBits != nil {
		t.Errorf("%+v", k)
	}
}

// Sorting a list puts it in tier order, with ties broken as documented.
func TestSortList(t *testing.T) {
	keys := []assessment.SortKey{
		{Priority: assessment.TierUnknown, HostName: "a"},
		{Priority: assessment.TierLow, HostName: "a"},
		{Priority: assessment.TierHigh, Reach: assessment.ReachInternal, HostName: "a"},
		{Priority: assessment.TierHigh, Reach: assessment.ReachInternet, HostName: "z"},
		{Priority: assessment.TierMedium, HostName: "a"},
	}
	slices.SortFunc(keys, assessment.Compare)
	var got []string
	for _, k := range keys {
		got = append(got, string(k.Priority)+"/"+k.HostName)
	}
	if want := []string{"high/z", "high/a", "medium/a", "low/a", "unknown/a"}; !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

// Positions follow each order from its first value, so a store sorting by
// them agrees with Compare.
func TestPositions(t *testing.T) {
	k := assessment.SortKey{Priority: assessment.TierHigh, Reach: assessment.ReachInternet, Criticality: assessment.CriticalityHigh, KeyExchange: true}
	if k.Positions() != [4]int{0, 0, 0, 0} {
		t.Errorf("%v", k.Positions())
	}
	k = assessment.SortKey{Priority: assessment.TierUnknown, Reach: assessment.ReachUnknown, Criticality: assessment.CriticalityUnknown}
	if k.Positions() != [4]int{3, 3, 3, 1} {
		t.Errorf("%v", k.Positions())
	}
	k = assessment.SortKey{Priority: assessment.TierMedium, Reach: assessment.ReachInternal, Criticality: assessment.CriticalityModerate}
	if k.Positions() != [4]int{1, 1, 1, 1} {
		t.Errorf("%v", k.Positions())
	}
	k = assessment.SortKey{Priority: assessment.TierLow, Reach: assessment.ReachIsolated, Criticality: assessment.CriticalityLow}
	if k.Positions() != [4]int{2, 2, 2, 1} {
		t.Errorf("%v", k.Positions())
	}
}
