package assessment_test

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// rank puts tiers in order for the tests only: higher is more urgent.
func rank(t assessment.Tier) int {
	switch t {
	case assessment.TierHigh:
		return 3
	case assessment.TierMedium:
		return 2
	case assessment.TierLow:
		return 1
	default:
		return 0
	}
}

var (
	algorithms   = []string{"RSA", "ECDSA", "ECDH", "X25519", "Ed25519", "DSA", "DH", "AES", "ChaCha20-Poly1305", "SHA-256", "SHA-1", "MD5", "3DES", "ML-KEM", "ML-DSA", "TLSv1", "nonsense", "lib:OpenSSL"}
	kinds        = []string{"certificate", "public_key", "source", "other"}
	purposeList  = []string{"", "signature", "key_transport", "key_establishment", "authentication", "encryption", "hashing", "protocol", "other", "unknown"}
	sizes        = []int64{0, 512, 1024, 2048, 3072, 4096, 128, 256, 224, 384}
	reachOrder   = []assessment.Reach{assessment.ReachIsolated, assessment.ReachInternal, assessment.ReachInternet}
	critOrder    = []assessment.Criticality{assessment.CriticalityUnknown, assessment.CriticalityLow, assessment.CriticalityModerate, assessment.CriticalityHigh}
	sensitivites = []assessment.Sensitivity{"", assessment.SensitivityUnknown, assessment.SensitivityLow, assessment.SensitivityModerate, assessment.SensitivityHigh}
)

func pick[T any](r *rand.Rand, list []T) T { return list[r.IntN(len(list))] }

type sample struct {
	res   knowledge.Result
	years int
	reach int
	crit  int
	sens  assessment.Sensitivity
}

func (s sample) context() assessment.HostContext {
	y := s.years
	return assessment.HostContext{Sensitivity: s.sens, ConfidentialityYears: &y, Exposure: reachOrder[s.reach], Criticality: critOrder[s.crit]}
}

func samples(t *testing.T, n int) []sample {
	r := rand.New(rand.NewPCG(1, 2))
	rs := rules(t)
	out := make([]sample, n)
	for i := range out {
		out[i] = sample{
			res:   rs.Lookup(evidence(pick(r, kinds), pick(r, algorithms), pick(r, sizes), pick(r, purposeList))),
			years: r.IntN(assessment.MaxConfidentialityYears + 1),
			reach: r.IntN(len(reachOrder)), crit: r.IntN(len(critOrder)), sens: pick(r, sensitivites),
		}
	}
	return out
}

func mustAssess(t *testing.T, res knowledge.Result, c assessment.HostContext) assessment.Assessment {
	t.Helper()
	a, err := assessment.Assess(res, assessment.PolicyV1(), c)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The same inputs give byte-identical output.
func TestDeterministic(t *testing.T) {
	for _, s := range samples(t, 3000) {
		a, _ := json.Marshal(mustAssess(t, s.res, s.context()))
		b, _ := json.Marshal(mustAssess(t, s.res, s.context()))
		if !bytes.Equal(a, b) {
			t.Fatalf("%s\n%s", a, b)
		}
	}
}

// Raising secrecy years, reach, criticality or sensitivity never lowers
// the tier.
func TestRaisingContextNeverLowersTheTier(t *testing.T) {
	for _, s := range samples(t, 3000) {
		before := rank(mustAssess(t, s.res, s.context()).Priority)
		raised := []sample{s, s, s, s}
		raised[0].years = min(s.years+1+s.years%7, assessment.MaxConfidentialityYears)
		raised[1].reach = min(s.reach+1, len(reachOrder)-1)
		raised[2].crit = min(s.crit+1, len(critOrder)-1)
		raised[3].sens = assessment.SensitivityHigh
		for i, up := range raised {
			if after := rank(mustAssess(t, up.res, up.context()).Priority); after < before {
				t.Fatalf("raising field %d lowered %v from %d to %d", i, s.res.RuleID, before, after)
			}
		}
	}
}

// A use that resists a quantum computer and is classically acceptable
// never ranks above Low, whatever the host.
func TestResistantNeverAboveLow(t *testing.T) {
	seen := 0
	for _, s := range samples(t, 3000) {
		if s.res.Exposure != knowledge.ExposureResistant || s.res.Classical != knowledge.ClassicalAcceptable {
			continue
		}
		seen++
		if p := mustAssess(t, s.res, s.context()).Priority; p != assessment.TierLow {
			t.Fatalf("%s ranked %s", s.res.RuleID, p)
		}
	}
	if seen == 0 {
		t.Fatal("no resistant samples")
	}
}

// Every rule in the embedded set, on every kind of artifact and purpose,
// is assessed without error, and a vulnerable or weak rating is never
// ranked below Medium.
func TestEveryBaselineAnswerRanks(t *testing.T) {
	rs := rules(t)
	for _, alg := range algorithms {
		for _, kind := range kinds {
			for _, p := range purposeList {
				for _, size := range sizes {
					res := rs.Lookup(evidence(kind, alg, size, p))
					a := mustAssess(t, res, assessment.HostContext{})
					weak := res.Classical == knowledge.ClassicalBroken || res.Classical == knowledge.ClassicalDeprecated
					if (res.Exposure == knowledge.ExposureVulnerable || weak) && rank(a.Priority) < rank(assessment.TierMedium) {
						t.Fatalf("%s %s %s %d: %s", alg, kind, p, size, a.Priority)
					}
				}
			}
		}
	}
}
