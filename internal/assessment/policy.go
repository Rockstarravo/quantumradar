package assessment

import "github.com/Rockstarravo/quantumradar/internal/knowledge"

// Tier is a priority. Tiers are ordered High, Medium, Low, Unknown; they
// are compared, never added up or turned into a score.
type Tier string

// Tiers.
const (
	TierHigh    Tier = "high"
	TierMedium  Tier = "medium"
	TierLow     Tier = "low"
	TierUnknown Tier = "unknown"
)

// above reports whether t ranks above u.
func (t Tier) above(u Tier) bool { return t.order() < u.order() }

// order places a tier in High, Medium, Low, Unknown order.
func (t Tier) order() int {
	switch t {
	case TierHigh:
		return 0
	case TierMedium:
		return 1
	case TierLow:
		return 2
	default:
		return 3
	}
}

// Reason codes the policy adds to an assessment.
const (
	ReasonWeakToday            = "weak_today"
	ReasonDecryptableLater     = "recorded_traffic_decryptable_later"
	ReasonCriticalInternetSign = "forgeable_on_critical_internet_host"
	ReasonVulnerableSignature  = "quantum_vulnerable_signature"
	ReasonVulnerableShortLived = "quantum_vulnerable_short_lived_secret"
	ReasonVulnerableOtherUse   = "quantum_vulnerable_other_use"
	ReasonNotVulnerable        = "not_quantum_vulnerable"
	// ReasonVersionOnly: a quantum computer does not change the rating of
	// what was seen (a protocol version), but what it protects, the key
	// exchange and the authentication, still needs verifying. It is never
	// called safe.
	ReasonVersionOnly     = "version_recorded_needs_verification"
	ReasonNotEnoughToRank = "not_enough_to_rank"
)

// Purpose groups. Key exchange covers every purpose whose secrecy recorded
// traffic depends on.
var (
	keyExchange = []string{"key_establishment", "key_transport", "encryption"}
	signing     = []string{"signature", "authentication"}
	otherUses   = []string{"hashing", "protocol", "other"}
)

// highSecrecyYears is the owner's High line for key exchange, from the
// NIST IR 8547 transition dates: data that must stay secret this long or
// longer is at risk from traffic recorded today.
const highSecrecyYears = 5

// row is one policy rule. An empty condition matches anything. Facts about
// the finding are checked first; facts about the host only if those match,
// so the assessment knows which host facts it rested on.
type row struct {
	classical   []knowledge.Classical
	exposure    []knowledge.Exposure
	purposes    []string
	minYears    *int
	belowYears  *int
	reach       []Reach
	criticality []Criticality
	tier        Tier
	reason      string
	missing     string
}

// Policy is a fixed, ordered set of rules; the first that matches a
// purpose decides that purpose's tier.
type Policy struct {
	version string
	rows    []row
}

// Version names the policy, recorded on each assessment.
func (p Policy) Version() string { return p.version }

func years(n int) *int { return &n }

// PolicyV2 is the policy the owner set on 2026-12-13, with the
// disallowed rating (2026-12-16) ranked like deprecated and broken. It
// reads the headline rating: the strictest of the authorities' ratings.
func PolicyV2() Policy {
	vulnerable := []knowledge.Exposure{knowledge.ExposureVulnerable}
	return Policy{version: "2", rows: []row{
		// 1. Already weak by classical standards.
		{classical: []knowledge.Classical{knowledge.ClassicalBroken, knowledge.ClassicalDisallowed, knowledge.ClassicalDeprecated},
			tier: TierHigh, reason: ReasonWeakToday},
		// 2. Recorded key exchange could be decrypted while the data still matters.
		{exposure: vulnerable, purposes: keyExchange, minYears: years(highSecrecyYears),
			tier: TierHigh, reason: ReasonDecryptableLater},
		// 3. A forgeable signature on a critical host the internet can reach.
		{exposure: vulnerable, purposes: signing, reach: []Reach{ReachInternet}, criticality: []Criticality{CriticalityHigh},
			tier: TierHigh, reason: ReasonCriticalInternetSign},
		// 4. Other vulnerable signatures. On an internet host whose
		// criticality nobody set, criticality could still make this High.
		{exposure: vulnerable, purposes: signing, reach: []Reach{ReachInternet}, criticality: []Criticality{CriticalityUnknown},
			tier: TierMedium, reason: ReasonVulnerableSignature, missing: FactCriticality},
		{exposure: vulnerable, purposes: signing,
			tier: TierMedium, reason: ReasonVulnerableSignature},
		// 5. Vulnerable key exchange for data that need not stay secret long.
		{exposure: vulnerable, purposes: keyExchange, belowYears: years(highSecrecyYears),
			tier: TierMedium, reason: ReasonVulnerableShortLived},
		// 6. Vulnerable, for a purpose that is unknown or none of the above.
		{exposure: vulnerable, purposes: []string{"unknown"},
			tier: TierMedium, reason: ReasonVulnerableOtherUse, missing: FactPurpose},
		{exposure: vulnerable, purposes: otherUses,
			tier: TierMedium, reason: ReasonVulnerableOtherUse},
		// 7. Not vulnerable to a quantum computer.
		{exposure: []knowledge.Exposure{knowledge.ExposureResistant},
			tier: TierLow, reason: ReasonNotVulnerable},
		// A protocol version alone: Low, and said plainly that the keys it
		// uses still need verifying.
		{exposure: []knowledge.Exposure{knowledge.ExposureNotApplicable}, classical: []knowledge.Classical{knowledge.ClassicalAcceptable},
			tier: TierLow, reason: ReasonVersionOnly},
		// 8. Anything else cannot be ranked. It is shown, never counted as safe.
		{tier: TierUnknown, reason: ReasonNotEnoughToRank},
	}}
}

// used records which defaultable facts an evaluation looked at.
type used struct {
	years, reach, purpose bool
}

// decide returns the first row that matches one purpose, noting in u the
// facts it looked at on the way. The last row is the fallback: it applies
// when no other does, whatever its conditions.
func (p Policy) decide(res knowledge.Result, purpose string, ctx resolved, u *used) row {
	last := len(p.rows) - 1
	for _, r := range p.rows[:last] {
		if r.matches(res, purpose, ctx, u) {
			return r
		}
	}
	return p.rows[last]
}

func (r row) matches(res knowledge.Result, purpose string, ctx resolved, u *used) bool {
	if !allows(r.classical, res.Classical) || !allows(r.exposure, res.Exposure) {
		return false
	}
	if r.purposes != nil {
		u.purpose = true
		if !allows(r.purposes, purpose) {
			return false
		}
	}
	if r.minYears != nil || r.belowYears != nil {
		u.years = true
		if (r.minYears != nil && ctx.years < *r.minYears) || (r.belowYears != nil && ctx.years >= *r.belowYears) {
			return false
		}
	}
	if r.reach != nil {
		u.reach = true
		if !allows(r.reach, ctx.ctx.Exposure) {
			return false
		}
	}
	return allows(r.criticality, ctx.ctx.Criticality)
}

// allows reports whether v is in list; an empty list allows anything.
func allows[T comparable](list []T, v T) bool {
	return list == nil || oneOf(v, list...)
}
