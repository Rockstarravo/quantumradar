package assessment

import (
	"cmp"
	"slices"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// Assessment is one finding's priority and everything it rests on. Every
// slice is a fresh copy, and none is nil, so the same inputs always give
// byte-identical JSON.
type Assessment struct {
	Priority Tier               `json:"priority"`
	Exposure knowledge.Exposure `json:"exposure"`
	// Classical is the headline rating: the strictest of the authorities'
	// ratings, given by HeadlineAuthority (empty when unknown). Ratings
	// are each authority's own, with quotes named by id; the ruleset the
	// assessment names gives their text.
	Classical         knowledge.Classical   `json:"classical"`
	HeadlineAuthority string                `json:"headlineAuthority"`
	Ratings           []knowledge.RatingRef `json:"ratings"`
	// ExposureBasis names the quote the exposure rests on, or is empty.
	ExposureBasis string `json:"exposureBasis"`
	// Purposes are the purposes assessed, as the rules gave them.
	Purposes []string `json:"purposes"`
	// Assumed is set when the priority rests on a fact nobody gave; the
	// facts are named in AssumedFacts.
	Assumed      bool     `json:"assumed"`
	AssumedFacts []string `json:"assumedFacts"`
	// ReasonCodes are the policy's reasons for the priority, then the
	// rule's reasons for its rating.
	ReasonCodes []string `json:"reasonCodes"`
	// MissingFacts are facts that, if known, could change the answer.
	MissingFacts    []string                   `json:"missingFacts"`
	Citations       []string                   `json:"citations"`
	Recommendations []knowledge.Recommendation `json:"recommendations"`
	// Deadlines are the dates by which this use should be gone. They are
	// shown, never used to rank: the same facts give the same priority on
	// any day.
	Deadlines []Deadline `json:"deadlines"`
	// KeyBits is the key size assessed: the evidence's own, or the one its
	// algorithm's name states (KeyBitsFromName). Absent when unknown or
	// refused.
	KeyBits         *int64 `json:"keyBits,omitempty"`
	KeyBitsFromName bool   `json:"keyBitsFromName"`
	// Context is the host context used, with defaults filled in.
	Context        HostContext `json:"context"`
	RuleID         string      `json:"ruleId"`
	RulesetVersion string      `json:"rulesetVersion"`
	RulesetDigest  string      `json:"rulesetDigest"`
	PolicyVersion  string      `json:"policyVersion"`
	// PurposeTableVersion names the conversion of the evidence's purpose.
	PurposeTableVersion string `json:"purposeTableVersion"`
	ContextRevision     int64  `json:"contextRevision"`
}

// Assess ranks the rules' answer for one piece of evidence on a host with
// the given context. Each purpose is ranked by the policy's first matching
// rule; the finding takes the highest tier over its purposes. It refuses a
// context outside its vocabulary and a Policy not built by a constructor.
func Assess(res knowledge.Result, policy Policy, ctx HostContext) (Assessment, error) {
	if len(policy.rows) == 0 {
		return Assessment{}, ErrNoPolicy
	}
	host, err := resolve(ctx)
	if err != nil {
		return Assessment{}, err
	}
	purposes := slices.Clone(res.Purposes)
	if len(purposes) == 0 {
		purposes = []string{"unknown"}
	}
	outcomes := make([]outcome, len(purposes))
	top := TierUnknown
	for i, p := range purposes {
		o := &outcomes[i]
		o.row = policy.decide(res, p, host, &o.used)
		if o.row.tier.above(top) {
			top = o.row.tier
		}
	}
	rested, reasons, missing := summarize(outcomes, top, res)
	a := Assessment{
		Priority: top, Exposure: res.Exposure, Classical: res.Classical,
		HeadlineAuthority: res.HeadlineAuthority, Ratings: copyRatings(res.Ratings), ExposureBasis: res.ExposureBasis,
		Purposes:        purposes,
		ReasonCodes:     reasons,
		MissingFacts:    missing,
		AssumedFacts:    assumedFacts(rested, host, res.PurposesAssumed),
		Citations:       orEmpty(res.Citations),
		Recommendations: copyRecommendations(res.Recommendations),
		Deadlines:       deadlinesFor(res),
		Context:         host.ctx,
		RuleID:          res.RuleID,
		RulesetVersion:  res.RulesetVersion, RulesetDigest: res.RulesetDigest,
		PolicyVersion:       policy.version,
		PurposeTableVersion: res.PurposeTableVersion,
		KeyBitsFromName:     res.KeyBitsFromName,
		ContextRevision:     ctx.Revision,
	}
	if res.KeyBits != nil {
		bits := *res.KeyBits
		a.KeyBits = &bits
	}
	a.Assumed = len(a.AssumedFacts) > 0
	return a, nil
}

// outcome is how the policy ranked one purpose.
type outcome struct {
	row  row
	used used
}

// summarize gathers what the priority rests on. Only the purposes that set
// it count: a lower purpose's facts could not change it. Reasons are the
// policy's, then the rule's; missing facts are the rule's, then the
// policy's.
func summarize(outcomes []outcome, top Tier, res knowledge.Result) (rested used, reasons, missing []string) {
	reasons, missing = []string{}, orEmpty(res.MissingFacts)
	for _, o := range outcomes {
		if o.row.tier != top {
			continue
		}
		rested.years = rested.years || o.used.years
		rested.reach = rested.reach || o.used.reach
		rested.purpose = rested.purpose || o.used.purpose
		reasons = addOnce(reasons, o.row.reason)
		if o.row.missing != "" {
			missing = addOnce(missing, o.row.missing)
		}
	}
	for _, r := range res.ReasonCodes {
		reasons = addOnce(reasons, r)
	}
	return rested, reasons, missing
}

// assumedFacts names the facts the priority rested on that nobody gave.
func assumedFacts(rested used, host resolved, purposesAssumed bool) []string {
	facts := []string{}
	if rested.years && !host.yearsWasSet {
		facts = append(facts, FactConfidentialityYears)
	}
	if rested.reach && !host.reachWasSet {
		facts = append(facts, FactExposure)
	}
	if rested.purpose && purposesAssumed {
		facts = append(facts, FactPurpose)
	}
	return facts
}

func addOnce(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

func copyRecommendations(recs []knowledge.Recommendation) []knowledge.Recommendation {
	out := make([]knowledge.Recommendation, 0, len(recs))
	for _, r := range recs {
		r.Algorithms = slices.Clone(r.Algorithms)
		if r.KeyBits != nil {
			bits := *r.KeyBits
			r.KeyBits = &bits
		}
		out = append(out, r)
	}
	return out
}

// SortKey places a finding within its tier. It is a list of facts compared
// in a fixed order, not a number: tier; how far the host can be reached
// (internet, internal, isolated, unknown); criticality (high first); key
// exchange before signing; smaller key first, unknown size last; then host
// name and fingerprint.
type SortKey struct {
	Priority    Tier
	Reach       Reach
	Criticality Criticality
	KeyExchange bool
	KeyBits     *int64
	HostName    string
	Fingerprint string
}

// SortKey builds the finding's sort key from its assessment and the facts
// that identify it.
func (a Assessment) SortKey(keyBits *int64, hostName, fingerprint string) SortKey {
	k := SortKey{
		Priority: a.Priority, Reach: a.Context.Exposure, Criticality: a.Context.Criticality,
		HostName: hostName, Fingerprint: fingerprint,
	}
	for _, p := range a.Purposes {
		k.KeyExchange = k.KeyExchange || slices.Contains(keyExchange, p)
	}
	if keyBits != nil {
		bits := *keyBits
		k.KeyBits = &bits
	}
	return k
}

// Positions places the key in the fixed sort order, for a store that must
// sort by it: tier, reach, criticality and purpose (key exchange first),
// each counted from 0 for the first in its order. They are positions in a
// list, not a score, and are never added up.
func (k SortKey) Positions() [4]int {
	purpose := 1
	if k.KeyExchange {
		purpose = 0
	}
	return [4]int{k.Priority.order(), reachOrder(k.Reach), criticalityOrder(k.Criticality), purpose}
}

// Compare orders two findings: negative when a comes first.
func Compare(a, b SortKey) int {
	pa, pb := a.Positions(), b.Positions()
	for i := range pa {
		if c := cmp.Compare(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	if c := compareBits(a.KeyBits, b.KeyBits); c != 0 {
		return c
	}
	if c := cmp.Compare(a.HostName, b.HostName); c != 0 {
		return c
	}
	return cmp.Compare(a.Fingerprint, b.Fingerprint)
}

func reachOrder(r Reach) int {
	switch r {
	case ReachInternet:
		return 0
	case ReachInternal:
		return 1
	case ReachIsolated:
		return 2
	default:
		return 3
	}
}

func criticalityOrder(c Criticality) int {
	switch c {
	case CriticalityHigh:
		return 0
	case CriticalityModerate:
		return 1
	case CriticalityLow:
		return 2
	default:
		return 3
	}
}

// compareBits puts smaller keys first and unknown sizes last.
func compareBits(a, b *int64) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	default:
		return cmp.Compare(*a, *b)
	}
}

// copyRatings copies ratings with no nil slice, so the same ratings always
// give the same JSON.
func copyRatings(in []knowledge.RatingRef) []knowledge.RatingRef {
	out := make([]knowledge.RatingRef, 0, len(in))
	for _, r := range in {
		c := r
		c.Support = orEmpty(r.Support)
		c.MissingFacts = orEmpty(r.MissingFacts)
		if r.Until != nil {
			u := *r.Until
			c.Until = &u
		}
		out = append(out, c)
	}
	return out
}
