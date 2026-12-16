package knowledge

import "slices"

// Evidence is what an assessment looks up: one observation's facts.
// Algorithm and library are as the wire carries them; a nil or empty field
// is unknown.
type Evidence struct {
	ArtifactKind string
	Algorithm    *string
	Library      *string
	Purpose      *string
	KeyBits      *int64
}

// Result is a rule's answer for one piece of evidence. Every slice is a
// fresh copy.
type Result struct {
	// RuleID is the rule that matched, or empty when none did.
	RuleID string
	// Kind and Name are the canonical subject, when it was recognized.
	Kind, Name string
	Exposure   Exposure
	Classical  Classical
	// Purposes are the evidence's own purpose or, when it names none, the
	// rule's defaults for the artifact kind (PurposesAssumed).
	Purposes        []string
	PurposesAssumed bool
	ReasonCodes     []string
	MissingFacts    []string
	Citations       []string
	// Recommendations are the rule's, limited to those for the result's
	// purposes; when the purpose is unknown, all of them.
	Recommendations []Recommendation
	// RulesetVersion and RulesetDigest name the ruleset that answered, so
	// an assessment can say which rules it rests on.
	RulesetVersion, RulesetDigest string
}

// Reason codes of answers no rule gave.
const (
	ReasonNoSubject             = "no_algorithm_or_library"
	ReasonUnrecognizedAlgorithm = "unrecognized_algorithm"
	ReasonUnrecognizedLibrary   = "unrecognized_library"
	ReasonNoRuleForTheseFacts   = "no_rule_for_these_facts"
)

// Lookup returns the rule's answer for e. It is pure: the same ruleset and
// evidence always give the same result.
//
// The subject is the algorithm when there is one, otherwise the library.
// Its name is looked up without regard to case, as written or through an
// alias. Among the subject's rules, those whose purpose (if any) equals the
// evidence's and whose key-size band (if any) holds its known key size
// match; the most specific wins: a purpose outranks a band, which outranks
// neither. Loading refuses rulesets in which two rules could tie.
func (r *Ruleset) Lookup(e Evidence) Result {
	res := r.lookup(e)
	res.RulesetVersion, res.RulesetDigest = r.releaseVersion, r.Digest()
	return res
}

func (r *Ruleset) lookup(e Evidence) Result {
	kind, name := KindAlgorithm, value(e.Algorithm)
	if name == "" {
		kind, name = KindLibrary, value(e.Library)
	}
	if name == "" {
		return unknown(ReasonNoSubject, "algorithm")
	}
	canonical, ok := r.canonical[kind][fold(name)]
	if !ok {
		if kind == KindAlgorithm {
			return unknown(ReasonUnrecognizedAlgorithm, "algorithm")
		}
		return unknown(ReasonUnrecognizedLibrary, "usage")
	}
	if kind == KindAlgorithm && canonical == "AES" {
		size, valid := aesBits(fold(name), e.KeyBits)
		if !valid {
			return unknown("invalid_aes_key_size", "keyBits")
		}
		e.KeyBits = size
	}
	if value(e.Purpose) == "digest" {
		hashing := "hashing"
		e.Purpose = &hashing
	}
	for _, rule := range r.bySubject[subjectKey(kind, canonical)] {
		if matches(rule, e) {
			return answer(rule, kind, canonical, e)
		}
	}
	missing := "purpose"
	if e.KeyBits == nil {
		missing = "keyBits"
	}
	res := unknown(ReasonNoRuleForTheseFacts, missing)
	res.Kind, res.Name = kind, canonical
	return res
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func matches(rule Rule, e Evidence) bool {
	if rule.Purpose != "" && rule.Purpose != value(e.Purpose) {
		return false
	}
	if rule.KeyBits == nil {
		return true
	}
	if e.KeyBits == nil {
		return false
	}
	low, high := rule.KeyBits.bounds()
	return low <= *e.KeyBits && *e.KeyBits < high
}

func answer(rule Rule, kind, canonical string, e Evidence) Result {
	res := Result{
		RuleID: rule.ID, Kind: kind, Name: canonical,
		Exposure: rule.Exposure, Classical: rule.Classical,
		ReasonCodes:  slices.Clone(rule.ReasonCodes),
		MissingFacts: slices.Clone(rule.MissingFacts),
		Citations:    slices.Clone(rule.Citations),
	}
	if p := value(e.Purpose); p != "" {
		res.Purposes = []string{p}
	} else {
		res.Purposes, res.PurposesAssumed = slices.Clone(rule.DefaultPurposes.forKind(e.ArtifactKind)), true
	}
	res.Recommendations = recommendationsFor(rule.Recommendations, res.Purposes)
	// Older callers describe RSA transport with the broader wire purpose.
	// Keep the reported purpose and adapt only the copied recommendation.
	if canonical == "RSA" && value(e.Purpose) == "key_establishment" && len(res.Recommendations) == 0 {
		res.Recommendations = recommendationsFor(rule.Recommendations, []string{"key_transport"})
		for i := range res.Recommendations {
			res.Recommendations[i].Purpose = "key_establishment"
		}
	}
	return res
}

// recommendationsFor copies the recommendations that apply to a use with
// these purposes: those for any purpose, and those for one of these. When
// the purpose is unknown, every recommendation applies.
func recommendationsFor(all []Recommendation, purposes []string) []Recommendation {
	unknown := slices.Contains(purposes, "unknown")
	var out []Recommendation
	for _, rec := range all {
		if rec.Purpose == "" || unknown || slices.Contains(purposes, rec.Purpose) {
			c := rec
			c.Algorithms = slices.Clone(rec.Algorithms)
			if rec.KeyBits != nil {
				bits := *rec.KeyBits
				c.KeyBits = &bits
			}
			out = append(out, c)
		}
	}
	return out
}

func (d DefaultPurposes) forKind(artifactKind string) []string {
	var list []string
	switch artifactKind {
	case "certificate":
		list = d.Certificate
	case "public_key":
		list = d.PublicKey
	case "source":
		list = d.Source
	}
	if len(list) == 0 {
		return d.Otherwise
	}
	return list
}

func unknown(reason, missing string) Result {
	return Result{Exposure: ExposureUnknown, Classical: ClassicalUnknown,
		Purposes: []string{"unknown"}, PurposesAssumed: true,
		ReasonCodes: []string{reason}, MissingFacts: []string{missing}}
}

// aesBits handles both newly collected and retained configuration names.
// A legacy zero conveys no size. Never overwrite contradictory evidence.
func aesBits(alias string, bits *int64) (*int64, bool) {
	var implied int64
	switch alias {
	case "aes-128", "aes128-ctr", "aes128-gcm:openssh.com":
		implied = 128
	case "aes-192", "aes192-ctr":
		implied = 192
	case "aes-256", "aes256-ctr", "aes256-gcm:openssh.com":
		implied = 256
	}
	if bits == nil || *bits == 0 {
		if implied == 0 {
			return nil, true
		}
		return &implied, true
	}
	valid := *bits == 128 || *bits == 192 || *bits == 256
	return bits, valid && (implied == 0 || implied == *bits)
}
