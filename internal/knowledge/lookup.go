package knowledge

import (
	"slices"
	"strings"
)

// Evidence is what an assessment looks up: one observation's facts.
// Algorithm, library and purpose are as the wire carries them; a nil or
// empty field is unknown. The purpose is converted to the rules' purposes
// by the purpose table (PurposeTableVersion).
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
	// Classical is the headline: the most severe known rating among the
	// authorities' ratings, given by HeadlineAuthority (empty when no
	// authority gives a known rating, and Classical is unknown).
	Classical         Classical
	HeadlineAuthority string
	// Ratings are each authority's rating, in tie-break order, with quotes
	// named by id; Ruleset.Quote gives their text.
	Ratings []RatingRef
	// ExposureBasis names the quote the exposure rests on, or is empty.
	ExposureBasis string
	// Purposes are the evidence's own purpose or, when it names none, the
	// rule's defaults for the artifact kind (PurposesAssumed).
	Purposes        []string
	PurposesAssumed bool
	ReasonCodes     []string
	MissingFacts    []string
	// Citations are the distinct URLs of every source the answer quotes.
	Citations []string
	// Recommendations are the rule's, limited to those for the result's
	// purposes; when the purpose is unknown, all of them.
	Recommendations []Recommendation
	// KeyBits is the key size the answer used: the evidence's own, or the
	// one its algorithm's name states (KeyBitsFromName). Nil when unknown,
	// or when the size was refused.
	KeyBits         *int64
	KeyBitsFromName bool
	// RulesetVersion and RulesetDigest name the ruleset that answered, so
	// an assessment can say which rules it rests on; PurposeTableVersion
	// names the table that converted the evidence's purpose.
	RulesetVersion, RulesetDigest string
	PurposeTableVersion           string
}

// PurposeTableVersion names the conversion from the wire's purposes to the
// rules' purposes. A change to the table changes this version.
const PurposeTableVersion = "2"

// wirePurposes converts each purpose a collector may send to the rules'
// purpose. "digest" is the wire's word for hashing. The wire's
// "key_establishment" is key transport for the algorithms in keyTransport
// (SP 800-56B: RSA establishes keys only by transporting them), and key
// agreement for the rest.
var (
	wirePurposes = map[string]string{
		"signature": "signature", "key_establishment": "key_establishment", "encryption": "encryption",
		"digest": "hashing", "authentication": "authentication", "other": "other",
		// No collector sends these yet; they name a direction of use that
		// some ratings split on (SP 800-131A Rev. 2 Tables 1 and 8).
		"signature_generation": "signature_generation", "signature_verification": "signature_verification",
		"decryption": "decryption",
	}
	keyTransport = map[string]bool{"RSA": true}
)

// rulePurpose converts a wire purpose for a canonical algorithm. An empty
// purpose stays empty (unknown); ok is false for one outside the table.
func rulePurpose(canonical, wire string) (purpose string, ok bool) {
	if wire == "" {
		return "", true
	}
	p, ok := wirePurposes[wire]
	if p == "key_establishment" && keyTransport[canonical] {
		p = "key_transport"
	}
	return p, ok
}

// Reason codes of answers no rule gave.
const (
	ReasonNoSubject             = "no_algorithm_or_library"
	ReasonUnrecognizedAlgorithm = "unrecognized_algorithm"
	ReasonUnrecognizedLibrary   = "unrecognized_library"
	ReasonNoRuleForTheseFacts   = "no_rule_for_these_facts"
	ReasonUnrecognizedPurpose   = "unrecognized_purpose"
	ReasonUnsupportedKeySize    = "unsupported_key_size"
	ReasonKeySizeConflict       = "key_size_conflict"
	// ReasonNoAdviceForPurpose: the rule rates the use but holds no advice
	// for this purpose, so what the key is really used for is needed.
	ReasonNoAdviceForPurpose = "no_advice_for_purpose"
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
	res.RulesetVersion, res.RulesetDigest, res.PurposeTableVersion = r.releaseVersion, r.Digest(), PurposeTableVersion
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
	key := fold(name)
	canonical, ok := r.canonical[kind][key]
	// OpenSSH spells the collector's AES wire aliases with @ instead of :.
	if !ok && kind == KindAlgorithm && (key == "aes128-gcm@openssh.com" || key == "aes256-gcm@openssh.com") {
		name = strings.Replace(key, "@", ":", 1)
		canonical, ok = r.canonical[kind][name]
	}
	if !ok {
		if kind == KindAlgorithm {
			return unknown(ReasonUnrecognizedAlgorithm, "algorithm")
		}
		return unknown(ReasonUnrecognizedLibrary, "usage")
	}
	refuse := func(reason, missing string) Result {
		res := unknown(reason, missing)
		res.Kind, res.Name = kind, canonical
		return res
	}
	bits, fromName := e.KeyBits, false
	if kind == KindAlgorithm {
		var refused string
		if bits, fromName, refused = r.keySize(name, canonical, e.KeyBits); refused != "" {
			return refuse(refused, "keyBits")
		}
	}
	purpose, ok := rulePurpose(canonical, value(e.Purpose))
	if !ok {
		return refuse(ReasonUnrecognizedPurpose, "purpose")
	}
	facts := Evidence{ArtifactKind: e.ArtifactKind, Purpose: &purpose, KeyBits: bits}
	for _, rule := range r.bySubject[subjectKey(kind, canonical)] {
		if matches(rule, facts) {
			res := r.answer(rule, kind, canonical, facts)
			if bits != nil {
				b := *bits
				res.KeyBits, res.KeyBitsFromName = &b, fromName
			}
			return res
		}
	}
	missing := "purpose"
	if bits == nil {
		missing = "keyBits"
	}
	return refuse(ReasonNoRuleForTheseFacts, missing)
}

// keySize is the key size of an algorithm named name: the evidence's own,
// or the one the name states. Two different sizes are a conflict, and a
// size the algorithm does not have is refused; refused names the reason,
// and nothing is guessed.
func (r *Ruleset) keySize(name, canonical string, given *int64) (bits *int64, fromName bool, refused string) {
	bits = given
	if named, ok := r.aliasBits[fold(name)]; ok {
		switch {
		case bits == nil:
			bits, fromName = &named, true
		case *bits != named:
			return nil, false, ReasonKeySizeConflict
		}
	}
	if bits != nil && !r.sizeAllowed(canonical, *bits) {
		return nil, false, ReasonUnsupportedKeySize
	}
	return bits, fromName, ""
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

func (r *Ruleset) answer(rule Rule, kind, canonical string, e Evidence) Result {
	res := Result{
		RuleID: rule.ID, Kind: kind, Name: canonical,
		Exposure:     rule.Exposure,
		ReasonCodes:  slices.Clone(rule.ReasonCodes),
		MissingFacts: slices.Clone(rule.MissingFacts),
	}
	res.Classical, res.HeadlineAuthority = rule.Headline()
	r.attachRatings(&res, rule)
	if p := value(e.Purpose); p != "" {
		res.Purposes = []string{p}
	} else {
		res.Purposes, res.PurposesAssumed = slices.Clone(rule.DefaultPurposes.forKind(e.ArtifactKind)), true
	}
	res.Recommendations = recommendationsFor(rule.Recommendations, res.Purposes)
	if rule.needsAdvice() && len(res.Recommendations) == 0 {
		res.ReasonCodes = append(res.ReasonCodes, ReasonNoAdviceForPurpose)
		if !slices.Contains(res.MissingFacts, "purpose") {
			res.MissingFacts = append(res.MissingFacts, "purpose")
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
