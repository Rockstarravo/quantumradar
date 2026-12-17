package knowledge

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

// fold is the case-insensitive form names are looked up by. Names are
// ASCII by schema.
func fold(name string) string { return strings.ToLower(name) }

func subjectKey(kind, canonical string) string { return kind + "\x00" + canonical }

// subject is a rule's kind and canonical name.
func (rule Rule) subject() (kind, name string) {
	if rule.Library != "" {
		return KindLibrary, rule.Library
	}
	return KindAlgorithm, rule.Algorithm
}

// specificity orders rules: a purpose outranks a key-size band, which
// outranks neither.
func (rule Rule) specificity() int {
	rank := 0
	if rule.Purpose != "" {
		rank += 2
	}
	if rule.KeyBits != nil {
		rank++
	}
	return rank
}

// index checks every rule and alias and builds the lookup tables.
func (r *Ruleset) index(doc document) error {
	r.canonical = map[string]map[string]string{KindAlgorithm: {}, KindLibrary: {}}
	r.bySubject = map[string][]Rule{}
	if err := r.indexSources(doc.Sources); err != nil {
		return err
	}
	used := map[string]bool{}
	ids := map[string]bool{}
	for i, rule := range doc.Rules {
		if err := r.indexRule(rule, ids, used); err != nil {
			return invalid("rule %d: %v", i, err)
		}
	}
	for i, src := range doc.Sources {
		if !used[src.ID] {
			return invalid("sources %d: no rule quotes it", i)
		}
	}
	for _, rules := range r.bySubject {
		slices.SortStableFunc(rules, func(a, b Rule) int {
			if d := b.specificity() - a.specificity(); d != 0 {
				return d
			}
			return strings.Compare(a.ID, b.ID)
		})
	}
	if err := r.indexKeySizes(doc.KeySizes); err != nil {
		return err
	}
	if err := r.indexAliases(doc.Aliases); err != nil {
		return err
	}
	return r.checkRecommendations()
}

// indexRule checks one rule, its sources and its ID, and files it under
// its subject. ids and used collect the rule IDs and sources seen so far.
func (r *Ruleset) indexRule(rule Rule, ids, used map[string]bool) error {
	if err := checkRule(rule); err != nil {
		return err
	}
	if err := r.checkRuleSources(rule, used); err != nil {
		return err
	}
	if ids[rule.ID] {
		return errors.New("id is used twice")
	}
	ids[rule.ID] = true
	kind, name := rule.subject()
	if have, ok := r.canonical[kind][fold(name)]; ok && have != name {
		return fmt.Errorf("%s name differs from another rule's only by case", kind)
	}
	r.canonical[kind][fold(name)] = name
	key := subjectKey(kind, name)
	for _, other := range r.bySubject[key] {
		if overlap(rule, other) {
			return fmt.Errorf("rules %q and %q match the same evidence at the same precedence", other.ID, rule.ID)
		}
	}
	r.bySubject[key] = append(r.bySubject[key], rule)
	return nil
}

// maxKeySizeLists bounds the keySizes list; each names at most 8 sizes.
const (
	maxKeySizeLists = 64
	maxKeySizesEach = 8
)

// indexKeySizes checks each algorithm's list of sizes: a canonical
// algorithm some rule covers, listed once, with 1 to 8 increasing sizes.
func (r *Ruleset) indexKeySizes(lists []KeySizes) error {
	r.keySizes = map[string][]int64{}
	if len(lists) > maxKeySizeLists {
		return invalid("keySizes: at most %d entries", maxKeySizeLists)
	}
	for i, k := range lists {
		_, covered := r.bySubject[subjectKey(KindAlgorithm, k.Algorithm)]
		switch {
		case !covered:
			return invalid("keySizes %d: names an algorithm no rule uses", i)
		case r.keySizes[k.Algorithm] != nil:
			return invalid("keySizes %d: the algorithm is listed twice", i)
		case len(k.Bits) == 0 || len(k.Bits) > maxKeySizesEach:
			return invalid("keySizes %d: 1 to %d sizes", i, maxKeySizesEach)
		}
		sizes := make([]int64, 0, len(k.Bits))
		for j, b := range k.Bits {
			if b < 1 || b > maxKeyBits || (j > 0 && b <= k.Bits[j-1]) {
				return invalid("keySizes %d: sizes are 1 to 65536 bits, increasing", i)
			}
			sizes = append(sizes, int64(b))
		}
		r.keySizes[k.Algorithm] = sizes
	}
	return nil
}

// sizeAllowed reports whether bits is a size of the canonical algorithm;
// an algorithm with no list takes any size.
func (r *Ruleset) sizeAllowed(canonical string, bits int64) bool {
	sizes, listed := r.keySizes[canonical]
	return !listed || slices.Contains(sizes, bits)
}

func (r *Ruleset) indexAliases(aliases []Alias) error {
	names := map[string]map[string]bool{KindAlgorithm: {}, KindLibrary: {}}
	for _, a := range aliases {
		if a.Kind == KindAlgorithm || a.Kind == KindLibrary {
			names[a.Kind][fold(a.Name)] = true
		}
	}
	seen := map[string]bool{}
	for i, a := range aliases {
		subjects, ok := r.canonical[a.Kind]
		if !ok {
			return invalid("alias %d: kind must be algorithm or library", i)
		}
		_, isSubject := subjects[fold(a.Name)]
		switch {
		case !namePattern.MatchString(a.Name) || !namePattern.MatchString(a.Canonical):
			return invalid("alias %d: names are letters, digits and . _ + : / -", i)
		case isSubject:
			return invalid("alias %d: is already a rule's name, in any case", i)
		case seen[subjectKey(a.Kind, fold(a.Name))]:
			return invalid("alias %d: is given twice, in any case", i)
		case names[a.Kind][fold(a.Canonical)]:
			return invalid("alias %d: points at another alias; chains and cycles are not allowed", i)
		case subjects[fold(a.Canonical)] != a.Canonical:
			return invalid("alias %d: points at a name no rule uses", i)
		case a.KeyBits != nil && (a.Kind != KindAlgorithm || *a.KeyBits < 1 || *a.KeyBits > maxKeyBits ||
			!r.sizeAllowed(a.Canonical, int64(*a.KeyBits))):
			return invalid("alias %d: a key size is for an algorithm, and one of its sizes", i)
		}
		seen[subjectKey(a.Kind, fold(a.Name))] = true
	}
	r.aliasBits = map[string]int64{}
	for _, a := range aliases {
		r.canonical[a.Kind][fold(a.Name)] = a.Canonical
		if a.KeyBits != nil {
			r.aliasBits[fold(a.Name)] = int64(*a.KeyBits)
		}
	}
	return nil
}

// overlap reports whether two rules of one subject could match the same
// evidence at the same precedence.
func overlap(a, b Rule) bool {
	if a.Purpose != b.Purpose || (a.KeyBits == nil) != (b.KeyBits == nil) {
		return false
	}
	if a.KeyBits == nil {
		return true
	}
	aLow, aHigh := a.KeyBits.bounds()
	bLow, bHigh := b.KeyBits.bounds()
	return max(aLow, bLow) < min(aHigh, bHigh)
}

// bounds is the band as a half-open interval; a band with no upper bound
// takes every larger size.
func (k *KeyBits) bounds() (low, high int64) {
	low, high = 0, math.MaxInt64
	if k.AtLeast != nil {
		low = int64(*k.AtLeast)
	}
	if k.Below != nil {
		high = int64(*k.Below)
	}
	return low, high
}

func checkRule(rule Rule) error {
	switch {
	case !idPattern.MatchString(rule.ID):
		return errText("id must be lowercase letters, digits and dashes")
	case (rule.Algorithm == "") == (rule.Library == ""):
		return errText("a rule names exactly one algorithm or one library")
	case !namePattern.MatchString(rule.Algorithm + rule.Library):
		return errText("names are letters, digits and . _ + : / -")
	case rule.Purpose != "" && !purposes[rule.Purpose]:
		return errText("unknown purpose")
	case rule.Library != "" && (rule.KeyBits != nil || rule.Purpose != ""):
		return errText("a library rule takes no purpose or key size")
	case !exposureValues[rule.Exposure]:
		return errText("unknown exposure")
	}
	if err := checkKeyBits(rule.KeyBits); err != nil {
		return err
	}
	if err := checkDefaults(rule.DefaultPurposes); err != nil {
		return err
	}
	if err := checkCodes(rule.ReasonCodes, 1, maxReasonCodes, func(c string) bool { return codePattern.MatchString(c) }); err != nil {
		return errText("reasonCodes: " + err.Error())
	}
	if err := checkCodes(rule.MissingFacts, 0, maxMissingFacts, func(c string) bool { return missingFacts[c] }); err != nil {
		return errText("missingFacts: " + err.Error())
	}
	return checkRecommendationShape(rule)
}

// checkRecommendationShape checks what one rule can check alone; whether
// each named algorithm is a sound target needs the whole ruleset.
func checkRecommendationShape(rule Rule) error {
	switch {
	case rule.needsAdvice() && len(rule.Recommendations) == 0:
		return errText("a vulnerable exposure, or a deprecated, disallowed or broken headline, needs a recommendation")
	case rule.Library != "" && len(rule.Recommendations) > 0:
		return errText("a library rule takes no recommendation")
	case len(rule.Recommendations) > maxRecommendations:
		return errText("recommendations: wrong number of entries")
	}
	for _, rec := range rule.Recommendations {
		switch {
		case !recommendationCodes[rec.Code]:
			return errText("recommendations: unknown code")
		case rec.Purpose != "" && (!purposes[rec.Purpose] || rec.Purpose == "unknown"):
			return errText("recommendations: unknown purpose")
		case rec.KeyBits != nil && (*rec.KeyBits < 1 || *rec.KeyBits > maxKeyBits):
			return errText("recommendations: key sizes are 1 to 65536 bits")
		}
		if err := checkCodes(rec.Algorithms, 1, maxRecommendAlgorithms, namePattern.MatchString); err != nil {
			return errText("recommendations: " + err.Error())
		}
	}
	return nil
}

// checkRecommendations refuses a recommendation that names an algorithm no
// rule covers by its canonical name, the rule's own algorithm without a key
// size, or a subject that some rule rates vulnerable or whose headline is
// other than acceptable.
func (r *Ruleset) checkRecommendations() error {
	for i, rule := range r.rules {
		for _, rec := range rule.Recommendations {
			for _, target := range rec.Algorithms {
				if msg := r.checkTarget(rule, rec, target); msg != "" {
					return invalid("rule %d: a recommendation names %s", i, msg)
				}
			}
		}
	}
	return nil
}

// checkTarget says what is wrong with one recommended algorithm, or "".
func (r *Ruleset) checkTarget(rule Rule, rec Recommendation, target string) string {
	rules, ok := r.bySubject[subjectKey(KindAlgorithm, target)]
	// A rule may point at its own algorithm only to name a key size.
	if !ok || (target == rule.Algorithm && rec.KeyBits == nil) {
		return "an algorithm no other rule covers"
	}
	for _, t := range rules {
		if h, _ := t.Headline(); t.Exposure == ExposureVulnerable || h != ClassicalAcceptable {
			return "an algorithm rated vulnerable or not acceptable"
		}
	}
	return ""
}

func checkKeyBits(k *KeyBits) error {
	if k == nil {
		return nil
	}
	if k.AtLeast == nil && k.Below == nil {
		return errText("a key size band needs atLeast, below or both")
	}
	for _, v := range []*int{k.AtLeast, k.Below} {
		if v != nil && (*v < 1 || *v > maxKeyBits) {
			return errText("key sizes are 1 to 65536 bits")
		}
	}
	if low, high := k.bounds(); low >= high {
		return errText("atLeast must be below below")
	}
	return nil
}

func checkDefaults(d DefaultPurposes) error {
	if len(d.Otherwise) == 0 {
		return errText("defaultPurposes.otherwise is required")
	}
	for _, list := range [][]string{d.Certificate, d.PublicKey, d.Source, d.Otherwise} {
		if err := checkCodes(list, 0, maxPurposes, func(p string) bool { return purposes[p] }); err != nil {
			return errText("defaultPurposes: " + err.Error())
		}
	}
	return nil
}

// checkCodes checks a list's length, that every entry is allowed, and that
// none repeats.
func checkCodes(list []string, minLen, maxLen int, allowed func(string) bool) error {
	if len(list) < minLen || len(list) > maxLen {
		return errText("wrong number of entries")
	}
	seen := map[string]bool{}
	for _, c := range list {
		if !allowed(c) || seen[c] {
			return errText("an entry is not allowed or repeats")
		}
		seen[c] = true
	}
	return nil
}

type errText string

func (e errText) Error() string { return string(e) }

// indexSources checks every source and records it by id.
func (r *Ruleset) indexSources(list []Source) error {
	r.sources, r.quotes = map[string]Source{}, map[string]Quote{}
	for i, s := range list {
		a, known := authorityByID(s.Authority)
		_, twice := r.sources[s.ID]
		switch {
		case !idPattern.MatchString(s.ID):
			return invalid("sources %d: id must be lowercase letters, digits and dashes", i)
		case twice:
			return invalid("sources %d: id is used twice", i)
		case !known:
			return invalid("sources %d: authority is not one of the fixed authorities", i)
		case !plainText(s.Title, maxTitleLen):
			return invalid("sources %d: title must be 1 to %d characters of plain text", i, maxTitleLen)
		case !allowedSourceURL(a, s.URL):
			return invalid("sources %d: url must be https on one of its authority's hosts, with no credentials, port, query or fragment", i)
		case !statuses[s.Status]:
			return invalid("sources %d: status must be final, draft or withdrawn", i)
		case !slices.Contains(a.Categories, s.Category):
			return invalid("sources %d: category is not one of its authority's", i)
		case !validDate(s.CheckedOn):
			return invalid("sources %d: checkedOn must be a date like 2026-12-15", i)
		case s.Note != "" && !plainText(s.Note, maxNoteLen):
			return invalid("sources %d: note must be at most %d characters of plain text", i, maxNoteLen)
		}
		r.sources[s.ID] = s
	}
	return nil
}

// checkRuleSources checks a rule's exposure basis and ratings against the
// sources, records each quote, and marks the sources it uses.
func (r *Ruleset) checkRuleSources(rule Rule, used map[string]bool) error {
	switch rule.Exposure {
	case ExposureVulnerable, ExposureResistant:
		if rule.ExposureBasis == nil {
			return errText("a vulnerable or resistant exposure needs an exposureBasis")
		}
	}
	if rule.ExposureBasis != nil {
		if err := r.checkQuote(*rule.ExposureBasis, "", true, used); err != nil {
			return errText("exposureBasis: " + err.Error())
		}
	}
	if len(rule.Ratings) > len(authorities) {
		return errText("ratings: at most one per authority")
	}
	seen := map[string]bool{}
	for _, rt := range rule.Ratings {
		if err := r.checkRating(rt, seen, used); err != nil {
			return errText("ratings: " + err.Error())
		}
	}
	return nil
}

func (r *Ruleset) checkRating(rt Rating, seen, used map[string]bool) error {
	_, known := authorityByID(rt.Authority)
	switch {
	case !known:
		return errText("authority is not one of the fixed authorities")
	case seen[rt.Authority]:
		return errText("an authority rates a rule once")
	case !classicalValues[rt.Classical]:
		return errText("unknown classical rating")
	case rt.Classical == ClassicalUnknown && len(rt.MissingFacts) == 0:
		return errText("an unknown rating names its missingFacts")
	case rt.Classical != ClassicalUnknown && len(rt.MissingFacts) > 0:
		return errText("only an unknown rating has missingFacts")
	case len(rt.Support) > maxSupport:
		return errText("support: wrong number of entries")
	case rt.Note != "" && !plainText(rt.Note, maxNoteLen):
		return errText("note must be at most 600 characters of plain text")
	}
	seen[rt.Authority] = true
	if err := checkCodes(rt.MissingFacts, 0, maxMissingFacts, func(c string) bool { return missingFacts[c] }); err != nil {
		return errText("missingFacts: " + err.Error())
	}
	// A draft can never decide a rating.
	if err := r.checkQuote(rt.Basis, rt.Authority, true, used); err != nil {
		return errText("basis: " + err.Error())
	}
	for _, q := range rt.Support {
		if err := r.checkQuote(q, rt.Authority, false, used); err != nil {
			return errText("support: " + err.Error())
		}
	}
	if u := rt.Until; u != nil {
		if !validDate(u.Date) {
			return errText("until: date must be a date like 2030-12-31")
		}
		if err := r.checkQuote(Quote{Source: u.Source, Section: u.Section, Quote: u.Quote}, rt.Authority, false, used); err != nil {
			return errText("until: " + err.Error())
		}
	}
	return nil
}

// checkQuote checks one quote: a known source (of the authority, when one
// is given; not a draft, when it decides), a section and the quoted text.
func (r *Ruleset) checkQuote(q Quote, authority string, decides bool, used map[string]bool) error {
	src, ok := r.sources[q.Source]
	switch {
	case !ok:
		return errText("names a source the ruleset does not list")
	case authority != "" && src.Authority != authority:
		return errText("quotes a source of another authority")
	case decides && src.Status == StatusDraft:
		return errText("a draft source cannot decide a rating or exposure")
	case !plainText(q.Section, maxSectionLen):
		return errText("section must be 1 to 80 characters of plain text")
	case !plainText(q.Quote, maxQuoteLen):
		return errText("quote must be 1 to 600 characters of plain text")
	}
	used[q.Source] = true
	r.quotes[quoteID(q.Source, q.Section, q.Quote)] = q
	return nil
}
