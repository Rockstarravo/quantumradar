// Package knowledge holds QuantumRadar's cryptographic rules: a versioned,
// data-only ruleset that maps evidence (a normalized algorithm or library,
// an optional purpose and an optional key-size band) to a quantum exposure
// and, per authority, a classical rating, each resting on a quoted sentence
// from a named publication.
//
// Rules are data. A ruleset is strict JSON (no duplicate keys, no unknown
// fields) whose predicates are exact matches on typed fields; it holds no
// expressions, patterns, templates or references that are fetched or run.
// Evidence a rule does not cover is assessed as unknown, never guessed.
//
// The baseline ruleset is embedded in the binaries and verified against its
// pinned digest, the SHA-256 of its RFC 8785 canonical form, when loaded.
// The format keeps the fields later signed distribution needs (schema
// version, release version and date, digest).
package knowledge

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

// SchemaVersion is the only ruleset schema this code reads.
const SchemaVersion = 3

// Limits on a ruleset, checked before and while it is read.
const (
	MaxBytes        = 1 << 20
	MaxRules        = 2000
	MaxAliases      = 4000
	maxReasonCodes  = 8
	maxMissingFacts = 4
	maxPurposes     = 4
	// A rule gives at most four recommendations, each naming at most
	// four algorithms to move to.
	maxRecommendations     = 4
	maxRecommendAlgorithms = 4
	maxKeyBits             = 1 << 16
)

// Exposure is the quantum exposure of a cryptographic use.
type Exposure string

// Exposures.
const (
	ExposureVulnerable    Exposure = "vulnerable"
	ExposureResistant     Exposure = "resistant"
	ExposureNotApplicable Exposure = "not_applicable"
	ExposureUnknown       Exposure = "unknown"
)

// Classical is the classical (non-quantum) standing of a use.
type Classical string

// Classical standings.
const (
	ClassicalAcceptable Classical = "acceptable"
	ClassicalDeprecated Classical = "deprecated"
	// ClassicalDisallowed: the source says it shall not be used.
	ClassicalDisallowed Classical = "disallowed"
	ClassicalBroken     Classical = "broken"
	ClassicalUnknown    Classical = "unknown"
)

// Subject kinds: a rule is about an algorithm or about a library.
const (
	KindAlgorithm = "algorithm"
	KindLibrary   = "library"
)

var (
	exposureValues  = map[Exposure]bool{ExposureVulnerable: true, ExposureResistant: true, ExposureNotApplicable: true, ExposureUnknown: true}
	classicalValues = map[Classical]bool{ClassicalAcceptable: true, ClassicalDeprecated: true, ClassicalDisallowed: true, ClassicalBroken: true, ClassicalUnknown: true}
	// Purposes are the wire purposes plus what rules assume by default,
	// and the directions some sources rate apart (signature generation and
	// verification, decryption), which the wire cannot carry yet.
	purposes = map[string]bool{
		"signature": true, "key_transport": true, "key_establishment": true, "authentication": true,
		"encryption": true, "hashing": true, "protocol": true, "other": true, "unknown": true,
		"signature_generation": true, "signature_verification": true, "decryption": true,
	}
	// recommendationCodes say what a recommendation asks for.
	recommendationCodes = map[string]bool{"replace_with": true, "prefer_for_long_term_secrecy": true}
	missingFacts        = map[string]bool{
		"algorithm": true, "keyBits": true, "purpose": true, "usage": true, "protocol_version": true,
		"key_exchange": true, "authentication": true,
	}
	namePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:/-]{0,63}$`)
	codePattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	idPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	releasePattern = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)
)

// ErrInvalid reports a ruleset that is not acceptable. Messages name the
// field at fault but never echo its content.
var ErrInvalid = errors.New("invalid ruleset")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Alias maps another spelling of an algorithm or library to its canonical
// name, the name rules use. KeyBits, for an algorithm alias whose name
// states its key size (aes128-ctr), is that size.
type Alias struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Canonical string `json:"canonical"`
	KeyBits   *int   `json:"keyBits,omitempty"`
}

// KeySizes lists the only key sizes an algorithm has. Evidence with any
// other size is not that algorithm as standardized, and is not rated.
type KeySizes struct {
	Algorithm string `json:"algorithm"`
	Bits      []int  `json:"bits"`
}

// KeyBits is a key-size band: AtLeast <= bits < Below. Either bound may be
// absent, not both.
type KeyBits struct {
	AtLeast *int `json:"atLeast,omitempty"`
	Below   *int `json:"below,omitempty"`
}

// DefaultPurposes are the purposes assumed, by artifact kind, when the
// evidence names none. Otherwise applies to every other kind.
type DefaultPurposes struct {
	Certificate []string `json:"certificate,omitempty"`
	PublicKey   []string `json:"public_key,omitempty"`
	Source      []string `json:"source,omitempty"`
	Otherwise   []string `json:"otherwise"`
}

// Recommendation says what to move to. Algorithms are canonical algorithm
// names of this ruleset that its rules rate acceptable and not vulnerable.
// Purpose, when set, limits it to uses with that purpose; KeyBits, when
// set, is the key size to use.
type Recommendation struct {
	Code       string   `json:"code"`
	Purpose    string   `json:"purpose,omitempty"`
	Algorithms []string `json:"algorithms"`
	KeyBits    *int     `json:"keyBits,omitempty"`
}

// Rule is one entry of a ruleset.
type Rule struct {
	ID        string   `json:"id"`
	Algorithm string   `json:"algorithm,omitempty"`
	Library   string   `json:"library,omitempty"`
	Purpose   string   `json:"purpose,omitempty"`
	KeyBits   *KeyBits `json:"keyBits,omitempty"`
	Exposure  Exposure `json:"exposure"`
	// ExposureBasis is the quote the exposure rests on, required when it
	// is vulnerable or resistant.
	ExposureBasis *Quote `json:"exposureBasis,omitempty"`
	// Ratings are the authorities' classical ratings, at most one each.
	// The strictest known one is the headline (Result.Classical).
	Ratings         []Rating        `json:"ratings"`
	DefaultPurposes DefaultPurposes `json:"defaultPurposes"`
	ReasonCodes     []string        `json:"reasonCodes"`
	MissingFacts    []string        `json:"missingFacts,omitempty"`
	// Recommendations are required when the rule rates a use vulnerable,
	// or its headline is deprecated, disallowed or broken.
	Recommendations []Recommendation `json:"recommendations,omitempty"`
}

// Headline is the rule's strictest known rating and the authority that
// gives it.
func (rule Rule) Headline() (Classical, string) { return headline(rule.Ratings) }

// needsAdvice reports whether the rule must say what to move to.
func (rule Rule) needsAdvice() bool {
	h, _ := rule.Headline()
	return rule.Exposure == ExposureVulnerable || h == ClassicalDeprecated || h == ClassicalDisallowed || h == ClassicalBroken
}

// document is the ruleset as written.
type document struct {
	SchemaVersion  int        `json:"schemaVersion"`
	ReleaseVersion string     `json:"releaseVersion"`
	ReleasedAt     string     `json:"releasedAt"`
	Aliases        []Alias    `json:"aliases"`
	Sources        []Source   `json:"sources"`
	KeySizes       []KeySizes `json:"keySizes,omitempty"`
	Rules          []Rule     `json:"rules"`
}

// Ruleset is a loaded, checked ruleset. It is immutable.
type Ruleset struct {
	releaseVersion string
	releasedAt     time.Time
	digest         [32]byte
	rules          []Rule
	aliasCount     int
	// canonical maps a folded name, per kind, to its canonical name.
	canonical map[string]map[string]string
	// bySubject holds each subject's rules, most specific first.
	bySubject map[string][]Rule
	// aliasBits maps a folded algorithm alias to the key size its name
	// states.
	aliasBits map[string]int64
	// keySizes maps a canonical algorithm to its only key sizes.
	keySizes map[string][]int64
	// sources maps a source id to its source; quotes maps a quote id to
	// its quote.
	sources map[string]Source
	quotes  map[string]Quote
}

// ReleaseVersion is the ruleset's release, such as 2026.12.0.
func (r *Ruleset) ReleaseVersion() string { return r.releaseVersion }

// ReleasedAt is when the release was made.
func (r *Ruleset) ReleasedAt() time.Time { return r.releasedAt }

// Digest is "sha256:" and the hex SHA-256 of the canonical ruleset.
func (r *Ruleset) Digest() string { return "sha256:" + hex.EncodeToString(r.digest[:]) }

// Counts are how many rules and aliases the ruleset holds.
func (r *Ruleset) Counts() (rules, aliases int) { return len(r.rules), r.aliasCount }

// Load reads and checks a ruleset. It never evaluates anything in it.
func Load(data []byte) (*Ruleset, error) {
	if len(data) > MaxBytes {
		return nil, invalid("ruleset is larger than %d bytes", MaxBytes)
	}
	parsed, err := contracts.Parse(data)
	if err != nil {
		return nil, invalid("not strict JSON")
	}
	var doc document
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, invalid("does not match the ruleset schema")
	}
	return build(doc, parsed.Digest)
}

func build(doc document, digest [32]byte) (*Ruleset, error) {
	if doc.SchemaVersion != SchemaVersion {
		return nil, invalid("schema version %d is not supported", doc.SchemaVersion)
	}
	if !releasePattern.MatchString(doc.ReleaseVersion) {
		return nil, invalid("releaseVersion must look like 2026.12.0")
	}
	released, err := time.Parse(time.RFC3339, doc.ReleasedAt)
	if err != nil || released.Location() != time.UTC || doc.ReleasedAt != released.Format(time.RFC3339) {
		return nil, invalid("releasedAt must be an RFC 3339 UTC time like 2026-12-13T00:00:00Z")
	}
	if len(doc.Rules) == 0 || len(doc.Rules) > MaxRules || len(doc.Aliases) > MaxAliases || len(doc.Sources) > maxSources {
		return nil, invalid("a ruleset holds 1 to %d rules, at most %d aliases and at most %d sources", MaxRules, MaxAliases, maxSources)
	}
	r := &Ruleset{releaseVersion: doc.ReleaseVersion, releasedAt: released, digest: digest,
		rules: doc.Rules, aliasCount: len(doc.Aliases)}
	if err := r.index(doc); err != nil {
		return nil, err
	}
	return r, nil
}
