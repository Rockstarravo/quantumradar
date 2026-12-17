// Package golden holds the reviewed golden answers (manifest.json): for
// each rule, a piece of evidence, a host context and the answer the
// standards and the owner's Policy v1 give. The expected values are written
// by hand from the cited sources and reviewed by the owner; they are never
// generated from the code under test. Tests at every layer (rules and
// policy, detectors, ingest and worker through the HTTP API, and the
// browser) check the product against them.
package golden

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

//go:embed manifest.json
var manifestJSON []byte

// Manifest is the reviewed set of golden cases.
type Manifest struct {
	ManifestVersion int                `json:"manifestVersion"`
	About           string             `json:"about"`
	Contexts        map[string]Context `json:"contexts"`
	Cases           []Case             `json:"cases"`
}

// Context is a host context as an operator would describe it. A nil
// ConfidentialityYears means not known.
type Context struct {
	Sensitivity          string `json:"sensitivity"`
	ConfidentialityYears *int   `json:"confidentialityYears"`
	Exposure             string `json:"exposure"`
	Criticality          string `json:"criticality"`
}

// Case is one golden case.
type Case struct {
	ID       string   `json:"id"`
	Rule     string   `json:"rule"`
	Why      string   `json:"why"`
	Sources  []string `json:"sources"`
	Context  string   `json:"context"`
	Evidence Evidence `json:"evidence"`
	// Fixture, when set, names the file and line of testdata/repo from
	// which a detector must report exactly this evidence.
	Fixture *Fixture `json:"fixture,omitempty"`
	// EngineOnly, when set, says why the evidence cannot travel the
	// collector wire; such a case is checked at the engine only.
	EngineOnly string `json:"engineOnly,omitempty"`
	Expect     Expect `json:"expect"`
}

// Evidence is what a collector reports: the artifact kind and the wire's
// facts.
type Evidence struct {
	Kind      string `json:"kind"`
	Algorithm string `json:"algorithm,omitempty"`
	Library   string `json:"library,omitempty"`
	Purpose   string `json:"purpose,omitempty"`
	KeyBits   *int64 `json:"keyBits,omitempty"`
}

// Fixture is a place in testdata/repo.
type Fixture struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// Expect is the reviewed answer. Advice, missing facts and assumed facts
// are compared as sets: their order is presentation, not substance.
type Expect struct {
	RuleID          string   `json:"ruleId"`
	Exposure        string   `json:"exposure"`
	Classical       string   `json:"classical"`
	Tier            string   `json:"tier"`
	Purposes        []string `json:"purposes"`
	PurposesAssumed bool     `json:"purposesAssumed"`
	KeyBits         *int64   `json:"keyBits"`
	KeyBitsFromName bool     `json:"keyBitsFromName"`
	Advice          []Advice `json:"advice"`
	MissingFacts    []string `json:"missingFacts"`
	AssumedFacts    []string `json:"assumedFacts"`
	// Headline is the authority whose rating sets the headline, or
	// "none" when no authority rates the case.
	Headline string `json:"headline"`
	// Ratings are every authority's own rating, compared as a set.
	Ratings []RatingExpect `json:"ratings"`
	// ReasonsInclude are reason codes the answer must give; it may give
	// others.
	ReasonsInclude []string `json:"reasonsInclude"`
}

// RatingExpect is one authority's expected rating.
type RatingExpect struct {
	Authority string `json:"authority"`
	Classical string `json:"classical"`
}

// NoHeadline is Expect.Headline when no authority rates the case.
const NoHeadline = "none"

// Advice is one recommendation.
type Advice struct {
	Code       string   `json:"code"`
	Purpose    string   `json:"purpose,omitempty"`
	Algorithms []string `json:"algorithms"`
	KeyBits    *int     `json:"keyBits,omitempty"`
}

// ErrInvalid reports a manifest that breaks its own rules.
var ErrInvalid = errors.New("invalid golden manifest")

// Load returns the embedded manifest, checked.
func Load() (Manifest, error) { return Parse(manifestJSON) }

var (
	idPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,96}$`)
	kinds        = []string{"certificate", "public_key", "package", "library", "config", "source", "manifest"}
	wirePurposes = []string{"", "signature", "key_establishment", "encryption", "digest", "authentication", "other"}
	// enginePurposes are purposes the rules know but the wire does not
	// carry: a case using one is engine-only.
	enginePurposes = []string{"signature_generation", "signature_verification", "decryption"}
	tiers          = []string{"high", "medium", "low", "unknown"}
)

// Parse decodes a manifest strictly and checks it: unknown fields, unique
// case IDs, known contexts, wire-valid evidence (or a reason it is not),
// and complete expectations.
func Parse(data []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || dec.More() {
		return Manifest{}, fmt.Errorf("%w: not a manifest", ErrInvalid)
	}
	if m.ManifestVersion != 1 || len(m.Cases) == 0 || len(m.Contexts) == 0 {
		return Manifest{}, fmt.Errorf("%w: version, contexts or cases", ErrInvalid)
	}
	seen := map[string]bool{}
	for _, c := range m.Cases {
		if err := check(m, c); err != nil {
			return Manifest{}, fmt.Errorf("%w: case %q: %w", ErrInvalid, c.ID, err)
		}
		if seen[c.ID] {
			return Manifest{}, fmt.Errorf("%w: case %q twice", ErrInvalid, c.ID)
		}
		seen[c.ID] = true
	}
	return m, nil
}

func check(m Manifest, c Case) error {
	e, x := c.Evidence, c.Expect
	switch {
	case !idPattern.MatchString(c.ID):
		return errors.New("id")
	case c.Why == "" || len(c.Sources) == 0:
		return errors.New("why and sources are required")
	case c.Rule != x.RuleID:
		return errors.New("rule and expect.ruleId differ")
	case !slices.Contains(kinds, e.Kind) || !slices.Contains(slices.Concat(wirePurposes, enginePurposes), e.Purpose):
		return errors.New("evidence kind or purpose")
	case (e.Algorithm == "") == (e.Library == ""):
		return errors.New("evidence needs exactly one of algorithm and library")
	case !slices.Contains(tiers, x.Tier) || x.Exposure == "" || x.Classical == "" || len(x.Purposes) == 0:
		return errors.New("expect is incomplete")
	case x.Advice == nil || x.MissingFacts == nil || x.AssumedFacts == nil || x.Ratings == nil || x.ReasonsInclude == nil:
		return errors.New("expect lists advice, missingFacts, assumedFacts, ratings and reasonsInclude, even when empty")
	case x.Headline == "":
		return errors.New("expect names the headline authority, or none")
	case c.Fixture != nil && (c.Fixture.File == "" || c.Fixture.Line < 1 || c.Context != FixtureContext):
		return errors.New("a fixture needs a file, a line and the fixture context")
	}
	if _, ok := m.Contexts[c.Context]; !ok {
		return errors.New("unknown context")
	}
	// A case either travels the wire or says why it cannot.
	wire := (e.Algorithm == "" || tokenPattern.MatchString(e.Algorithm)) && slices.Contains(wirePurposes, e.Purpose)
	if wire == (c.EngineOnly != "") {
		return errors.New("engineOnly must be set exactly when the evidence cannot travel the wire")
	}
	return nil
}

// FixtureContext is the context of every fixture case: the browser test
// describes its one host this way.
const FixtureContext = "internal-10y"
