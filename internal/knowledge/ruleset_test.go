package knowledge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	nist  = "https://csrc.nist.gov/pubs/ir/8547/final"
	draft = "https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd"
	bcp   = "https://www.rfc-editor.org/rfc/rfc8996.html"
)

// toMLDSA is the fixture's recommendation: every vulnerable, deprecated,
// disallowed or broken headline needs one.
func toMLDSA() []any {
	return []any{map[string]any{"code": "replace_with", "algorithms": []any{"ML-DSA"}}}
}

func quote(source, section, text string) map[string]any {
	return map[string]any{"source": source, "section": section, "quote": text}
}

func source(id, authority, url, status, category string) map[string]any {
	return map[string]any{"id": id, "authority": authority, "title": "A publication", "url": url,
		"status": status, "category": category, "checkedOn": "2026-12-15"}
}

func rating(authority, classical, src string) map[string]any {
	return map[string]any{"authority": authority, "classical": classical, "basis": quote(src, "Table 2", "Deprecated after 2030")}
}

// fixture is a small valid ruleset as plain data, so a test can damage
// one field and expect exactly that refusal. rsa-small is rated by NIST
// (deprecated, with a dated note from a draft) and by the IETF
// (disallowed), so its headline is the IETF's.
func fixture() map[string]any {
	small := rule("rsa-small", "RSA", map[string]any{"below": 2048}, "not_applicable", "deprecated")
	nistSmall := small["ratings"].([]any)[0].(map[string]any)
	nistSmall["until"] = map[string]any{"date": "2030-12-31", "source": "nist-sp-800-131a-r3", "section": "Table 4", "quote": "Deprecated through 2030"}
	small["ratings"] = append(small["ratings"].([]any), rating("IETF", "disallowed", "rfc-8996"))
	return map[string]any{
		"schemaVersion":  3,
		"releaseVersion": "2026.12.0",
		"releasedAt":     "2026-12-13T00:00:00Z",
		"sources": []any{
			source("nist-ir-8547", "NIST", nist, "final", "IR"),
			source("nist-sp-800-131a-r3", "NIST", draft, "draft", "SP"),
			source("rfc-8996", "IETF", bcp, "final", "BCP"),
		},
		"aliases": []any{
			map[string]any{"kind": "algorithm", "name": "rsaEncryption", "canonical": "RSA"},
		},
		"rules": []any{
			small,
			rule("rsa-large", "RSA", map[string]any{"atLeast": 2048}, "vulnerable", "acceptable"),
			map[string]any{"id": "rsa-signing", "algorithm": "RSA", "purpose": "signature",
				"keyBits": map[string]any{"atLeast": 2048}, "exposure": "vulnerable",
				"exposureBasis":   quote("nist-ir-8547", "Table 2", "Disallowed after 2035"),
				"ratings":         []any{rating("NIST", "acceptable", "nist-ir-8547")},
				"defaultPurposes": map[string]any{"otherwise": []any{"signature"}},
				"reasonCodes":     []any{"shor_vulnerable"}, "recommendations": toMLDSA()},
			map[string]any{"id": "openssl", "library": "OpenSSL", "exposure": "unknown",
				"defaultPurposes": map[string]any{"otherwise": []any{"unknown"}},
				"reasonCodes":     []any{"library_presence_only"}, "missingFacts": []any{"usage"}},
			rule("ml-dsa", "ML-DSA", nil, "resistant", "acceptable"),
		},
	}
}

// rule builds an algorithm rule rated by NIST alone, quoting IR 8547;
// classical "unknown" gives it no rating.
func rule(id, algorithm string, bits map[string]any, exposure, classical string) map[string]any {
	r := map[string]any{"id": id, "algorithm": algorithm, "exposure": exposure,
		"defaultPurposes": map[string]any{"certificate": []any{"signature", "key_transport"}, "otherwise": []any{"unknown"}},
		"reasonCodes":     []any{"shor_vulnerable"}}
	if exposure == "vulnerable" || exposure == "resistant" {
		r["exposureBasis"] = quote("nist-ir-8547", "Sec. 4.1.3", "Category 1 security")
	}
	if classical != "unknown" {
		r["ratings"] = []any{rating("NIST", classical, "nist-ir-8547")}
	}
	if bits != nil {
		r["keyBits"] = bits
	}
	if exposure == "vulnerable" || (classical != "acceptable" && classical != "unknown") {
		r["recommendations"] = toMLDSA()
	}
	return r
}

func encode(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rules(doc map[string]any) []any                  { return doc["rules"].([]any) }
func ruleAt(doc map[string]any, i int) map[string]any { return rules(doc)[i].(map[string]any) }

func TestFixtureLoads(t *testing.T) {
	r, err := Load(encode(t, fixture()))
	if err != nil {
		t.Fatal(err)
	}
	if n, a := r.Counts(); n != 5 || a != 1 || r.ReleaseVersion() != "2026.12.0" || r.ReleasedAt().Year() != 2026 {
		t.Fatalf("%d rules %d aliases %s %s", n, a, r.ReleaseVersion(), r.ReleasedAt())
	}
	if !strings.HasPrefix(r.Digest(), "sha256:") || len(r.Digest()) != 71 {
		t.Fatalf("digest %q", r.Digest())
	}
}

func TestLoadRefuses(t *testing.T) {
	cases := map[string]func(map[string]any){
		"schema version":           func(d map[string]any) { d["schemaVersion"] = 2 },
		"release version":          func(d map[string]any) { d["releaseVersion"] = "latest" },
		"long release version":     func(d map[string]any) { d["releaseVersion"] = "2026.12." + strings.Repeat("1", 40) },
		"release time not UTC":     func(d map[string]any) { d["releasedAt"] = "2026-12-13T00:00:00+01:00" },
		"release time not RFC3339": func(d map[string]any) { d["releasedAt"] = "13 Dec 2026" },
		"release time fractional":  func(d map[string]any) { d["releasedAt"] = "2026-12-13T00:00:00.5Z" },
		"unknown top-level field":  func(d map[string]any) { d["signature"] = "x" },
		"unknown rule field":       func(d map[string]any) { ruleAt(d, 0)["when"] = "x" },
		"no rules":                 func(d map[string]any) { d["rules"] = []any{} },
		"too many rules": func(d map[string]any) {
			list := make([]any, MaxRules+1)
			for i := range list {
				list[i] = rule(fmt.Sprintf("r%d", i), fmt.Sprintf("A%d", i), nil, "resistant", "acceptable")
			}
			d["rules"] = list
		},
		"too many aliases": func(d map[string]any) {
			list := make([]any, MaxAliases+1)
			for i := range list {
				list[i] = map[string]any{"kind": "algorithm", "name": fmt.Sprintf("x%d", i), "canonical": "RSA"}
			}
			d["aliases"] = list
		},
		"key sizes for an algorithm no rule uses": func(d map[string]any) {
			d["keySizes"] = []any{map[string]any{"algorithm": "AES", "bits": []any{128}}}
		},
		"key sizes listed twice": func(d map[string]any) {
			d["keySizes"] = []any{map[string]any{"algorithm": "RSA", "bits": []any{2048}}, map[string]any{"algorithm": "RSA", "bits": []any{4096}}}
		},
		"no key sizes": func(d map[string]any) { d["keySizes"] = []any{map[string]any{"algorithm": "RSA", "bits": []any{}}} },
		"key sizes decreasing": func(d map[string]any) {
			d["keySizes"] = []any{map[string]any{"algorithm": "RSA", "bits": []any{4096, 2048}}}
		},
		"key size zero": func(d map[string]any) { d["keySizes"] = []any{map[string]any{"algorithm": "RSA", "bits": []any{0}}} },
		"key size too large": func(d map[string]any) {
			d["keySizes"] = []any{map[string]any{"algorithm": "RSA", "bits": []any{70000}}}
		},
		"too many key sizes": func(d map[string]any) {
			d["keySizes"] = []any{map[string]any{"algorithm": "RSA", "bits": []any{1, 2, 3, 4, 5, 6, 7, 8, 9}}}
		},
		"too many key size lists": func(d map[string]any) {
			list := make([]any, 65)
			for i := range list {
				list[i] = map[string]any{"algorithm": "RSA", "bits": []any{2048}}
			}
			d["keySizes"] = list
		},
		"alias key size zero": func(d map[string]any) { d["aliases"].([]any)[0].(map[string]any)["keyBits"] = 0 },
		"alias key size not a size of the algorithm": func(d map[string]any) {
			d["keySizes"] = []any{map[string]any{"algorithm": "RSA", "bits": []any{2048, 4096}}}
			d["aliases"].([]any)[0].(map[string]any)["keyBits"] = 3072
		},
		"library alias with a key size": func(d map[string]any) {
			d["aliases"] = []any{map[string]any{"kind": "library", "name": "libssl", "canonical": "OpenSSL", "keyBits": 128}}
		},
		"bad id":                  func(d map[string]any) { ruleAt(d, 0)["id"] = "RSA Small" },
		"duplicate id":            func(d map[string]any) { ruleAt(d, 1)["id"] = "rsa-small" },
		"algorithm and library":   func(d map[string]any) { ruleAt(d, 0)["library"] = "OpenSSL" },
		"no subject":              func(d map[string]any) { delete(ruleAt(d, 0), "algorithm") },
		"template in a name":      func(d map[string]any) { ruleAt(d, 0)["algorithm"] = "${RSA}" },
		"shell in a name":         func(d map[string]any) { ruleAt(d, 0)["algorithm"] = "$(id)" },
		"regex in a name":         func(d map[string]any) { ruleAt(d, 0)["algorithm"] = "RSA.*" },
		"expression in a reason":  func(d map[string]any) { ruleAt(d, 0)["reasonCodes"] = []any{"bits < 2048"} },
		"unknown purpose":         func(d map[string]any) { ruleAt(d, 2)["purpose"] = "anything" },
		"library with a purpose":  func(d map[string]any) { ruleAt(d, 3)["purpose"] = "signature" },
		"library with a key size": func(d map[string]any) { ruleAt(d, 3)["keyBits"] = map[string]any{"below": 10} },
		"unknown exposure":        func(d map[string]any) { ruleAt(d, 0)["exposure"] = "safe" },
		"unknown classical":       func(d map[string]any) { ratingAt(d, 0, 0)["classical"] = "fine" },
		"old classical field":     func(d map[string]any) { ruleAt(d, 0)["classical"] = "deprecated" },
		"old citations field":     func(d map[string]any) { ruleAt(d, 0)["citations"] = []any{nist} },
		"empty band":              func(d map[string]any) { ruleAt(d, 0)["keyBits"] = map[string]any{} },
		"inverted band":           func(d map[string]any) { ruleAt(d, 0)["keyBits"] = map[string]any{"atLeast": 10, "below": 10} },
		"band too large":          func(d map[string]any) { ruleAt(d, 0)["keyBits"] = map[string]any{"below": 70000} },
		"band zero":               func(d map[string]any) { ruleAt(d, 0)["keyBits"] = map[string]any{"atLeast": 0} },
		"fractional band":         func(d map[string]any) { ruleAt(d, 0)["keyBits"] = map[string]any{"below": 2048.5} },
		"no default purpose":      func(d map[string]any) { ruleAt(d, 0)["defaultPurposes"] = map[string]any{} },
		"bad default purpose":     func(d map[string]any) { ruleAt(d, 0)["defaultPurposes"] = map[string]any{"otherwise": []any{"x"}} },
		"repeated default purpose": func(d map[string]any) {
			ruleAt(d, 0)["defaultPurposes"] = map[string]any{"otherwise": []any{"unknown", "unknown"}}
		},
		"bad certificate default": func(d map[string]any) {
			ruleAt(d, 0)["defaultPurposes"] = map[string]any{"certificate": []any{"x"}, "otherwise": []any{"unknown"}}
		},
		"no reason":       func(d map[string]any) { ruleAt(d, 0)["reasonCodes"] = []any{} },
		"repeated reason": func(d map[string]any) { ruleAt(d, 0)["reasonCodes"] = []any{"a", "a"} },
		"too many reasons": func(d map[string]any) {
			ruleAt(d, 0)["reasonCodes"] = []any{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
		},
		"unknown missing fact": func(d map[string]any) { ruleAt(d, 0)["missingFacts"] = []any{"weather"} },
		"overlapping bands": func(d map[string]any) {
			ruleAt(d, 1)["keyBits"] = map[string]any{"atLeast": 1024}
		},
		"two unbanded rules": func(d map[string]any) {
			delete(ruleAt(d, 0), "keyBits")
			delete(ruleAt(d, 1), "keyBits")
		},
		"names differing by case": func(d map[string]any) { ruleAt(d, 1)["algorithm"] = "rsa" },
		"alias of a rule name":    func(d map[string]any) { d["aliases"] = []any{alias("algorithm", "rsa", "RSA")} },
		"alias kind":              func(d map[string]any) { d["aliases"] = []any{alias("protocol", "x", "RSA")} },
		"alias name":              func(d map[string]any) { d["aliases"] = []any{alias("algorithm", "a b", "RSA")} },
		"alias to nothing":        func(d map[string]any) { d["aliases"] = []any{alias("algorithm", "x", "DSA")} },
		"alias to other case":     func(d map[string]any) { d["aliases"] = []any{alias("algorithm", "x", "rsa")} },
		"alias across kinds":      func(d map[string]any) { d["aliases"] = []any{alias("library", "x", "RSA")} },
		"alias twice": func(d map[string]any) {
			d["aliases"] = []any{alias("algorithm", "x", "RSA"), alias("algorithm", "X", "RSA")}
		},
		"alias chain": func(d map[string]any) {
			d["aliases"] = []any{alias("algorithm", "x", "RSA"), alias("algorithm", "y", "x")}
		},
		"alias cycle": func(d map[string]any) {
			d["aliases"] = []any{alias("algorithm", "x", "y"), alias("algorithm", "y", "x")}
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			doc := fixture()
			damage(doc)
			r, err := Load(encode(t, doc))
			t.Log(err)
			if r != nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("loaded: %v", err)
			}
		})
	}
}

func ratingAt(d map[string]any, rule, i int) map[string]any {
	return ruleAt(d, rule)["ratings"].([]any)[i].(map[string]any)
}

func sourceAt(d map[string]any, i int) map[string]any {
	return d["sources"].([]any)[i].(map[string]any)
}

func alias(kind, name, canonical string) map[string]any {
	return map[string]any{"kind": kind, "name": name, "canonical": canonical}
}

func TestLoadRefusesUnstrictJSON(t *testing.T) {
	good := encode(t, fixture())
	cases := map[string][]byte{
		"duplicate key": bytes.Replace(good, []byte(`{"aliases"`), []byte(`{"schemaVersion":3,"aliases"`), 1),
		"trailing data": append(slices.Clone(good), []byte(`{}`)...),
		"not an object": []byte(`[]`),
		"empty":         nil,
		"too deep":      []byte(strings.Repeat("[", 40) + strings.Repeat("]", 40)),
		"too large":     append(slices.Clone(good), bytes.Repeat([]byte(" "), MaxBytes)...),
		"wrong type":    bytes.Replace(good, []byte(`"schemaVersion":3`), []byte(`"schemaVersion":"3"`), 1),
		"invalid UTF-8": bytes.Replace(good, []byte("rsaEncryption"), []byte("rsa\xffEncryption"), 1),
		"null rules":    bytes.Replace(good, []byte(`"rules":[`), []byte(`"rules":null,"x":[`), 1),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := Load(data)
			t.Log(err)
			if r != nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("loaded: %v", err)
			}
		})
	}
}

func TestPrecedence(t *testing.T) {
	r, err := Load(encode(t, fixture()))
	if err != nil {
		t.Fatal(err)
	}
	bits := func(n int64) *int64 { return &n }
	str := func(s string) *string { return &s }
	cases := []struct {
		name string
		e    Evidence
		rule string
		why  string
	}{
		{"purpose beats band", Evidence{Algorithm: str("RSA"), Purpose: str("signature"), KeyBits: bits(4096)}, "rsa-signing", ""},
		{"band applies without purpose", Evidence{Algorithm: str("RSA"), KeyBits: bits(4096)}, "rsa-large", ""},
		{"other purpose falls to band", Evidence{Algorithm: str("RSA"), Purpose: str("encryption"), KeyBits: bits(4096)}, "rsa-large", ""},
		{"small band", Evidence{Algorithm: str("rsaencryption"), KeyBits: bits(1024)}, "rsa-small", ""},
		{"band edge", Evidence{Algorithm: str("RSA"), KeyBits: bits(2047)}, "rsa-small", ""},
		{"no size", Evidence{Algorithm: str("RSA")}, "", ReasonNoRuleForTheseFacts},
		{"purpose but no size", Evidence{Algorithm: str("RSA"), Purpose: str("signature")}, "", ReasonNoRuleForTheseFacts},
		{"algorithm before library", Evidence{Algorithm: str("RSA"), Library: str("OpenSSL"), KeyBits: bits(2048)}, "rsa-large", ""},
		{"library", Evidence{Library: str("openssl")}, "openssl", ""},
		{"unknown algorithm", Evidence{Algorithm: str("Kyber"), Library: str("OpenSSL")}, "", ReasonUnrecognizedAlgorithm},
		{"unknown library", Evidence{Library: str("left-pad")}, "", ReasonUnrecognizedLibrary},
		{"nothing", Evidence{Algorithm: str(""), Library: str("")}, "", ReasonNoSubject},
	}
	for _, c := range cases {
		got := r.Lookup(c.e)
		if got.RuleID != c.rule || (c.rule == "" && (got.Exposure != ExposureUnknown || got.Classical != ClassicalUnknown ||
			!slices.Equal(got.ReasonCodes, []string{c.why}) || len(got.MissingFacts) != 1)) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	missing := func(e Evidence) string { return r.Lookup(e).MissingFacts[0] }
	if missing(Evidence{Algorithm: str("RSA")}) != "keyBits" || missing(Evidence{Algorithm: str("x")}) != "algorithm" ||
		missing(Evidence{Library: str("x")}) != "usage" {
		t.Error("missing facts name the wrong fact")
	}
	if got := r.Lookup(Evidence{Algorithm: str("rsa"), KeyBits: bits(1)}); got.Name != "RSA" || got.Kind != KindAlgorithm {
		t.Errorf("canonical name %q %q", got.Kind, got.Name)
	}
}

// A result is the caller's: changing it never changes the ruleset.
func TestResultsAreCopies(t *testing.T) {
	r, err := Load(encode(t, fixture()))
	if err != nil {
		t.Fatal(err)
	}
	rsa, size := "RSA", int64(4096)
	e := Evidence{ArtifactKind: "certificate", Algorithm: &rsa, KeyBits: &size}
	first := r.Lookup(e)
	first.ReasonCodes[0], first.Citations[0], first.Purposes[0] = "x", "x", "x"
	if again := r.Lookup(e); again.ReasonCodes[0] == "x" || again.Citations[0] == "x" || again.Purposes[0] == "x" {
		t.Fatal("a result shares the ruleset's slices")
	}
}

func TestPinnedDigest(t *testing.T) {
	r, err := loadPinned(baselineJSON, baselineDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadPinned(baselineJSON, strings.Repeat("0", 64)); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("a wrong pin was accepted: %v", err)
	}
	if _, err := loadPinned([]byte("{}"), baselineDigest); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an invalid embedded ruleset was accepted: %v", err)
	}
	b, err := Baseline()
	if err != nil || b.Digest() != r.Digest() || b.Digest() != "sha256:"+strings.TrimSpace(baselineDigest) {
		t.Fatalf("baseline %v", err)
	}
}

func TestNames(t *testing.T) {
	r, err := Load(encode(t, fixture()))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Names(KindAlgorithm); !slices.Equal(got, []string{"ml-dsa", "rsa", "rsaencryption"}) {
		t.Errorf("algorithms %v", got)
	}
	if got := r.Names(KindLibrary); !slices.Equal(got, []string{"openssl"}) {
		t.Errorf("libraries %v", got)
	}
}

// Every cap admits its own value: the limits are inclusive.
func TestLoadAcceptsTheLimits(t *testing.T) {
	cases := map[string]func(map[string]any){
		"longest release version": func(d map[string]any) { d["releaseVersion"] = "9999.9999.9999" },
		"most rules": func(d map[string]any) {
			list := make([]any, MaxRules)
			for i := range list {
				list[i] = rule(fmt.Sprintf("r%d", i), fmt.Sprintf("A%d", i), nil, "resistant", "acceptable")
			}
			d["rules"] = list
			d["aliases"] = []any{}
			d["sources"] = d["sources"].([]any)[:1]
		},
		"most aliases": func(d map[string]any) {
			list := make([]any, MaxAliases)
			for i := range list {
				list[i] = alias("algorithm", fmt.Sprintf("x%d", i), "RSA")
			}
			d["aliases"] = list
		},
		"smallest and largest key sizes": func(d map[string]any) {
			ruleAt(d, 0)["keyBits"] = map[string]any{"atLeast": 1, "below": 2048}
			ruleAt(d, 1)["keyBits"] = map[string]any{"atLeast": 2048, "below": maxKeyBits}
		},
		"most reasons": func(d map[string]any) {
			ruleAt(d, 0)["reasonCodes"] = []any{"a", "b", "c", "d", "e", "f", "g", "h"}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			doc := fixture()
			change(doc)
			if _, err := Load(encode(t, doc)); err != nil {
				t.Fatal(err)
			}
		})
	}
	data := encode(t, fixture())
	data = append(data, bytes.Repeat([]byte(" "), MaxBytes-len(data))...)
	if _, err := Load(data); err != nil {
		t.Fatalf("a ruleset of exactly MaxBytes: %v", err)
	}
}

// A band's upper bound is exclusive: a key of exactly that size is not in it.
func TestBandUpperBoundIsExclusive(t *testing.T) {
	doc := fixture()
	doc["rules"] = []any{ruleAt(doc, 0), ruleAt(doc, 4)} // rsa-small (below 2048) and its target
	r, err := Load(encode(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	rsa := "RSA"
	for bits, want := range map[int64]string{2047: "rsa-small", 2048: ""} {
		if got := r.Lookup(Evidence{Algorithm: &rsa, KeyBits: &bits}); got.RuleID != want {
			t.Errorf("%d bits: %q", bits, got.RuleID)
		}
	}
}

// An alias that states its key size gives it, and listed sizes are the
// only ones rated.
func TestAliasKeySizesAndListedSizes(t *testing.T) {
	d := fixture()
	d["keySizes"] = []any{map[string]any{"algorithm": "RSA", "bits": []any{2048, 4096}}}
	d["aliases"] = []any{map[string]any{"kind": "algorithm", "name": "rsa4096", "canonical": "RSA", "keyBits": 4096}}
	r, err := Load(encode(t, d))
	if err != nil {
		t.Fatal(err)
	}
	name := "rsa4096"
	got := r.Lookup(Evidence{Algorithm: &name})
	if got.RuleID != "rsa-large" || got.KeyBits == nil || *got.KeyBits != 4096 || !got.KeyBitsFromName {
		t.Fatalf("%+v", got)
	}
	rsa, odd := "RSA", int64(3072)
	if got := r.Lookup(Evidence{Algorithm: &rsa, KeyBits: &odd}); got.RuleID != "" || got.ReasonCodes[0] != ReasonUnsupportedKeySize {
		t.Fatalf("%+v", got)
	}
}
