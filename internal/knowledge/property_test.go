package knowledge

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"testing"
)

// The digest is of the canonical form: any spelling of the same document,
// in any key order and spacing, has the same digest and the same answers.
func TestDigestIgnoresSpelling(t *testing.T) {
	var doc any
	if err := json.Unmarshal(baselineJSON, &doc); err != nil {
		t.Fatal(err)
	}
	base, err := Load(baselineJSON)
	if err != nil {
		t.Fatal(err)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, baselineJSON, "", "\t\t"); err != nil {
		t.Fatal(err)
	}
	compact := encode(t, doc) // map keys come out sorted, not as written
	for _, data := range [][]byte{indented.Bytes(), compact} {
		r, err := Load(data)
		if err != nil {
			t.Fatal(err)
		}
		if r.Digest() != base.Digest() || !reflect.DeepEqual(r.bySubject, base.bySubject) {
			t.Fatal("a reformatted ruleset reads differently")
		}
	}
}

// Rule order in the file never changes an answer: precedence comes from
// the rules, not their position.
func TestRuleOrderDoesNotMatter(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(baselineJSON, &doc); err != nil {
		t.Fatal(err)
	}
	base, err := Load(baselineJSON)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	list := doc["rules"].([]any)
	for range 20 {
		rng.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
		r, err := Load(encode(t, doc))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r.bySubject, base.bySubject) || !reflect.DeepEqual(r.canonical, base.canonical) {
			t.Fatal("rule order changed the index")
		}
		if r.Digest() == base.Digest() {
			t.Fatal("a different document has the same digest")
		}
	}
}

// Lookup is a pure function of the evidence, and its answer is always one
// of the allowed values, whatever the input.
func TestLookupIsTotal(t *testing.T) {
	r, err := Load(baselineJSON)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(3, 4))
	names := []string{"", "RSA", "rsa", "ECDSA", "ec", "DSA", "DH", "AES", "OpenSSL", "x", "TLS", "\x00", "ＲＳＡ"}
	purposes := []string{"", "signature", "key_establishment", "encryption", "nonsense"}
	kinds := []string{"", "certificate", "public_key", "source", "config", "package"}
	pick := func(list []string) *string {
		if rng.IntN(4) == 0 {
			return nil
		}
		s := list[rng.IntN(len(list))]
		return &s
	}
	for range 5000 {
		var bits *int64
		if rng.IntN(3) > 0 {
			b := rng.Int64N(1<<17) - 1<<10
			bits = &b
		}
		e := Evidence{ArtifactKind: kinds[rng.IntN(len(kinds))], Algorithm: pick(names), Library: pick(names),
			Purpose: pick(purposes), KeyBits: bits}
		got := r.Lookup(e)
		if !reflect.DeepEqual(got, r.Lookup(e)) {
			t.Fatal("lookup is not deterministic")
		}
		if !exposureValues[got.Exposure] || !classicalValues[got.Classical] || len(got.ReasonCodes) == 0 || len(got.Purposes) == 0 {
			t.Fatalf("%+v gave %+v", e, got)
		}
		if got.RuleID == "" && (got.Exposure != ExposureUnknown || got.Classical != ClassicalUnknown || len(got.Citations) > 0) {
			t.Fatalf("a fallback answered with a classification: %+v", got)
		}
	}
}
