package knowledge

import (
	"errors"
	"slices"
	"testing"
)

func recommend(code string, purpose string, bits int, algorithms ...string) map[string]any {
	r := map[string]any{"code": code, "algorithms": toAny(algorithms)}
	if purpose != "" {
		r["purpose"] = purpose
	}
	if bits != 0 {
		r["keyBits"] = bits
	}
	return r
}

func toAny(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

func TestLoadRefusesBadRecommendations(t *testing.T) {
	set := func(i int, recs ...any) func(map[string]any) {
		return func(d map[string]any) { ruleAt(d, i)["recommendations"] = recs }
	}
	cases := map[string]func(map[string]any){
		"vulnerable without one": func(d map[string]any) { delete(ruleAt(d, 1), "recommendations") },
		"deprecated without one": func(d map[string]any) { delete(ruleAt(d, 0), "recommendations") },
		"broken without one": func(d map[string]any) {
			ruleAt(d, 4)["classical"] = "broken"
		},
		"on a library":           set(3, recommend("replace_with", "", 0, "ML-DSA")),
		"too many":               set(0, recommend("replace_with", "", 0, "ML-DSA"), recommend("replace_with", "", 0, "ML-DSA"), recommend("replace_with", "", 0, "ML-DSA"), recommend("replace_with", "", 0, "ML-DSA"), recommend("replace_with", "", 0, "ML-DSA")),
		"unknown code":           set(0, recommend("upgrade_now", "", 0, "ML-DSA")),
		"unknown purpose":        set(0, recommend("replace_with", "anything", 0, "ML-DSA")),
		"purpose unknown":        set(0, recommend("replace_with", "unknown", 0, "ML-DSA")),
		"key size zero":          set(0, recommend("replace_with", "", -1, "ML-DSA")),
		"key size too large":     set(0, recommend("replace_with", "", maxKeyBits+1, "ML-DSA")),
		"no algorithm":           set(0, recommend("replace_with", "", 0)),
		"too many algorithms":    set(0, recommend("replace_with", "", 0, "ML-DSA", "A", "B", "C", "D")),
		"code-like algorithm":    set(0, recommend("replace_with", "", 0, "$(id)")),
		"repeated algorithm":     set(0, recommend("replace_with", "", 0, "ML-DSA", "ML-DSA")),
		"uncovered algorithm":    set(0, recommend("replace_with", "", 0, "Kyber")),
		"an alias, not the name": set(0, recommend("replace_with", "", 0, "rsaEncryption")),
		"other case of the name": set(0, recommend("replace_with", "", 0, "ml-dsa")),
		"its own algorithm":      set(0, recommend("replace_with", "", 0, "RSA")),
		"a vulnerable algorithm": set(4, recommend("replace_with", "", 0, "RSA")),
		"a library":              set(0, recommend("replace_with", "", 0, "OpenSSL")),
		"a deprecated algorithm": func(d map[string]any) {
			d["rules"] = append(rules(d), rule("sha-1", "SHA-1", nil, "not_applicable", "deprecated"))
			ruleAt(d, 0)["recommendations"] = []any{recommend("replace_with", "", 0, "SHA-1")}
		},
		"an unknown algorithm": func(d map[string]any) {
			unknown := rule("x", "X", nil, "unknown", "unknown")
			delete(unknown, "citations")
			d["rules"] = append(rules(d), unknown)
			ruleAt(d, 0)["recommendations"] = []any{recommend("replace_with", "", 0, "X")}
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

func TestLoadAcceptsGoodRecommendations(t *testing.T) {
	cases := map[string]func(map[string]any){
		"its own algorithm at a key size": func(d map[string]any) {
			ruleAt(d, 4)["recommendations"] = []any{recommend("prefer_for_long_term_secrecy", "", 256, "ML-DSA")}
		},
		"most recommendations and algorithms": func(d map[string]any) {
			four := recommend("replace_with", "", maxKeyBits, "ML-DSA")
			ruleAt(d, 0)["recommendations"] = []any{four, four, four, four}
		},
		"an optional one on an acceptable rule": func(d map[string]any) {
			ruleAt(d, 4)["recommendations"] = []any{recommend("replace_with", "signature", 1, "ML-DSA")}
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
}

// A result carries the recommendations for its purposes: those for any
// purpose and those for one of its purposes, or all when the purpose is
// unknown. Each is the caller's copy.
func TestRecommendationsFollowThePurpose(t *testing.T) {
	doc := fixture()
	ruleAt(doc, 1)["recommendations"] = []any{
		recommend("replace_with", "signature", 0, "ML-DSA"),
		recommend("prefer_for_long_term_secrecy", "encryption", 256, "ML-DSA"),
		recommend("replace_with", "", 0, "ML-DSA"),
	}
	ruleAt(doc, 1)["defaultPurposes"] = map[string]any{"certificate": []any{"signature", "key_transport"}, "public_key": []any{"authentication"}, "otherwise": []any{"unknown"}}
	r, err := Load(encode(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	rsa, size := "RSA", int64(4096)
	codes := func(kind, purpose string) []string {
		e := Evidence{ArtifactKind: kind, Algorithm: &rsa, KeyBits: &size}
		if purpose != "" {
			e.Purpose = &purpose
		}
		var out []string
		for _, rec := range r.Lookup(e).Recommendations {
			out = append(out, rec.Code+"/"+rec.Purpose)
		}
		return out
	}
	cases := []struct {
		kind, purpose string
		want          []string
	}{
		{"", "encryption", []string{"prefer_for_long_term_secrecy/encryption", "replace_with/"}},
		{"certificate", "", []string{"replace_with/signature", "replace_with/"}},
		{"public_key", "", []string{"replace_with/"}},
		{"source", "", []string{"replace_with/signature", "prefer_for_long_term_secrecy/encryption", "replace_with/"}},
	}
	for _, c := range cases {
		if got := codes(c.kind, c.purpose); !slices.Equal(got, c.want) {
			t.Errorf("%s %q: %v", c.kind, c.purpose, got)
		}
	}
	e := Evidence{Algorithm: &rsa, KeyBits: &size}
	first := r.Lookup(e).Recommendations
	first[1].Algorithms[0] = "x"
	*first[1].KeyBits = 1
	again := r.Lookup(e).Recommendations
	if again[1].Algorithms[0] != "ML-DSA" || *again[1].KeyBits != 256 {
		t.Fatal("a recommendation shares the ruleset's data")
	}
	if got := r.Lookup(Evidence{Library: ptrIf(true, "OpenSSL")}).Recommendations; got != nil {
		t.Fatalf("a library answer recommends %v", got)
	}
}
