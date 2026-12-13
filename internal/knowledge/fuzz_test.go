package knowledge

import (
	"errors"
	"testing"
)

// FuzzLoadRuleset: Load never panics, and either refuses with ErrInvalid
// or returns a ruleset within the caps whose lookups stay in bounds.
func FuzzLoadRuleset(f *testing.F) {
	f.Add(baselineJSON)
	f.Add(encode(f, fixture()))
	f.Add([]byte(`{"schemaVersion":1}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Load(data)
		if err != nil {
			if r != nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("refusal %v with %v", err, r)
			}
			return
		}
		rules, aliases := r.Counts()
		if len(data) > MaxBytes || rules < 1 || rules > MaxRules || aliases > MaxAliases {
			t.Fatalf("out of bounds: %d bytes, %d rules, %d aliases", len(data), rules, aliases)
		}
		for _, rule := range r.rules {
			kind, name := rule.subject()
			for _, bits := range []int64{-1, 0, 1, 2048, 1 << 40} {
				got := r.Lookup(Evidence{Algorithm: ptrIf(kind == KindAlgorithm, name), Library: ptrIf(kind == KindLibrary, name), KeyBits: &bits})
				if !exposureValues[got.Exposure] || !classicalValues[got.Classical] || len(got.ReasonCodes) > maxReasonCodes {
					t.Fatalf("%+v", got)
				}
			}
		}
	})
}

func ptrIf(ok bool, s string) *string {
	if !ok {
		return nil
	}
	return &s
}
