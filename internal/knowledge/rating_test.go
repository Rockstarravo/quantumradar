package knowledge

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Each damaged source, quote or rating is refused, and the refusal names
// the field, never the content.
func TestLoadRefusesBadSourcesAndRatings(t *testing.T) {
	const secret = "s3cr3t-c0ntent"
	cases := map[string]func(map[string]any){
		"bad source id":        func(d map[string]any) { sourceAt(d, 0)["id"] = "NIST IR" },
		"duplicate source id":  func(d map[string]any) { sourceAt(d, 1)["id"] = "nist-ir-8547" },
		"unknown authority":    func(d map[string]any) { sourceAt(d, 0)["authority"] = "ACME" },
		"empty title":          func(d map[string]any) { sourceAt(d, 0)["title"] = "" },
		"title with a newline": func(d map[string]any) { sourceAt(d, 0)["title"] = "a\nb" },
		"long title":           func(d map[string]any) { sourceAt(d, 0)["title"] = strings.Repeat("a", maxTitleLen+1) },
		"url off its hosts":    func(d map[string]any) { sourceAt(d, 0)["url"] = "https://example.com/pubs/ir/8547" },
		"url of another body":  func(d map[string]any) { sourceAt(d, 0)["url"] = bcp },
		"url by http":          func(d map[string]any) { sourceAt(d, 0)["url"] = "http://csrc.nist.gov/pubs/ir/8547/final" },
		"url with credentials": func(d map[string]any) { sourceAt(d, 0)["url"] = "https://u:p@csrc.nist.gov/pubs/x" },
		"url with a port":      func(d map[string]any) { sourceAt(d, 0)["url"] = "https://csrc.nist.gov:8443/pubs/x" },
		"url with a fragment":  func(d map[string]any) { sourceAt(d, 0)["url"] = nist + "#t2" },
		"url with empty frag":  func(d map[string]any) { sourceAt(d, 0)["url"] = nist + "#" },
		"url with a query":     func(d map[string]any) { sourceAt(d, 0)["url"] = nist + "?x=1" },
		"url with empty query": func(d map[string]any) { sourceAt(d, 0)["url"] = nist + "?" },
		"url climbs out":       func(d map[string]any) { sourceAt(d, 0)["url"] = "https://csrc.nist.gov/pubs/../x" },
		"url with escapes":     func(d map[string]any) { sourceAt(d, 0)["url"] = "https://csrc.nist.gov/pubs/%2e%2e/x" },
		"url host lookalike":   func(d map[string]any) { sourceAt(d, 0)["url"] = "https://csrc.nist.gov.example/pubs/x" },
		"url too long":         func(d map[string]any) { sourceAt(d, 0)["url"] = nist + "/" + strings.Repeat("a", sourceURLLimit) },
		"url not a url":        func(d map[string]any) { sourceAt(d, 0)["url"] = "https://csrc.nist.gov/%zz" },
		"url opaque":           func(d map[string]any) { sourceAt(d, 0)["url"] = "https:csrc.nist.gov/pubs" },
		"bsi query elsewhere":  func(d map[string]any) { sourceAt(d, 0)["url"] = nist + "?__blob=publicationFile&v=3" },
		"unknown status":       func(d map[string]any) { sourceAt(d, 0)["status"] = "superseded" },
		"category of another":  func(d map[string]any) { sourceAt(d, 0)["category"] = "BCP" },
		"bad checked date":     func(d map[string]any) { sourceAt(d, 0)["checkedOn"] = "2026-02-30" },
		"checked date as text": func(d map[string]any) { sourceAt(d, 0)["checkedOn"] = "15 Dec 2026" },
		"long note":            func(d map[string]any) { sourceAt(d, 0)["note"] = strings.Repeat("a", maxNoteLen+1) },
		"unknown source field": func(d map[string]any) { sourceAt(d, 0)["mirror"] = "x" },
		"unused source": func(d map[string]any) {
			d["sources"] = append(d["sources"].([]any), source("rfc-7465", "IETF", "https://www.rfc-editor.org/rfc/rfc7465.html", "final", "Standards Track"))
		},
		"too many sources": func(d map[string]any) {
			list := make([]any, maxSources+1)
			for i := range list {
				list[i] = source(fmt.Sprintf("s%d", i), "NIST", nist, "final", "IR")
			}
			d["sources"] = list
		},
		"vulnerable without a basis": func(d map[string]any) { delete(ruleAt(d, 1), "exposureBasis") },
		"resistant without a basis":  func(d map[string]any) { delete(ruleAt(d, 4), "exposureBasis") },
		"exposure basis from a draft": func(d map[string]any) {
			ruleAt(d, 1)["exposureBasis"] = quote("nist-sp-800-131a-r3", "Table 4", "Deprecated through 2030")
		},
		"exposure basis unknown source": func(d map[string]any) { ruleAt(d, 1)["exposureBasis"] = quote("nope", "Table 2", "x") },
		"empty quote":                   func(d map[string]any) { ratingAt(d, 1, 0)["basis"] = quote("nist-ir-8547", "Table 2", "") },
		"long quote": func(d map[string]any) {
			ratingAt(d, 1, 0)["basis"] = quote("nist-ir-8547", "Table 2", strings.Repeat("a", maxQuoteLen+1))
		},
		"quote with a tab": func(d map[string]any) { ratingAt(d, 1, 0)["basis"] = quote("nist-ir-8547", "Table 2", "a\tb") },
		"quote not UTF-8":  func(d map[string]any) { ratingAt(d, 1, 0)["basis"] = quote("nist-ir-8547", "Table 2", "a\x7fb") },
		"empty section":    func(d map[string]any) { ratingAt(d, 1, 0)["basis"] = quote("nist-ir-8547", "", "x") },
		"long section": func(d map[string]any) {
			ratingAt(d, 1, 0)["basis"] = quote("nist-ir-8547", strings.Repeat("a", maxSectionLen+1), "x")
		},
		"basis of unknown source":  func(d map[string]any) { ratingAt(d, 1, 0)["basis"] = quote("nope", "Table 2", "x") },
		"basis of other authority": func(d map[string]any) { ratingAt(d, 1, 0)["basis"] = quote("rfc-8996", "Sec. 4", "x") },
		"basis from a draft": func(d map[string]any) {
			ratingAt(d, 1, 0)["basis"] = quote("nist-sp-800-131a-r3", "Table 4", "Deprecated through 2030")
		},
		"unknown rating authority": func(d map[string]any) { ratingAt(d, 1, 0)["authority"] = "ACME" },
		"two ratings by one authority": func(d map[string]any) {
			ruleAt(d, 1)["ratings"] = []any{rating("NIST", "acceptable", "nist-ir-8547"), rating("NIST", "deprecated", "nist-ir-8547")}
		},
		"more ratings than authorities": func(d map[string]any) {
			r := rating("NIST", "acceptable", "nist-ir-8547")
			ruleAt(d, 1)["ratings"] = []any{r, r, r, r, r}
		},
		"unknown without missing facts": func(d map[string]any) { ratingAt(d, 1, 0)["classical"] = "unknown" },
		"known with missing facts":      func(d map[string]any) { ratingAt(d, 1, 0)["missingFacts"] = []any{"keyBits"} },
		"unknown with a bad fact": func(d map[string]any) {
			ratingAt(d, 1, 0)["classical"] = "unknown"
			ratingAt(d, 1, 0)["missingFacts"] = []any{"weather"}
		},
		"support of other authority": func(d map[string]any) {
			ratingAt(d, 1, 0)["support"] = []any{quote("rfc-8996", "Sec. 4", "x")}
		},
		"support of unknown source": func(d map[string]any) { ratingAt(d, 1, 0)["support"] = []any{quote("nope", "Sec. 4", "x")} },
		"too much support": func(d map[string]any) {
			q := quote("nist-ir-8547", "Table 2", "x")
			ratingAt(d, 1, 0)["support"] = []any{q, q, q, q, q}
		},
		"until bad date":    func(d map[string]any) { ratingAt(d, 0, 0)["until"].(map[string]any)["date"] = "2030-13-01" },
		"until of another":  func(d map[string]any) { ratingAt(d, 0, 0)["until"].(map[string]any)["source"] = "rfc-8996" },
		"until empty quote": func(d map[string]any) { ratingAt(d, 0, 0)["until"].(map[string]any)["quote"] = "" },
		"disallowed headline without advice": func(d map[string]any) {
			ruleAt(d, 4)["ratings"] = []any{rating("NIST", "disallowed", "nist-ir-8547")}
		},
		"long rating note":           func(d map[string]any) { ratingAt(d, 1, 0)["note"] = strings.Repeat("a", maxNoteLen+1) },
		"rating note with a newline": func(d map[string]any) { ratingAt(d, 1, 0)["note"] = "a\nb" },
		"content in an error":        func(d map[string]any) { ratingAt(d, 1, 0)["basis"] = quote("nist-ir-8547", "Table 2", secret+"\n") },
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
			if strings.Contains(err.Error(), secret) {
				t.Fatal("the refusal echoes content")
			}
		})
	}
}

func TestLoadAcceptsGoodSources(t *testing.T) {
	cases := map[string]func(map[string]any){
		"bsi publication query": func(d map[string]any) {
			d["sources"] = append(d["sources"].([]any), source("bsi-tr-02102-1", "BSI",
				"https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile&v=123",
				"final", "Technical Guideline"))
			ruleAt(d, 4)["ratings"] = append(ruleAt(d, 4)["ratings"].([]any), rating("BSI", "acceptable", "bsi-tr-02102-1"))
		},
		"a rating note": func(d map[string]any) { ratingAt(d, 1, 0)["note"] = "Not suitable for general use." },
		"a note":        func(d map[string]any) { sourceAt(d, 0)["note"] = "A fixed caveat." },
		"longest quote": func(d map[string]any) {
			ratingAt(d, 1, 0)["basis"] = quote("nist-ir-8547", "Table 2", strings.Repeat("a", maxQuoteLen))
		},
		"a withdrawn basis": func(d map[string]any) { sourceAt(d, 0)["status"] = "withdrawn" },
		"draft as support": func(d map[string]any) {
			ratingAt(d, 1, 0)["support"] = []any{quote("nist-sp-800-131a-r3", "Table 4", "x")}
		},
		"unknown with its facts": func(d map[string]any) {
			ratingAt(d, 1, 0)["classical"] = "unknown"
			ratingAt(d, 1, 0)["missingFacts"] = []any{"usage"}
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
	for _, bad := range []string{"v=", "v=1234", "v=1&x=2", "__blob=publicationFile"} {
		doc := fixture()
		doc["sources"] = append(doc["sources"].([]any), source("bsi-x", "BSI", "https://www.bsi.bund.de/x.pdf?__blob=publicationFile&"+bad, "final", "Technical Guideline"))
		ruleAt(doc, 4)["ratings"] = append(ruleAt(doc, 4)["ratings"].([]any), rating("BSI", "acceptable", "bsi-x"))
		if _, err := Load(encode(t, doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("BSI query %q accepted", bad)
		}
	}
}

// The headline is the most severe known rating; a tie goes to the
// authority earliest in the tie-break order, and unknown never counts.
func TestHeadline(t *testing.T) {
	rt := func(a string, c Classical) Rating { return Rating{Authority: a, Classical: c} }
	cases := []struct {
		ratings []Rating
		want    Classical
		by      string
	}{
		{nil, ClassicalUnknown, ""},
		{[]Rating{rt("NIST", ClassicalUnknown)}, ClassicalUnknown, ""},
		{[]Rating{rt("NIST", ClassicalAcceptable)}, ClassicalAcceptable, "NIST"},
		{[]Rating{rt("NIST", ClassicalDeprecated), rt("IETF", ClassicalDisallowed)}, ClassicalDisallowed, "IETF"},
		{[]Rating{rt("IETF", ClassicalDisallowed), rt("NIST", ClassicalDisallowed)}, ClassicalDisallowed, "NIST"},
		{[]Rating{rt("NCSC", ClassicalBroken), rt("BSI", ClassicalBroken), rt("IETF", ClassicalDisallowed)}, ClassicalBroken, "BSI"},
		{[]Rating{rt("NIST", ClassicalUnknown), rt("IETF", ClassicalAcceptable)}, ClassicalAcceptable, "IETF"},
		{[]Rating{rt("NIST", ClassicalAcceptable), rt("IETF", ClassicalDeprecated)}, ClassicalDeprecated, "IETF"},
		{[]Rating{rt("BSI", ClassicalDisallowed), rt("NIST", ClassicalBroken)}, ClassicalBroken, "NIST"},
	}
	for _, c := range cases {
		if got, by := headline(c.ratings); got != c.want || by != c.by {
			t.Errorf("%v: %s by %q, want %s by %q", c.ratings, got, by, c.want, c.by)
		}
	}
	for c, want := range map[Classical]int{ClassicalBroken: 4, ClassicalDisallowed: 3, ClassicalDeprecated: 2, ClassicalAcceptable: 1, ClassicalUnknown: 0, "x": 0} {
		if Severity(c) != want {
			t.Errorf("severity %s = %d", c, Severity(c))
		}
	}
}

// A result carries the headline, every rating in tie-break order with its
// quotes by id, the exposure basis, and the URLs it quotes.
func TestResultRatings(t *testing.T) {
	r, err := Load(encode(t, fixture()))
	if err != nil {
		t.Fatal(err)
	}
	rsa, small, large := "RSA", int64(1024), int64(4096)
	got := r.Lookup(Evidence{Algorithm: &rsa, KeyBits: &small})
	if got.Classical != ClassicalDisallowed || got.HeadlineAuthority != "IETF" || len(got.Ratings) != 2 ||
		got.Ratings[0].Authority != "NIST" || got.Ratings[0].Classical != ClassicalDeprecated || got.Ratings[1].Authority != "IETF" {
		t.Fatalf("%+v", got)
	}
	if !slices.Equal(got.Citations, []string{nist, draft, bcp}) {
		t.Errorf("citations %v", got.Citations)
	}
	until := got.Ratings[0].Until
	if until == nil || until.Date != "2030-12-31" {
		t.Fatalf("until %+v", until)
	}
	if q, ok := r.Quote(until.Quote); !ok || q.Quote != "Deprecated through 2030" || q.Source != "nist-sp-800-131a-r3" {
		t.Errorf("until quote %+v", q)
	}
	if got.Ratings[0].Note != "" {
		t.Errorf("note %q", got.Ratings[0].Note)
	}
	if q, ok := r.Quote(got.Ratings[1].Basis); !ok || q.Source != "rfc-8996" {
		t.Errorf("basis %+v", q)
	}
	if s, ok := r.Source("rfc-8996"); !ok || s.Authority != "IETF" || s.Category != "BCP" {
		t.Errorf("source %+v", s)
	}
	if _, ok := r.Quote("0000000000000000"); ok {
		t.Error("an unknown quote id was found")
	}
	if _, ok := r.Source("nope"); ok {
		t.Error("an unknown source was found")
	}
	big := r.Lookup(Evidence{Algorithm: &rsa, KeyBits: &large})
	if q, ok := r.Quote(big.ExposureBasis); !ok || q.Section != "Sec. 4.1.3" || big.HeadlineAuthority != "NIST" {
		t.Errorf("exposure basis %+v %+v", big, q)
	}
	lib := "OpenSSL"
	if got := r.Lookup(Evidence{Library: &lib}); got.Classical != ClassicalUnknown || got.HeadlineAuthority != "" ||
		len(got.Ratings) != 0 || got.ExposureBasis != "" || len(got.Citations) != 0 {
		t.Errorf("library %+v", got)
	}
}

// An unknown rating's missing facts join the result's, once.
func TestUnknownRatingNamesItsFacts(t *testing.T) {
	d := fixture()
	ratingAt(d, 1, 0)["classical"] = "unknown"
	ratingAt(d, 1, 0)["missingFacts"] = []any{"usage", "keyBits"}
	ruleAt(d, 1)["missingFacts"] = []any{"usage"}
	ruleAt(d, 1)["ratings"] = append(ruleAt(d, 1)["ratings"].([]any), map[string]any{
		"authority": "IETF", "classical": "unknown", "basis": quote("rfc-8996", "Sec. 4", "x"), "missingFacts": []any{"keyBits"}})
	r, err := Load(encode(t, d))
	if err != nil {
		t.Fatal(err)
	}
	rsa, bits := "RSA", int64(4096)
	got := r.Lookup(Evidence{Algorithm: &rsa, KeyBits: &bits})
	if got.Classical != ClassicalUnknown || got.HeadlineAuthority != "" || !slices.Equal(got.MissingFacts, []string{"usage", "keyBits"}) {
		t.Fatalf("%+v", got)
	}
}

func TestAuthorities(t *testing.T) {
	got := Authorities()
	var ids []string
	for i, a := range got {
		ids = append(ids, a.ID+"/"+a.Label)
		if a.Order != i+1 {
			t.Errorf("%s order %d", a.ID, a.Order)
		}
	}
	if !slices.Equal(ids, []string{"NIST/NIST", "IETF/IETF", "BSI/BSI", "NCSC/UK NCSC"}) {
		t.Fatalf("%v", ids)
	}
	got[0].Hosts[0] = "example.com"
	if again := Authorities(); again[0].Hosts[0] != "csrc.nist.gov" {
		t.Fatal("Authorities shares its table")
	}
}

func TestBaselineNCSCScopeAndChaCha(t *testing.T) {
	rs, err := Baseline()
	if err != nil {
		t.Fatal(err)
	}
	if src, ok := rs.Source("ncsc-using-tls"); !ok || src.Authority != "NCSC" || src.Status != "final" || src.CheckedOn != "2026-12-17" {
		t.Errorf("missing or incorrect NCSC source: %+v", src)
	}
	want := map[string]Classical{
		"sslv2": ClassicalDisallowed, "sslv3": ClassicalDisallowed,
		"tlsv1": ClassicalDisallowed, "tlsv1-1": ClassicalDisallowed,
		"tlsv1-2": ClassicalAcceptable, "tlsv1-3": ClassicalAcceptable,
	}
	for _, rule := range rs.rules {
		for _, rating := range rule.Ratings {
			if rating.Authority == "BSI" && (rule.ID == "chacha20" || rule.ID == "chacha20-poly1305") {
				t.Errorf("%s has a BSI rating", rule.ID)
			}
			if rating.Authority != "NCSC" {
				continue
			}
			if expected, ok := want[rule.ID]; !ok || rating.Classical != expected || rating.Basis.Source != "ncsc-using-tls" || rating.Until != nil {
				t.Errorf("unexpected NCSC rating on %s: %+v", rule.ID, rating)
			}
			delete(want, rule.ID)
		}
	}
	for id := range want {
		t.Errorf("missing NCSC rating for %s", id)
	}
}
