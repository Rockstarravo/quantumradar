package knowledge

import "testing"

func TestSourceHeadline(t *testing.T) {
	n := Rating{Source: "NIST", Classical: ClassicalDeprecated, Publication: "SP 800-52 Rev. 2", Section: "Sec. 3.1", URL: "https://csrc.nist.gov/pubs/sp/800/52/r2/final", Quote: "These servers should not be configured to use TLS 1.1 and shall not use TLS 1.0, SSL 3.0, or SSL 2.0."}
	i := Rating{Source: "IETF", Classical: ClassicalDisallowed, Publication: "RFC 8996", Section: "Sec. 5", URL: "https://www.rfc-editor.org/rfc/rfc8996.html", Quote: "TLS 1.1 MUST NOT be used."}
	for _, ratings := range [][]Rating{{n, i}, {i, n}} {
		d := fixture()
		ruleAt(d, 0)["algorithm"] = "TLSv1.1"
		delete(ruleAt(d, 0), "keyBits")
		ruleAt(d, 0)["ratings"] = ratings
		delete(ruleAt(d, 0), "classical")
		r, err := Load(encode(t, d))
		if err != nil {
			t.Fatal(err)
		}
		name := "TLSv1.1"
		e := Evidence{Algorithm: &name}
		got := r.Lookup(e)
		if got.Classical != ClassicalDisallowed || got.HeadlineSource != "IETF" || len(got.Ratings) != 2 {
			t.Fatal(got)
		}
		got.Ratings[0].Quote = ""
		if r.Lookup(e).Ratings[0].Quote == "" {
			t.Fatal("mutable rules")
		}
	}
	for _, change := range []func(*Rating){
		func(r *Rating) { r.URL = "https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd" },
		func(r *Rating) { r.Quote = " " }, func(r *Rating) { r.Source = "IETF" },
		func(r *Rating) { r.Section = "" }, func(r *Rating) { r.Publication = "" }, func(r *Rating) { r.Classical = "invalid" },
	} {
		bad := n
		change(&bad)
		d := fixture()
		delete(ruleAt(d, 0), "classical")
		ruleAt(d, 0)["ratings"] = []Rating{bad}
		if _, err := Load(encode(t, d)); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestPublishedRatings(t *testing.T) {
	r, err := Baseline()
	if err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]string{"ChaCha20": "IETF", "ChaCha20-Poly1305": "IETF", "RC4": "IETF", "TLSv1.2": "NIST", "TLSv1.3": "NIST", "DSA": "NIST"} {
		got := r.Lookup(Evidence{Algorithm: &name})
		if got.HeadlineSource != source || len(got.Ratings) != 1 {
			t.Errorf("%s: missing %s", name, source)
		}
	}
}

func TestMultipleStatements(t *testing.T) {
	r := Rating{Source: "IETF", Publication: "RFC 8758", Section: "Sec. 1", URL: "https://www.rfc-editor.org/rfc/rfc8758.html", Quote: "as all ciphers it specifies MUST NOT be used.", Classical: ClassicalDisallowed}
	stronger := r
	stronger.Section = "Sec. 2"
	stronger.Quote = "Arcfour (and RC4) has known weaknesses [RFC7465] [RFC8429] and MUST NOT be used."
	stronger.Classical = ClassicalBroken
	for _, ratings := range [][]Rating{{r, stronger}, {stronger, r}} {
		rule := Rule{Ratings: ratings}
		if err := rule.resolveRatings(); err != nil || rule.Classical != ClassicalBroken || len(rule.Ratings) != 1 || rule.Ratings[0] != stronger {
			t.Fatalf("%+v %v", rule, err)
		}
	}
	if err := (&Rule{Classical: ClassicalAcceptable, Ratings: []Rating{r}}).resolveRatings(); err == nil {
		t.Fatal("accepted conflicting headline")
	}
	if (Rating{Source: "other"}).published() {
		t.Fatal("accepted unknown publisher")
	}
}
