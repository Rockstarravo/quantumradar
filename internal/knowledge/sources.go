package knowledge

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Authority is a body whose publications the rules may rest on. The table
// is code, not data: adding an authority or a host is a reviewed change,
// so a ruleset can never point at an arbitrary site.
type Authority struct {
	// ID is how rules name it; Label is what a reader sees.
	ID, Label string
	// Hosts are the only hosts its sources may be on.
	Hosts []string
	// Order breaks a tie between authorities giving the same rating: the
	// lowest names the headline.
	Order int
	// Categories are the kinds of publication it issues.
	Categories []string
}

var authorities = []Authority{
	{ID: "NIST", Label: "NIST", Hosts: []string{"csrc.nist.gov", "nvlpubs.nist.gov"}, Order: 1,
		Categories: []string{"FIPS", "SP", "IR"}},
	{ID: "IETF", Label: "IETF", Hosts: []string{"www.rfc-editor.org", "datatracker.ietf.org"}, Order: 2,
		Categories: []string{"Standards Track", "BCP", "Informational", "IRTF"}},
	{ID: "BSI", Label: "BSI", Hosts: []string{"www.bsi.bund.de"}, Order: 3,
		Categories: []string{"Technical Guideline"}},
	{ID: "NCSC", Label: "UK NCSC", Hosts: []string{"www.ncsc.gov.uk"}, Order: 4,
		Categories: []string{"Guidance"}},
}

// Authorities lists every authority, in tie-break order. The result is a
// copy.
func Authorities() []Authority {
	out := make([]Authority, len(authorities))
	for i, a := range authorities {
		a.Hosts, a.Categories = slices.Clone(a.Hosts), slices.Clone(a.Categories)
		out[i] = a
	}
	return out
}

func authorityByID(id string) (Authority, bool) {
	for _, a := range authorities {
		if a.ID == id {
			return a, true
		}
	}
	return Authority{}, false
}

// Source statuses. A draft can never decide a rating: it may appear only
// as support or as the source of a date.
const (
	StatusFinal     = "final"
	StatusDraft     = "draft"
	StatusWithdrawn = "withdrawn"
)

// Source is one publication rules quote.
type Source struct {
	ID        string `json:"id"`
	Authority string `json:"authority"`
	Title     string `json:"title"`
	URL       string `json:"url"`
	Status    string `json:"status"`
	Category  string `json:"category"`
	// CheckedOn is the day its quotes were last checked on the
	// publisher's own copy.
	CheckedOn string `json:"checkedOn"`
	// Note is a fixed caveat shown with the source.
	Note string `json:"note,omitempty"`
}

// Quote is a sentence from a source, copied exactly, and where it is.
type Quote struct {
	Source  string `json:"source"`
	Section string `json:"section"`
	Quote   string `json:"quote"`
}

// Until is a date a source sets for a rating, with the sentence that sets
// it. It is shown, never used to rank.
type Until struct {
	Date    string `json:"date"`
	Source  string `json:"source"`
	Section string `json:"section"`
	Quote   string `json:"quote"`
}

// Rating is one authority's classical rating of a rule's subject, resting
// on a quote (Basis) from one of its final or withdrawn publications.
// ClassicalUnknown means the authority covers the subject but the rating
// needs facts the evidence lacks (MissingFacts); it never counts towards
// the headline. An authority silent on a subject has no rating.
type Rating struct {
	Authority    string    `json:"authority"`
	Classical    Classical `json:"classical"`
	Basis        Quote     `json:"basis"`
	Support      []Quote   `json:"support,omitempty"`
	Until        *Until    `json:"until,omitempty"`
	MissingFacts []string  `json:"missingFacts,omitempty"`
	// Note is a fixed caveat shown with the rating, such as a draft's
	// dated change or a condition the scanner cannot see. It never
	// changes the rating.
	Note string `json:"note,omitempty"`
}

// Limits on sources and quotes.
const (
	maxSources     = 200
	maxQuoteLen    = 600
	maxTitleLen    = 300
	maxSectionLen  = 80
	maxSupport     = 4
	maxNoteLen     = 600
	quoteIDHexLen  = 16
	sourceURLLimit = 300
)

var (
	statuses = map[string]bool{StatusFinal: true, StatusDraft: true, StatusWithdrawn: true}
	// Only BSI serves its publications with a query: exactly this one.
	bsiQuery  = regexp.MustCompile(`^__blob=publicationFile&v=[0-9]{1,3}$`)
	urlPath   = regexp.MustCompile(`^/[A-Za-z0-9/._~-]{0,250}$`)
	datePlain = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// classicalSeverity orders known ratings, most severe highest. Unknown is
// absent: it is no rating.
var classicalSeverity = map[Classical]int{
	ClassicalAcceptable: 1, ClassicalDeprecated: 2, ClassicalDisallowed: 3, ClassicalBroken: 4,
}

// Severity is a classical standing's place in broken, disallowed,
// deprecated, acceptable order: 4 to 1, and 0 for unknown.
func Severity(c Classical) int { return classicalSeverity[c] }

// headline is the most severe known rating among ratings, and the
// authority that gives it; on a tie the authority earliest in the
// tie-break order. With no known rating it is unknown, with no authority.
func headline(ratings []Rating) (Classical, string) {
	best, by, order := ClassicalUnknown, "", 0
	for _, r := range ratings {
		s := classicalSeverity[r.Classical]
		if s == 0 {
			continue
		}
		a, _ := authorityByID(r.Authority)
		if s > classicalSeverity[best] || (s == classicalSeverity[best] && a.Order < order) {
			best, by, order = r.Classical, r.Authority, a.Order
		}
	}
	return best, by
}

// allowedSourceURL accepts an https URL on one of the authority's hosts,
// with no credentials, port or fragment, a plain path and no query; the
// one exception is BSI's publication-file query.
func allowedSourceURL(a Authority, raw string) bool {
	if len(raw) > sourceURLLimit {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Opaque != "" ||
		u.Fragment != "" || u.RawFragment != "" || strings.Contains(raw, "#") || !slices.Contains(a.Hosts, u.Host) ||
		!urlPath.MatchString(u.Path) || u.RawPath != "" || strings.Contains(u.Path, "..") {
		return false
	}
	switch {
	case u.RawQuery == "" && !u.ForceQuery:
		return true
	case a.ID == "BSI":
		return bsiQuery.MatchString(u.RawQuery)
	default:
		return false
	}
}

// plainText reports whether s is 1 to limit characters of printable
// UTF-8 with no control characters (a single space between words).
func plainText(s string, limit int) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > limit {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || (unicode.IsSpace(r) && r != ' ') {
			return false
		}
	}
	return true
}

// validDate reports whether s is a real calendar day written YYYY-MM-DD.
func validDate(s string) bool {
	if !datePlain.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

// quoteID names a quote by its source, section and text, so a stored
// assessment can refer to it without holding the text.
func quoteID(source, section, quote string) string {
	sum := sha256.Sum256([]byte(source + "\x00" + section + "\x00" + quote))
	return hex.EncodeToString(sum[:])[:quoteIDHexLen]
}

// RatingRef is one authority's rating in a result, naming its quotes by
// id rather than holding their text.
type RatingRef struct {
	Authority    string    `json:"authority"`
	Classical    Classical `json:"classical"`
	Basis        string    `json:"basis"`
	Support      []string  `json:"support,omitempty"`
	Until        *UntilRef `json:"until,omitempty"`
	MissingFacts []string  `json:"missingFacts,omitempty"`
	Note         string    `json:"note,omitempty"`
}

// UntilRef is a rating's end date and the quote that sets it.
type UntilRef struct {
	Date  string `json:"date"`
	Quote string `json:"quote"`
}

// Source returns the source with this id.
func (r *Ruleset) Source(id string) (Source, bool) {
	s, ok := r.sources[id]
	return s, ok
}

// Quote returns the quote with this id, as RatingRef and
// Result.ExposureBasis name it.
func (r *Ruleset) Quote(id string) (Quote, bool) {
	q, ok := r.quotes[id]
	return q, ok
}

// attachRatings copies a rule's ratings, its exposure basis and the URLs
// of the sources they quote into a result. Ratings are given in tie-break
// order; an unknown rating's missing facts join the result's.
func (r *Ruleset) attachRatings(res *Result, rule Rule) {
	var urls []string
	cite := func(q Quote) string {
		if u := r.sources[q.Source].URL; !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
		return quoteID(q.Source, q.Section, q.Quote)
	}
	if rule.ExposureBasis != nil {
		res.ExposureBasis = cite(*rule.ExposureBasis)
	}
	ordered := slices.Clone(rule.Ratings)
	slices.SortStableFunc(ordered, func(a, b Rating) int {
		x, _ := authorityByID(a.Authority)
		y, _ := authorityByID(b.Authority)
		return x.Order - y.Order
	})
	for _, rt := range ordered {
		ref := RatingRef{Authority: rt.Authority, Classical: rt.Classical, Basis: cite(rt.Basis), MissingFacts: slices.Clone(rt.MissingFacts), Note: rt.Note}
		for _, q := range rt.Support {
			ref.Support = append(ref.Support, cite(q))
		}
		if u := rt.Until; u != nil {
			ref.Until = &UntilRef{Date: u.Date, Quote: cite(Quote{Source: u.Source, Section: u.Section, Quote: u.Quote})}
		}
		for _, m := range rt.MissingFacts {
			if !slices.Contains(res.MissingFacts, m) {
				res.MissingFacts = append(res.MissingFacts, m)
			}
		}
		res.Ratings = append(res.Ratings, ref)
	}
	res.Citations = urls
}
