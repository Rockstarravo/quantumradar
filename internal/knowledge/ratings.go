package knowledge

import "strings"

// Rating records the published basis for one authority's classical assessment.
type Rating struct {
	Source      string    `json:"source"`
	Classical   Classical `json:"classical"`
	Publication string    `json:"publication"`
	Section     string    `json:"section"`
	URL         string    `json:"url"`
	Quote       string    `json:"quote"`
}

var severity = map[Classical]int{ClassicalUnknown: 0, ClassicalAcceptable: 1, ClassicalDeprecated: 2, ClassicalDisallowed: 3, ClassicalBroken: 4}

// Only final publications can decide a rating. Draft notes stay outside this list.
func (r Rating) published() bool {
	switch r.Source {
	case "NIST":
		return allowedCitation(r.URL) && strings.HasSuffix(r.URL, "/final")
	case "IETF":
		number, ok := strings.CutPrefix(r.Publication, "RFC ")
		return ok && len(number) > 0 && len(number) <= 5 && strings.Trim(number, "0123456789") == "" && r.URL == "https://www.rfc-editor.org/rfc/rfc"+number+".html"
	}
	return false
}

// The first source listed wins an equal tie. Missing evidence never
// overrides a decision or supplies a headline authority by itself.
func (rule *Rule) resolveRatings() error {
	if rule.Ratings == nil {
		return nil
	}
	if rule.Classical != "" || len(rule.Ratings) > maxCitations {
		return errText("ambiguous or excessive ratings")
	}
	rule.Classical = ClassicalUnknown
	seen := map[string]int{}
	var strongest []Rating
	for _, rating := range rule.Ratings {
		if !rating.published() || !classicalValues[rating.Classical] {
			return errText("invalid rating source or classification")
		}
		for _, field := range []string{rating.Publication, rating.Section, rating.Quote} {
			if strings.TrimSpace(field) == "" || len(field) > 1024 || strings.ContainsAny(field, "\r\n") {
				return errText("invalid publication, section or quote")
			}
		}
		if idx, ok := seen[rating.Source]; ok {
			if severity[rating.Classical] > severity[strongest[idx].Classical] {
				strongest[idx] = rating
			}
		} else {
			seen[rating.Source] = len(strongest)
			strongest = append(strongest, rating)
		}
	}
	rule.Ratings = strongest
	for _, rating := range strongest {
		if severity[rating.Classical] > severity[rule.Classical] {
			rule.Classical = rating.Classical
			rule.headlineSource = rating.Source
		}
	}
	return nil
}
