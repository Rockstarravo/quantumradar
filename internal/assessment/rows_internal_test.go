package assessment

import (
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// The year bounds are tested on one row at a time: in policy v1 the High
// row for five years or more comes first, so "under five" is never asked
// about exactly five through Assess.
func TestYearBoundsMeetWithoutOverlap(t *testing.T) {
	res := knowledge.Result{Exposure: knowledge.ExposureVulnerable, Classical: knowledge.ClassicalAcceptable}
	five := years(highSecrecyYears)
	atLeast := row{exposure: []knowledge.Exposure{knowledge.ExposureVulnerable}, minYears: five}
	under := row{exposure: []knowledge.Exposure{knowledge.ExposureVulnerable}, belowYears: five}
	for _, c := range []struct {
		years          int
		atLeast, under bool
	}{{highSecrecyYears - 1, false, true}, {highSecrecyYears, true, false}, {highSecrecyYears + 1, true, false}} {
		ctx := resolved{years: c.years, yearsWasSet: true}
		var u used
		if got := atLeast.matches(res, "key_establishment", ctx, &u); got != c.atLeast || !u.years {
			t.Errorf("%d years, five or more: %v", c.years, got)
		}
		if got := under.matches(res, "key_establishment", ctx, &u); got != c.under {
			t.Errorf("%d years, under five: %v", c.years, got)
		}
	}
}
