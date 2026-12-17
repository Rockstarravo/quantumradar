package assessment

import "github.com/Rockstarravo/quantumradar/internal/knowledge"

// Deadline is a date by which a use should be gone, from NIST IR 8547
// (final, October 2026). Code says what happens on it; Purpose, when set,
// limits it to that kind of use.
type Deadline struct {
	Code    string `json:"code"`
	Purpose string `json:"purpose,omitempty"`
	Date    string `json:"date"`
}

// Deadline codes.
const (
	// IR 8547 Tables 2 and 4: every quantum-vulnerable signature and
	// key-establishment scheme is "Deprecated after 2030" and "Disallowed
	// after 2035".
	DeadlineNISTDeprecatedAfter = "nist_deprecated_after"
	DeadlineNISTDisallowedAfter = "nist_disallowed_after"
)

// deadlinesFor gives the deadlines of a quantum-vulnerable use that is
// still acceptable today. A use that is already weak is past them, so it
// gets none.
//
// The accelerated US federal dates (IR 8547, citing OMB M-26-15) bind
// only designated US federal systems (high value assets and high impact
// systems). No host can be designated as one yet, so they are never
// given: showing them on every host would be a guess.
func deadlinesFor(res knowledge.Result) []Deadline {
	out := []Deadline{}
	if res.Exposure != knowledge.ExposureVulnerable || res.Classical != knowledge.ClassicalAcceptable {
		return out
	}
	return append(out,
		Deadline{Code: DeadlineNISTDeprecatedAfter, Date: "2030-12-31"},
		Deadline{Code: DeadlineNISTDisallowedAfter, Date: "2035-12-31"})
}
