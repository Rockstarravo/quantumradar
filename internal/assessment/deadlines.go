package assessment

import (
	"slices"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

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
	// IR 8547, citing OMB M-26-15: US federal high value assets and high
	// impact systems "must adopt post-quantum cryptography for key
	// establishment by December 31, 2030, and for digital signatures by
	// December 31, 2031."
	DeadlineUSFederalMoveBy = "us_federal_move_by"
)

const (
	purposeKeyExchange = "key_exchange"
	purposeSignature   = "signature"
)

// deadlinesFor gives the deadlines of a quantum-vulnerable use that is
// still acceptable today. A use that is already weak is past them, so it
// gets none.
func deadlinesFor(res knowledge.Result, purposes []string) []Deadline {
	out := []Deadline{}
	if res.Exposure != knowledge.ExposureVulnerable || res.Classical != knowledge.ClassicalAcceptable {
		return out
	}
	out = append(out,
		Deadline{Code: DeadlineNISTDeprecatedAfter, Date: "2030-12-31"},
		Deadline{Code: DeadlineNISTDisallowedAfter, Date: "2035-12-31"})
	exchange, signs := false, false
	for _, p := range purposes {
		exchange = exchange || slices.Contains(keyExchange, p)
		signs = signs || slices.Contains(signing, p)
	}
	// A use whose purpose is neither gets both federal dates.
	known := exchange || signs
	if exchange || !known {
		out = append(out, Deadline{Code: DeadlineUSFederalMoveBy, Purpose: purposeKeyExchange, Date: "2030-12-31"})
	}
	if signs || !known {
		out = append(out, Deadline{Code: DeadlineUSFederalMoveBy, Purpose: purposeSignature, Date: "2031-12-31"})
	}
	return out
}
