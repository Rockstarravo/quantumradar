package source

import (
	"slices"
	"strings"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

// WireScan is a source report in protocol form, ready to upload.
type WireScan struct {
	Observations []contracts.Observation
	Outcome      string
	Coverage     []contracts.CoverageUnit
	Omissions    []string
	// Dropped counts observations that could not be expressed on the wire.
	// Any drop makes the scan partial.
	Dropped int
}

// Wire converts a report for upload. Like the host mapping it never claims
// more than the scan saw: a detector's eligible count is reported only when
// the scan ran to its end and every eligible file reached an outcome, and
// the outcome is never better than the report's own. Observations are
// stamped with the report's finish time, so converting the same report
// twice gives the same scan.
//
//nolint:gocognit // maps each detector's counts into the wire contract field by field.
func (r Report) Wire() WireScan {
	out := WireScan{Outcome: r.Outcome, Observations: []contracts.Observation{}, Coverage: []contracts.CoverageUnit{}, Omissions: []string{}}
	if !slices.Contains([]string{"complete", "partial", "failed"}, out.Outcome) {
		out.Outcome = "failed"
	}
	for _, o := range r.Observations {
		w, ok := wireObservation(o, r.FinishedAt)
		if !ok || !contracts.ValidObservation(w) {
			out.Dropped++
			continue
		}
		out.Observations = append(out.Observations, w)
	}

	unknown := out.Outcome == "failed" || r.Cancelled
	var skipped, failed, incomplete int
	for _, name := range r.Detectors {
		detector, version, ok := strings.Cut(name, "@")
		if !ok || !contracts.ValidToken(detector) || !contracts.ValidToken(version) {
			// A detector the protocol cannot name cannot be covered.
			out.Outcome = worse(out.Outcome, "partial")
			continue
		}
		i := slices.IndexFunc(r.Coverage, func(c DetectorCoverage) bool { return c.Detector == name })
		if i < 0 {
			out.Coverage = append(out.Coverage, contracts.CoverageUnit{Detector: detector, DetectorVersion: version})
			continue
		}
		c := r.Coverage[i]
		if c.Eligible < 0 || c.Inspected < 0 || c.Skipped < 0 || c.Failed < 0 || c.Incomplete < 0 || c.Incomplete > c.Inspected {
			out.Coverage = append(out.Coverage, contracts.CoverageUnit{Detector: detector, DetectorVersion: version})
			out.Outcome = worse(out.Outcome, "partial")
			continue
		}
		skipped, failed, incomplete = skipped+c.Skipped, failed+c.Failed, incomplete+c.Incomplete
		unit := contracts.CoverageUnit{Detector: detector, DetectorVersion: version, Visited: int64(c.Inspected),
			Unsupported: int64(c.Failed), BudgetExceeded: int64(c.Skipped)}
		if !unknown && int64(c.Eligible) == unit.Terminal() {
			eligible := int64(c.Eligible)
			unit.Eligible = &eligible
		}
		out.Coverage = append(out.Coverage, unit)
	}

	omit := func(code string, when bool) {
		if when {
			out.Omissions = append(out.Omissions, code)
		}
	}
	omit("unsupported", failed > 0 || incomplete > 0 || out.Dropped > 0)
	omit("budget", skipped > 0)
	omit("cancelled", r.Cancelled)

	if out.Outcome == "complete" {
		for _, u := range out.Coverage {
			if u.Eligible == nil || u.BudgetExceeded != 0 || u.Unsupported != 0 {
				out.Outcome = "partial"
			}
		}
		if len(out.Omissions) > 0 || len(out.Coverage) == 0 {
			out.Outcome = "partial"
		}
	}
	return out
}

func worse(a, b string) string {
	rank := map[string]int{"complete": 0, "partial": 1, "failed": 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// wireObservation maps one piece of source evidence. Test code is reported
// as test evidence with low confidence whatever it contains; an import says
// less than a call, so it is reported with medium confidence.
func wireObservation(o Observation, at string) (contracts.Observation, bool) {
	detector, version, ok := strings.Cut(o.Detector, "@")
	if !ok || o.Line < 0 {
		return contracts.Observation{}, false
	}
	w := contracts.Observation{Detector: detector, DetectorVersion: version, Source: "git", Locator: o.Locator, ObservedAt: at}
	if o.Line > 0 {
		line := int64(o.Line)
		w.Line = &line
	}
	str := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	switch o.Kind {
	case "import":
		w.ArtifactKind, w.EvidenceType, w.Confidence = "source", "static_import", "medium"
		w.Algorithm, w.Library = str(o.Algorithm), str(o.Library)
	case "static_call":
		w.Purpose = str(o.Purpose)
		w.ArtifactKind, w.EvidenceType, w.Confidence = "source", "static_call", "high"
		w.Algorithm, w.Library = str(o.Algorithm), str(o.Library)
	case "manifest":
		w.ArtifactKind, w.EvidenceType, w.Confidence = "manifest", "manifest", "high"
		w.Library = str(o.Library)
	case "config":
		// Allowlisted values contain no ':' but some contain '@', which
		// tokens do not allow; the substitution is reversible.
		w.ArtifactKind, w.EvidenceType, w.Confidence = "config", "configured", "high"
		w.Algorithm = str(strings.ReplaceAll(o.Value, "@", ":"))
		w.Purpose = str(host.ConfigurationPurpose(o.Setting))
	default:
		return contracts.Observation{}, false
	}
	if o.Test {
		w.EvidenceType, w.Confidence = "test", "low"
	}
	return w, true
}
