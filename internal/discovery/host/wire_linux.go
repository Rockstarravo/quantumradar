//go:build linux

package host

import (
	"slices"
	"strings"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

// WireScan is a scan report in protocol form, ready to upload.
type WireScan struct {
	Observations []contracts.Observation
	Outcome      string
	Coverage     []contracts.CoverageUnit
	Omissions    []string
	// Dropped counts observations that could not be expressed on the wire.
	// Any drop makes the scan partial.
	Dropped int
	// Skips counts, by reason, what the scan left out. PassedOver counts
	// the files of types it does not read.
	Skips      []contracts.NoteSkip
	PassedOver int64
}

// Wire converts the report for upload. It never claims more than the scan
// saw: a detector's eligible count is reported only when every file the
// walk met was accounted for, and the outcome is never better than the
// report's own. The server confirms removals only from complete outcomes
// with complete coverage, so an unknown is always reported as unknown.
//
//nolint:gocognit // maps each detector's counts into the wire contract field by field.
func (r ScanReport) Wire(observedAt time.Time) WireScan {
	at := observedAt.UTC().Format(time.RFC3339)
	out := WireScan{Outcome: r.Outcome, Observations: []contracts.Observation{}, Coverage: []contracts.CoverageUnit{}, Omissions: []string{}}
	for _, o := range r.Observations {
		w, ok := wireObservation(o, at)
		if !ok || !contracts.ValidObservation(w) {
			out.Dropped++
			continue
		}
		out.Observations = append(out.Observations, w)
	}

	// Problems the walk cannot attribute to one detector leave every file
	// detector's eligible count unknown. Exclusions count too: the server
	// cannot tell an excluded file from a deleted one, so a scan that
	// skipped part of its root must not let findings there be removed.
	unknown := r.Outcome == "failed" || r.Cancelled || r.Traversal.Inaccessible > 0 || r.Traversal.Skipped > 0 ||
		r.Traversal.Excluded > 0 || r.Traversal.BudgetExhausted || r.Unattributed > 0
	for _, name := range FileDetectors {
		if !r.asked(name) {
			continue
		}
		d := r.Detectors[name]
		if d == nil {
			d = &DetectorCoverage{}
			unknown = true
		}
		detector, version, _ := strings.Cut(name, "@")
		unit := contracts.CoverageUnit{Detector: detector, DetectorVersion: version, Visited: int64(d.Visited),
			Unsupported: int64(d.Unsupported + d.Rejected), BudgetExceeded: int64(d.OverBudget)}
		if !unknown && int64(d.Candidates) == unit.Terminal() {
			eligible := int64(d.Candidates)
			unit.Eligible = &eligible
		}
		out.Coverage = append(out.Coverage, unit)
	}
	if p := r.Processes; p.Requested > 0 {
		unit := contracts.CoverageUnit{Detector: "proc-maps", DetectorVersion: "1", Visited: int64(p.Inspected),
			Inaccessible: int64(p.Inaccessible), BudgetExceeded: int64(p.OverBudget)}
		if r.Outcome != "failed" && !r.Cancelled && int64(p.Requested) == unit.Terminal() {
			eligible := int64(p.Requested)
			unit.Eligible = &eligible
		}
		out.Coverage = append(out.Coverage, unit)
	}

	omit := func(code string, when bool) {
		if when {
			out.Omissions = append(out.Omissions, code)
		}
	}
	omit("inaccessible", r.Traversal.Inaccessible > 0 || r.Processes.Inaccessible > 0)
	omit("excluded", r.Traversal.Excluded > 0)
	omit("unsupported", r.Traversal.Skipped > 0 || r.Unsupported > 0 || r.Rejected > 0 || out.Dropped > 0)
	omit("budget", r.Traversal.BudgetExhausted || r.OverBudget > 0 || r.Processes.OverBudget > 0)
	omit("cancelled", r.Cancelled)
	out.Skips, out.PassedOver = r.skips(out.Dropped), int64(r.Traversal.PassedOver)

	if out.Outcome == "complete" {
		for _, u := range out.Coverage {
			if u.Eligible == nil || u.Inaccessible != 0 || u.BudgetExceeded != 0 {
				out.Outcome = "partial"
			}
		}
		if len(out.Omissions) > 0 {
			out.Outcome = "partial"
		}
	}
	return out
}

// skips counts what the scan left out, by reason, in the note's order.
func (r ScanReport) skips(dropped int) []contracts.NoteSkip {
	once := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	counts := map[string]int{
		contracts.SkipLinks:       r.Traversal.Links,
		contracts.SkipMounts:      r.Traversal.Mounts,
		contracts.SkipSpecial:     r.Traversal.Special,
		contracts.SkipNoAccess:    r.Traversal.Inaccessible + r.Processes.Inaccessible,
		contracts.SkipExcluded:    r.Traversal.Excluded,
		contracts.SkipTooLarge:    r.TooLarge,
		contracts.SkipUnreadable:  r.Rejected,
		contracts.SkipPartlyRead:  r.Unsupported,
		contracts.SkipNotReported: dropped,
		contracts.SkipEntries:     once(r.Traversal.EntryLimit),
		contracts.SkipDepth:       r.Traversal.TooDeep,
		contracts.SkipBytes:       r.OutOfBytes,
		contracts.SkipResults:     r.OutOfResults,
		contracts.SkipTime:        once(r.Cancelled && r.TimedOut),
		contracts.SkipStopped:     once(r.Cancelled && !r.TimedOut),
	}
	out := []contracts.NoteSkip{}
	for _, reason := range contracts.SkipReasons {
		if n := counts[reason]; n > 0 {
			out = append(out, contracts.NoteSkip{Reason: reason, Count: int64(n)})
		}
	}
	return out
}

// addSkips adds two counts, in the note's order.
func addSkips(a, b []contracts.NoteSkip) []contracts.NoteSkip {
	out := []contracts.NoteSkip{}
	for _, reason := range contracts.SkipReasons {
		var n int64
		for _, s := range slices.Concat(a, b) {
			if s.Reason == reason {
				n += s.Count
			}
		}
		if n > 0 {
			out = append(out, contracts.NoteSkip{Reason: reason, Count: n})
		}
	}
	return out
}

func wireObservation(o Observation, at string) (contracts.Observation, bool) {
	detector, version, ok := strings.Cut(o.Detector, "@")
	if !ok {
		return contracts.Observation{}, false
	}
	w := contracts.Observation{Detector: detector, DetectorVersion: version, Source: "host", Locator: o.Locator,
		ObservedAt: at, EvidenceType: o.Evidence, Confidence: "high"}
	str := func(s string) *string { return &s }
	bits := func(b *int) *int64 {
		if b == nil {
			return nil
		}
		v := int64(*b)
		return &v
	}
	switch {
	case o.Certificate != nil:
		w.ArtifactKind = "certificate"
		w.Algorithm, w.KeyBits, w.Curve = str(o.Certificate.Algorithm), bits(o.Certificate.KeyBits), o.Certificate.Curve
	case o.PublicKey != nil:
		w.ArtifactKind = "public_key"
		w.Algorithm, w.KeyBits, w.Curve = str(o.PublicKey.Algorithm), bits(o.PublicKey.KeyBits), o.PublicKey.Curve
	case o.Package != nil:
		w.ArtifactKind, w.Library = "package", str(o.Package.Name)
	case o.Library != nil:
		w.ArtifactKind, w.Library = "library", str(o.Library.Name)
	case o.Configuration != nil:
		// Allowlisted values contain no ':' but some contain '@', which
		// tokens do not allow; the substitution is reversible.
		w.ArtifactKind = "config"
		w.Algorithm = str(strings.ReplaceAll(o.Configuration.Value, "@", ":"))
		w.Purpose = str(ConfigurationPurpose(o.Configuration.Directive))
	default:
		return contracts.Observation{}, false
	}
	return w, true
}

// MergeWire combines the scans of several disjoint roots of one scope into
// one scan, claiming no more than every part saw. Observations and drops
// add up. A detector's counts add up, and its eligible count is known only
// if every part reported it known, from the same detector version. The
// outcome is the worst of the parts, omissions are their union, and the
// result is partial whenever a coverage unit or omission would make one
// part partial on its own.
//
//nolint:gocognit // maps each detector's counts into the wire contract field by field.
func MergeWire(parts ...WireScan) WireScan {
	out := WireScan{Outcome: "complete", Observations: []contracts.Observation{}, Coverage: []contracts.CoverageUnit{}, Omissions: []string{},
		Skips: []contracts.NoteSkip{}}
	if len(parts) == 0 {
		out.Outcome = "failed"
		return out
	}
	rank := map[string]int{"complete": 0, "partial": 1, "failed": 2}
	type sum struct {
		unit    contracts.CoverageUnit
		parts   int
		unknown bool
	}
	var order []string
	units := map[string]*sum{}
	for _, p := range parts {
		out.Observations = append(out.Observations, p.Observations...)
		out.Dropped += p.Dropped
		out.PassedOver += p.PassedOver
		out.Skips = addSkips(out.Skips, p.Skips)
		if r, ok := rank[p.Outcome]; !ok || r > rank[out.Outcome] {
			out.Outcome = p.Outcome
			if !ok {
				out.Outcome = "failed"
			}
		}
		for _, o := range p.Omissions {
			if !slices.Contains(out.Omissions, o) {
				out.Omissions = append(out.Omissions, o)
			}
		}
		for _, u := range p.Coverage {
			s := units[u.Detector]
			if s == nil {
				s = &sum{unit: contracts.CoverageUnit{Detector: u.Detector, DetectorVersion: u.DetectorVersion}}
				units[u.Detector] = s
				order = append(order, u.Detector)
			}
			s.parts++
			s.unknown = s.unknown || u.Eligible == nil || u.DetectorVersion != s.unit.DetectorVersion
			s.unit.Visited += u.Visited
			s.unit.Skipped += u.Skipped
			s.unit.Inaccessible += u.Inaccessible
			s.unit.Unsupported += u.Unsupported
			s.unit.BudgetExceeded += u.BudgetExceeded
			if u.Eligible != nil {
				e := *u.Eligible
				if s.unit.Eligible != nil {
					e += *s.unit.Eligible
				}
				s.unit.Eligible = &e
			}
		}
	}
	for _, d := range order {
		s := units[d]
		// A detector some part did not report at all is unknown too.
		if s.unknown || s.parts != len(parts) {
			s.unit.Eligible = nil
		}
		out.Coverage = append(out.Coverage, s.unit)
	}
	if out.Outcome == "complete" {
		for _, u := range out.Coverage {
			if u.Eligible == nil || u.Inaccessible != 0 || u.BudgetExceeded != 0 {
				out.Outcome = "partial"
			}
		}
		if len(out.Omissions) > 0 || out.Dropped > 0 {
			out.Outcome = "partial"
		}
	}
	return out
}
