package contracts

import (
	"regexp"
	"slices"
	"time"
)

var (
	tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,96}$`)
	// Library names may also be slash-separated module paths, such as
	// golang.org/x/crypto, but never begin or end with a slash or hold an
	// empty segment.
	libraryPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]+(/[A-Za-z0-9_.:-]+)*$`)
	uuidPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	commitPattern  = regexp.MustCompile(`^([a-f0-9]{40}|[a-f0-9]{64})$`)
)

const (
	MaxBatchObservations = 500
	MaxBatchSequence     = 99999
	maxCount             = 100000000
)

// ValidUUID reports whether s is a canonical lowercase UUID.
func ValidUUID(s string) bool { return uuidPattern.MatchString(s) }

func validToken(s string) bool { return tokenPattern.MatchString(s) }

func optionalToken(s *string) bool { return s == nil || validToken(*s) }

func optionalLibrary(s *string) bool {
	return s == nil || (len(*s) <= 96 && libraryPattern.MatchString(*s))
}

func validTime(s string) (time.Time, bool) {
	if len(s) > 40 {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// upTo reports whether n is between 0 and high, inclusive.
func upTo(n, high int64) bool { return n >= 0 && n <= high }

func optionalRange(n *int64, high int64) bool { return n == nil || upTo(*n, high) }

func oneOf(s string, allowed ...string) bool { return slices.Contains(allowed, s) }

// EnrollmentRequest is a collector's one-use enrollment.
type EnrollmentRequest struct {
	Authorization string `json:"authorization"`
	CSR           string `json:"csr"`
	Version       string `json:"version"`
}

// Certificate is the enrollment and renewal response.
type Certificate struct {
	CollectorID      string   `json:"collectorId"`
	CertificateChain []string `json:"certificateChain"`
	ExpiresAt        string   `json:"expiresAt"`
}

// Heartbeat reports collector health. It never implies scan success.
//
// The last four fields say what is stuck on the host. They are optional,
// so a heartbeat from an older collector stays valid, and they hold counts,
// times and fixed codes only: never a path, a file name or server text.
type Heartbeat struct {
	Version      string   `json:"version"`
	Capabilities []string `json:"capabilities"`
	SpoolBytes   int64    `json:"spoolBytes"`
	LastScanID   *string  `json:"lastScanId"`
	// ScansWaiting is how many finished scans wait on the host to be sent.
	ScansWaiting *int64 `json:"scansWaiting,omitempty"`
	// OldestWaitingAt is when the oldest of them was saved; null when none
	// waits or none has a readable time.
	OldestWaitingAt *string `json:"oldestWaitingAt,omitempty"`
	// ScansDropped counts the scans the host removed unsent since its last
	// accepted heartbeat, with the reasons of the first MaxDroppedListed.
	ScansDropped *DroppedScans `json:"scansDropped,omitempty"`
	// LastError is the run's delivery failure, one of HeartbeatErrors.
	LastError *string `json:"lastError,omitempty"`
}

// DroppedScans is a count of scans removed unsent and why, for the first
// MaxDroppedListed of them.
type DroppedScans struct {
	Count   int64    `json:"count"`
	Reasons []string `json:"reasons"`
}

// The collector's spool limits. internal/agent keeps its scans within
// them; they are defined here, beside the protocol, so that the server's
// health checks can warn before a collector reaches them without
// importing the collector's package.
const (
	// DefaultSpoolLimit is the bytes a collector keeps for delivery unless
	// it is installed with another limit.
	DefaultSpoolLimit = 256 << 20
	// SpoolRetention is how long a collector keeps an undelivered scan.
	SpoolRetention = 7 * 24 * time.Hour
)

// Heartbeat bounds.
const (
	MaxScansWaiting  = 1_000_000
	MaxScansDropped  = 1_000_000
	MaxDroppedListed = 20
)

// Why a host removed a scan unsent: it outlived the spool's retention, its
// files were damaged, or the server refused it for good.
const (
	DropExpired = "expired"
	DropDamaged = "damaged"
	DropRefused = "refused"
)

// DropReasons are the reasons a heartbeat may give.
var DropReasons = []string{DropExpired, DropDamaged, DropRefused}

// HeartbeatErrors are the codes a heartbeat's lastError may hold: the
// collector's own words for why a run could not deliver.
var HeartbeatErrors = []string{
	"rejected",         // the server refused the collector (401 or 403)
	"server_untrusted", // the server's certificate is not trusted by the CA bundle
	"server_refused",   // the server gave a final answer other than a refusal
	"unavailable",      // the server stayed unreachable through the retries
	"stopped",          // the run ended before the server confirmed
	"spool_full",       // a scan did not fit in the spool and was not taken
	"failed",           // anything else
}

// ScanStart opens a scan for one authorized asset scope revision.
type ScanStart struct {
	AssetID         string  `json:"assetId"`
	ScopeID         string  `json:"scopeId"`
	Revision        int64   `json:"revision"`
	ContractVersion int64   `json:"contractVersion"`
	Mode            string  `json:"mode"`
	Source          string  `json:"source"`
	Commit          *string `json:"commit"`
	StartedAt       string  `json:"startedAt"`
}

// Observation is one sanitized piece of evidence. Unknown facts are null.
type Observation struct {
	Detector        string  `json:"detector"`
	DetectorVersion string  `json:"detectorVersion"`
	ArtifactKind    string  `json:"artifactKind"`
	Source          string  `json:"source"`
	Locator         string  `json:"locator"`
	Line            *int64  `json:"line"`
	ObservedAt      string  `json:"observedAt"`
	EvidenceType    string  `json:"evidenceType"`
	Confidence      string  `json:"confidence"`
	Algorithm       *string `json:"algorithm"`
	Purpose         *string `json:"purpose"`
	KeyBits         *int64  `json:"keyBits"`
	Curve           *string `json:"curve"`
	Library         *string `json:"library"`
	LibraryVersion  *string `json:"libraryVersion"`
}

// Batch is one numbered page of a scan's observations.
type Batch struct {
	Observations []Observation `json:"observations"`
}

// CoverageUnit reports disjoint terminal outcomes for one detector.
type CoverageUnit struct {
	Detector        string `json:"detector"`
	DetectorVersion string `json:"detectorVersion"`
	Eligible        *int64 `json:"eligible"`
	Visited         int64  `json:"visited"`
	Skipped         int64  `json:"skipped"`
	Inaccessible    int64  `json:"inaccessible"`
	Unsupported     int64  `json:"unsupported"`
	BudgetExceeded  int64  `json:"budgetExceeded"`
}

// Terminal is the sum of the unit's disjoint terminal outcome counts.
func (c CoverageUnit) Terminal() int64 {
	return c.Visited + c.Skipped + c.Inaccessible + c.Unsupported + c.BudgetExceeded
}

// Finalize seals a scan after batches 0 through BatchCount-1.
type Finalize struct {
	BatchCount int64          `json:"batchCount"`
	Outcome    string         `json:"outcome"`
	FinishedAt string         `json:"finishedAt"`
	Coverage   []CoverageUnit `json:"coverage"`
	Omissions  []string       `json:"omissions"`
	// Note says what a host scan covered and skipped; older collectors and
	// repository scans send none.
	Note *ScanNote `json:"note,omitempty"`
}

// Ack acknowledges a committed or replayed collector operation.
type Ack struct {
	ResourceID string `json:"resourceId"`
	Replayed   bool   `json:"replayed"`
}

// Error is the bounded error envelope. It never carries request content.
type Error struct {
	Code      string `json:"code"`
	RequestID string `json:"requestId"`
}

func decode[T any](data []byte, required []string, v *T) (Decoded, error) {
	d, err := Parse(data)
	if err != nil {
		return d, err
	}
	if err := requireKeys(d.tree, required...); err != nil {
		return d, err
	}
	return d, d.Into(v)
}

// DecodeEnrollment strictly decodes and validates an enrollment request.
func DecodeEnrollment(data []byte) (EnrollmentRequest, Decoded, error) {
	var v EnrollmentRequest
	d, err := decode(data, []string{"authorization", "csr", "version"}, &v)
	if err != nil {
		return v, d, err
	}
	if v.Authorization == "" || len(v.Authorization) > 256 || v.CSR == "" || len(v.CSR) > 8192 || !validToken(v.Version) {
		return v, d, invalid("enrollment fields out of bounds")
	}
	return v, d, nil
}

// DecodeHeartbeat strictly decodes and validates a heartbeat.
func DecodeHeartbeat(data []byte) (Heartbeat, Decoded, error) {
	var v Heartbeat
	d, err := decode(data, []string{"version", "capabilities", "spoolBytes", "lastScanId"}, &v)
	if err != nil {
		return v, d, err
	}
	if !validToken(v.Version) || v.Capabilities == nil || len(v.Capabilities) > 100 || !upTo(v.SpoolBytes, 2147483648) {
		return v, d, invalid("heartbeat fields out of bounds")
	}
	for _, c := range v.Capabilities {
		if !validToken(c) {
			return v, d, invalid("heartbeat capability out of bounds")
		}
	}
	if v.LastScanID != nil && !ValidUUID(*v.LastScanID) {
		return v, d, invalid("heartbeat scan identifier out of bounds")
	}
	if !validBacklog(v) {
		return v, d, invalid("heartbeat backlog out of bounds")
	}
	return v, d, nil
}

// validBacklog checks the optional fields that say what is stuck.
func validBacklog(v Heartbeat) bool {
	if !optionalRange(v.ScansWaiting, MaxScansWaiting) {
		return false
	}
	if v.OldestWaitingAt != nil {
		// A time needs a scan for it to belong to.
		if _, ok := validTime(*v.OldestWaitingAt); !ok || v.ScansWaiting == nil || *v.ScansWaiting == 0 {
			return false
		}
	}
	if dr := v.ScansDropped; dr != nil {
		if !upTo(dr.Count, MaxScansDropped) || dr.Reasons == nil || len(dr.Reasons) > MaxDroppedListed || int64(len(dr.Reasons)) > dr.Count {
			return false
		}
		for _, r := range dr.Reasons {
			if !slices.Contains(DropReasons, r) {
				return false
			}
		}
	}
	return v.LastError == nil || slices.Contains(HeartbeatErrors, *v.LastError)
}

// DecodeScanStart strictly decodes and validates a scan start.
func DecodeScanStart(data []byte) (ScanStart, Decoded, error) {
	var v ScanStart
	d, err := decode(data, []string{"assetId", "scopeId", "revision", "contractVersion", "mode", "source", "commit", "startedAt"}, &v)
	if err != nil {
		return v, d, err
	}
	_, timeOK := validTime(v.StartedAt)
	switch {
	case !ValidUUID(v.AssetID) || !ValidUUID(v.ScopeID) || !upTo(v.Revision, maxCount):
		return v, d, invalid("scan scope out of bounds")
	case v.ContractVersion != 1:
		return v, d, invalid("unsupported contract version")
	case !oneOf(v.Mode, "full", "incremental") || !oneOf(v.Source, "host", "git") || !timeOK:
		return v, d, invalid("scan fields out of bounds")
	case v.Commit != nil && !commitPattern.MatchString(*v.Commit):
		return v, d, invalid("commit out of bounds")
	case v.Source == "git" && v.Commit == nil:
		return v, d, invalid("git scans require a commit")
	}
	return v, d, nil
}

var observationKeys = []string{"detector", "detectorVersion", "artifactKind", "source", "locator", "line", "observedAt", "evidenceType", "confidence", "algorithm", "purpose", "keyBits", "curve", "library", "libraryVersion"}

// DecodeBatch strictly decodes and validates a batch.
func DecodeBatch(data []byte) (Batch, Decoded, error) {
	var v Batch
	d, err := decode(data, []string{"observations"}, &v)
	if err != nil {
		return v, d, err
	}
	items, _ := d.tree.(map[string]any)["observations"].([]any)
	if v.Observations == nil || len(items) != len(v.Observations) || len(items) > MaxBatchObservations {
		return v, d, invalid("batch size out of bounds")
	}
	for i, item := range items {
		if err := requireKeys(item, observationKeys...); err != nil {
			return v, d, err
		}
		if err := validateObservation(v.Observations[i]); err != nil {
			return v, d, err
		}
	}
	return v, d, nil
}

// ValidObservation reports whether o would pass batch validation, so a
// client can check what it builds before sending it.
func ValidObservation(o Observation) bool { return validateObservation(o) == nil }

func validateObservation(o Observation) error {
	_, timeOK := validTime(o.ObservedAt)
	switch {
	case !validToken(o.Detector) || !validToken(o.DetectorVersion) || !validToken(o.Locator) || !timeOK:
		return invalid("observation identity out of bounds")
	case !oneOf(o.ArtifactKind, "certificate", "public_key", "package", "library", "config", "source", "manifest"):
		return invalid("observation artifact kind out of bounds")
	case !oneOf(o.Source, "host", "git"):
		return invalid("observation source out of bounds")
	case !oneOf(o.EvidenceType, "public_metadata", "configured", "installed", "linked", "loaded", "static_import", "static_call", "manifest", "comment", "test"):
		return invalid("observation evidence type out of bounds")
	case !oneOf(o.Confidence, "high", "medium", "low", "unknown"):
		return invalid("observation confidence out of bounds")
	case o.Purpose != nil && !oneOf(*o.Purpose, "signature", "key_establishment", "encryption", "digest", "authentication", "other"):
		return invalid("observation purpose out of bounds")
	case !optionalRange(o.Line, maxCount) || !optionalRange(o.KeyBits, 1000000):
		return invalid("observation numbers out of bounds")
	case !optionalToken(o.Algorithm) || !optionalToken(o.Curve) || !optionalLibrary(o.Library) || !optionalToken(o.LibraryVersion):
		return invalid("observation facts out of bounds")
	}
	return nil
}

var coverageKeys = []string{"detector", "detectorVersion", "eligible", "visited", "skipped", "inaccessible", "unsupported", "budgetExceeded"}

// Omissions that prevent a scan from covering its requested scope.
var blockingOmissions = []string{"inaccessible", "budget", "spool", "unstable", "cancelled"}

// DecodeFinalize strictly decodes and validates a finalization, including
// the coverage arithmetic and outcome coherence rules of the protocol.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func DecodeFinalize(data []byte) (Finalize, Decoded, error) {
	var v Finalize
	d, err := decode(data, []string{"batchCount", "outcome", "finishedAt", "coverage", "omissions"}, &v)
	if err != nil {
		return v, d, err
	}
	_, timeOK := validTime(v.FinishedAt)
	units, _ := d.tree.(map[string]any)["coverage"].([]any)
	if !upTo(v.BatchCount, MaxBatchSequence+1) || !oneOf(v.Outcome, "complete", "partial", "failed") || !timeOK ||
		v.Coverage == nil || len(v.Coverage) > 100 || len(units) != len(v.Coverage) || v.Omissions == nil || len(v.Omissions) > 30 {
		return v, d, invalid("finalization fields out of bounds")
	}
	if v.Note != nil {
		if err := requireNoteKeys(d.tree.(map[string]any)["note"]); err != nil {
			return v, d, err
		}
		if err := validNote(v.Note); err != nil {
			return v, d, err
		}
	}
	seen := map[string]bool{}
	for i, unit := range v.Coverage {
		if err := requireKeys(units[i], coverageKeys...); err != nil {
			return v, d, err
		}
		if !validToken(unit.Detector) || !validToken(unit.DetectorVersion) || seen[unit.Detector] || !optionalRange(unit.Eligible, maxCount) {
			return v, d, invalid("coverage unit out of bounds")
		}
		seen[unit.Detector] = true
		for _, n := range []int64{unit.Visited, unit.Skipped, unit.Inaccessible, unit.Unsupported, unit.BudgetExceeded} {
			if !upTo(n, maxCount) {
				return v, d, invalid("coverage count out of bounds")
			}
		}
		if unit.Eligible != nil && *unit.Eligible != unit.Terminal() {
			return v, d, invalid("coverage outcomes do not sum to eligible")
		}
	}
	for _, o := range v.Omissions {
		if !oneOf(o, "inaccessible", "excluded", "unsupported", "budget", "spool", "unstable", "cancelled") {
			return v, d, invalid("omission code out of bounds")
		}
	}
	if v.Outcome == "complete" {
		if v.Note != nil && !v.Note.Complete() {
			return v, d, invalid("complete outcome contradicts the scan note")
		}
		for _, unit := range v.Coverage {
			if unit.Eligible == nil || unit.Inaccessible != 0 || unit.BudgetExceeded != 0 {
				return v, d, invalid("complete outcome contradicts coverage")
			}
		}
		for _, o := range v.Omissions {
			if slices.Contains(blockingOmissions, o) {
				return v, d, invalid("complete outcome contradicts omissions")
			}
		}
	}
	return v, d, nil
}

// ValidToken reports whether s is a bounded protocol token: 1 to 96
// characters from [A-Za-z0-9_.:-].
func ValidToken(s string) bool { return validToken(s) }

// MaxPlans bounds one plan listing.
const MaxPlans = 100

// Plan asks a collector to scan one active scope revision of an assigned
// asset. Selector handles name roots the collector's local policy must
// already permit; the server never learns paths.
type Plan struct {
	PlanID          string   `json:"planId"`
	AssetID         string   `json:"assetId"`
	ScopeID         string   `json:"scopeId"`
	Revision        int64    `json:"revision"`
	Mode            string   `json:"mode"`
	SelectorHandles []string `json:"selectorHandles"`
	Detectors       []string `json:"detectors"`
	NotBefore       string   `json:"notBefore"`
}

// ValidPlan checks one plan's fields.
func ValidPlan(p Plan) bool {
	_, timeOK := validTime(p.NotBefore)
	return ValidUUID(p.PlanID) && ValidUUID(p.AssetID) && ValidUUID(p.ScopeID) && upTo(p.Revision, maxCount) &&
		oneOf(p.Mode, "full", "incremental") && validTokens(p.SelectorHandles) && len(p.SelectorHandles) > 0 &&
		validTokens(p.Detectors) && len(p.Detectors) > 0 && timeOK
}

// DecodePlans strictly decodes a plan listing.
func DecodePlans(data []byte) ([]Plan, error) {
	d, err := Parse(data)
	if err != nil {
		return nil, err
	}
	items, ok := d.tree.([]any)
	if !ok || len(items) > MaxPlans {
		return nil, invalid("plan listing out of bounds")
	}
	for _, item := range items {
		if err := requireKeys(item, "planId", "assetId", "scopeId", "revision", "mode", "selectorHandles", "detectors", "notBefore"); err != nil {
			return nil, err
		}
	}
	var plans []Plan
	if err := d.Into(&plans); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(plans))
	for _, p := range plans {
		if !ValidPlan(p) || seen[p.PlanID] {
			return nil, invalid("plan fields out of bounds")
		}
		seen[p.PlanID] = true
	}
	if plans == nil {
		plans = []Plan{}
	}
	return plans, nil
}
