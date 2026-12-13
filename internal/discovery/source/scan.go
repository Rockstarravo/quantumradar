package source

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"slices"
	"strings"
	"time"
)

const (
	maxSourceFileBytes = 1 << 20
	maxScanBytes       = 64 << 20
	maxSourceFiles     = 10000
	maxFindings        = 20000
)

type Observation struct {
	Locator  string `json:"locator"`
	Detector string `json:"detector"`
	Evidence
}

// ReportSchemaVersion is the version of the report written by ScanSnapshot.
const ReportSchemaVersion = 2

// Detectors are the source detectors, each with its version.
var Detectors = []string{"go-stdlib@1", "python-api@1", "java-api@1", "dependency-manifest@1", "source-config@1"}

type Report struct {
	SchemaVersion int    `json:"schemaVersion"`
	Commit        string `json:"commit,omitempty"`
	Outcome       string `json:"outcome"`
	// LocatorKeyID names the locator key of a keyed scan, without
	// revealing it. A scan without a key has random, scan-scoped
	// locators and no key identifier.
	LocatorKeyID string             `json:"locatorKeyId,omitempty"`
	StartedAt    string             `json:"startedAt"`
	FinishedAt   string             `json:"finishedAt"`
	Cancelled    bool               `json:"cancelled"`
	Detectors    []string           `json:"detectors"`
	Eligible     int                `json:"eligible"`
	Inspected    int                `json:"inspected"`
	Skipped      int                `json:"skipped"`
	Failed       int                `json:"failed"`
	Incomplete   int                `json:"incomplete"`
	Coverage     []DetectorCoverage `json:"coverage"`
	Observations []Observation      `json:"observations"`
}

// DetectorCoverage splits the report's file counts by detector. Every
// eligible file ends inspected, skipped or failed; incomplete files are
// inspected files whose evidence may be incomplete.
type DetectorCoverage struct {
	Detector   string `json:"detector"`
	Eligible   int    `json:"eligible"`
	Inspected  int    `json:"inspected"`
	Skipped    int    `json:"skipped"`
	Failed     int    `json:"failed"`
	Incomplete int    `json:"incomplete"`
}

// Options configure a source scan.
type Options struct {
	// LocatorKey, when set, keys locators so that the same path in the
	// same scope has the same locator in every scan. Without it each scan
	// uses a fresh random key.
	LocatorKey *[32]byte
	// Now defaults to time.Now.
	Now func() time.Time
}

// LocatorKeyID identifies a locator key without revealing it.
func LocatorKeyID(key [32]byte) string {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("qr-source-key-id-v1"))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// SourceLocator is the locator of a repository path under a key.
func SourceLocator(key [32]byte, path string) string {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(path))
	return hex.EncodeToString(mac.Sum(nil))
}

// ScanSnapshot emits source evidence with opaque locators.
//
//nolint:gocognit // the scan loop applies every budget (files, bytes, findings, cancellation) at one point per candidate.
func ScanSnapshot(ctx context.Context, root, commit string, opts Options) (report Report, err error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	stamp := func() string { return now().UTC().Format(time.RFC3339) }
	report = Report{SchemaVersion: ReportSchemaVersion, Outcome: "failed", StartedAt: stamp(),
		Detectors: slices.Clone(Detectors), Observations: []Observation{}}
	coverage := make(map[string]*DetectorCoverage, len(Detectors))
	for _, d := range Detectors {
		report.Coverage = append(report.Coverage, DetectorCoverage{Detector: d})
	}
	for i := range report.Coverage {
		coverage[report.Coverage[i].Detector] = &report.Coverage[i]
	}
	defer func() {
		report.FinishedAt = stamp()
		report.Cancelled = ctx.Err() != nil
		// The totals are the per-detector counts added up, so the two
		// can never disagree.
		report.Eligible, report.Inspected, report.Skipped, report.Failed, report.Incomplete = 0, 0, 0, 0, 0
		for _, c := range report.Coverage {
			report.Eligible += c.Eligible
			report.Inspected += c.Inspected
			report.Skipped += c.Skipped
			report.Failed += c.Failed
			report.Incomplete += c.Incomplete
		}
	}()
	eligible := 0
	var key [32]byte
	if opts.LocatorKey != nil {
		key = *opts.LocatorKey
		report.LocatorKeyID = LocatorKeyID(key)
	} else if _, rerr := rand.Read(key[:]); rerr != nil {
		return report, errors.New("could not initialize source scan")
	}
	snapshot, err := OpenSnapshot(ctx, root, commit)
	if err != nil {
		return report, err
	}
	report.Commit = snapshot.Commit
	remaining := int64(maxScanBytes)
	for i, blob := range snapshot.Blobs {
		var detector string
		name := path.Base(blob.Path)
		dialect := sourceConfigDialect(name)
		switch {
		case strings.HasSuffix(name, ".go"):
			detector = "go-stdlib@1"
		case strings.HasSuffix(name, ".py"):
			detector = "python-api@1"
		case strings.HasSuffix(name, ".java"):
			detector = "java-api@1"
		case dialect != "":
			detector = "source-config@1"
		case name == "go.mod" || name == "requirements.txt" || name == "pom.xml" || name == "pyproject.toml" || name == "build.gradle" || name == "build.gradle.kts":
			detector = "dependency-manifest@1"
		default:
			continue
		}
		eligible++
		unit := coverage[detector]
		unit.Eligible++
		if ctx.Err() != nil || eligible > maxSourceFiles || remaining == 0 || len(report.Observations) == maxFindings {
			unit.Skipped++
			continue
		}
		limit := min(remaining, maxSourceFileBytes)
		data, err := snapshot.ReadBlob(ctx, i, limit)
		if errors.Is(err, ErrGitLimit) {
			// A rejected read can consume its entire allowance.
			remaining -= limit
			unit.Skipped++
			continue
		}
		if err != nil {
			remaining -= limit
			unit.Failed++
			continue
		}
		remaining -= int64(len(data))
		var facts []Evidence
		var partial bool
		switch detector {
		case "go-stdlib@1":
			facts, err = InspectGoSource(name, data)
		case "python-api@1":
			facts, err = InspectPythonSource(ctx, name, data)
		case "java-api@1":
			facts, err = InspectJavaSource(ctx, blob.Path, data)
		case "source-config@1":
			facts, partial, err = InspectSourceConfiguration(dialect, data)
		case "dependency-manifest@1":
			switch name {
			case "pom.xml":
				facts, err = InspectMavenManifest(data)
			case "pyproject.toml":
				facts, err = InspectPyProject(ctx, data)
			case "build.gradle", "build.gradle.kts":
				facts, err = InspectGradleManifest(data)
			default:
				facts = InspectManifest(name, data)
			}
		}
		if errors.Is(err, ErrGitLimit) {
			unit.Skipped++
			continue
		}
		if err != nil {
			unit.Failed++
			continue
		}
		if len(facts) > maxFindings-len(report.Observations) {
			unit.Skipped++
			continue
		}
		unit.Inspected++
		if partial {
			unit.Incomplete++
		}
		locator := SourceLocator(key, blob.Path)
		for _, fact := range facts {
			report.Observations = append(report.Observations, Observation{Locator: locator, Detector: detector, Evidence: fact})
		}
	}
	report.Outcome = "complete"
	for _, c := range report.Coverage {
		if c.Skipped > 0 || c.Failed > 0 || c.Incomplete > 0 {
			report.Outcome = "partial"
		}
	}
	if ctx.Err() != nil {
		report.Outcome = "partial"
	}
	return report, ctx.Err()
}
