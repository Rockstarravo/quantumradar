package source

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"strings"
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

type Report struct {
	SchemaVersion int           `json:"schemaVersion"`
	Commit        string        `json:"commit,omitempty"`
	Outcome       string        `json:"outcome"`
	Detectors     []string      `json:"detectors"`
	Eligible      int           `json:"eligible"`
	Inspected     int           `json:"inspected"`
	Skipped       int           `json:"skipped"`
	Failed        int           `json:"failed"`
	Incomplete    int           `json:"incomplete"`
	Observations  []Observation `json:"observations"`
}

// ScanSnapshot emits source evidence with scan-scoped opaque locators.
func ScanSnapshot(ctx context.Context, root, commit string) (Report, error) {
	report := Report{SchemaVersion: 1, Outcome: "failed", Detectors: []string{"go-stdlib@1", "python-api@1", "java-api@1", "dependency-manifest@1", "source-config@1"}, Observations: []Observation{}}
	snapshot, err := OpenSnapshot(ctx, root, commit)
	if err != nil {
		return report, err
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return report, errors.New("could not initialize source scan")
	}
	report.Commit = snapshot.Commit
	remaining := int64(maxScanBytes)
	for i, blob := range snapshot.Blobs {
		detector := ""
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
		report.Eligible++
		if ctx.Err() != nil || report.Eligible > maxSourceFiles || remaining == 0 || len(report.Observations) == maxFindings {
			report.Skipped++
			continue
		}
		limit := min(remaining, maxSourceFileBytes)
		data, err := snapshot.ReadBlob(ctx, i, limit)
		if errors.Is(err, ErrGitLimit) {
			// A rejected read can consume its entire allowance.
			remaining -= limit
			report.Skipped++
			continue
		}
		if err != nil {
			remaining -= limit
			report.Failed++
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
			report.Skipped++
			continue
		}
		if err != nil {
			report.Failed++
			continue
		}
		if len(facts) > maxFindings-len(report.Observations) {
			report.Skipped++
			continue
		}
		report.Inspected++
		if partial {
			report.Incomplete++
		}
		digest := hmac.New(sha256.New, key[:])
		digest.Write([]byte(blob.Path))
		locator := hex.EncodeToString(digest.Sum(nil))
		for _, fact := range facts {
			report.Observations = append(report.Observations, Observation{Locator: locator, Detector: detector, Evidence: fact})
		}
	}
	report.Outcome = "complete"
	if report.Skipped > 0 || report.Failed > 0 || report.Incomplete > 0 || ctx.Err() != nil {
		report.Outcome = "partial"
	}
	return report, ctx.Err()
}
