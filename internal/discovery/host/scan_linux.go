//go:build linux

package host

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
)

var ErrScanIdentity = errors.New("cannot initialize scan identity")

type Observation struct {
	Detector      string                 `json:"detector"`
	Evidence      string                 `json:"evidenceType"`
	Locator       string                 `json:"locator"`
	Certificate   *CertificateMetadata   `json:"certificate,omitempty"`
	Package       *PackageMetadata       `json:"package,omitempty"`
	Configuration *ConfigurationMetadata `json:"configuration,omitempty"`
	Library       *LibraryMetadata       `json:"library,omitempty"`
	PublicKey     *PublicKeyMetadata     `json:"publicKey,omitempty"`
}

type ProcessCoverage struct {
	Requested    int `json:"requested"`
	Inspected    int `json:"inspected"`
	Inaccessible int `json:"inaccessible"`
	OverBudget   int `json:"overBudget"`
}

// DetectorCoverage accounts for every candidate routed to one file
// detector. Each candidate ends in exactly one of the four outcomes, so
// Candidates equals their sum once a scan has finished without error.
type DetectorCoverage struct {
	Candidates  int `json:"candidates"`
	Visited     int `json:"visited"`
	Unsupported int `json:"unsupported"`
	Rejected    int `json:"rejected"`
	OverBudget  int `json:"overBudget"`
}

// FileDetectors are the detectors a root walk can run.
var FileDetectors = []string{"x509-certificate@1", "public-key@1", "crypto-config@1", "dpkg-installed@1", "elf-needed@1"}

type ScanReport struct {
	SchemaVersion int             `json:"schemaVersion"`
	Outcome       string          `json:"outcome"`
	Processes     ProcessCoverage `json:"processes"`
	Traversal     Stats           `json:"traversal"`
	Candidates    int             `json:"candidates"`
	Unsupported   int             `json:"unsupported"`
	Rejected      int             `json:"rejected"`
	// OverBudget is the sum of the three limits below.
	OverBudget int `json:"overBudget"`
	// TooLarge counts files over the size limit of their type, OutOfBytes
	// those left when the amount to read was used up, and OutOfResults
	// those whose results no longer fit.
	TooLarge     int `json:"tooLarge"`
	OutOfBytes   int `json:"outOfBytes"`
	OutOfResults int `json:"outOfResults"`
	// Unattributed counts files that hit the budget before their detector
	// was known. Any of them leaves every file detector's coverage unknown.
	Unattributed int `json:"unattributed"`
	// Cancelled reports a scan stopped by its context before it finished.
	Cancelled bool `json:"cancelled"`
	// TimedOut reports that what stopped it was its time limit.
	TimedOut  bool                         `json:"timedOut"`
	Detectors map[string]*DetectorCoverage `json:"detectors"`
	// Asked names the detectors the scan was to run, without versions; nil
	// means all. One that was asked for but has no counts is unknown.
	Asked        []string      `json:"-"`
	Observations []Observation `json:"observations"`
}

// CryptoParsers provides the parser boundary for standalone detectors.
type CryptoParsers struct {
	Configuration func(context.Context, io.Reader, string) ([]ConfigurationMetadata, bool, error)
	Packages      func(context.Context, io.Reader) ([]PackageMetadata, error)
	ProcessMaps   func(context.Context, io.Reader) ([]LibraryMetadata, error)
	ELF           func(context.Context, io.Reader) ([]LibraryMetadata, error)
	Certificates  func(context.Context, io.Reader) ([]CertificateMetadata, error)
	PublicKey     func(context.Context, io.Reader) (PublicKeyMetadata, error)
}

// Scan emits opaque locators scoped to a single standalone scan.
// The limits cap retained observations and cumulative candidate reads.
func Scan(ctx context.Context, root string, limits Limits, maxBytes int64, maxObservations int, processIDs ...int) (ScanReport, error) {
	return ScanWithCryptoParsers(ctx, root, limits, maxBytes, maxObservations, CryptoParsers{}, processIDs...)
}

// ScanWithCryptoParsers runs the standalone scan with the selected parser
// boundary. Its locators are keyed by a fresh random key, so they cannot be
// linked across scans.
func ScanWithCryptoParsers(ctx context.Context, root string, limits Limits, maxBytes int64, maxObservations int, parsers CryptoParsers, processIDs ...int) (ScanReport, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return ScanReport{SchemaVersion: 1, Outcome: "failed", Observations: []Observation{}}, ErrScanIdentity
	}
	return ScanWithKey(ctx, root, limits, maxBytes, maxObservations, parsers, key, processIDs...)
}

// ScanWithKey runs the scan with locators keyed by key. A managed collector
// passes a key it keeps per scope, so the same file or process gets the same
// opaque locator in every scan of that scope, while the server never learns
// paths or process IDs.
//
//nolint:gocognit // the scan loop applies every budget (files, bytes, findings, cancellation) at one point per candidate.
func ScanWithKey(ctx context.Context, root string, limits Limits, maxBytes int64, maxObservations int, parsers CryptoParsers, key [32]byte, processIDs ...int) (ScanReport, error) {
	if parsers.Configuration == nil {
		parsers.Configuration = func(_ context.Context, reader io.Reader, dialect string) ([]ConfigurationMetadata, bool, error) {
			return InspectConfiguration(reader, dialect)
		}
	}
	if parsers.Packages == nil {
		parsers.Packages = func(_ context.Context, reader io.Reader) ([]PackageMetadata, error) {
			return InspectDPKGStatus(reader)
		}
	}
	if parsers.ProcessMaps == nil {
		parsers.ProcessMaps = func(_ context.Context, reader io.Reader) ([]LibraryMetadata, error) {
			return InspectProcessMaps(reader)
		}
	}
	if parsers.ELF == nil {
		parsers.ELF = func(_ context.Context, reader io.Reader) ([]LibraryMetadata, error) {
			return InspectELFLibraries(reader)
		}
	}
	if parsers.Certificates == nil {
		parsers.Certificates = func(_ context.Context, reader io.Reader) ([]CertificateMetadata, error) {
			return InspectCertificates(reader)
		}
	}
	if parsers.PublicKey == nil {
		parsers.PublicKey = func(_ context.Context, reader io.Reader) (PublicKeyMetadata, error) {
			return InspectPublicKey(reader)
		}
	}
	report := ScanReport{SchemaVersion: 1, Outcome: "failed", Observations: []Observation{}, Detectors: map[string]*DetectorCoverage{}, Asked: limits.Detectors}
	for _, d := range FileDetectors {
		if report.asked(d) {
			report.Detectors[d] = &DetectorCoverage{}
		}
	}
	if maxBytes <= 0 || maxObservations <= 0 || len(processIDs) > MaxProcessTargets {
		return report, ErrLimits
	}
	limits.Want = func(path string, mode os.FileMode) bool {
		return slices.ContainsFunc(fileTypeOf(root, path, mode).detectors(), report.asked)
	}
	overBudget := func(reason *int) {
		report.OverBudget++
		*reason++
	}
	stats, err := Walk(ctx, root, limits, func(path string, file *os.File) error {
		info, err := file.Stat()
		if err != nil {
			return ErrELFRead
		}
		kind := fileTypeOf(root, path, info.Mode())
		if full := len(report.Observations) == maxObservations; full || maxBytes == 0 {
			report.Candidates++
			report.Unattributed++
			if full {
				overBudget(&report.OutOfResults)
			} else {
				overBudget(&report.OutOfBytes)
			}
			return nil
		}

		limited := &io.LimitedReader{R: file, N: maxBytes}
		reader := bufio.NewReaderSize(limited, 32)
		isELF := false
		if kind.maybeELF && report.asked("elf-needed@1") {
			// Only the first bytes make a program: /etc/ld.so.conf is none.
			magic, err := reader.Peek(len(elf.ELFMAG))
			if err != nil && err != io.EOF {
				return ErrELFRead
			}
			isELF = string(magic) == elf.ELFMAG
		}
		if !isELF && !kind.byName() {
			maxBytes = limited.N
			if maxBytes == 0 {
				report.Candidates++
				report.Unattributed++
				overBudget(&report.OutOfBytes)
				return nil
			}
			return errPassedOver
		}
		isPackageDB, dialect := kind.packageDB, kind.dialect
		prefix, _ := reader.Peek(len(publicKeyHeader))
		isKey := kind.publicKey() || string(prefix) == publicKeyHeader
		name := "x509-certificate@1"
		switch {
		case isELF:
			name = "elf-needed@1"
		case isPackageDB:
			name = "dpkg-installed@1"
		case dialect != "":
			name = "crypto-config@1"
		case isKey:
			name = "public-key@1"
		}
		if !report.asked(name) {
			maxBytes = limited.N
			return errPassedOver
		}
		report.Candidates++
		detector := report.Detectors[name]
		detector.Candidates++

		var observations []Observation
		var partial bool
		switch {
		case isELF:
			var facts []LibraryMetadata
			facts, err = parsers.ELF(ctx, reader)
			for _, fact := range facts {
				observations = append(observations, Observation{Detector: "elf-needed@1", Evidence: "linked", Library: &fact})
			}
		case isPackageDB:
			var facts []PackageMetadata
			facts, err = parsers.Packages(ctx, reader)
			for _, fact := range facts {
				observations = append(observations, Observation{Detector: "dpkg-installed@1", Evidence: "installed", Package: &fact})
			}
		case dialect != "":
			var facts []ConfigurationMetadata
			facts, partial, err = parsers.Configuration(ctx, reader, dialect)
			if partial {
				report.Unsupported++
			}
			for _, fact := range facts {
				observations = append(observations, Observation{Detector: "crypto-config@1", Evidence: "configured", Configuration: &fact})
			}
		case isKey:
			var fact PublicKeyMetadata
			fact, err = parsers.PublicKey(ctx, reader)
			if err == nil {
				observations = []Observation{{Detector: "public-key@1", PublicKey: &fact}}
			}
		default:
			var facts []CertificateMetadata
			facts, err = parsers.Certificates(ctx, reader)
			for _, fact := range facts {
				observations = append(observations, Observation{Detector: "x509-certificate@1", Certificate: &fact})
			}
		}
		maxBytes = limited.N
		if ctx.Err() != nil {
			// The scan ended while this file was read; its end is reported,
			// not a fault of the file.
			return ctx.Err()
		}
		var limit *int
		switch {
		case isAny(err, ErrCertificateSize, ErrPublicKeySize, ErrConfigurationSize, ErrPackageDatabaseSize, ErrELFSize):
			limit = &report.TooLarge
		case maxBytes == 0:
			limit = &report.OutOfBytes
		case len(observations) > maxObservations-len(report.Observations):
			limit = &report.OutOfResults
		}
		if limit != nil {
			overBudget(limit)
			detector.OverBudget++
			return nil
		}
		if isAny(err, ErrCertificateRead, ErrPublicKeyRead, ErrConfigurationRead, ErrPackageDatabaseRead, ErrELFRead) {
			return err
		}
		if err != nil {
			report.Rejected++
			detector.Rejected++
			return nil //nolint:nilerr // a file the parser rejects is counted, and the walk goes on.
		}
		if partial {
			detector.Unsupported++
		} else {
			detector.Visited++
		}
		for i, observation := range observations {
			if observation.Evidence == "" {
				observation.Evidence = "public_metadata"
			}
			identity := "file:" + path
			if observation.Certificate != nil {
				identity = certificateIdentity(path, i)
			}
			observation.Locator = scanLocator(key[:], identity)
			report.Observations = append(report.Observations, observation)
		}
		return nil
	})
	report.Traversal = stats
	if err == nil {
		err = scanProcessTargets(ctx, &report, key[:], processIDs, maxBytes, maxObservations, parsers.ProcessMaps)
	}
	switch {
	case err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded):
	case err != nil:
		report.Cancelled = true
		report.TimedOut = errors.Is(err, context.DeadlineExceeded)
		report.Outcome = "partial"
	case stats.BudgetExhausted || stats.Inaccessible > 0 || stats.Skipped > 0 || report.OverBudget > 0 || report.Rejected > 0 || report.Unsupported > 0 || report.Processes.Inaccessible > 0 || report.Processes.OverBudget > 0:
		report.Outcome = "partial"
	default:
		report.Outcome = "complete"
	}
	return report, err
}

// certificateIdentity tells the certificates of one file apart by their
// position in it, counted from 0. The first keeps the file's own identity,
// so a file with one certificate is known as before. A path never holds a
// NUL byte, so no other file's path reads like a later position.
func certificateIdentity(path string, position int) string {
	if position == 0 {
		return "file:" + path
	}
	return "file:" + path + "\x00certificate:" + strconv.Itoa(position+1)
}

// asked reports whether the scan was to run a detector, named with its
// version.
func (r *ScanReport) asked(detector string) bool {
	name, _, _ := strings.Cut(detector, "@")
	return r.Asked == nil || slices.Contains(r.Asked, name)
}

func scanLocator(key []byte, identity string) string {
	digest := hmac.New(sha256.New, key)
	digest.Write([]byte(identity))
	return hex.EncodeToString(digest.Sum(nil))
}

func scanProcessTargets(ctx context.Context, report *ScanReport, key []byte, processIDs []int, maxBytes int64, maxObservations int, parse func(context.Context, io.Reader) ([]LibraryMetadata, error)) error {
	seen := make(map[int]bool)
	for _, pid := range processIDs {
		if seen[pid] {
			continue
		}
		seen[pid] = true
		report.Processes.Requested++
		if err := ctx.Err(); err != nil {
			return err
		}
		if maxBytes == 0 || len(report.Observations) == maxObservations {
			report.Processes.OverBudget++
			continue
		}
		file, err := openProcessMaps(pid)
		if err != nil {
			report.Processes.Inaccessible++
			continue
		}
		reader := &io.LimitedReader{R: file, N: maxBytes}
		facts, err := parse(ctx, reader)
		file.Close()
		maxBytes = reader.N
		if maxBytes == 0 || errors.Is(err, ErrProcessMapsSize) || len(facts) > maxObservations-len(report.Observations) {
			report.Processes.OverBudget++
			continue
		}
		if err != nil {
			report.Processes.Inaccessible++
			continue
		}
		report.Processes.Inspected++
		locator := scanLocator(key, "process:"+strconv.Itoa(pid))
		for _, fact := range facts {
			report.Observations = append(report.Observations, Observation{
				Detector: "proc-maps@1", Evidence: "loaded", Locator: locator, Library: &fact,
			})
		}
	}
	return nil
}

// isAny reports whether err is, or wraps, one of targets.
func isAny(err error, targets ...error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
