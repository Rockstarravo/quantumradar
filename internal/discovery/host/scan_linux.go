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
	"path/filepath"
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

type ScanReport struct {
	SchemaVersion int             `json:"schemaVersion"`
	Outcome       string          `json:"outcome"`
	Processes     ProcessCoverage `json:"processes"`
	Traversal     Stats           `json:"traversal"`
	Candidates    int             `json:"candidates"`
	Unsupported   int             `json:"unsupported"`
	Rejected      int             `json:"rejected"`
	OverBudget    int             `json:"overBudget"`
	Observations  []Observation   `json:"observations"`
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

// ScanWithCryptoParsers runs the standalone scan with the selected parser boundary.
func ScanWithCryptoParsers(ctx context.Context, root string, limits Limits, maxBytes int64, maxObservations int, parsers CryptoParsers, processIDs ...int) (ScanReport, error) {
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
	report := ScanReport{SchemaVersion: 1, Outcome: "failed", Observations: []Observation{}}
	if maxBytes <= 0 || maxObservations <= 0 || len(processIDs) > MaxProcessTargets {
		return report, ErrLimits
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return report, ErrScanIdentity
	}
	stats, err := Walk(ctx, root, limits, func(path string, file *os.File) error {
		ext := strings.ToLower(filepath.Ext(path))
		dialect := configurationDialect(filepath.Base(path))
		isPackageDB := path == "dpkg/status" || strings.HasSuffix(path, "/dpkg/status") ||
			(filepath.Base(filepath.Clean(root)) == "dpkg" && path == "status")
		explicitELF := ext == ".elf" || ext == ".so" || strings.Contains(filepath.Base(path), ".so.")
		isELF := explicitELF
		if !explicitELF && dialect == "" && !isPackageDB {
			switch ext {
			case ".crt", ".cer", ".pem", ".der", ".pub":
			default:
				info, err := file.Stat()
				if err != nil {
					return ErrELFRead
				}
				if info.Mode().Perm()&0111 == 0 {
					return nil
				}
				isELF = true
			}
		}
		if maxBytes == 0 || len(report.Observations) == maxObservations {
			report.Candidates++
			report.OverBudget++
			return nil
		}

		limited := &io.LimitedReader{R: file, N: maxBytes}
		reader := bufio.NewReaderSize(limited, 32)
		if isELF && !explicitELF {
			magic, err := reader.Peek(len(elf.ELFMAG))
			if err != nil && err != io.EOF {
				return ErrELFRead
			}
			if string(magic) != elf.ELFMAG {
				maxBytes = limited.N
				if maxBytes == 0 {
					report.Candidates++
					report.OverBudget++
				}
				return nil
			}
		}
		report.Candidates++
		const publicHeader = "-----BEGIN PUBLIC KEY-----"
		prefix, _ := reader.Peek(len(publicHeader))
		isKey := ext == ".pub" || string(prefix) == publicHeader

		var observations []Observation
		var err error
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
			var partial bool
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
		if maxBytes == 0 || err == ErrCertificateSize || err == ErrPublicKeySize || err == ErrConfigurationSize || err == ErrPackageDatabaseSize || err == ErrELFSize ||
			len(observations) > maxObservations-len(report.Observations) {
			report.OverBudget++
			return nil
		}
		if err == ErrCertificateRead || err == ErrPublicKeyRead || err == ErrConfigurationRead || err == ErrPackageDatabaseRead || err == ErrELFRead {
			return err
		}
		if err != nil {
			report.Rejected++
			return nil
		}
		locator := scanLocator(key[:], "file:"+path)
		for _, observation := range observations {
			if observation.Evidence == "" {
				observation.Evidence = "public_metadata"
			}
			observation.Locator = locator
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
	case err != nil || stats.BudgetExhausted || stats.Inaccessible > 0 || stats.Skipped > 0 || report.OverBudget > 0 || report.Rejected > 0 || report.Unsupported > 0 || report.Processes.Inaccessible > 0 || report.Processes.OverBudget > 0:
		report.Outcome = "partial"
	default:
		report.Outcome = "complete"
	}
	return report, err
}

func configurationDialect(name string) string {
	switch name {
	case "nginx.conf":
		return "nginx"
	case "ssh_config", "sshd_config":
		return "openssh"
	case "openssl.cnf":
		return "openssl"
	default:
		return ""
	}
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
		if maxBytes == 0 || err == ErrProcessMapsSize || len(facts) > maxObservations-len(report.Observations) {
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
