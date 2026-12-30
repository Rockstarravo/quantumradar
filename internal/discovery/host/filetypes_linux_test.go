//go:build linux

package host

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

func scanFiles(t *testing.T, limits Limits, files map[string]string) ScanReport {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFixture(t, filepath.Join(root, name), content)
	}
	report, err := ScanWithKey(context.Background(), root, limits, 1<<20, 100, CryptoParsers{}, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

var roomy = Limits{MaxEntries: 100, MaxDepth: 4}

// What a scan's note says is read, and what the scan reads, are the same:
// every type listed is picked for its detector, by the settings listed, and
// near misses are not.
func TestReadsMatchesWhatAScanPicks(t *testing.T) {
	_, cert := certificateFixture(t)
	settings := map[string]string{"ssl_protocols": "ssl_protocols TLSv1.3;", "Ciphers": "Ciphers aes256-ctr",
		"KexAlgorithms": "KexAlgorithms curve25519-sha256", "MinProtocol": "MinProtocol = TLSv1.2", "MaxProtocol": "MaxProtocol = TLSv1.3"}
	listed := map[string]map[string]string{} // detector: file name: content
	for _, detector := range FileDetectors {
		name, _, _ := strings.Cut(detector, "@")
		reads := Reads(name)
		if len(reads) == 0 {
			t.Fatalf("%s lists nothing", name)
		}
		listed[detector] = map[string]string{}
		for i, r := range reads {
			switch {
			case strings.HasPrefix(r, "."):
				listed[detector]["f"+strconv.Itoa(i)+r] = string(cert)
			case strings.HasPrefix(r, "PEM files"):
				listed[detector]["header.pem"] = publicKeyHeader + "\n"
			case r == "the dpkg database":
				listed[detector]["dpkg/status"] = "Package: openssl\nStatus: install ok installed\n"
			case strings.HasPrefix(r, "ELF files"):
				listed[detector]["program.elf"] = string(elfFixture(binary.LittleEndian, "libssl.so.3"))
			default:
				file, rest, found := strings.Cut(r, " (")
				if !found {
					t.Fatalf("%s: no example for %q", name, r)
				}
				var lines []string
				for _, d := range strings.Split(strings.TrimSuffix(rest, ")"), ", ") {
					if settings[d] == "" {
						t.Fatalf("%s: no example for the setting %q", name, d)
					}
					lines = append(lines, settings[d])
				}
				listed[detector][file] = strings.Join(lines, "\n") + "\n"
				report := scanFiles(t, roomy, map[string]string{file: listed[detector][file]})
				if len(report.Observations) != len(lines) {
					t.Fatalf("%s: %d of %d settings read", r, len(report.Observations), len(lines))
				}
			}
		}
	}
	for detector, files := range listed {
		for file, content := range files {
			report := scanFiles(t, roomy, map[string]string{file: content})
			if report.Detectors[detector].Candidates != 1 || report.Traversal.PassedOver != 0 {
				t.Errorf("%s is listed for %s but not read: %+v", file, detector, report.Detectors[detector])
			}
		}
	}
	// The settings the scan knows are all listed.
	for dialect, rules := range configurationRules {
		all := strings.Join(Reads("crypto-config"), "\n")
		for _, rule := range rules {
			if !strings.Contains(all, rule.directive) {
				t.Errorf("%s: %s is read but not listed", dialect, rule.directive)
			}
		}
	}
	for _, name := range []string{"a.cert", "a.txt", "a.p7b", "a.key", "nginx.conf.bak", "my_sshd_config", "openssl.conf", "status", "id_rsa", "a.jks"} {
		if report := scanFiles(t, roomy, map[string]string{name: string(cert)}); report.Candidates != 0 || report.Traversal.PassedOver != 1 || report.Outcome != "complete" {
			t.Errorf("%s: %+v", name, report)
		}
	}
	if Reads("proc-maps") != nil {
		t.Error("process maps are not files")
	}
}

// Names that only look like a library are no unreadable programs, and one
// that is also a certificate's name is still read as a certificate.
func TestOnlyELFFilesCountAsPrograms(t *testing.T) {
	_, cert := certificateFixture(t)
	report := scanFiles(t, roomy, map[string]string{"ld.so.conf": "include ld.so.conf.d/*.conf\n", "ld.so.cache": "glibc-ld.so.cache1.1",
		"libc.so": "/* GNU ld script */", "tiny.so": "", "client.so.pem": string(cert), "libssl.so.3": string(elfFixture(binary.LittleEndian, "libcrypto.so.3"))})
	if report.Outcome != "complete" || report.Rejected != 0 || report.Traversal.PassedOver != 4 ||
		report.Detectors["elf-needed@1"].Visited != 1 || report.Detectors["x509-certificate@1"].Visited != 1 {
		t.Fatalf("report %+v, elf %+v", report, report.Detectors["elf-needed@1"])
	}
}

func TestEntryLimitIsExact(t *testing.T) {
	files := map[string]string{"a/1.txt": "", "a/2.txt": "", "3.txt": ""} // four entries with the folder
	at := scanFiles(t, Limits{MaxEntries: 4, MaxDepth: 4}, files)
	if at.Outcome != "complete" || at.Traversal.EntryLimit || at.Traversal.Visited != 3 {
		t.Fatalf("at the limit: %+v", at)
	}
	past := scanFiles(t, Limits{MaxEntries: 3, MaxDepth: 4}, files)
	if past.Outcome != "partial" || !past.Traversal.EntryLimit || past.Traversal.TooDeep != 0 {
		t.Fatalf("one past the limit: %+v", past)
	}
	want := []contracts.NoteSkip{{Reason: contracts.SkipEntries, Count: 1}}
	if skips := past.Wire(wireTime).Skips; !slices.Equal(skips, want) {
		t.Fatalf("skips %+v", skips)
	}
}
