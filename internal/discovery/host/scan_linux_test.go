//go:build linux

package host

import (
	"context"
	"crypto/elliptic"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestStandaloneCertificateScan(t *testing.T) {
	root := t.TempDir()
	_, armored := certificateFixture(t)
	writeFixture(t, filepath.Join(root, "synthetic-secret-path.pem"), string(armored))
	writeFixture(t, filepath.Join(root, "ignore.txt"), "synthetic-password")
	writeFixture(t, filepath.Join(root, "mixed.pem"), string(armored)+"synthetic-token")
	limits := Limits{MaxEntries: 10, MaxDepth: 1}
	first, err := Scan(context.Background(), root, limits, 1<<20, 10)
	if err != nil || first.Outcome != "partial" || first.Candidates != 2 || first.Rejected != 1 || len(first.Observations) != 1 {
		t.Fatalf("unexpected report: %+v, %v", first, err)
	}
	wire, err := json.Marshal(first)
	if err != nil || strings.Contains(string(wire), "synthetic-") || strings.Contains(string(wire), "BEGIN CERTIFICATE") {
		t.Fatalf("unsafe serialized report: %s, %v", wire, err)
	}
	second, err := Scan(context.Background(), root, limits, 1<<20, 10)
	if err != nil || len(second.Observations) != 1 || first.Observations[0].Locator == second.Observations[0].Locator {
		t.Fatalf("expected a scan-scoped locator: %+v, %v", second, err)
	}
}

func TestStandaloneCertificateScanBudgets(t *testing.T) {
	root := t.TempDir()
	_, armored := certificateFixture(t)
	writeFixture(t, filepath.Join(root, "bundle.pem"), string(armored)+string(armored))
	limits := Limits{MaxEntries: 10, MaxDepth: 1}
	for _, tc := range []struct {
		name  string
		bytes int64
		count int
	}{
		{"input", 8, 10}, {"observations", 1 << 20, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := Scan(context.Background(), root, limits, tc.bytes, tc.count)
			if err != nil || report.Outcome != "partial" || report.OverBudget != 1 || len(report.Observations) != 0 {
				t.Fatalf("unexpected bounded report: %+v, %v", report, err)
			}
		})
	}
	if err := os.Remove(filepath.Join(root, "bundle.pem")); err != nil {
		t.Fatal(err)
	}
	report, err := Scan(context.Background(), root, limits, 1<<20, 10)
	if err != nil || report.Outcome != "complete" || len(report.Observations) != 0 {
		t.Fatalf("unexpected empty report: %+v, %v", report, err)
	}
}

func TestStandaloneScanCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report, err := Scan(ctx, t.TempDir(), Limits{MaxEntries: 10, MaxDepth: 1}, 100, 10)
	if err != context.Canceled || report.Outcome != "partial" {
		t.Fatalf("unexpected cancellation: %+v, %v", report, err)
	}
}

func TestStandalonePublicKeyScan(t *testing.T) {
	root := t.TempDir()
	line, armor := publicKeyFixtures(t, elliptic.P256())
	writeFixture(t, filepath.Join(root, "synthetic-secret.pub"), string(line))
	writeFixture(t, filepath.Join(root, "key.pem"), string(armor))
	report, err := Scan(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 1}, 1<<20, 10)
	if err != nil || report.Outcome != "complete" || report.Candidates != 2 || len(report.Observations) != 2 {
		t.Fatalf("unexpected public key scan: %+v, %v", report, err)
	}
	for _, observation := range report.Observations {
		if observation.PublicKey == nil || observation.Certificate != nil || observation.Detector != "public-key@1" ||
			observation.Evidence != "public_metadata" || len(observation.Locator) != 64 {
			t.Fatalf("unexpected public key observation: %+v", observation)
		}
	}
	wire, err := json.Marshal(report)
	if err != nil || strings.Contains(string(wire), "synthetic") || strings.Contains(string(wire), "BEGIN PUBLIC") {
		t.Fatalf("unexpected public key report: %s, %v", wire, err)
	}
}

func BenchmarkStandaloneTraversal10k(b *testing.B) {
	root := b.TempDir()
	const files = 10000
	const totalBytes = 1 << 30
	for i := range files {
		name := filepath.Join(root, strconv.Itoa(i)+".txt")
		file, err := os.Create(name)
		if err != nil {
			b.Fatal(err)
		}
		// Sparse non-candidates exercise enumeration at the requested logical
		// size. They deliberately do not represent certificate parsing load.
		size := int64(totalBytes / files)
		if i == files-1 {
			size += totalBytes % files
		}
		if err := file.Truncate(size); err != nil {
			file.Close()
			b.Fatal(err)
		}
		if err := file.Close(); err != nil {
			b.Fatal(err)
		}
	}
	for b.Loop() {
		report, err := Scan(context.Background(), root, Limits{MaxEntries: files, MaxDepth: 4}, totalBytes, files)
		if err != nil || report.Outcome != "complete" || report.Traversal.Visited != files || report.Candidates != 0 {
			b.Fatalf("unexpected report: %+v, %v", report, err)
		}
	}
}

func TestStandaloneConfigurationScan(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "nginx.conf"), "include synthetic-secret;\nssl_protocols TLSv1.3;\n")
	report, err := Scan(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 1}, 1<<20, 10)
	if err != nil || report.Outcome != "partial" || report.Unsupported != 1 || len(report.Observations) != 1 {
		t.Fatalf("unexpected configuration scan: %+v, %v", report, err)
	}
	observation := report.Observations[0]
	if observation.Evidence != "configured" || observation.Configuration == nil || observation.Configuration.Value != "TLSv1.3" {
		t.Fatalf("unscoped configuration evidence: %+v", observation)
	}
	wire, err := json.Marshal(report)
	if err != nil || strings.Contains(string(wire), "synthetic") {
		t.Fatalf("unexpected configuration report: %s, %v", wire, err)
	}
}

func TestStandaloneDetectionOfDPKGStatus(t *testing.T) {
	root := t.TempDir()
	db := filepath.Join(root, "dpkg")
	if err := os.Mkdir(db, 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(db, "status"), "Package: openssl\nStatus: install ok installed\nVersion: synthetic-secret\n")
	report, err := Scan(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 1}, 1<<20, 10)
	if err != nil || report.Outcome != "complete" || len(report.Observations) != 1 {
		t.Fatalf("unexpected package scan: %+v, %v", report, err)
	}
	observation := report.Observations[0]
	if observation.Evidence != "installed" || observation.Package == nil || observation.Package.Name != "openssl" {
		t.Fatalf("unexpected installed package evidence: %+v", observation)
	}
	wire, err := json.Marshal(report)
	if err != nil || strings.Contains(string(wire), "synthetic") {
		t.Fatalf("unexpected package report: %s, %v", wire, err)
	}
}

func TestStandaloneELFReportsLinkedEvidence(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "program"), elfFixture(binary.LittleEndian, "libssl.so.3"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "script"), []byte("#!/bin/sh\nsynthetic-token"), 0700); err != nil {
		t.Fatal(err)
	}
	report, err := Scan(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 1}, 1<<20, 10)
	if err != nil || report.Outcome != "complete" || report.Candidates != 1 || len(report.Observations) != 1 {
		t.Fatalf("unexpected ELF report: %+v, %v", report, err)
	}
	observation := report.Observations[0]
	if observation.Evidence != "linked" || observation.Library == nil || observation.Library.Name != "libssl.so.3" {
		t.Fatalf("unexpected ELF metadata: %+v", observation)
	}
}

// Every certificate in a file is reported on its own. The first keeps the
// file's locator, as before, so findings that exist keep their identity.
func TestEachCertificateInAFileHasItsOwnLocator(t *testing.T) {
	_, one := certificateFixture(t)
	_, two := makeCertificateFixture(t, elliptic.P384(), 2)
	key := [32]byte{9}
	scan := func(content string) []string {
		t.Helper()
		root := t.TempDir()
		writeFixture(t, filepath.Join(root, "chain.pem"), content)
		report, err := ScanWithKey(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 1}, 1<<20, 200, CryptoParsers{}, key)
		if err != nil || report.Outcome != "complete" {
			t.Fatalf("scan: %+v, %v", report, err)
		}
		var locators []string
		for _, o := range report.Observations {
			locators = append(locators, o.Locator)
		}
		return locators
	}
	file := scanLocator(key[:], "file:chain.pem")
	if got := scan(string(one)); !slices.Equal(got, []string{file}) {
		t.Fatalf("one certificate: %v, want the file's own locator %s", got, file)
	}
	pair := scan(string(one) + string(two))
	if len(pair) != 2 || pair[0] != file || pair[1] == file {
		t.Fatalf("two certificates: %v", pair)
	}
	many := scan(strings.Repeat(string(one), 115))
	if len(many) != 115 || len(slices.Compact(slices.Sorted(slices.Values(many)))) != 115 || !slices.Equal(many[:2], pair) {
		t.Fatalf("115 certificates gave %d locators, %d of them different", len(many), len(slices.Compact(slices.Sorted(slices.Values(many)))))
	}
	// A path holds any byte but NUL, so none can read like a position.
	for _, path := range []string{"chain.pem:2", "chain.pem2", "chain.pemcertificate:2"} {
		if certificateIdentity(path, 0) == certificateIdentity("chain.pem", 1) {
			t.Fatalf("%q reads like the second certificate of chain.pem", path)
		}
	}
}
