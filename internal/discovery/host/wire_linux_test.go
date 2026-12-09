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
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

var wireTime = time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)

// checkProtocol sends w through the server's own decoders.
func checkProtocol(t *testing.T, w WireScan) {
	t.Helper()
	batch, _ := json.Marshal(contracts.Batch{Observations: w.Observations})
	if _, _, err := contracts.DecodeBatch(batch); err != nil {
		t.Fatalf("batch refused: %v", err)
	}
	fin, _ := json.Marshal(contracts.Finalize{BatchCount: 1, Outcome: w.Outcome, FinishedAt: wireTime.Format(time.RFC3339),
		Coverage: w.Coverage, Omissions: w.Omissions})
	if _, _, err := contracts.DecodeFinalize(fin); err != nil {
		t.Fatalf("finalization refused: %v\n%s", err, fin)
	}
}

func unit(t *testing.T, w WireScan, detector string) contracts.CoverageUnit {
	t.Helper()
	for _, u := range w.Coverage {
		if u.Detector == detector {
			return u
		}
	}
	t.Fatalf("no coverage unit for %s in %+v", detector, w.Coverage)
	return contracts.CoverageUnit{}
}

func eligible(u contracts.CoverageUnit) int64 {
	if u.Eligible == nil {
		return -1
	}
	return *u.Eligible
}

func fullRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	_, cert := certificateFixture(t)
	_, key := publicKeyFixtures(t, elliptic.P256())
	writeFixture(t, filepath.Join(root, "server.pem"), string(cert))
	writeFixture(t, filepath.Join(root, "key.pem"), string(key))
	writeFixture(t, filepath.Join(root, "sshd_config"), "Ciphers aes128-gcm@openssh.com,aes256-ctr\nKexAlgorithms mlkem768x25519-sha256\n")
	writeFixture(t, filepath.Join(root, "openssl.cnf"), "MinProtocol = TLSv1.2\nMaxProtocol = TLSv1.2\n")
	if err := os.Mkdir(filepath.Join(root, "dpkg"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(root, "dpkg", "status"), "Package: openssl\nStatus: install ok installed\n")
	if err := os.WriteFile(filepath.Join(root, "program"), elfFixture(binary.LittleEndian, "libssl.so.3"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(root, "notes.txt"), "not a candidate")
	return root
}

func TestWireCompleteScan(t *testing.T) {
	root := fullRoot(t)
	var key [32]byte
	report, err := ScanWithKey(context.Background(), root, Limits{MaxEntries: 100, MaxDepth: 4}, 1<<20, 100, CryptoParsers{}, key)
	if err != nil || report.Outcome != "complete" {
		t.Fatalf("scan: %+v, %v", report, err)
	}
	w := report.Wire(wireTime)
	checkProtocol(t, w)
	if w.Outcome != "complete" || w.Dropped != 0 || len(w.Omissions) != 0 {
		t.Fatalf("wire: %+v", w)
	}
	for detector, want := range map[string]int64{"x509-certificate": 1, "public-key": 1, "crypto-config": 2, "dpkg-installed": 1, "elf-needed": 1} {
		u := unit(t, w, detector)
		if eligible(u) != want || u.Visited != want || u.DetectorVersion != "1" {
			t.Fatalf("%s coverage %+v", detector, u)
		}
	}
	if len(w.Coverage) != len(FileDetectors) {
		t.Fatalf("coverage for %d detectors; proc-maps must be absent without process targets", len(w.Coverage))
	}

	byKind := map[string][]contracts.Observation{}
	for _, o := range w.Observations {
		if o.Source != "host" || o.ObservedAt != "2026-12-08T03:00:00Z" || o.Confidence != "high" || len(o.Locator) != 64 || o.Line != nil {
			t.Fatalf("observation %+v", o)
		}
		byKind[o.ArtifactKind] = append(byKind[o.ArtifactKind], o)
	}
	if c := byKind["certificate"]; len(c) != 1 || c[0].Algorithm == nil || c[0].EvidenceType != "public_metadata" {
		t.Fatalf("certificate %+v", c)
	}
	if k := byKind["public_key"]; len(k) != 1 || *k[0].Algorithm != "ECDSA" || *k[0].Curve != "P-256" || *k[0].KeyBits != 256 {
		t.Fatalf("public key %+v", k)
	}
	if p := byKind["package"]; len(p) != 1 || *p[0].Library != "openssl" || p[0].EvidenceType != "installed" {
		t.Fatalf("package %+v", p)
	}
	if l := byKind["library"]; len(l) != 1 || *l[0].Library != "libssl.so.3" || l[0].EvidenceType != "linked" {
		t.Fatalf("library %+v", l)
	}
	got := map[string]string{}
	for _, o := range byKind["config"] {
		got[*o.Algorithm] = *o.Purpose
	}
	want := map[string]string{"aes128-gcm:openssh.com": "encryption", "aes256-ctr": "encryption",
		"mlkem768x25519-sha256": "key_establishment", "TLSv1.2": "other"}
	if len(got) != len(want) {
		t.Fatalf("config facts %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("config facts %v, want %v", got, want)
		}
	}
}

func TestKeyedLocatorsAreStablePerKey(t *testing.T) {
	root := fullRoot(t)
	scan := func(key [32]byte) map[string]string {
		report, err := ScanWithKey(context.Background(), root, Limits{MaxEntries: 100, MaxDepth: 4}, 1<<20, 100, CryptoParsers{}, key)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, o := range report.Observations {
			out[o.Detector] = o.Locator
		}
		return out
	}
	a1, a2, b := scan([32]byte{1}), scan([32]byte{1}), scan([32]byte{2})
	for d, loc := range a1 {
		if a2[d] != loc {
			t.Fatalf("%s locator changed between scans with one key", d)
		}
		if b[d] == loc {
			t.Fatalf("%s locator identical under another key", d)
		}
	}
	if a1["x509-certificate@1"] == a1["public-key@1"] {
		t.Fatal("different files share a locator")
	}
}

func TestWirePartialScansStayHonest(t *testing.T) {
	root := t.TempDir()
	_, cert := certificateFixture(t)
	writeFixture(t, filepath.Join(root, "good.pem"), string(cert))
	writeFixture(t, filepath.Join(root, "bad.pem"), "not a certificate")
	report, err := Scan(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 1}, 1<<20, 10)
	if err != nil {
		t.Fatal(err)
	}
	w := report.Wire(wireTime)
	checkProtocol(t, w)
	u := unit(t, w, "x509-certificate")
	if w.Outcome != "partial" || eligible(u) != 2 || u.Visited != 1 || u.Unsupported != 1 || !slices.Equal(w.Omissions, []string{"unsupported"}) {
		t.Fatalf("rejected candidate: %+v %+v", w, u)
	}

	// Hitting the observation cap before a file's detector is known leaves
	// every file detector's coverage unknown.
	writeFixture(t, filepath.Join(root, "bad.pem"), string(cert))
	report, err = Scan(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 1}, 1<<20, 1)
	if err != nil || report.Unattributed != 1 {
		t.Fatalf("capped scan: %+v, %v", report, err)
	}
	w = report.Wire(wireTime)
	checkProtocol(t, w)
	if w.Outcome != "partial" || !slices.Contains(w.Omissions, "budget") {
		t.Fatalf("capped wire: %+v", w)
	}
	for _, u := range w.Coverage {
		if u.Eligible != nil {
			t.Fatalf("%s eligible known after an unattributed budget stop", u.Detector)
		}
	}

	// A cancelled scan reports nothing as known.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report, _ = Scan(ctx, root, Limits{MaxEntries: 10, MaxDepth: 1}, 1<<20, 10)
	w = report.Wire(wireTime)
	checkProtocol(t, w)
	if !report.Cancelled || w.Outcome != "partial" || !slices.Contains(w.Omissions, "cancelled") {
		t.Fatalf("cancelled: %+v", w)
	}
	for _, u := range w.Coverage {
		if u.Eligible != nil {
			t.Fatalf("%s eligible known in a cancelled scan", u.Detector)
		}
	}
}

func complete() ScanReport {
	r := ScanReport{Outcome: "complete", Detectors: map[string]*DetectorCoverage{}}
	for _, d := range FileDetectors {
		r.Detectors[d] = &DetectorCoverage{Candidates: 1, Visited: 1}
	}
	return r
}

func TestWireUnattributableProblems(t *testing.T) {
	for name, mutate := range map[string]func(*ScanReport){
		"inaccessible file": func(r *ScanReport) { r.Traversal.Inaccessible = 1; r.Outcome = "partial" },
		"skipped entry":     func(r *ScanReport) { r.Traversal.Skipped = 1; r.Outcome = "partial" },
		"walk budget":       func(r *ScanReport) { r.Traversal.BudgetExhausted = true; r.Outcome = "partial" },
		"failed":            func(r *ScanReport) { r.Outcome = "failed" },
		// Even if a report claimed complete, a missing detector or counts
		// that do not add up must not become known coverage.
		"missing detector":    func(r *ScanReport) { delete(r.Detectors, "elf-needed@1") },
		"inconsistent counts": func(r *ScanReport) { r.Detectors["x509-certificate@1"].Candidates = 2 },
	} {
		r := complete()
		mutate(&r)
		w := r.Wire(wireTime)
		checkProtocol(t, w)
		if w.Outcome == "complete" {
			t.Fatalf("%s: outcome complete", name)
		}
		unknown := 0
		for _, u := range w.Coverage {
			if u.Eligible == nil {
				unknown++
			}
		}
		if unknown == 0 {
			t.Fatalf("%s: every unit claims known coverage: %+v", name, w.Coverage)
		}
	}

	r := complete()
	r.Traversal.Excluded = 3
	w := r.Wire(wireTime)
	if w.Outcome != "partial" || !slices.Equal(w.Omissions, []string{"excluded"}) {
		t.Fatalf("an exclusion must make the scan partial: %+v", w)
	}
	for _, u := range w.Coverage {
		if u.Eligible != nil {
			t.Fatalf("an exclusion must leave %s coverage unknown: %+v", u.Detector, u)
		}
	}
}

func TestWireProcessCoverage(t *testing.T) {
	r := complete()
	r.Processes = ProcessCoverage{Requested: 3, Inspected: 3}
	w := r.Wire(wireTime)
	checkProtocol(t, w)
	if u := unit(t, w, "proc-maps"); eligible(u) != 3 || u.Visited != 3 || w.Outcome != "complete" {
		t.Fatalf("processes: %+v %+v", w.Outcome, u)
	}
	r.Processes = ProcessCoverage{Requested: 3, Inspected: 1, Inaccessible: 1, OverBudget: 1}
	r.Outcome = "partial"
	w = r.Wire(wireTime)
	checkProtocol(t, w)
	if u := unit(t, w, "proc-maps"); eligible(u) != 3 || u.Inaccessible != 1 || u.BudgetExceeded != 1 ||
		!slices.Contains(w.Omissions, "inaccessible") || !slices.Contains(w.Omissions, "budget") {
		t.Fatalf("processes partial: %+v %+v", w, u)
	}
}

func TestWireDropsWhatTheProtocolCannotCarry(t *testing.T) {
	r := complete()
	bad := "lib ssl" // not a protocol token
	good := "libssl.so.3"
	r.Observations = []Observation{
		{Detector: "elf-needed@1", Evidence: "linked", Locator: "a1", Library: &LibraryMetadata{Name: good}},
		{Detector: "elf-needed@1", Evidence: "linked", Locator: "a2", Library: &LibraryMetadata{Name: bad}},
		{Detector: "no-version", Evidence: "linked", Locator: "a3", Library: &LibraryMetadata{Name: good}},
		{Detector: "elf-needed@1", Evidence: "linked", Locator: "a4"},
	}
	w := r.Wire(wireTime)
	checkProtocol(t, w)
	if w.Dropped != 3 || len(w.Observations) != 1 || w.Outcome != "partial" || !slices.Contains(w.Omissions, "unsupported") {
		t.Fatalf("drops: %+v", w)
	}
}

func TestWireDetectorLevelOutcomes(t *testing.T) {
	root := t.TempDir()
	_, cert := certificateFixture(t)
	writeFixture(t, filepath.Join(root, "server.pem"), string(cert))
	writeFixture(t, filepath.Join(root, "nginx.conf"), "include other.conf;\nssl_protocols TLSv1.3;\n")

	// A byte budget hit while parsing is charged to that file's detector.
	// One file only: the budget is shared, so a second file would stop
	// before routing and make every detector unknown.
	single := t.TempDir()
	writeFixture(t, filepath.Join(single, "server.pem"), string(cert))
	report, err := Scan(context.Background(), single, Limits{MaxEntries: 10, MaxDepth: 1}, 64, 10)
	if err != nil || report.Unattributed != 0 {
		t.Fatalf("budget scan: %+v, %v", report, err)
	}
	w := report.Wire(wireTime)
	checkProtocol(t, w)
	if u := unit(t, w, "x509-certificate"); eligible(u) != 1 || u.BudgetExceeded != 1 || u.Visited != 0 ||
		!slices.Contains(w.Omissions, "budget") || w.Outcome != "partial" {
		t.Fatalf("budget not charged to the detector: %+v %+v", w, u)
	}

	// A configuration file read only in part is unsupported, not visited,
	// even though its literal facts are still reported.
	report, err = Scan(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 1}, 1<<20, 10)
	if err != nil {
		t.Fatal(err)
	}
	w = report.Wire(wireTime)
	checkProtocol(t, w)
	if u := unit(t, w, "crypto-config"); eligible(u) != 1 || u.Unsupported != 1 || u.Visited != 0 ||
		!slices.Contains(w.Omissions, "unsupported") || w.Outcome != "partial" {
		t.Fatalf("partial configuration: %+v %+v", w, u)
	}
}

func TestWireProcessCoverageBoundaries(t *testing.T) {
	r := complete()
	r.Processes = ProcessCoverage{Requested: 1, Inspected: 1}
	if u := unit(t, r.Wire(wireTime), "proc-maps"); eligible(u) != 1 {
		t.Fatalf("single process: %+v", u)
	}
	for name, mutate := range map[string]func(*ScanReport){
		"failed":       func(r *ScanReport) { r.Outcome = "failed" },
		"cancelled":    func(r *ScanReport) { r.Cancelled, r.Outcome = true, "partial" },
		"inconsistent": func(r *ScanReport) { r.Processes.Requested = 2 },
	} {
		r := complete()
		r.Processes = ProcessCoverage{Requested: 1, Inspected: 1}
		mutate(&r)
		w := r.Wire(wireTime)
		checkProtocol(t, w)
		if u := unit(t, w, "proc-maps"); u.Eligible != nil {
			t.Fatalf("%s: process coverage claimed known: %+v", name, u)
		}
	}
}

func TestWireTimestampsAreUTCSeconds(t *testing.T) {
	r := complete()
	r.Observations = []Observation{{Detector: "elf-needed@1", Evidence: "linked", Locator: "a1", Library: &LibraryMetadata{Name: "libssl.so.3"}}}
	at := time.Date(2026, 12, 8, 5, 30, 0, 123456789, time.FixedZone("x", 5*3600+1800))
	if w := r.Wire(at); w.Observations[0].ObservedAt != "2026-12-08T00:00:00Z" {
		t.Fatalf("observedAt %q", w.Observations[0].ObservedAt)
	}
}

func mergeUnit(detector, version string, eligible *int64, visited, skipped int64) contracts.CoverageUnit {
	return contracts.CoverageUnit{Detector: detector, DetectorVersion: version, Eligible: eligible, Visited: visited, Skipped: skipped}
}

func count(n int64) *int64 { return &n }

func TestMergeWireClaimsNoMoreThanEveryPart(t *testing.T) {
	obs := func(locator string) contracts.Observation { return contracts.Observation{Locator: locator} }
	a := WireScan{Outcome: "complete", Observations: []contracts.Observation{obs("a1")}, Omissions: []string{},
		Coverage: []contracts.CoverageUnit{mergeUnit("x509-certificate", "1", count(2), 2, 0), mergeUnit("crypto-config", "1", count(1), 1, 0)}}
	b := WireScan{Outcome: "complete", Observations: []contracts.Observation{obs("b1"), obs("b2")}, Omissions: []string{},
		Coverage: []contracts.CoverageUnit{mergeUnit("x509-certificate", "1", count(3), 3, 0), mergeUnit("crypto-config", "1", count(0), 0, 0)}}

	got := MergeWire(a, b)
	if got.Outcome != "complete" || len(got.Observations) != 3 || got.Observations[2].Locator != "b2" || len(got.Omissions) != 0 {
		t.Fatalf("complete parts: %+v", got)
	}
	if u := got.Coverage[0]; u.Detector != "x509-certificate" || u.Eligible == nil || *u.Eligible != 5 || u.Visited != 5 {
		t.Fatalf("summed unit %+v", u)
	}

	for name, c := range map[string]struct {
		spoil   func(*WireScan)
		outcome string
		unknown string // detector whose eligible count must be unknown
	}{
		"unknown count": {func(w *WireScan) { w.Coverage[0].Eligible = nil }, "partial", "x509-certificate"},
		"other version": {func(w *WireScan) { w.Coverage[0].DetectorVersion = "2" }, "partial", "x509-certificate"},
		"missing unit":  {func(w *WireScan) { w.Coverage = w.Coverage[1:] }, "partial", "x509-certificate"},
		"partial part": {func(w *WireScan) {
			w.Outcome = "partial"
			w.Omissions = []string{"excluded"}
		}, "partial", ""},
		"failed part": {func(w *WireScan) { w.Outcome = "failed" }, "failed", ""},
		"odd outcome": {func(w *WireScan) { w.Outcome = "mystery" }, "failed", ""},
		"dropped":     {func(w *WireScan) { w.Dropped = 1 }, "partial", ""},
		"budget unit": {func(w *WireScan) { w.Coverage[1].BudgetExceeded = 1 }, "partial", ""},
	} {
		spoiled := b
		spoiled.Coverage = slices.Clone(b.Coverage)
		spoiled.Omissions = slices.Clone(b.Omissions)
		c.spoil(&spoiled)
		got := MergeWire(a, spoiled)
		if got.Outcome != c.outcome {
			t.Errorf("%s: outcome %s, want %s", name, got.Outcome, c.outcome)
		}
		for _, u := range got.Coverage {
			if u.Detector == c.unknown && u.Eligible != nil {
				t.Errorf("%s: %s eligible %d, want unknown", name, u.Detector, *u.Eligible)
			}
		}
	}

	both := MergeWire(WireScan{Outcome: "partial", Omissions: []string{"excluded", "budget"}}, WireScan{Outcome: "partial", Omissions: []string{"budget", "unsupported"}})
	if !slices.Equal(both.Omissions, []string{"excluded", "budget", "unsupported"}) {
		t.Fatalf("omissions %v", both.Omissions)
	}
	if none := MergeWire(); none.Outcome != "failed" {
		t.Fatalf("no parts: %+v", none)
	}
	if one := MergeWire(a); one.Outcome != "complete" || *one.Coverage[0].Eligible != 2 {
		t.Fatalf("one part: %+v", one)
	}
}
