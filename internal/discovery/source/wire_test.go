package source

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

func gitRepo(t *testing.T) (string, func(args ...string) string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("Git is required for snapshot tests")
	}
	root := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
			"-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git failed: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	return root, git
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func coverageOf(r Report, detector string) DetectorCoverage {
	for _, c := range r.Coverage {
		if c.Detector == detector {
			return c
		}
	}
	return DetectorCoverage{}
}

func TestKeyedScanKeepsLocatorsAcrossCommits(t *testing.T) {
	root, git := gitRepo(t)
	writeFiles(t, root, map[string]string{
		"svc/main.go":       "package main\nimport \"crypto/aes\"\nfunc f() { aes.NewCipher(nil) }\n",
		"go.mod":            "module fixture.invalid\nrequire golang.org/x/crypto v0.48.0\n",
		"deploy/nginx.conf": "ssl_protocols TLSv1.3;\n",
	})
	git("add", ".")
	git("commit", "-qm", "one")
	first := git("rev-parse", "HEAD")
	writeFiles(t, root, map[string]string{"svc/other.go": "package main\nimport \"crypto/md5\"\nvar _ = md5.New\n"})
	git("add", ".")
	git("commit", "-qm", "two")
	second := git("rev-parse", "HEAD")

	key := [32]byte{1, 2, 3}
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	opts := Options{LocatorKey: &key, Now: func() time.Time { return at }}
	a, err := ScanSnapshot(context.Background(), root, first, opts)
	if err != nil || a.Outcome != "complete" || a.SchemaVersion != ReportSchemaVersion || a.LocatorKeyID != LocatorKeyID(key) ||
		a.StartedAt != "2026-12-01T10:00:00Z" || a.FinishedAt != a.StartedAt || a.Cancelled {
		t.Fatalf("first scan: %+v %v", a, err)
	}
	b, err := ScanSnapshot(context.Background(), root, second, opts)
	if err != nil || b.Outcome != "complete" {
		t.Fatalf("second scan: %+v %v", b, err)
	}
	locators := func(r Report) map[string]bool {
		m := map[string]bool{}
		for _, o := range r.Observations {
			m[o.Locator] = true
		}
		return m
	}
	la, lb := locators(a), locators(b)
	for l := range la {
		if !lb[l] {
			t.Fatalf("locator %s of an unchanged file changed between commits", l)
		}
	}
	if len(lb) != len(la)+1 || la[SourceLocator(key, "svc/other.go")] || !lb[SourceLocator(key, "svc/other.go")] {
		t.Fatalf("locators %v then %v", la, lb)
	}
	if c := coverageOf(b, "go-stdlib@1"); c.Eligible != 2 || c.Inspected != 2 {
		t.Fatalf("go coverage %+v", c)
	}
	if c := coverageOf(b, "source-config@1"); c.Eligible != 1 || c.Inspected != 1 {
		t.Fatalf("config coverage %+v", c)
	}
	sum := 0
	for _, c := range b.Coverage {
		sum += c.Eligible
	}
	if sum != b.Eligible || len(b.Coverage) != len(Detectors) {
		t.Fatalf("coverage %+v does not add up to %d", b.Coverage, b.Eligible)
	}

	// Without a key, locators are scan-scoped and no key is named.
	c, err := ScanSnapshot(context.Background(), root, first, Options{})
	if err != nil || c.LocatorKeyID != "" || reflect.DeepEqual(locators(c), la) {
		t.Fatalf("unkeyed scan: %+v %v", c, err)
	}

	w := b.Wire()
	if w.Outcome != "complete" || w.Dropped != 0 || len(w.Omissions) != 0 || len(w.Coverage) != len(Detectors) {
		t.Fatalf("wire %+v", w)
	}
	for _, u := range w.Coverage {
		if u.Eligible == nil || *u.Eligible != u.Visited {
			t.Fatalf("unit %+v", u)
		}
	}
	for _, o := range w.Observations {
		if !contracts.ValidObservation(o) || o.Source != "git" || o.ObservedAt != b.FinishedAt {
			t.Fatalf("observation %+v", o)
		}
	}
	if !reflect.DeepEqual(b.Wire(), w) {
		t.Fatal("the same report must convert to the same scan")
	}
}

func TestWireMapsEvidence(t *testing.T) {
	r := Report{Outcome: "complete", FinishedAt: "2026-12-01T10:00:00Z", Detectors: []string{"go-stdlib@1"},
		Coverage: []DetectorCoverage{{Detector: "go-stdlib@1", Eligible: 1, Inspected: 1}},
		Observations: []Observation{
			{Locator: "l1", Detector: "go-stdlib@1", Evidence: Evidence{Kind: "import", Algorithm: "AES", Line: 2}},
			{Locator: "l1", Detector: "go-stdlib@1", Evidence: Evidence{Kind: "static_call", Algorithm: "AES", Purpose: "encryption", Line: 3}},
			{Locator: "l1", Detector: "go-stdlib@1", Evidence: Evidence{Kind: "static_call", Algorithm: "MD5", Purpose: "digest", Line: 4, Test: true}},
			{Locator: "l1", Detector: "go-stdlib@1", Evidence: Evidence{Kind: "static_call", Algorithm: "RSA", Line: 5}},
			{Locator: "l2", Detector: "dependency-manifest@1", Evidence: Evidence{Kind: "manifest", Library: "golang.org/x/crypto", Line: 2}},
			{Locator: "l3", Detector: "source-config@1", Evidence: Evidence{Kind: "config", Library: "openssh", Setting: "Ciphers", Value: "aes256-gcm@openssh.com", Line: 1}},
			{Locator: "l4", Detector: "java-api@1", Evidence: Evidence{Kind: "import", Library: "JCA", Line: 1}},
		}}
	w := r.Wire()
	type got struct{ kind, evidence, confidence, algorithm, library, purpose string }
	deref := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	var have []got
	for _, o := range w.Observations {
		have = append(have, got{o.ArtifactKind, o.EvidenceType, o.Confidence, deref(o.Algorithm), deref(o.Library), deref(o.Purpose)})
	}
	want := []got{
		{"source", "static_import", "medium", "AES", "", ""},
		{"source", "static_call", "high", "AES", "", "encryption"},
		{"source", "test", "low", "MD5", "", "digest"},
		{"source", "static_call", "high", "RSA", "", ""},
		{"manifest", "manifest", "high", "", "golang.org/x/crypto", ""},
		{"config", "configured", "high", "aes256-gcm:openssh.com", "", "encryption"},
		{"source", "static_import", "medium", "", "JCA", ""},
	}
	if !reflect.DeepEqual(have, want) || w.Dropped != 0 {
		t.Fatalf("mapped %+v, dropped %d", have, w.Dropped)
	}
	if *w.Observations[0].Line != 2 || w.Observations[0].DetectorVersion != "1" || w.Observations[0].Detector != "go-stdlib" {
		t.Fatalf("identity %+v", w.Observations[0])
	}
}

func TestWireNeverClaimsMoreThanTheReport(t *testing.T) {
	base := func() Report {
		return Report{Outcome: "complete", FinishedAt: "2026-12-01T10:00:00Z", Detectors: []string{"go-stdlib@1", "java-api@1"},
			Coverage:     []DetectorCoverage{{Detector: "go-stdlib@1", Eligible: 2, Inspected: 2}, {Detector: "java-api@1"}},
			Observations: []Observation{}}
	}
	known := func(w WireScan) []bool {
		var out []bool
		for _, u := range w.Coverage {
			out = append(out, u.Eligible != nil)
		}
		return out
	}
	for _, tc := range []struct {
		name      string
		change    func(*Report)
		outcome   string
		omissions []string
		known     []bool
	}{
		{"complete", func(*Report) {}, "complete", []string{}, []bool{true, true}},
		{"skipped", func(r *Report) {
			r.Outcome = "partial"
			r.Coverage[0] = DetectorCoverage{Detector: "go-stdlib@1", Eligible: 2, Inspected: 1, Skipped: 1}
		}, "partial", []string{"budget"}, []bool{true, true}},
		{"failed file", func(r *Report) {
			r.Outcome = "partial"
			r.Coverage[0] = DetectorCoverage{Detector: "go-stdlib@1", Eligible: 2, Inspected: 1, Failed: 1}
		}, "partial", []string{"unsupported"}, []bool{true, true}},
		{"incomplete file", func(r *Report) {
			r.Outcome = "partial"
			r.Coverage[0].Incomplete = 1
		}, "partial", []string{"unsupported"}, []bool{true, true}},
		{"report claims complete despite a skip", func(r *Report) {
			r.Coverage[0] = DetectorCoverage{Detector: "go-stdlib@1", Eligible: 2, Inspected: 1, Skipped: 1}
		}, "partial", []string{"budget"}, []bool{true, true}},
		{"counts that do not add up", func(r *Report) { r.Coverage[0].Eligible = 3 }, "partial", []string{}, []bool{false, true}},
		{"more incomplete than inspected", func(r *Report) { r.Coverage[0].Incomplete = 3 }, "partial", []string{}, []bool{false, true}},
		{"negative counts", func(r *Report) { r.Coverage[0].Skipped = -1 }, "partial", []string{}, []bool{false, true}},
		{"missing detector coverage", func(r *Report) { r.Coverage = r.Coverage[:1] }, "partial", []string{}, []bool{true, false}},
		{"unnamed detector", func(r *Report) { r.Detectors = append(r.Detectors, "bad") }, "partial", []string{}, []bool{true, true}},
		{"no detectors", func(r *Report) { r.Detectors = nil }, "partial", []string{}, nil},
		{"cancelled", func(r *Report) { r.Outcome, r.Cancelled = "partial", true }, "partial", []string{"cancelled"}, []bool{false, false}},
		{"failed", func(r *Report) { r.Outcome = "failed" }, "failed", []string{}, []bool{false, false}},
		{"unknown outcome", func(r *Report) { r.Outcome = "fine" }, "failed", []string{}, []bool{false, false}},
		{"dropped observation", func(r *Report) {
			r.Observations = []Observation{{Locator: "l", Detector: "go-stdlib@1", Evidence: Evidence{Kind: "unknown"}}}
		}, "partial", []string{"unsupported"}, []bool{true, true}},
		{"invalid locator", func(r *Report) {
			r.Observations = []Observation{{Locator: "not a token", Detector: "go-stdlib@1", Evidence: Evidence{Kind: "import"}}}
		}, "partial", []string{"unsupported"}, []bool{true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := base()
			tc.change(&r)
			w := r.Wire()
			if w.Outcome != tc.outcome || !slices.Equal(w.Omissions, tc.omissions) || !slices.Equal(known(w), tc.known) {
				t.Fatalf("outcome %s omissions %v known %v", w.Outcome, w.Omissions, known(w))
			}
			// Whatever the report says, the result is a valid finalization.
			for _, u := range w.Coverage {
				if u.Eligible != nil && *u.Eligible != u.Terminal() {
					t.Fatalf("unit %+v", u)
				}
			}
		})
	}
}

func TestUnparsableFileMakesTheScanPartial(t *testing.T) {
	root, git := gitRepo(t)
	writeFiles(t, root, map[string]string{
		"ok.go":     "package a\nimport \"crypto/aes\"\nvar _ = aes.NewCipher\n",
		"broken.go": "package a\nfunc {\n",
	})
	git("add", ".")
	git("commit", "-qm", "one")
	r, err := ScanSnapshot(context.Background(), root, git("rev-parse", "HEAD"), Options{})
	c := coverageOf(r, "go-stdlib@1")
	if err != nil || r.Outcome != "partial" || r.Failed != 1 || r.Inspected != 1 || r.Eligible != 2 ||
		c.Eligible != 2 || c.Inspected != 1 || c.Failed != 1 {
		t.Fatalf("report %+v coverage %+v %v", r, c, err)
	}
	w := r.Wire()
	if w.Outcome != "partial" || !slices.Equal(w.Omissions, []string{"unsupported"}) || w.Coverage[0].Unsupported != 1 || *w.Coverage[0].Eligible != 2 {
		t.Fatalf("wire %+v", w)
	}
}
