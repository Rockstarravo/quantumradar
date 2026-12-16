package golden_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/source"
	"github.com/Rockstarravo/quantumradar/internal/golden"
)

// fixtureRepo commits testdata/repo to a new Git repository, as an
// operator's repository would be, and returns it with its commit.
func fixtureRepo(t *testing.T) (dir, commit string) {
	t.Helper()
	dir = t.TempDir()
	files, err := os.ReadDir("testdata/repo")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join("testdata/repo", f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=golden", "-c", "user.email=golden@example.invalid",
			"-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "fixture")
	return dir, git("rev-parse", "HEAD")
}

// The detectors: the real source scan of the fixture repository, mapped to
// the wire, reports each fixture case's evidence at its file and line. A
// detector that dropped OAEP's purpose or the size an AES name states, or
// reported anything else for a fixture line, fails here.
func TestDetectorsReportTheReviewedEvidence(t *testing.T) {
	m := manifest(t)
	dir, commit := fixtureRepo(t)
	var key [32]byte
	key[0] = 1
	report, err := source.ScanSnapshot(context.Background(), dir, commit, source.Options{LocatorKey: &key})
	if err != nil {
		t.Fatal(err)
	}
	wire := report.Wire()
	if wire.Outcome != "complete" {
		t.Fatalf("scan outcome %s", wire.Outcome)
	}
	fixtures := 0
	for _, c := range m.Cases {
		if c.Fixture == nil {
			continue
		}
		fixtures++
		t.Run(c.ID, func(t *testing.T) {
			got := atLine(wire.Observations, source.SourceLocator(key, c.Fixture.File), c.Fixture.Line, c.Evidence)
			if got == nil {
				t.Fatalf("%s:%d: no observation of %+v; the line has %s", c.Fixture.File, c.Fixture.Line, c.Evidence,
					describe(wire.Observations, source.SourceLocator(key, c.Fixture.File), c.Fixture.Line))
			}
		})
	}
	if fixtures < 10 {
		t.Fatalf("only %d fixture cases", fixtures)
	}
}

// atLine finds the observation at a file's line with exactly the evidence.
func atLine(all []contracts.Observation, locator string, line int, want golden.Evidence) *contracts.Observation {
	for i, o := range all {
		if o.Locator == locator && o.Line != nil && *o.Line == int64(line) && same(o, want) {
			return &all[i]
		}
	}
	return nil
}

func same(o contracts.Observation, e golden.Evidence) bool {
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	bits := (o.KeyBits == nil) == (e.KeyBits == nil) && (o.KeyBits == nil || *o.KeyBits == *e.KeyBits)
	return o.ArtifactKind == e.Kind && str(o.Algorithm) == e.Algorithm && str(o.Library) == e.Library &&
		str(o.Purpose) == e.Purpose && bits
}

func describe(all []contracts.Observation, locator string, line int) string {
	var out []string
	for _, o := range all {
		if o.Locator == locator && o.Line != nil && *o.Line == int64(line) {
			p := "none"
			if o.Purpose != nil {
				p = *o.Purpose
			}
			a := ""
			if o.Algorithm != nil {
				a = *o.Algorithm
			}
			out = append(out, o.ArtifactKind+" "+a+" purpose "+p)
		}
	}
	if len(out) == 0 {
		return "nothing"
	}
	return strings.Join(out, "; ")
}
