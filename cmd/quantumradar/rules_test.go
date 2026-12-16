package main

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

func TestRulesPrintsReleaseAndDigest(t *testing.T) {
	code, out, errOut := runCmd("rules")
	want := regexp.MustCompile(`^release  \d{4}\.\d{1,2}\.\d+ \(schema ` + strconv.Itoa(knowledge.SchemaVersion) + `\), released \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n` +
		`digest   sha256:[0-9a-f]{64}\ncontents \d+ rules, \d+ aliases\n$`)
	if code != 0 || errOut != "" || !want.MatchString(out) {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	r, err := knowledge.Baseline()
	if err != nil || !strings.Contains(out, r.Digest()) {
		t.Fatalf("does not print the baseline digest: %v", err)
	}
	if code, _, errOut := runCmd("rules", "extra"); code != 2 || !strings.HasPrefix(errOut, "rules takes no arguments\n\nusage:") {
		t.Fatalf("rules with arguments: %d %q", code, errOut)
	}
}

func TestRulesRefusesUnusableRules(t *testing.T) {
	err := printRules(&strings.Builder{}, func() (*knowledge.Ruleset, error) { return nil, knowledge.ErrDigestMismatch })
	if !errors.Is(err, knowledge.ErrDigestMismatch) || !strings.HasPrefix(err.Error(), "the built-in rules cannot be used") {
		t.Fatal(err)
	}
	r, _ := knowledge.Baseline()
	if err := printRules(brokenWriter{}, func() (*knowledge.Ruleset, error) { return r, nil }); err == nil {
		t.Fatal("a failed write was not reported")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }
