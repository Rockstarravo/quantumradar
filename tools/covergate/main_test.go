package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mod = "example.test/m"

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseProfileMergesBinaries(t *testing.T) {
	profile := "mode: atomic\n" +
		mod + "/a/x.go:1.1,3.2 2 0\n" +
		mod + "/a/x.go:1.1,3.2 2 5\n" + // the same block, hit by a second binary
		mod + "/a/x.go:4.1,4.9 1 0\n" +
		"\n"
	blocks, err := parseProfile(strings.NewReader(profile), mod)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 2 || !blocks[0].hit || blocks[1].hit || blocks[0].file != "a/x.go" || blocks[0].endLine != 3 {
		t.Fatalf("blocks %+v", blocks)
	}
}

func TestParseProfileRefusals(t *testing.T) {
	for name, profile := range map[string]string{
		"empty":          "",
		"no mode":        mod + "/a/x.go:1.1,3.2 2 0\n",
		"outside module": "mode: set\nother.test/a/x.go:1.1,3.2 2 0\n",
		"no colon":       "mode: set\nnothing here\n",
		"two fields":     "mode: set\n" + mod + "/a/x.go:1.1,3.2 2\n",
		"no comma":       "mode: set\n" + mod + "/a/x.go:1.1 2 0\n",
		"no column":      "mode: set\n" + mod + "/a/x.go:1,3.2 2 0\n",
		"bad count":      "mode: set\n" + mod + "/a/x.go:1.1,3.2 2 x\n",
		"negative":       "mode: set\n" + mod + "/a/x.go:1.1,3.2 -2 0\n",
		"backwards":      "mode: set\n" + mod + "/a/x.go:5.1,3.2 2 0\n",
	} {
		if _, err := parseProfile(strings.NewReader(profile), mod); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPackagesLeaveOutTestTooling(t *testing.T) {
	blocks := []block{
		{file: "a/x.go", stmts: 3, hit: true},
		{file: "a/y.go", stmts: 1},
		{file: "internal/loadgen/l.go", stmts: 100},
		{file: "internal/postgres/pgtest/p.go", stmts: 100},
	}
	per, all := packages(blocks)
	if len(per) != 1 || per["a"] != (tally{3, 4}) || all != (tally{3, 4}) {
		t.Fatalf("per %v all %v", per, all)
	}
	if (tally{}).percent() != 100 {
		t.Error("an empty tally is not fully covered")
	}
}

func TestHunkNew(t *testing.T) {
	cases := []struct {
		header       string
		start, count int
		ok           bool
	}{
		{"@@ -1,2 +3,4 @@ func f()", 3, 4, true},
		{"@@ -1 +7 @@", 7, 1, true},
		{"@@ -5,2 +4,0 @@", 4, 0, true},
		{"@@ -1", 0, 0, false},
		{"@@ -1 7 @@", 0, 0, false},
		{"@@ -1 +x @@", 0, 0, false},
		{"@@ -1 +-1 @@", 0, 0, false},
		{"@@ -1 +3,y @@", 0, 0, false},
		{"@@ -1 +3,-1 @@", 0, 0, false},
	}
	for _, c := range cases {
		start, count, err := hunkNew(c.header)
		if (err == nil) != c.ok || start != c.start || count != c.count {
			t.Errorf("%q: %d %d %v", c.header, start, count, err)
		}
	}
}

func TestChangedLinesKeepsShippedGoOnly(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/a/x.go b/a/x.go",
		"--- a/a/x.go",
		"+++ b/a/x.go",
		"@@ -1,0 +2,2 @@",
		"+line",
		"+line",
		"@@ -9 +10 @@",
		"+++ b/a/x_test.go",
		"@@ -1 +1,5 @@",
		"+++ b/internal/loadgen/l.go",
		"@@ -1 +1,5 @@",
		"+++ b/README.md",
		"@@ -1 +1,5 @@",
		"+++ /dev/null",
		"@@ -1,3 +0,0 @@",
	}, "\n")
	got, err := changedLines(strings.NewReader(diff))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got["a/x.go"]) != 3 || got["a/x.go"][2] != 10 {
		t.Fatalf("changed %v", got)
	}
	if _, err := changedLines(strings.NewReader("+++ b/a/x.go\n@@ broken @@\n")); err == nil {
		t.Error("accepted a broken hunk header")
	}
}

func TestChangedCoverageCountsStatementLines(t *testing.T) {
	blocks := []block{
		{file: "a/x.go", startLine: 1, endLine: 3, stmts: 2, hit: true},
		{file: "a/x.go", startLine: 3, endLine: 6, stmts: 2},
		{file: "a/x.go", startLine: 8, endLine: 8, stmts: 0},
		{file: "b/y.go", startLine: 1, endLine: 9, stmts: 5},
	}
	// Line 3 is in a covered and an uncovered block: covered. Line 5 only
	// in the uncovered one. Lines 8 (no statements) and 20 (no block) are
	// not counted.
	got := changedCoverage(blocks, map[string][]int{"a/x.go": {2, 3, 5, 8, 20}})
	if got != (tally{covered: 2, total: 3}) {
		t.Fatalf("tally %+v", got)
	}
}

// fixture is a small module's profile, floor and diff on disk.
type fixture struct {
	dir, profile, floor, diff string
}

func newFixture(t *testing.T, floor string) fixture {
	t.Helper()
	dir := t.TempDir()
	return fixture{
		dir: dir,
		profile: write(t, dir, "cover.out", "mode: atomic\n"+
			mod+"/a/x.go:1.1,2.2 9 1\n"+
			mod+"/a/x.go:3.1,4.2 1 0\n"+
			mod+"/internal/knowledge/k.go:1.1,2.2 9 1\n"+
			mod+"/internal/knowledge/k.go:3.1,4.2 1 0\n"),
		floor: write(t, dir, "floor", floor+"\n"),
		diff:  write(t, dir, "d.patch", "+++ b/a/x.go\n@@ -0,0 +1,4 @@\n"),
	}
}

func (f fixture) config() config {
	return config{profile: f.profile, module: mod, floorFile: f.floor, packageMin: 85, strictMin: 95, changedMin: 90}
}

func TestEvaluateRules(t *testing.T) {
	f := newFixture(t, "90")
	res, err := evaluate(f.config())
	if err != nil || len(res.failures) != 0 || res.total != (tally{18, 20}) || res.changed != nil {
		t.Fatalf("passing: %+v %v", res, err)
	}

	c := f.config()
	c.floorFile = write(t, f.dir, "high", "90.5")
	c.strict = []string{"internal/knowledge", "internal/assessment"}
	c.diff = f.diff
	c.packageMin = 91
	res, err = evaluate(c)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"below the floor of 90.50%", "a is 90.0% covered, below 91%", "internal/knowledge is 90.0% covered, below 91%",
		"internal/knowledge is 90.0% covered, below 95% for a new package", "changed lines are 50.0% covered (2 of 4)"}
	joined := strings.Join(res.failures, "\n")
	for _, w := range want {
		if !strings.Contains(joined, w) {
			t.Errorf("missing failure %q in\n%s", w, joined)
		}
	}
	if len(res.failures) != len(want) {
		t.Errorf("failures:\n%s", joined)
	}

	// A change without statements passes the changed-lines rule.
	c = f.config()
	c.diff = write(t, f.dir, "none.patch", "+++ b/a/x.go\n@@ -0,0 +9,2 @@\n")
	if res, err := evaluate(c); err != nil || len(res.failures) != 0 || res.changed.total != 0 {
		t.Fatalf("no statements: %+v %v", res, err)
	}
}

func TestEvaluateRefusals(t *testing.T) {
	f := newFixture(t, "90")
	missing := filepath.Join(f.dir, "missing")
	cases := map[string]func(*config){
		"no profile":     func(c *config) { c.profile = missing },
		"bad profile":    func(c *config) { c.profile = write(t, f.dir, "bad", "nonsense") },
		"no floor":       func(c *config) { c.floorFile = missing },
		"bad floor":      func(c *config) { c.floorFile = write(t, f.dir, "badfloor", "ninety") },
		"floor over 100": func(c *config) { c.floorFile = write(t, f.dir, "over", "101") },
		"no statements":  func(c *config) { c.profile = write(t, f.dir, "empty", "mode: set\n") },
		"no diff":        func(c *config) { c.diff = missing },
		"bad diff":       func(c *config) { c.diff = write(t, f.dir, "baddiff", "+++ b/a/x.go\n@@ x @@\n") },
	}
	for name, change := range cases {
		c := f.config()
		change(&c)
		if _, err := evaluate(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRunWritesFiguresAndSummary(t *testing.T) {
	f := newFixture(t, "80")
	out := filepath.Join(f.dir, "figures")
	summary := filepath.Join(f.dir, "summary.md")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-profile", f.profile, "-module", mod, "-floor", f.floor, "-changed-min", "50",
		"-diff", f.diff, "-out", out, "-summary", summary, "-strict", "internal/knowledge", "-strict-min", "90"}, &stdout, &stderr)
	if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "shipped code 90.00% covered (floor 80.00%)") ||
		!strings.Contains(stdout.String(), "changed lines 50.0% covered (2 of 4)") {
		t.Fatalf("%d %q %q", code, stdout.String(), stderr.String())
	}
	for name, want := range map[string]string{
		"total.txt":    "90.00\n",
		"changed.txt":  "50.0 2 4\n",
		"packages.txt": "a 90.0\ninternal/knowledge 90.0\n",
	} {
		got, err := os.ReadFile(filepath.Join(out, name))
		if err != nil || string(got) != want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	md, err := os.ReadFile(summary)
	if err != nil || !strings.Contains(string(md), "| internal/knowledge | 90.0% | 10 |") ||
		!strings.Contains(string(md), "Changed lines: 50.0% (2 of 4)") || !strings.Contains(string(md), "Not counted (test tooling): internal/loadgen") {
		t.Fatalf("summary %q %v", md, err)
	}

	// A no-statement change reads as such in the summary.
	none := write(t, f.dir, "none.patch", "+++ b/a/x.go\n@@ -0,0 +9,2 @@\n")
	if !strings.Contains(markdown(mustEvaluate(t, config{profile: f.profile, module: mod, floorFile: f.floor, diff: none})), "no changed statements") {
		t.Error("summary of a change without statements")
	}
}

func mustEvaluate(t *testing.T, c config) result {
	t.Helper()
	res, err := evaluate(c)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRunExitCodes(t *testing.T) {
	f := newFixture(t, "95")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-profile", f.profile, "-module", mod, "-floor", f.floor}, &stdout, &stderr); code != 1 ||
		!strings.Contains(stderr.String(), "::error::shipped code is 90.00% covered, below the floor of 95.00%") {
		t.Fatalf("below floor: %d %q", code, stderr.String())
	}
	blocked := write(t, f.dir, "file", "x")
	for name, args := range map[string][]string{
		"no profile":         {},
		"extra argument":     {"-profile", f.profile, "extra"},
		"unknown flag":       {"-nonsense"},
		"unreadable profile": {"-profile", filepath.Join(f.dir, "missing")},
		"figures blocked":    {"-profile", f.profile, "-module", mod, "-floor", f.floor, "-out", filepath.Join(blocked, "sub")},
		"summary blocked":    {"-profile", f.profile, "-module", mod, "-floor", f.floor, "-summary", filepath.Join(blocked, "sub")},
	} {
		stderr.Reset()
		if code := run(args, &stdout, &stderr); code != 2 || stderr.Len() == 0 {
			t.Errorf("%s: %d %q", name, code, stderr.String())
		}
	}
}
