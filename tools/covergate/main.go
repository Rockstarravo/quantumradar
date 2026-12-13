// Command covergate enforces QuantumRadar's Go coverage rules on a merged
// coverage profile (go test -coverpkg=./... -coverprofile):
//
//   - shipped code, which is every package except the documented test
//     tooling, is covered at least to the floor in .github/coverage-floor;
//   - every shipped package is covered to at least -package-min;
//   - every package named in -strict is covered to at least -strict-min;
//   - lines a change adds or modifies in shipped, non-test Go files are
//     covered to at least -changed-min, when -diff names a unified diff.
//
// A statement block repeats once per test binary in such a profile; it
// counts as covered when any binary covered it. It writes the figures to
// -out (total.txt, changed.txt, packages.txt) for the pull request summary
// and a Markdown table to -summary. It reads only local files.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Excluded packages are test tooling, never shipped in a binary.
var excluded = []string{
	"internal/loadgen",
	"cmd/loadgen",
	"internal/postgres/pgtest",
	"internal/identity/identitytest",
}

// block is one statement block of the profile, merged across binaries.
type block struct {
	file               string // path relative to the module root
	startLine, endLine int
	stmts              int
	hit                bool
}

// parseProfile reads a coverage profile and merges repeated blocks. Paths
// outside module are refused, so the figures always describe this module.
func parseProfile(r io.Reader, module string) ([]block, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	if !sc.Scan() || !strings.HasPrefix(sc.Text(), "mode: ") {
		return nil, errors.New("not a coverage profile: no mode line")
	}
	index := map[string]int{}
	var out []block
	line := 1
	for sc.Scan() {
		line++
		text := sc.Text()
		if text == "" {
			continue
		}
		// name.go:L1.C1,L2.C2 statements count
		colon := strings.LastIndex(text, ":")
		fields := strings.Fields(text[colon+1:])
		if colon < 0 || len(fields) != 3 {
			return nil, fmt.Errorf("profile line %d is malformed", line)
		}
		file, ok := strings.CutPrefix(text[:colon], module+"/")
		if !ok {
			return nil, fmt.Errorf("profile line %d is outside module %s", line, module)
		}
		start, end, ok := strings.Cut(fields[0], ",")
		if !ok {
			return nil, fmt.Errorf("profile line %d is malformed", line)
		}
		startLine, err1 := lineOf(start)
		endLine, err2 := lineOf(end)
		stmts, err3 := strconv.Atoi(fields[1])
		count, err4 := strconv.ParseInt(fields[2], 10, 64)
		if err := errors.Join(err1, err2, err3, err4); err != nil || stmts < 0 || count < 0 || endLine < startLine {
			return nil, fmt.Errorf("profile line %d is malformed", line)
		}
		key := file + ":" + fields[0]
		if i, seen := index[key]; seen {
			out[i].hit = out[i].hit || count > 0
			continue
		}
		index[key] = len(out)
		out = append(out, block{file: file, startLine: startLine, endLine: endLine, stmts: stmts, hit: count > 0})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func lineOf(pos string) (int, error) {
	l, _, ok := strings.Cut(pos, ".")
	if !ok {
		return 0, errors.New("no column")
	}
	return strconv.Atoi(l)
}

// shipped reports whether pkg is shipped code.
func shipped(pkg string) bool {
	return !slices.Contains(excluded, pkg)
}

// tally is covered and total statements.
type tally struct{ covered, total int }

func (t tally) percent() float64 {
	if t.total == 0 {
		return 100
	}
	return 100 * float64(t.covered) / float64(t.total)
}

// packages sums shipped blocks per package and in total.
func packages(blocks []block) (map[string]tally, tally) {
	per := map[string]tally{}
	var all tally
	for _, b := range blocks {
		pkg := path.Dir(b.file)
		if !shipped(pkg) {
			continue
		}
		t := per[pkg]
		t.total += b.stmts
		all.total += b.stmts
		if b.hit {
			t.covered += b.stmts
			all.covered += b.stmts
		}
		per[pkg] = t
	}
	return per, all
}

// changedLines reads a unified diff with zero context (git diff -U0) and
// returns, per file, the line numbers the change adds or modifies in its
// new version. Only shipped, non-test Go files are kept.
func changedLines(r io.Reader) (map[string][]int, error) {
	out := map[string][]int{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	file := ""
	for sc.Scan() {
		text := sc.Text()
		switch {
		case strings.HasPrefix(text, "+++ "):
			name := strings.TrimPrefix(text, "+++ ")
			file = ""
			if rest, ok := strings.CutPrefix(name, "b/"); ok && strings.HasSuffix(rest, ".go") &&
				!strings.HasSuffix(rest, "_test.go") && shipped(path.Dir(rest)) {
				file = rest
			}
		case strings.HasPrefix(text, "@@ ") && file != "":
			start, count, err := hunkNew(text)
			if err != nil {
				return nil, err
			}
			for l := start; l < start+count; l++ {
				out[file] = append(out[file], l)
			}
		}
	}
	return out, sc.Err()
}

// hunkNew parses "@@ -a,b +c,d @@" and returns c and d (d defaults to 1).
func hunkNew(header string) (start, count int, err error) {
	fields := strings.Fields(header)
	if len(fields) < 3 || !strings.HasPrefix(fields[2], "+") {
		return 0, 0, fmt.Errorf("malformed hunk header %q", header)
	}
	s, c, hasCount := strings.Cut(fields[2][1:], ",")
	start, err = strconv.Atoi(s)
	if err != nil || start < 0 {
		return 0, 0, fmt.Errorf("malformed hunk header %q", header)
	}
	count = 1
	if hasCount {
		if count, err = strconv.Atoi(c); err != nil || count < 0 {
			return 0, 0, fmt.Errorf("malformed hunk header %q", header)
		}
	}
	return start, count, nil
}

// changedCoverage counts changed lines that hold statements, and how many
// of those a test covered.
func changedCoverage(blocks []block, changed map[string][]int) tally {
	byFile := map[string][]block{}
	for _, b := range blocks {
		if _, ok := changed[b.file]; ok && b.stmts > 0 {
			byFile[b.file] = append(byFile[b.file], b)
		}
	}
	var t tally
	for file, lines := range changed {
		for _, l := range lines {
			inBlock, hit := lineCoverage(byFile[file], l)
			if inBlock {
				t.total++
				if hit {
					t.covered++
				}
			}
		}
	}
	return t
}

// lineCoverage reports whether line l holds statements of any block, and
// whether any of those blocks was covered.
func lineCoverage(blocks []block, l int) (inBlock, hit bool) {
	for _, b := range blocks {
		if b.startLine <= l && l <= b.endLine {
			inBlock = true
			hit = hit || b.hit
		}
	}
	return inBlock, hit
}

type config struct {
	profile, module, floorFile, diff, out, summary string
	strict                                         []string
	packageMin, strictMin, changedMin              float64
}

// result is what one evaluation found.
type result struct {
	per      map[string]tally
	total    tally
	changed  *tally
	floor    float64
	failures []string
}

func evaluate(c config) (result, error) {
	var res result
	pf, err := os.Open(c.profile)
	if err != nil {
		return res, fmt.Errorf("cannot open the profile: %w", err)
	}
	defer pf.Close()
	blocks, err := parseProfile(pf, c.module)
	if err != nil {
		return res, err
	}
	raw, err := os.ReadFile(c.floorFile)
	if err != nil {
		return res, fmt.Errorf("cannot read the floor: %w", err)
	}
	res.floor, err = strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
	if err != nil || res.floor < 0 || res.floor > 100 {
		return res, errors.New("the floor file must hold one percentage")
	}
	res.per, res.total = packages(blocks)
	if res.total.total == 0 {
		return res, errors.New("the profile holds no shipped statements")
	}
	if p := res.total.percent(); p < res.floor {
		res.failures = append(res.failures, fmt.Sprintf("shipped code is %.2f%% covered, below the floor of %.2f%%", p, res.floor))
	}
	for _, pkg := range sortedKeys(res.per) {
		if p := res.per[pkg].percent(); p < c.packageMin {
			res.failures = append(res.failures, fmt.Sprintf("%s is %.1f%% covered, below %.0f%% for any package", pkg, p, c.packageMin))
		}
	}
	for _, pkg := range c.strict {
		if t, ok := res.per[pkg]; ok && t.percent() < c.strictMin {
			res.failures = append(res.failures, fmt.Sprintf("%s is %.1f%% covered, below %.0f%% for a new package", pkg, t.percent(), c.strictMin))
		}
	}
	if c.diff != "" {
		t, err := changedFromDiff(c.diff, blocks)
		if err != nil {
			return res, err
		}
		res.changed = &t
		if t.total > 0 && t.percent() < c.changedMin {
			res.failures = append(res.failures, fmt.Sprintf("changed lines are %.1f%% covered (%d of %d), below %.0f%%", t.percent(), t.covered, t.total, c.changedMin))
		}
	}
	return res, nil
}

func changedFromDiff(name string, blocks []block) (tally, error) {
	df, err := os.Open(name)
	if err != nil {
		return tally{}, fmt.Errorf("cannot open the diff: %w", err)
	}
	defer df.Close()
	changed, err := changedLines(df)
	if err != nil {
		return tally{}, err
	}
	return changedCoverage(blocks, changed), nil
}

func sortedKeys(m map[string]tally) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// markdown renders the figures for the run summary.
func markdown(res result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Go coverage: %.2f%% of shipped code (floor %.2f%%)\n\n", res.total.percent(), res.floor)
	if res.changed != nil {
		if res.changed.total == 0 {
			b.WriteString("Changed lines: no changed statements.\n\n")
		} else {
			fmt.Fprintf(&b, "Changed lines: %.1f%% (%d of %d)\n\n", res.changed.percent(), res.changed.covered, res.changed.total)
		}
	}
	b.WriteString("| Package | Covered | Statements |\n| --- | --- | --- |\n")
	for _, pkg := range sortedKeys(res.per) {
		t := res.per[pkg]
		fmt.Fprintf(&b, "| %s | %.1f%% | %d |\n", pkg, t.percent(), t.total)
	}
	fmt.Fprintf(&b, "\nNot counted (test tooling): %s\n", strings.Join(excluded, ", "))
	return b.String()
}

// writeFigures writes the plain figures the pull request summary reads.
func writeFigures(dir string, res result) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	files := map[string]string{"total.txt": fmt.Sprintf("%.2f\n", res.total.percent())}
	if res.changed != nil {
		files["changed.txt"] = fmt.Sprintf("%.1f %d %d\n", res.changed.percent(), res.changed.covered, res.changed.total)
	}
	var pkgs strings.Builder
	for _, pkg := range sortedKeys(res.per) {
		fmt.Fprintf(&pkgs, "%s %.1f\n", pkg, res.per[pkg].percent())
	}
	files["packages.txt"] = pkgs.String()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("covergate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var strict string
	fs.StringVar(&c.profile, "profile", "", "merged coverage profile")
	fs.StringVar(&c.module, "module", "github.com/Rockstarravo/quantumradar", "module path")
	fs.StringVar(&c.floorFile, "floor", ".github/coverage-floor", "file holding the floor percentage")
	fs.StringVar(&c.diff, "diff", "", "unified diff (git diff -U0) of the change, for the changed-lines rule")
	fs.StringVar(&c.out, "out", "", "directory for total.txt, changed.txt and packages.txt")
	fs.StringVar(&c.summary, "summary", "", "file to append the Markdown summary to")
	fs.StringVar(&strict, "strict", "", "comma-separated packages held to -strict-min")
	fs.Float64Var(&c.packageMin, "package-min", 85, "minimum for every shipped package")
	fs.Float64Var(&c.strictMin, "strict-min", 95, "minimum for -strict packages")
	fs.Float64Var(&c.changedMin, "changed-min", 90, "minimum for changed lines")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || c.profile == "" {
		fmt.Fprintln(stderr, "usage: covergate -profile FILE [-diff FILE] [-out DIR] [-summary FILE] [-strict PKG,...]")
		return 2
	}
	if strict != "" {
		c.strict = strings.Split(strict, ",")
	}
	res, err := evaluate(c)
	if err != nil {
		fmt.Fprintln(stderr, "covergate:", err)
		return 2
	}
	if c.out != "" {
		if err := writeFigures(c.out, res); err != nil {
			fmt.Fprintln(stderr, "covergate: cannot write the figures:", err)
			return 2
		}
	}
	if c.summary != "" {
		f, err := os.OpenFile(c.summary, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err == nil {
			_, err = f.WriteString(markdown(res))
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			fmt.Fprintln(stderr, "covergate: cannot write the summary:", err)
			return 2
		}
	}
	fmt.Fprintf(stdout, "shipped code %.2f%% covered (floor %.2f%%)\n", res.total.percent(), res.floor)
	if res.changed != nil {
		fmt.Fprintf(stdout, "changed lines %.1f%% covered (%d of %d)\n", res.changed.percent(), res.changed.covered, res.changed.total)
	}
	for _, f := range res.failures {
		fmt.Fprintln(stderr, "::error::"+f)
	}
	if len(res.failures) > 0 {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
