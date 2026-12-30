package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

const (
	maxPolicyBytes     = 64 << 10
	maxPolicySelectors = 100
	maxPolicyExcludes  = 100
)

var handlePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,96}$`)

// Selector is one root the host's owner permits, under a handle the
// server may name in a plan.
type Selector struct {
	Root    string   `json:"root"`
	Exclude []string `json:"exclude"`
	// Default marks a folder of the installer's default list, not one that
	// someone chose. A host without it is scanned without it.
	Default bool `json:"default,omitempty"`
}

// Policy is the host's local authority: the server can only ask for
// handles listed here, and never learns the paths behind them.
type Policy struct {
	Selectors map[string]Selector `json:"selectors"`
}

// LoadPolicy reads a policy file that only its owner (this user or root)
// can change.
func LoadPolicy(path string) (*Policy, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("agent: cannot read policy file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("agent: cannot read policy file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("agent: policy file must not be writable by group or others")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return nil, errors.New("agent: policy file must be owned by root or the collector's user")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyBytes+1))
	if err != nil || len(data) > maxPolicyBytes {
		return nil, errors.New("agent: cannot read policy file")
	}
	return ParsePolicy(data)
}

// ParsePolicy strictly decodes and validates a policy.
func ParsePolicy(data []byte) (*Policy, error) {
	// Duplicate keys and trailing data are refused by the strict parser.
	if _, err := contracts.Parse(data); err != nil {
		return nil, errors.New("agent: policy is not strict JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil || p.Selectors == nil || len(p.Selectors) > maxPolicySelectors {
		return nil, errors.New("agent: policy does not match the expected form")
	}
	for handle, sel := range p.Selectors {
		if !handlePattern.MatchString(handle) {
			return nil, errors.New("agent: policy has an invalid selector handle")
		}
		if !filepath.IsAbs(sel.Root) || filepath.Clean(sel.Root) != sel.Root || sel.Root == "/" {
			return nil, errors.New("agent: policy roots must be clean absolute directories other than /")
		}
		if len(sel.Exclude) > maxPolicyExcludes {
			return nil, errors.New("agent: policy has too many exclusions")
		}
		for _, x := range sel.Exclude {
			if !fs.ValidPath(x) || x == "." {
				return nil, errors.New("agent: policy exclusions must be root-relative paths")
			}
		}
	}
	return &p, nil
}

// Skip reasons a plan can be refused for. They are reported locally; the
// server only sees that no scan arrived.
const (
	SkipNotDue               = "not_due"
	SkipSelectorNotPermitted = "selector_not_permitted"
	// SkipOverlappingSelectors: two of the plan's roots are the same
	// directory or one holds the other, so files would be counted twice.
	SkipOverlappingSelectors = "overlapping_selectors"
	SkipDetectorUnsupported  = "detector_unsupported"
	// SkipSpooled: an earlier scan of the same scope revision is still
	// waiting in the spool; scanning again would only queue a duplicate.
	SkipSpooled = "spooled"
	// SkipSpoolFull: the spool is at its limit; new scans pause until it
	// drains.
	SkipSpoolFull = "spool_full"
)

// Root is one permitted selector that a plan names.
type Root struct {
	Handle string
	Selector
	// Absent marks a default folder this host does not have.
	Absent bool
	// SameAs is the handle of the root that holds this one, for a default
	// folder that is a link into it. It is read there, once.
	SameAs string
}

// Roots lists every selector of the policy, ordered by handle, with the
// default folders this host lacks, or has as links, marked.
func (p *Policy) Roots() []Root {
	roots := make([]Root, 0, len(p.Selectors))
	for _, h := range slices.Sorted(maps.Keys(p.Selectors)) {
		roots = append(roots, Root{Handle: h, Selector: p.Selectors[h]})
	}
	placeDefaults(roots)
	return roots
}

// Resolve intersects a plan with the policy: the plan must be due, every
// selector it names must be permitted, their roots must not overlap (but a
// default folder may be a link into another root, see Root.SameAs), and
// it may ask only for detectors in supported. It returns the roots to
// scan, ordered by handle, or why the plan is skipped. A scope is scanned
// whole or not at all: a scan of some of its roots could not show that the
// rest are unchanged.
func (p *Policy) Resolve(plan contracts.Plan, supported []string, now time.Time) ([]Root, string) {
	notBefore, err := time.Parse(time.RFC3339Nano, plan.NotBefore)
	if err != nil || now.Before(notBefore) {
		return nil, SkipNotDue
	}
	handles := slices.Compact(slices.Sorted(slices.Values(plan.SelectorHandles)))
	if len(handles) == 0 {
		return nil, SkipSelectorNotPermitted
	}
	roots := make([]Root, 0, len(handles))
	for _, h := range handles {
		sel, ok := p.Selectors[h]
		if !ok {
			return nil, SkipSelectorNotPermitted
		}
		roots = append(roots, Root{Handle: h, Selector: sel})
	}
	placeDefaults(roots)
	for i := range roots {
		for j := i + 1; j < len(roots); j++ {
			if roots[i].read() && roots[j].read() && overlaps(roots[i].Root, roots[j].Root) {
				return nil, SkipOverlappingSelectors
			}
		}
	}
	for _, d := range plan.Detectors {
		if !slices.Contains(supported, d) {
			return nil, SkipDetectorUnsupported
		}
	}
	return roots, ""
}

// read reports whether the root is read on its own.
func (r Root) read() bool { return !r.Absent && r.SameAs == "" }

// placeDefaults finds the default folders that are not on this host, and
// those that are links into another root.
func placeDefaults(roots []Root) {
	resolved := make([]string, len(roots))
	for i, r := range roots {
		path, err := filepath.EvalSymlinks(r.Root)
		if err != nil {
			roots[i].Absent = r.Default && errors.Is(err, fs.ErrNotExist)
			continue
		}
		resolved[i] = path
	}
	for i, r := range roots {
		if !r.Default || resolved[i] == "" || resolved[i] == r.Root {
			continue
		}
		for j, other := range roots {
			// The other root is a real folder, so it is read itself.
			if i != j && resolved[j] == other.Root && within(resolved[j], resolved[i]) {
				roots[i].SameAs = other.Handle
				break
			}
		}
	}
}

// within reports whether path y is x or lies inside it.
func within(x, y string) bool { return x == y || strings.HasPrefix(y, x+"/") }

// overlaps reports whether one root is the other or lies inside it, by
// their paths as written and, where they resolve, through symbolic links.
func overlaps(a, b string) bool {
	if within(a, b) || within(b, a) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && (within(ra, rb) || within(rb, ra))
}
