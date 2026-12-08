package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	SkipMultipleSelectors    = "multiple_selectors_unsupported"
	SkipSelectorNotPermitted = "selector_not_permitted"
	SkipDetectorUnsupported  = "detector_unsupported"
	// SkipSpooled: an earlier scan of the same scope revision is still
	// waiting in the spool; scanning again would only queue a duplicate.
	SkipSpooled = "spooled"
	// SkipSpoolFull: the spool is at its limit; new scans pause until it
	// drains.
	SkipSpoolFull = "spool_full"
)

// Resolve intersects a plan with the policy: the plan must be due, name
// exactly one selector the policy permits, and ask only for detectors in
// supported. It returns the selector to scan, or why the plan is skipped.
func (p *Policy) Resolve(plan contracts.Plan, supported []string, now time.Time) (Selector, string) {
	notBefore, err := time.Parse(time.RFC3339Nano, plan.NotBefore)
	if err != nil || now.Before(notBefore) {
		return Selector{}, SkipNotDue
	}
	handles := slices.Compact(slices.Sorted(slices.Values(plan.SelectorHandles)))
	if len(handles) != 1 {
		return Selector{}, SkipMultipleSelectors
	}
	sel, ok := p.Selectors[handles[0]]
	if !ok {
		return Selector{}, SkipSelectorNotPermitted
	}
	for _, d := range plan.Detectors {
		if !slices.Contains(supported, d) {
			return Selector{}, SkipDetectorUnsupported
		}
	}
	return sel, ""
}
