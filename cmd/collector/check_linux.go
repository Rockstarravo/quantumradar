//go:build linux

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

// checkTimeout bounds the whole check, so an unreachable server is reported
// in seconds rather than after a scan's worth of retries.
const checkTimeout = 30 * time.Second

// checkRetry tries a request twice: enough to ride out one dropped
// connection, few enough to answer quickly.
var checkRetry = agent.Retry{Attempts: 2}

// report prints one line per check: "ok", "warn" or "FAIL", then what was
// found and, for a problem, what to do. It names folders by their handle,
// never by path, like every other collector diagnostic.
type report struct {
	out      io.Writer
	failures int
	warnings int
}

func (r *report) ok(format string, args ...any) { fmt.Fprintf(r.out, "ok    "+format+"\n", args...) }

func (r *report) warn(format string, args ...any) {
	r.warnings++
	fmt.Fprintf(r.out, "warn  "+format+"\n", args...)
}

func (r *report) fail(format string, args ...any) {
	r.failures++
	fmt.Fprintf(r.out, "FAIL  "+format+"\n", args...)
}

// runCheck tests an installed collector without scanning or changing
// anything: its state and certificate, the CA bundle, the host's policy and
// folders, and an authenticated request for its plans, each of which it
// holds against the policy. It neither renews the certificate nor uploads.
func runCheck(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	const line = "collector check -state DIR -server https://HOST:9443 -ca FILE -policy FILE"
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state", "", "")
	server := flags.String("server", "", "")
	caFile := flags.String("ca", "", "")
	policyFile := flags.String("policy", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *stateDir == "" || *server == "" || *caFile == "" || *policyFile == "" {
		return usage(diagnostics, line)
	}
	r := &report{out: output}
	now := time.Now()

	state, creds := checkState(r, *stateDir, now)
	roots := checkCA(r, *caFile)
	policy := checkPolicy(r, *policyFile)

	code := exitOK
	if state != nil && creds != nil && roots != nil {
		code = checkServer(ctx, r, state, *server, roots, policy, now, diagnostics)
	} else {
		r.fail("server: not tried until the problems above are fixed")
	}

	switch {
	case code == exitRejected:
	case r.failures > 0:
		code = exitPartial
	}
	fmt.Fprintf(output, "\n%s\n", summary(r))
	return code
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func summary(r *report) string {
	switch {
	case r.failures > 0:
		return count(r.failures, "problem", "problems") + " to fix before this collector can scan."
	case r.warnings > 0:
		return "Ready to scan, with " + count(r.warnings, "warning", "warnings") + "."
	default:
		return "Ready to scan."
	}
}

func checkState(r *report, dir string, now time.Time) (*agent.State, *agent.Credentials) {
	state, err := agent.OpenState(dir)
	if err != nil {
		r.fail("state: the state directory must exist with mode 0700 and belong to this user")
		return nil, nil
	}
	creds, err := state.Credentials()
	if errors.Is(err, agent.ErrNotEnrolled) {
		r.fail("state: not enrolled; issue an enrollment in the console and run the installer again")
		return state, nil
	}
	if err != nil {
		r.fail("state: the stored credentials cannot be read")
		return state, nil
	}
	leaf := creds.Leaf()
	switch {
	case now.After(leaf.NotAfter):
		r.fail("certificate: expired on %s; issue a new enrollment in the console", day(leaf.NotAfter))
	case creds.RenewalDue(now):
		r.ok("certificate: %s, valid until %s; the next run renews it", creds.CollectorID, day(leaf.NotAfter))
	default:
		r.ok("certificate: %s, valid until %s", creds.CollectorID, day(leaf.NotAfter))
	}
	return state, creds
}

func checkCA(r *report, path string) *x509.CertPool {
	roots, err := readCABundle(path)
	if err != nil {
		r.fail("server CA: %s", strings.TrimPrefix(err.Error(), "agent: "))
		return nil
	}
	r.ok("server CA: read")
	return roots
}

func checkPolicy(r *report, path string) *agent.Policy {
	policy, err := agent.LoadPolicy(path)
	if err != nil {
		r.fail("policy: %s", strings.TrimPrefix(err.Error(), "agent: "))
		return nil
	}
	handles := allowed(policy)
	r.ok("policy: %s allowed (%s)", count(len(policy.Selectors), "folder", "folders"), strings.Join(handles, ", "))
	for _, h := range handles {
		checkFolder(r, h, policy.Selectors[h].Root)
	}
	return policy
}

// checkFolder opens the folder as this user. A folder the service reads
// with --read-all may still refuse this check, so that is only a warning.
func checkFolder(r *report, handle, root string) {
	info, err := os.Stat(root)
	switch {
	case err != nil && errors.Is(err, os.ErrNotExist):
		r.fail("folder %s: does not exist on this host; fix policy.json", handle)
		return
	case err != nil || !info.IsDir():
		r.fail("folder %s: is not a folder this user can reach; fix policy.json", handle)
		return
	}
	if err := listFolder(root); err != nil {
		r.warn("folder %s: this user cannot list it; files there are skipped unless the collector was installed with --read-all", handle)
		return
	}
	r.ok("folder %s: readable", handle)
}

// listFolder reads one entry of a folder as this user; tests replace it,
// since they may run as root, who can list anything.
var listFolder = func(root string) error {
	f, err := os.Open(root)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Readdirnames(1); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func checkServer(ctx context.Context, r *report, state *agent.State, server string, roots *x509.CertPool, policy *agent.Policy, now time.Time,
	diagnostics io.Writer) int {
	client, err := agent.NewClient(state, server, roots, collectorVersion, checkRetry, time.Now)
	if err != nil {
		r.fail("server: the address must be https://HOST:PORT")
		return exitUsage
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	plans, err := client.Plans(ctx)
	if err != nil {
		r.fail("server: no answer with this collector's certificate (details below)")
		return failure(diagnostics, "check", err)
	}
	if len(plans) == 0 {
		r.warn("server: reached; no scope is assigned to this collector yet, so a run scans nothing. Assign it in the console (Fleet)")
		return exitOK
	}
	r.ok("server: reached; %s assigned", count(len(plans), "scope", "scopes"))
	for _, plan := range plans {
		checkPlan(r, plan, policy, now)
	}
	return exitOK
}

// checkPlan holds a plan against the policy as a run would, whether or not
// it is due yet.
func checkPlan(r *report, plan contracts.Plan, policy *agent.Policy, now time.Time) {
	name := "scope " + shortID(plan.ScopeID)
	if policy == nil {
		r.fail("%s: cannot be checked without a valid policy.json", name)
		return
	}
	due := plan
	due.NotBefore = "1970-01-01T00:00:00Z"
	_, skip := policy.Resolve(due, supportedDetectors(), now)
	switch skip {
	case "":
	case agent.SkipSelectorNotPermitted:
		r.fail("%s: asks for %s, but policy.json allows only %s; add the folder to policy.json or change the scope", name,
			strings.Join(missing(plan.SelectorHandles, policy), ", "), strings.Join(allowed(policy), ", "))
		return
	case agent.SkipOverlappingSelectors:
		r.fail("%s: two of its folders overlap on this host, so files would be counted twice; fix policy.json", name)
		return
	case agent.SkipDetectorUnsupported:
		r.fail("%s: asks for a detector this collector version cannot run; upgrade the collector", name)
		return
	default:
		r.fail("%s: cannot run here (%s)", name, skip)
		return
	}
	if notBefore, err := time.Parse(time.RFC3339Nano, plan.NotBefore); err == nil && now.Before(notBefore) {
		r.ok("%s: next scan due %s", name, notBefore.UTC().Format("2006-01-02 15:04 UTC"))
		return
	}
	r.ok("%s: due now; the next run scans it", name)
}

func missing(handles []string, p *agent.Policy) []string {
	var out []string
	for _, h := range slices.Compact(slices.Sorted(slices.Values(handles))) {
		if _, ok := p.Selectors[h]; !ok {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return []string{"no folder"}
	}
	return out
}

func allowed(p *agent.Policy) []string {
	out := make([]string, 0, len(p.Selectors))
	for h := range p.Selectors {
		out = append(out, h)
	}
	if len(out) == 0 {
		return []string{"none"}
	}
	return slices.Sorted(slices.Values(out))
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }
