//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

const (
	managedAsset = "11111111-1111-4111-8111-111111111111"
	managedScope = "22222222-2222-4222-8222-222222222222"
	// otherScope is a second scope of the managed asset.
	otherScope = "33333333-3333-4333-8333-333333333333"
)

var localAdmin = inventory.Principal{Kind: "local_admin", ID: "test"}

type managedEnv struct {
	pool               *pgxpool.Pool
	store              *inventory.Store
	enrollURL, scanURL string
	caFile, dir        string
}

func newManagedEnv(t *testing.T) *managedEnv {
	t.Helper()
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	store := inventory.New(pool, issuer, time.Now)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	limits := httpapi.DefaultLimits(time.Now)
	enroll := httptest.NewUnstartedServer(httpapi.EnrollmentHandler(store, logger, limits))
	enroll.TLS = httpapi.EnrollmentTLS(pki.ServerCert)
	enroll.StartTLS()
	t.Cleanup(enroll.Close)
	collector := httptest.NewUnstartedServer(httpapi.CollectorHandler(store, logger, limits))
	collector.TLS = httpapi.CollectorTLS(pki.ServerCert, pki.RootPool)
	collector.StartTLS()
	t.Cleanup(collector.Close)

	ctx := context.Background()
	if err := store.PutAsset(ctx, localAdmin, managedAsset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "h1", DisplayHandle: "h1"}); err != nil {
		t.Fatal(err)
	}
	detectors := make([]string, len(host.FileDetectors))
	for i, d := range host.FileDetectors {
		detectors[i], _, _ = strings.Cut(d, "@")
	}
	if err := store.PutScope(ctx, localAdmin, managedAsset, managedScope, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"root"}, Detectors: detectors, FreshnessHours: 24, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.Root.Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	return &managedEnv{pool: pool, store: store, enrollURL: enroll.URL, scanURL: collector.URL, caFile: caFile, dir: dir}
}

func (e *managedEnv) authorizationFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	g, err := e.store.CreateEnrollment(context.Background(), localAdmin, managedAsset)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "authorization")
	if err := os.WriteFile(path, []byte(g.Authorization+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func stateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runCmd(args ...string) (int, string, string) {
	var out, diag bytes.Buffer
	code := runWithParsers(context.Background(), args, &out, &diag, host.CryptoParsers{})
	return code, out.String(), diag.String()
}

func TestManagedCommandsRefuseBadArgumentsWithoutEchoingThem(t *testing.T) {
	for _, args := range [][]string{
		{"enroll"},
		{"enroll", "-state", "/synthetic-secret", "-server", "https://h", "-ca", "/x"},
		{"managed-run", "-state", "/synthetic-secret", "-server", "https://h", "-ca", "/x"},
		{"managed-run", "-state", "/s", "-server", "https://h", "-ca", "/x", "-policy", "/p", "synthetic-secret"},
		{"managed-run", "-state", "/s", "-server", "https://h", "-ca", "/x", "-policy", "/synthetic-secret", "-spool-mib", "0"},
		{"managed-run", "-state", "/s", "-server", "https://h", "-ca", "/x", "-policy", "/p", "-pid", "1"},
	} {
		code, out, diag := runCmd(args...)
		if code != exitUsage || out != "" || !strings.HasPrefix(diag, "Usage: ") || strings.Contains(diag, "synthetic") {
			t.Fatalf("%v: %d %q %q", args, code, out, diag)
		}
	}
}

func TestEnrollRequiresAPrivateAuthorizationFile(t *testing.T) {
	e := newManagedEnv(t)
	state := stateDir(t)
	open := e.authorizationFile(t, 0o644)
	if code, _, diag := runCmd("enroll", "-state", state, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", open); code != exitUsage || strings.Contains(diag, open) {
		t.Fatalf("group-readable authorization: %d %q", code, diag)
	}
	if entries, _ := os.ReadDir(state); len(entries) != 0 {
		t.Fatal("refused enrollment wrote state")
	}
}

func TestManagedRunEndToEnd(t *testing.T) {
	e := newManagedEnv(t)
	ctx := context.Background()
	state := stateDir(t)
	auth := e.authorizationFile(t, 0o600)
	code, out, diag := runCmd("enroll", "-state", state, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", auth)
	if code != exitOK {
		t.Fatalf("enroll: %d %q", code, diag)
	}
	var enrolled struct{ CollectorID string }
	if err := json.Unmarshal([]byte(out), &enrolled); err != nil || enrolled.CollectorID == "" {
		t.Fatalf("enroll output %q", out)
	}
	if code, _, _ := runCmd("enroll", "-state", state, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", auth); code != exitUsage {
		t.Fatalf("re-enrollment over existing credentials: %d", code)
	}

	root := filepath.Join(t.TempDir(), "synthetic-secret-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ca.pem"), mustRead(t, e.caFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sshd_config"), []byte("Ciphers aes256-gcm@openssh.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := writePolicy(t, map[string]string{"root": root})
	run := func(policy string) (int, []runResult, string) {
		return runLines(t, "managed-run", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
	}
	code, results, diag := run(policy)
	if code != exitOK || len(results) != 1 || results[0].Outcome != "complete" || results[0].Observations != 2 || results[0].Pending {
		t.Fatalf("first run: %d %+v %q", code, results, diag)
	}
	st, err := e.store.GetScan(ctx, results[0].ScanID)
	if err != nil || st.State != "sealed" || *st.Outcome != "complete" {
		t.Fatalf("stored scan %+v %v", st, err)
	}
	// An exclusion is reported honestly: the scan is partial. A new
	// revision makes the plan due again.
	putRevision(t, e, 2)
	excluding := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(excluding, []byte(fmt.Sprintf(`{"selectors":{"root":{"root":%q,"exclude":["sshd_config"]}}}`, root)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, results, _ := run(excluding); code != exitPartial || len(results) != 1 || results[0].Outcome != "partial" || results[0].Observations != 1 {
		t.Fatalf("excluded scan: %d %+v", code, results)
	}

	// Once the server has refused the collector, nothing more is sent. A
	// scan refused mid-run is kept for delivery should the collector be
	// re-authorized: TestManagedRunStopsAtTheFirstRejection.
	if err := e.store.SetCollectorStatus(ctx, localAdmin, enrolled.CollectorID, "revoked"); err != nil {
		t.Fatal(err)
	}
	putRevision(t, e, 3)
	if code, results, diag := run(policy); code != exitRejected || len(results) != 0 || strings.Count(diag, "rejected") != 1 {
		t.Fatalf("revoked collector: %d %+v %q", code, results, diag)
	}
}

// putRevision stores a revision of the managed scope with every file
// detector, so that its plan is due.
func putRevision(t *testing.T, e *managedEnv, revision int64) {
	t.Helper()
	putScope(t, e, managedScope, revision)
}

// putScope stores a revision of a scope of the managed asset with every
// file detector, so that its plan is due.
func putScope(t *testing.T, e *managedEnv, scope string, revision int64) {
	t.Helper()
	if err := e.store.PutScope(context.Background(), localAdmin, managedAsset, scope, inventory.ScopeInput{Revision: revision,
		SelectorHandles: []string{"root"}, Detectors: fileDetectorNames(), FreshnessHours: 24, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
}

// fileDetectorNames are the file detectors without their versions.
func fileDetectorNames() []string {
	names := make([]string, len(host.FileDetectors))
	for i, d := range host.FileDetectors {
		names[i], _, _ = strings.Cut(d, "@")
	}
	return names
}

func TestEnrollRefusesAnUntrustedServer(t *testing.T) {
	e := newManagedEnv(t)
	other := identitytest.New(t)
	wrongCA := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(wrongCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Root.Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, diag := runCmd("enroll", "-state", stateDir(t), "-server", e.enrollURL, "-ca", wrongCA, "-authorization-file", e.authorizationFile(t, 0o600))
	if code != exitRejected || !strings.Contains(diag, "not trusted") {
		t.Fatalf("untrusted server: %d %q", code, diag)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writePolicy(t *testing.T, selectors map[string]string) string {
	t.Helper()
	parts := []string{}
	for handle, root := range selectors {
		parts = append(parts, fmt.Sprintf(`%q:{"root":%q,"exclude":[]}`, handle, root))
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"selectors":{`+strings.Join(parts, ",")+`}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func results0(t *testing.T, lines []string) []runResult {
	t.Helper()
	var results []runResult
	for _, line := range lines {
		if line == "" {
			continue
		}
		var r runResult
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("output line %q", line)
		}
		results = append(results, r)
	}
	return results
}

// checkSummary parses the closing spool line and checks that it agrees
// with the per-scan lines before it.
func checkSummary(t *testing.T, line string, results []runResult) spoolSummary {
	t.Helper()
	var sum spoolSummary
	dec := json.NewDecoder(strings.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sum); err != nil || sum.Spool.Delivered == nil || sum.Spool.Discarded == nil {
		t.Fatalf("spool summary %q", line)
	}
	pending := 0
	for _, r := range results {
		if r.ScanID == "" {
			continue
		}
		if r.Pending {
			pending++
		} else if !slices.Contains(sum.Spool.Delivered, r.ScanID) {
			t.Fatalf("scan %s reported delivered but missing from %q", r.ScanID, line)
		}
	}
	if sum.Spool.Pending < pending || (sum.Spool.Pending == 0) != (sum.Spool.Bytes == 0) {
		t.Fatalf("spool summary %q disagrees with %d pending scans", line, pending)
	}
	return sum
}

func runLines(t *testing.T, args ...string) (int, []runResult, string) {
	t.Helper()
	return runLinesWith(t, context.Background(), host.CryptoParsers{}, args...)
}

// runLinesWith is runLines with the command's context and parsers given.
func runLinesWith(t *testing.T, ctx context.Context, parsers host.CryptoParsers, args ...string) (int, []runResult, string) { //nolint:revive // t comes first in every helper.
	t.Helper()
	var outBuf, diagBuf bytes.Buffer
	code := runWithParsers(ctx, args, &outBuf, &diagBuf, parsers)
	out, diag := outBuf.String(), diagBuf.String()
	var results []runResult
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if out != "" {
		checkSummary(t, lines[len(lines)-1], results0(t, lines[:len(lines)-1]))
		lines = lines[:len(lines)-1]
	}
	results = results0(t, lines)
	if strings.Contains(out+diag, "synthetic") {
		t.Fatalf("path leaked: %q %q", out, diag)
	}
	return code, results, diag
}

func TestManagedRunFollowsPlansWithinTheLocalPolicy(t *testing.T) {
	e := newManagedEnv(t)
	ctx := context.Background()
	state := stateDir(t)
	if code, _, diag := runCmd("enroll", "-state", state, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600)); code != exitOK {
		t.Fatalf("enroll: %q", diag)
	}
	root := filepath.Join(t.TempDir(), "synthetic-secret-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ca.pem"), mustRead(t, e.caFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sshd_config"), []byte("Ciphers aes256-gcm@openssh.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The scope asks for certificates only; the config file must not be sent.
	if err := e.store.PutScope(ctx, localAdmin, managedAsset, managedScope, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"root"},
		Detectors: []string{"x509-certificate"}, FreshnessHours: 24, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	policy := writePolicy(t, map[string]string{"root": root})
	run := func() (int, []runResult, string) {
		return runLines(t, "managed-run", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
	}

	code, results, diag := run()
	if code != exitOK || len(results) != 1 || results[0].Outcome != "complete" || results[0].Observations != 1 ||
		results[0].PlanID != inventory.PlanID(managedAsset, managedScope, 2) {
		t.Fatalf("first run: %d %+v %q", code, results, diag)
	}
	st, err := e.store.GetScan(ctx, results[0].ScanID)
	if err != nil || st.State != "sealed" || len(st.Coverage) != 1 || st.Coverage[0].Detector != "x509-certificate" {
		t.Fatalf("stored scan %+v %v", st, err)
	}

	// Freshly scanned: the plan is not due, nothing runs, nothing is wrong.
	if code, results, _ := run(); code != exitOK || len(results) != 1 || results[0].Skipped != "not_due" || results[0].ScanID != "" {
		t.Fatalf("second run: %d %+v", code, results)
	}

	// A revision naming a root the host has not permitted is skipped.
	if err := e.store.PutScope(ctx, localAdmin, managedAsset, managedScope, inventory.ScopeInput{Revision: 3, SelectorHandles: []string{"home"},
		Detectors: []string{"x509-certificate"}, FreshnessHours: 24, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	if code, results, _ := run(); code != exitPartial || len(results) != 1 || results[0].Skipped != "selector_not_permitted" || results[0].ScanID != "" {
		t.Fatalf("unpermitted selector: %d %+v", code, results)
	}

	// A refused collector stops at once.
	var enrolled []string
	rows, _ := e.store.ListCollectors(ctx, "", 10, nil)
	for _, c := range rows.Items {
		enrolled = append(enrolled, c.ID)
	}
	if len(enrolled) != 1 {
		t.Fatalf("collectors %v", enrolled)
	}
	if err := e.store.SetCollectorStatus(ctx, localAdmin, enrolled[0], "revoked"); err != nil {
		t.Fatal(err)
	}
	if code, results, diag := run(); code != exitRejected || len(results) != 0 || !strings.Contains(diag, "rejected") {
		t.Fatalf("revoked: %d %+v %q", code, results, diag)
	}
}

// A scope may name several roots. They are scanned together as one scan;
// the same file name under two roots is two findings, and removal from
// one root is confirmed once the whole scope was covered.
func TestManagedRunScansAScopeAcrossSeveralRoots(t *testing.T) {
	e := newManagedEnv(t)
	ctx := context.Background()
	state := stateDir(t)
	if code, _, diag := runCmd("enroll", "-state", state, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600)); code != exitOK {
		t.Fatalf("enroll: %q", diag)
	}
	base := filepath.Join(t.TempDir(), "synthetic-secret-roots")
	a, b := filepath.Join(base, "a"), filepath.Join(base, "b")
	for _, dir := range []string{a, b, filepath.Join(a, "nested")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{a, b} {
		if err := os.WriteFile(filepath.Join(dir, "ca.pem"), mustRead(t, e.caFile), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Freshness 0 keeps the plan due, so each run scans.
	if err := e.store.PutScope(ctx, localAdmin, managedAsset, managedScope, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"b", "a"},
		Detectors: []string{"x509-certificate"}, FreshnessHours: 0, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	policy := writePolicy(t, map[string]string{"a": a, "b": b, "inner": filepath.Join(a, "nested")})
	run := func() (int, []runResult, string) {
		return runLines(t, "managed-run", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
	}
	project := func() {
		q := jobs.New(e.pool, nil)
		for {
			worked, err := e.store.ProjectNext(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			if !worked {
				return
			}
		}
	}
	findings := func() map[string]string {
		rows, err := e.pool.Query(ctx, `SELECT a.stable_locator, f.status FROM finding f JOIN artifact a ON a.id = f.artifact_id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var locator, status string
			if err := rows.Scan(&locator, &status); err != nil {
				t.Fatal(err)
			}
			out[locator] = status
		}
		return out
	}

	code, results, diag := run()
	if code != exitOK || len(results) != 1 || results[0].Outcome != "complete" || results[0].Observations != 2 {
		t.Fatalf("first run: %d %+v %q", code, results, diag)
	}
	st, err := e.store.GetScan(ctx, results[0].ScanID)
	if err != nil || len(st.Coverage) != 1 || st.Coverage[0].Eligible == nil || *st.Coverage[0].Eligible != 2 || st.Coverage[0].Visited != 2 {
		t.Fatalf("merged coverage %+v %v", st, err)
	}
	project()
	first := findings()
	if len(first) != 2 {
		t.Fatalf("the same file name under two roots must be two findings: %v", first)
	}

	// The file leaves one root: only its finding is removed.
	if err := os.Remove(filepath.Join(b, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	if code, results, diag := run(); code != exitOK || len(results) != 1 || results[0].Outcome != "complete" || results[0].Observations != 1 {
		t.Fatalf("second run: %d %+v %q", code, results, diag)
	}
	project()
	second := findings()
	var present, removed int
	for locator, status := range second {
		if _, known := first[locator]; !known {
			t.Fatalf("locator changed between runs: %v then %v", first, second)
		}
		switch status {
		case "present":
			present++
		case "confirmed_removed":
			removed++
		}
	}
	if present != 1 || removed != 1 {
		t.Fatalf("after removal from one root: %v", second)
	}

	// Overlapping roots would count files twice: the plan is skipped.
	if err := e.store.PutScope(ctx, localAdmin, managedAsset, managedScope, inventory.ScopeInput{Revision: 3, SelectorHandles: []string{"a", "inner"},
		Detectors: []string{"x509-certificate"}, FreshnessHours: 0, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	if code, results, _ := run(); code != exitPartial || len(results) != 1 || results[0].Skipped != "overlapping_selectors" || results[0].ScanID != "" {
		t.Fatalf("overlapping roots: %d %+v", code, results)
	}
}

// One root keeps the scope's locator key, so single-selector findings keep
// their identity; several roots each get their own key.
func TestSelectorKeysSeparateRoots(t *testing.T) {
	var key [32]byte
	key[0] = 7
	a, b := selectorKey(key, "a"), selectorKey(key, "b")
	if a == b || a == key || b == key || selectorKey(key, "a") != a {
		t.Fatal("selector keys must be distinct, derived and stable")
	}
}

// Roots share one observation budget; a root left without any makes the
// whole scan partial, with its coverage unknown.
func TestRootsShareTheObservationBudget(t *testing.T) {
	base := t.TempDir()
	var roots []agent.Root
	for _, name := range []string{"a", "b"} {
		dir := filepath.Join(base, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ca.pem"), certificatePEM(t), 0o600); err != nil {
			t.Fatal(err)
		}
		roots = append(roots, agent.Root{Handle: name, Selector: agent.Selector{Root: dir}})
	}
	tgt := target{roots: roots, detectors: []string{"x509-certificate"}}
	var key [32]byte
	full, _ := scanRoots(context.Background(), tgt, key, host.CryptoParsers{}, standardLimits)
	if full.Outcome != "complete" || len(full.Observations) != 2 {
		t.Fatalf("enough budget: %+v", full)
	}
	short, folders := scanRoots(context.Background(), tgt, key, host.CryptoParsers{}, scanLimits{results: 1, entries: 100, depth: 4, bytes: 1 << 20})
	if short.Outcome != "partial" || len(short.Observations) != 1 || !slices.Contains(short.Omissions, "budget") ||
		len(short.Coverage) != 1 || short.Coverage[0].Eligible != nil {
		t.Fatalf("budget for one root only: %+v", short)
	}
	if folders[0].State != contracts.FolderRead || folders[1].State != contracts.FolderNotReached ||
		!slices.Equal(short.Skips, []contracts.NoteSkip{{Reason: contracts.SkipResults, Count: 1}}) {
		t.Fatalf("budget for one root only: folders %+v, skips %+v", folders, short.Skips)
	}
}

// A root left without observation budget makes the whole scan partial.
func TestExhaustedRootIsUnknown(t *testing.T) {
	part := exhaustedPart(nil)
	if part.Outcome != "partial" || !slices.Contains(part.Omissions, "budget") {
		t.Fatalf("exhausted part %+v", part)
	}
	for _, u := range part.Coverage {
		if u.Eligible != nil {
			t.Fatalf("exhausted part claims coverage: %+v", u)
		}
	}
}

func TestManagedRunRefusesAPolicyOthersCanChange(t *testing.T) {
	policy := writePolicy(t, map[string]string{"root": "/srv"})
	if err := os.Chmod(policy, 0o666); err != nil {
		t.Fatal(err)
	}
	state := stateDir(t)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	pki := identitytest.New(t)
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.Root.Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, diag := runCmd("managed-run", "-state", state, "-server", "https://127.0.0.1:1", "-ca", ca, "-policy", policy)
	if code != exitUsage || out != "" || !strings.Contains(diag, "writable") {
		t.Fatalf("writable policy: %d %q %q", code, out, diag)
	}
}

func TestManagedRunStopsAtTheFirstRejection(t *testing.T) {
	e := newManagedEnv(t)
	ctx := context.Background()
	stateDirPath := stateDir(t)
	if code, out, diag := runCmd("enroll", "-state", stateDirPath, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600)); code != exitOK {
		t.Fatalf("enroll: %q", diag)
	} else {
		var r struct{ CollectorID string }
		_ = json.Unmarshal([]byte(out), &r)
		if err := e.store.SetCollectorStatus(ctx, localAdmin, r.CollectorID, "revoked"); err != nil {
			t.Fatal(err)
		}
	}
	state, err := agent.OpenState(stateDirPath)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := readCABundle(e.caFile)
	if err != nil {
		t.Fatal(err)
	}
	client, err := agent.NewClient(state, e.scanURL, roots, collectorVersion, agent.Retry{Attempts: 1}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	policy, _ := agent.ParsePolicy([]byte(fmt.Sprintf(`{"selectors":{"root":{"root":%q,"exclude":[]}}}`, root)))
	plan := contracts.Plan{PlanID: inventory.PlanID(managedAsset, managedScope, 1), AssetID: managedAsset, ScopeID: managedScope, Revision: 1,
		Mode: "full", SelectorHandles: []string{"root"}, Detectors: []string{"x509-certificate"}, NotBefore: "2026-01-01T00:00:00Z"}
	second := plan
	second.PlanID = inventory.PlanID(managedAsset, managedScope, 2)
	sp, err := openSpool(state, 256)
	if err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	var sum spoolSummary
	code := runPlans(ctx, client, state, sp, &sum, policy, []contracts.Plan{plan, second}, &out, &diag, host.CryptoParsers{})
	if code != exitRejected || strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), `"pending":true`) ||
		strings.Count(diag.String(), "rejected") != 1 {
		t.Fatalf("rejection mid-run: %d %q %q", code, out.String(), diag.String())
	}
	// The scan the server refused to take is kept for when it accepts again.
	if entries, err := sp.Entries(); err != nil || len(entries) != 1 {
		t.Fatalf("spool after rejection: %v %v", entries, err)
	}
}

// downURL is a server address nothing listens on.
func downURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := "https://" + l.Addr().String()
	l.Close()
	return down
}

// runPlansAt runs one plan of the managed scope as managed-run does once it
// has the server's plans, against server, and finishes as managed-run
// does. It is how a scan comes to be made while the server is down: the
// plans were fetched, then the server went away.
func runPlansAt(t *testing.T, e *managedEnv, dir, server, root string, revision, spoolMiB int64) (int, []string, string) {
	t.Helper()
	state, err := agent.OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := readCABundle(e.caFile)
	if err != nil {
		t.Fatal(err)
	}
	client, err := agent.NewClient(state, server, roots, collectorVersion, retryPolicy, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(state, spoolMiB)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := agent.ParsePolicy([]byte(fmt.Sprintf(`{"selectors":{"root":{"root":%q,"exclude":[]}}}`, root)))
	if err != nil {
		t.Fatal(err)
	}
	plan := contracts.Plan{PlanID: inventory.PlanID(managedAsset, managedScope, revision), AssetID: managedAsset, ScopeID: managedScope,
		Revision: revision, Mode: "full", SelectorHandles: []string{"root"}, Detectors: fileDetectorNames(), NotBefore: "2026-01-01T00:00:00Z"}
	var out, diag bytes.Buffer
	var sum spoolSummary
	code := finish(&out, &diag, sp, &sum, runPlans(context.Background(), client, state, sp, &sum, policy, []contracts.Plan{plan}, &out, &diag, host.CryptoParsers{}))
	return code, strings.Split(strings.TrimSpace(out.String()), "\n"), diag.String()
}

func TestManagedRunSpoolsThroughAnOutageAndDeliversInOrder(t *testing.T) {
	saved := retryPolicy
	retryPolicy = agent.Retry{Attempts: 1}
	t.Cleanup(func() { retryPolicy = saved })
	e := newManagedEnv(t)
	state := stateDir(t)
	if code, _, diag := runCmd("enroll", "-state", state, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600)); code != exitOK {
		t.Fatalf("enroll: %q", diag)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "ca.pem"), mustRead(t, e.caFile), 0o600); err != nil {
		t.Fatal(err)
	}
	down := downURL(t)
	policy := writePolicy(t, map[string]string{"root": root})
	run := func(server string) (int, []string, string) {
		code, out, diag := runCmd("managed-run", "-state", state, "-server", server, "-ca", e.caFile, "-policy", policy)
		return code, strings.Split(strings.TrimSpace(out), "\n"), diag
	}

	// The plans were fetched; the server is down when the scan is ready.
	code, lines, diag := runPlansAt(t, e, state, down, root, 1, 256)
	var offline runResult
	if code != exitPartial || len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &offline) != nil || !offline.Pending || offline.ScanID == "" {
		t.Fatalf("scan while the server is down: %d %q %q", code, lines, diag)
	}
	sum := checkSummary(t, lines[1], []runResult{offline})
	if sum.Spool.Pending != 1 || sum.Spool.Bytes == 0 || len(sum.Spool.Delivered) != 0 {
		t.Fatalf("summary while down %+v", sum)
	}
	// Once the server has proved unreachable, the run does not deliver
	// again, and its heartbeat is one quiet attempt: neither waits out the
	// retries or reports the outage twice.
	if strings.Count(diag, "unavailable") != 1 || strings.Contains(diag, "heartbeat") {
		t.Fatalf("server tried more than once while down: %q", diag)
	}
	// A run while the server is still down scans nothing, keeps the waiting
	// scan and reports the outage once. (A plan whose scan waits is not
	// scanned again: TestManagedRunDoesNotRescanAScopeWhoseScanIsSpooled.)
	if code, lines, diag := run(down); code != exitPartial || len(lines) != 1 ||
		strings.Count(diag, "unavailable") != 1 || strings.Contains(diag, "heartbeat") {
		t.Fatalf("run while a scan waits and the server is down: %d %q %q", code, lines, diag)
	} else if sum := checkSummary(t, lines[0], nil); sum.Spool.Pending != 1 {
		t.Fatalf("summary of the second run while down %+v", sum)
	}

	// The server is back: the waiting scan goes first, then the new one.
	// The new scan is of a second scope: its scan delivered, the first
	// scope is fresh and is not scanned again.
	putScope(t, e, otherScope, 1)
	code, lines, diag = run(e.scanURL)
	online := scannedIn(t, lines, 3)
	if code != exitOK || online.Pending {
		t.Fatalf("run after recovery: %d %q %q", code, lines, diag)
	}
	sum = checkSummary(t, lines[2], []runResult{online})
	if !slices.Equal(sum.Spool.Delivered, []string{offline.ScanID, online.ScanID}) || sum.Spool.Pending != 0 || sum.Spool.Bytes != 0 {
		t.Fatalf("summary after recovery %+v", sum)
	}
	for _, id := range []string{offline.ScanID, online.ScanID} {
		if st, err := e.store.GetScan(context.Background(), id); err != nil || st.State != "sealed" {
			t.Fatalf("scan %s: %+v %v", id, st, err)
		}
	}
	// The heartbeat names the last scan delivered.
	var last string
	if err := e.pool.QueryRow(context.Background(), `SELECT last_scan_id::text FROM collector`).Scan(&last); err != nil || last != online.ScanID {
		t.Fatalf("heartbeat last scan %q: %v", last, err)
	}

	// A spooled scan that can never be delivered is discarded and reported,
	// and the run is not called a success even though its own scan landed.
	st, err := agent.OpenState(state)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(st, 256)
	if err != nil {
		t.Fatal(err)
	}
	// Another revision, so that it does not hold the scope being scanned.
	damaged := spooledScan(t, sp, 2)
	if err := os.WriteFile(filepath.Join(state, "spool", damaged, "000000.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	putScope(t, e, otherScope, 2)
	code, lines, diag = run(e.scanURL)
	if code != exitPartial || len(lines) != 3 || !strings.Contains(diag, "Discarded spooled scan "+damaged+": damaged") {
		t.Fatalf("run with a damaged spooled scan: %d %q %q", code, lines, diag)
	}
	scannedIn(t, lines, 3)
	sum = checkSummary(t, lines[2], nil)
	if !slices.Equal(sum.Spool.Discarded, []agent.Discard{{ScanID: damaged, Reason: "damaged"}}) || len(sum.Spool.Delivered) != 1 {
		t.Fatalf("summary %+v", sum)
	}
}

// scannedIn checks that a run wrote want lines, a summary last, and that
// exactly one plan was scanned; it returns that plan's result.
func scannedIn(t *testing.T, lines []string, want int) runResult {
	t.Helper()
	if len(lines) != want {
		t.Fatalf("%d lines, want %d: %q", len(lines), want, lines)
	}
	var scanned []runResult
	for _, r := range results0(t, lines[:want-1]) {
		if r.ScanID != "" {
			scanned = append(scanned, r)
		} else if r.Skipped != agent.SkipNotDue {
			t.Fatalf("plan skipped for %q: %q", r.Skipped, lines)
		}
	}
	if len(scanned) != 1 {
		t.Fatalf("scanned %d plans: %q", len(scanned), lines)
	}
	return scanned[0]
}

// spooledScan puts an empty complete scan of the managed scope revision.
func spooledScan(t *testing.T, sp *agent.Spool, revision int64) string {
	t.Helper()
	id, err := agent.NewScanID()
	if err != nil {
		t.Fatal(err)
	}
	eligible := int64(0)
	// Coverage for every detector the managed scope names.
	var coverage []contracts.CoverageUnit
	for _, d := range host.FileDetectors {
		name, version, _ := strings.Cut(d, "@")
		coverage = append(coverage, contracts.CoverageUnit{Detector: name, DetectorVersion: version, Eligible: &eligible})
	}
	if err := sp.Put(agent.Scan{ID: id,
		Start: contracts.ScanStart{AssetID: managedAsset, ScopeID: managedScope, Revision: revision, ContractVersion: 1, Mode: "full",
			Source: "host", StartedAt: time.Now().UTC().Format(time.RFC3339)},
		Finalize: contracts.Finalize{Outcome: "complete", FinishedAt: time.Now().UTC().Format(time.RFC3339), Omissions: []string{},
			Coverage: coverage},
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSpoolRefusalPausesDuplicateAndOverLimitScans(t *testing.T) {
	dir := stateDir(t)
	state, err := agent.OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(state, 1)
	if err != nil {
		t.Fatal(err)
	}
	tgt := target{asset: managedAsset, scope: managedScope, revision: 1}
	if r := spoolRefusal(sp, tgt); r != "" {
		t.Fatalf("empty spool refused: %q", r)
	}
	spooledScan(t, sp, 1)
	if r := spoolRefusal(sp, tgt); r != agent.SkipSpooled {
		t.Fatalf("waiting scan of the same revision: %q", r)
	}
	next := tgt
	next.revision = 2
	if r := spoolRefusal(sp, next); r != "" {
		t.Fatalf("another revision: %q", r)
	}
	small, err := state.Spool(1, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if r := spoolRefusal(small, next); r != agent.SkipSpoolFull {
		t.Fatalf("full spool: %q", r)
	}
	for _, args := range [][]string{
		{"managed-run", "-state", dir, "-server", "https://x", "-ca", "c", "-policy", "p", "-spool-mib", "0"},
		{"managed-run", "-state", dir, "-server", "https://x", "-ca", "c", "-policy", "p", "-spool-mib", "2048"},
	} {
		if code, _, diag := runCmd(args...); code != exitUsage || !strings.HasPrefix(diag, "Usage: collector "+args[0]) {
			t.Fatalf("%v: %d %q", args, code, diag)
		}
	}
}

func TestManagedRunDoesNotRescanAScopeWhoseScanIsSpooled(t *testing.T) {
	e := newManagedEnv(t)
	dir := stateDir(t)
	if code, _, diag := runCmd("enroll", "-state", dir, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600)); code != exitOK {
		t.Fatalf("enroll: %q", diag)
	}
	state, err := agent.OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := readCABundle(e.caFile)
	if err != nil {
		t.Fatal(err)
	}
	client, err := agent.NewClient(state, e.scanURL, roots, collectorVersion, agent.Retry{Attempts: 1}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(state, 256)
	if err != nil {
		t.Fatal(err)
	}
	waiting := spooledScan(t, sp, 1)
	policy, _ := agent.ParsePolicy([]byte(fmt.Sprintf(`{"selectors":{"root":{"root":%q,"exclude":[]}}}`, t.TempDir())))
	plan := contracts.Plan{PlanID: inventory.PlanID(managedAsset, managedScope, 1), AssetID: managedAsset, ScopeID: managedScope, Revision: 1,
		Mode: "full", SelectorHandles: []string{"root"}, Detectors: []string{"x509-certificate"}, NotBefore: "2026-01-01T00:00:00Z"}
	var out, diag bytes.Buffer
	var sum spoolSummary
	code := runPlans(context.Background(), client, state, sp, &sum, policy, []contracts.Plan{plan}, &out, &diag, host.CryptoParsers{})
	results := results0(t, strings.Split(strings.TrimSpace(out.String()), "\n"))
	if code != exitPartial || len(results) != 1 || results[0].Skipped != agent.SkipSpooled || results[0].ScanID != "" {
		t.Fatalf("plan with a waiting scan: %d %+v %q", code, results, diag.String())
	}
	if entries, err := sp.Entries(); err != nil || len(entries) != 1 || entries[0].ScanID != waiting {
		t.Fatalf("spool %+v %v", entries, err)
	}
}

func TestManagedRunDeliversTheBacklogBeforeScanning(t *testing.T) {
	e := newManagedEnv(t)
	dir := stateDir(t)
	if code, _, diag := runCmd("enroll", "-state", dir, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600)); code != exitOK {
		t.Fatalf("enroll: %q", diag)
	}
	state, err := agent.OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(state, 256)
	if err != nil {
		t.Fatal(err)
	}
	waiting := spooledScan(t, sp, 1)
	policy := writePolicy(t, map[string]string{"root": t.TempDir()})
	code, results, diag := runLines(t, "managed-run", "-state", dir, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
	// Delivered first, the waiting scan makes the plan fresh: nothing new
	// is scanned, and nothing is wrong.
	if code != exitOK || len(results) != 1 || results[0].Skipped != agent.SkipNotDue {
		t.Fatalf("run with a backlog: %d %+v %q", code, results, diag)
	}
	if st, err := e.store.GetScan(context.Background(), waiting); err != nil || st.State != "sealed" {
		t.Fatalf("backlog scan %+v %v", st, err)
	}
}

func TestDeferredDeliveryLeavesTheServerAlone(t *testing.T) {
	state, err := agent.OpenState(stateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	sp, err := state.Spool(agent.DefaultSpoolLimit, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	sum := spoolSummary{deferred: true}
	var diag strings.Builder
	// A nil client panics if it is used at all.
	if code := drain(context.Background(), nil, sp, &sum, &diag); code != exitPartial {
		t.Fatalf("deferred drain: %d", code)
	}
	if diag.Len() != 0 {
		t.Fatalf("diagnostics %q", diag.String())
	}
}

func TestManagedRunScanThatDoesNotFitIsReportedAndSummarised(t *testing.T) {
	saved := retryPolicy
	retryPolicy = agent.Retry{Attempts: 1}
	t.Cleanup(func() { retryPolicy = saved })
	e := newManagedEnv(t)
	dir := stateDir(t)
	if code, _, diag := runCmd("enroll", "-state", dir, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600)); code != exitOK {
		t.Fatalf("enroll: %q", diag)
	}
	state, err := agent.OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(state, 1)
	if err != nil {
		t.Fatal(err)
	}
	// An older scan of another revision leaves less room than a scan needs.
	older := spooledScan(t, sp, 2)
	used, err := sp.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "spool", older, "pad"), make([]byte, 1<<20-used-100), 0o600); err != nil {
		t.Fatal(err)
	}
	if full, err := sp.Full(); err != nil || full {
		t.Fatalf("the spool must be under its limit: %v %v", full, err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "ca.pem"), mustRead(t, e.caFile), 0o600); err != nil {
		t.Fatal(err)
	}
	code, lines, diag := runPlansAt(t, e, dir, downURL(t), root, 1, 1)
	var r runResult
	if code != exitPartial || len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &r) != nil || !r.Failed || r.ScanID != "" ||
		!strings.Contains(diag, "spool: the scan does not fit within the spool limit and was not kept") {
		t.Fatalf("%d %q %q", code, lines, diag)
	}
	if sum := checkSummary(t, lines[1], nil); sum.Spool.Pending != 1 || len(sum.Spool.Delivered) != 0 {
		t.Fatalf("summary %+v", sum)
	}
}

func certificatePEM(t *testing.T) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identitytest.New(t).Root.Raw})
}

// certificateHost enrolls a collector for the managed scope, whose next
// revision asks for certificates only, and gives it a folder of n of them.
// It returns the state folder and the run's arguments.
func certificateHost(t *testing.T, e *managedEnv, n int) (string, []string) {
	t.Helper()
	state := stateDir(t)
	if code, _, diag := runCmd("enroll", "-state", state, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600)); code != exitOK {
		t.Fatalf("enroll: %q", diag)
	}
	root := t.TempDir()
	for i := range n {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("c%d.pem", i)), certificatePEM(t), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.store.PutScope(context.Background(), localAdmin, managedAsset, managedScope, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"root"},
		Detectors: []string{"x509-certificate"}, FreshnessHours: 24, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	policy := writePolicy(t, map[string]string{"root": root})
	return state, []string{"managed-run", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy}
}

// A run stopped during a scan, as when the service is stopped or the host
// restarts, keeps nothing of that scan. A cut-off scan would otherwise
// count as a partial one and make the scope wait for its next slot with
// only part of its files read. The next run scans again and finds all.
func TestManagedRunStoppedMidScanKeepsNothingAndScansAgain(t *testing.T) {
	e := newManagedEnv(t)
	state, args := certificateHost(t, e, 5)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	stopAfterFirst := host.CryptoParsers{Certificates: func(_ context.Context, r io.Reader) ([]host.CertificateMetadata, error) {
		stop() // the service is stopped while the first certificate is read
		return host.InspectCertificates(r)
	}}
	code, results, diag := runLinesWith(t, ctx, stopAfterFirst, args...)
	if code != exitPartial || len(results) != 1 || !results[0].Failed || results[0].ScanID != "" || results[0].Outcome != "" ||
		!strings.Contains(diag, "stopped during the scan") {
		t.Fatalf("stopped run: %d %+v %q", code, results, diag)
	}
	st, err := agent.OpenState(state)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(st, 256)
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := sp.Entries(); err != nil || len(entries) != 0 {
		t.Fatalf("a stopped scan was kept: %+v %v", entries, err)
	}

	code, results, diag = runLines(t, args...)
	if code != exitOK || len(results) != 1 || results[0].Outcome != "complete" || results[0].Observations != 5 || results[0].Pending {
		t.Fatalf("run after the stop: %d %+v %q", code, results, diag)
	}
}

// A scan that reaches its own time limit is kept as partial and counts:
// the next run finds the scope not due, as after a complete scan.
func TestManagedRunScanAtItsTimeLimitIsKeptAndCounts(t *testing.T) {
	saved := scanTimeout
	scanTimeout = 200 * time.Millisecond
	t.Cleanup(func() { scanTimeout = saved })
	e := newManagedEnv(t)
	_, args := certificateHost(t, e, 5)
	slow := host.CryptoParsers{Certificates: func(ctx context.Context, r io.Reader) ([]host.CertificateMetadata, error) {
		<-ctx.Done() // the first certificate takes longer than the scan may
		return host.InspectCertificates(r)
	}}
	code, results, diag := runLinesWith(t, context.Background(), slow, args...)
	if code != exitPartial || len(results) != 1 || results[0].Outcome != "partial" || results[0].ScanID == "" || results[0].Pending {
		t.Fatalf("run at the time limit: %d %+v %q", code, results, diag)
	}
	stored, err := e.store.GetScan(context.Background(), results[0].ScanID)
	if err != nil || stored.State != "sealed" || stored.Outcome == nil || *stored.Outcome != "partial" {
		t.Fatalf("stored scan %+v %v", stored, err)
	}
	if code, results, _ := runLines(t, args...); code != exitOK || len(results) != 1 || results[0].Skipped != agent.SkipNotDue {
		t.Fatalf("run after a timed-out scan: %d %+v", code, results)
	}
}
