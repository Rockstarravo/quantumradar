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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

const (
	managedAsset = "11111111-1111-4111-8111-111111111111"
	managedScope = "22222222-2222-4222-8222-222222222222"
)

var localAdmin = inventory.Principal{Kind: "local_admin", ID: "test"}

type managedEnv struct {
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
	return &managedEnv{store: store, enrollURL: enroll.URL, scanURL: collector.URL, caFile: caFile, dir: dir}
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
		{"managed-scan", "-state", "/s", "-server", "https://h", "-ca", "/x", "-asset", "synthetic-secret", "-scope", managedScope, "-revision", "1", "-root", "/tmp/r"},
		{"managed-scan", "-state", "/s", "-server", "https://h", "-ca", "/x", "-asset", managedAsset, "-scope", managedScope, "-revision", "0", "-root", "/tmp/r"},
		{"managed-scan", "-state", "/s", "-server", "https://h", "-ca", "/x", "-asset", managedAsset, "-scope", managedScope, "-revision", "1", "-root", "/"},
		{"managed-scan", "-state", "/s", "-server", "https://h", "-ca", "/x", "-asset", managedAsset, "-scope", managedScope, "-revision", "1", "-root", "/tmp/r", "-pid", "1"},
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

func TestManagedScanEndToEnd(t *testing.T) {
	e := newManagedEnv(t)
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
	scan := func(extra ...string) (int, managedResult, string) {
		args := append([]string{"managed-scan", "-state", state, "-server", e.scanURL, "-ca", e.caFile,
			"-asset", managedAsset, "-scope", managedScope, "-revision", "1", "-root", root}, extra...)
		code, out, diag := runCmd(args...)
		var r managedResult
		if out != "" {
			if err := json.Unmarshal([]byte(out), &r); err != nil {
				t.Fatalf("output %q", out)
			}
		}
		if strings.Contains(out+diag, "synthetic") {
			t.Fatalf("path leaked: %q %q", out, diag)
		}
		return code, r, diag
	}
	code, first, diag := scan()
	if code != exitOK || first.Outcome != "complete" || first.Observations != 2 {
		t.Fatalf("first scan: %d %+v %q", code, first, diag)
	}
	st, err := e.store.GetScan(context.Background(), first.ScanID)
	if err != nil || st.State != "sealed" || *st.Outcome != "complete" {
		t.Fatalf("stored scan %+v %v", st, err)
	}
	// An exclusion is reported honestly: the scan is partial.
	if code, r, _ := scan("-exclude", "sshd_config"); code != exitPartial || r.Outcome != "partial" || r.Observations != 1 {
		t.Fatalf("excluded scan: %d %+v", code, r)
	}

	if err := e.store.SetCollectorStatus(context.Background(), localAdmin, enrolled.CollectorID, "revoked"); err != nil {
		t.Fatal(err)
	}
	if code, r, diag := scan(); code != exitRejected || r.ScanID != "" || !strings.Contains(diag, "rejected") {
		t.Fatalf("revoked collector: %d %+v %q", code, r, diag)
	}
}

func TestManagedScanRefusesAnUntrustedServer(t *testing.T) {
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

func runLines(t *testing.T, args ...string) (int, []runResult, string) {
	t.Helper()
	code, out, diag := runCmd(args...)
	var results []runResult
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var r runResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("output line %q", line)
		}
		results = append(results, r)
	}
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
	rows, _ := e.store.ListCollectors(ctx, "", 10)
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
	var out, diag bytes.Buffer
	code := runPlans(ctx, client, state, policy, []contracts.Plan{plan, second}, &out, &diag, host.CryptoParsers{})
	if code != exitRejected || out.Len() != 0 || strings.Count(diag.String(), "rejected") != 1 {
		t.Fatalf("rejection mid-run: %d %q %q", code, out.String(), diag.String())
	}
}
