//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
