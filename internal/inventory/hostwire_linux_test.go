//go:build linux

package inventory_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

// uploadHostScan runs a real host scan of root and uploads it as one full
// scan of scope revision 2, then projects it.
func (f *fixture) uploadHostScan(t *testing.T, collectorID, root string, key [32]byte, maxObservations int, exclude ...string) host.WireScan {
	t.Helper()
	ctx := context.Background()
	limits := host.Limits{MaxEntries: 100, MaxDepth: 4, Exclude: func(path string) bool { return slices.Contains(exclude, path) }}
	report, err := host.ScanWithKey(ctx, root, limits, 1<<20, maxObservations, host.CryptoParsers{}, key)
	if err != nil {
		t.Fatal(err)
	}
	w := report.Wire(f.clock.now())
	id := nextScanID()
	start := fmt.Appendf(nil, `{"assetId":%q,"scopeId":%q,"revision":2,"contractVersion":1,"mode":"full","source":"host","commit":null,"startedAt":%q}`,
		hostAsset, scopeID, f.clock.now().UTC().Format(time.RFC3339))
	if _, err := f.store.StartScan(ctx, collectorID, id, start); err != nil {
		t.Fatal(err)
	}
	batch, _ := json.Marshal(contracts.Batch{Observations: w.Observations})
	if _, err := f.store.PutBatch(ctx, collectorID, id, 0, batch); err != nil {
		t.Fatal(err)
	}
	fin, _ := json.Marshal(contracts.Finalize{BatchCount: 1, Outcome: w.Outcome, FinishedAt: f.clock.now().UTC().Format(time.RFC3339),
		Coverage: w.Coverage, Omissions: w.Omissions})
	if _, err := f.store.FinalizeScan(ctx, collectorID, id, fin); err != nil {
		t.Fatal(err)
	}
	f.drain(t)
	f.clock.advance(time.Minute)
	return w
}

func statusesByDetector(t *testing.T, f *fixture) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for key, status := range f.findings(t) {
		detector, _, _ := strings.Cut(key, "/")
		out[detector] = append(out[detector], status)
	}
	return out
}

// TestHostScansNeverRemoveWhatTheyDidNotCover runs real host scans through
// ingest and projection: a deleted file's finding is removed only by a
// complete scan, an incomplete scan removes nothing, and unchanged files
// keep their findings because their locators are stable.
func TestHostScansNeverRemoveWhatTheyDidNotCover(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	detectors := make([]string, len(host.FileDetectors))
	for i, d := range host.FileDetectors {
		detectors[i], _, _ = strings.Cut(d, "@")
	}
	must(t, f.store.PutScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"root"},
		Detectors: detectors, FreshnessHours: 24, Origin: "manual"}))
	collector, _ := f.enroll(t, hostAsset)

	root := t.TempDir()
	pki := identitytest.New(t)
	writeFile := func(name, content string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("root.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.Root.Raw})))
	writeFile("issuer.pem", string(pki.IntermediatePEM))
	writeFile("sshd_config", "Ciphers aes256-gcm@openssh.com\n")
	key := [32]byte{7}

	if w := f.uploadHostScan(t, collector, root, key, 100); w.Outcome != "complete" {
		t.Fatalf("first scan %+v", w)
	}
	first := statusesByDetector(t, f)
	if len(first["x509-certificate"]) != 2 || len(first["crypto-config"]) != 1 {
		t.Fatalf("first findings %v", first)
	}

	// The same files rescanned stay present: locators are stable per key.
	f.uploadHostScan(t, collector, root, key, 100)
	for d, statuses := range statusesByDetector(t, f) {
		for _, s := range statuses {
			if s != "present" {
				t.Fatalf("%s finding %s after an identical rescan", d, s)
			}
		}
	}

	// A file disappears, but the scan stops early: nothing is removed.
	if err := os.Remove(filepath.Join(root, "issuer.pem")); err != nil {
		t.Fatal(err)
	}
	if w := f.uploadHostScan(t, collector, root, key, 1); w.Outcome != "partial" {
		t.Fatalf("capped scan should be partial: %+v", w)
	}
	for d, statuses := range statusesByDetector(t, f) {
		for _, s := range statuses {
			if s == "confirmed_removed" {
				t.Fatalf("partial scan removed a %s finding", d)
			}
		}
	}

	// Excluding a file is not evidence that it is gone: nothing is removed,
	// not even the finding that really disappeared.
	if w := f.uploadHostScan(t, collector, root, key, 100, "sshd_config"); w.Outcome != "partial" {
		t.Fatalf("scan with an exclusion should be partial: %+v", w)
	}
	for d, statuses := range statusesByDetector(t, f) {
		for _, s := range statuses {
			if s == "confirmed_removed" {
				t.Fatalf("scan with an exclusion removed a %s finding", d)
			}
		}
	}

	// A complete scan confirms exactly the one removal.
	f.uploadHostScan(t, collector, root, key, 100)
	removed, present := 0, 0
	for _, statuses := range statusesByDetector(t, f) {
		for _, s := range statuses {
			switch s {
			case "confirmed_removed":
				removed++
			case "present":
				present++
			}
		}
	}
	if removed != 1 || present != 2 {
		t.Fatalf("after complete rescan: %d removed, %d present; want 1 and 2: %v", removed, present, f.findings(t))
	}
}

func selfSigned(t *testing.T, key crypto.Signer) string {
	t.Helper()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(1_700_000_000, 0), NotAfter: time.Unix(1_900_000_000, 0)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestEveryCertificateInAFileIsAFinding follows one file with a weak and a
// strong certificate from the collector to the findings.
func TestEveryCertificateInAFileIsAFinding(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0")
	f := setup(t)
	must(t, f.store.PutScope(context.Background(), admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"root"},
		Detectors: []string{"x509-certificate"}, FreshnessHours: 24, Origin: "manual"}))
	collector, _ := f.enroll(t, hostAsset)
	root, key := t.TempDir(), [32]byte{7}
	file := filepath.Join(root, "chain.pem")
	write := func(certificates ...string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(strings.Join(certificates, "")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	strongKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	weak, strong := selfSigned(t, rsaKey(t, 1024)), selfSigned(t, strongKey)
	// facts gives each finding's key, size and status, sorted.
	facts := func() []string {
		t.Helper()
		page, err := f.store.ListFindings(context.Background(), inventory.FindingQuery{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, item := range page.Items {
			out = append(out, fmt.Sprintf("%s %d %s", *item.Evidence.Algorithm, *item.Evidence.KeyBits, item.State))
		}
		slices.Sort(out)
		return out
	}
	expect := func(step string, want ...string) {
		t.Helper()
		if got := facts(); !slices.Equal(got, want) {
			t.Fatalf("%s: findings %v, want %v", step, got, want)
		}
	}

	write(weak, strong)
	f.uploadHostScan(t, collector, root, key, 100)
	expect("first scan", "ECDSA 384 new", "RSA 1024 new")
	f.uploadHostScan(t, collector, root, key, 100)
	expect("the same file again", "ECDSA 384 present", "RSA 1024 present")

	write(selfSigned(t, rsaKey(t, 2048)), strong)
	f.uploadHostScan(t, collector, root, key, 100)
	expect("the weak one renewed", "ECDSA 384 present", "RSA 2048 changed")

	// Removing the second is not believed from a scan that stopped early.
	write(selfSigned(t, rsaKey(t, 2048)))
	if err := os.WriteFile(filepath.Join(root, "z.pem"), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := f.uploadHostScan(t, collector, root, key, 100); w.Outcome != "partial" {
		t.Fatalf("scan with an unreadable certificate: %s", w.Outcome)
	}
	expect("removed, partial scan", "ECDSA 384 present", "RSA 2048 present")
	if err := os.Remove(filepath.Join(root, "z.pem")); err != nil {
		t.Fatal(err)
	}
	f.uploadHostScan(t, collector, root, key, 100)
	expect("removed, complete scan", "ECDSA 384 confirmed_removed", "RSA 2048 present")
}
