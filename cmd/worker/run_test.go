package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

const (
	testAsset = "aaaaaaaa-0000-4000-8000-000000000001"
	testScope = "bbbbbbbb-0000-4000-8000-000000000001"
	testScan  = "cccccccc-0000-4000-8000-000000000001"
)

// sealedScan records one complete scan with one certificate, leaving its
// projection job queued for the worker.
func sealedScan(t *testing.T, store *inventory.Store) {
	t.Helper()
	ctx := context.Background()
	admin := inventory.Principal{Kind: "local_admin", ID: "test"}
	if err := store.PutAsset(ctx, admin, testAsset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "h1", DisplayHandle: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutScope(ctx, admin, testAsset, testScope, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	grant, err := store.CreateEnrollment(ctx, admin, testAsset)
	if err != nil {
		t.Fatal(err)
	}
	_, csr := identitytest.CSR(t, nil)
	cert, err := store.Enroll(ctx, fmt.Appendf(nil, `{"authorization":%q,"csr":%q,"version":"0.1.0"}`, grant.Authorization, csr))
	if err != nil {
		t.Fatal(err)
	}
	steps := []func() error{
		func() error {
			_, err := store.StartScan(ctx, cert.CollectorID, testScan, fmt.Appendf(nil, `{"assetId":%q,"scopeId":%q,"revision":1,"contractVersion":1,"mode":"full","source":"host","commit":null,"startedAt":"2026-12-07T00:00:00Z"}`, testAsset, testScope))
			return err
		},
		func() error {
			_, err := store.PutBatch(ctx, cert.CollectorID, testScan, 0, []byte(`{"observations":[{"detector":"x509","detectorVersion":"1","artifactKind":"certificate","source":"host","locator":"loc-1","line":null,"observedAt":"2026-12-07T00:00:00Z","evidenceType":"public_metadata","confidence":"high","algorithm":"RSA","purpose":null,"keyBits":3072,"curve":null,"library":null,"libraryVersion":null}]}`))
			return err
		},
		func() error {
			_, err := store.FinalizeScan(ctx, cert.CollectorID, testScan, []byte(`{"batchCount":1,"outcome":"complete","finishedAt":"2026-12-07T00:01:00Z","coverage":[{"detector":"x509","detectorVersion":"1","eligible":1,"visited":1,"skipped":0,"inaccessible":0,"unsupported":0,"budgetExceeded":0}],"omissions":[]}`))
			return err
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRunMigratesAndProjectsSealedScans(t *testing.T) {
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	store := inventory.New(pool, issuer, nil)
	sealedScan(t, store)

	ctx, cancel := context.WithCancel(context.Background())
	var logs bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"-database-url", pool.Config().ConnString(), "-poll", "20ms"}, &logs)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, err := store.GetScan(context.Background(), testScan)
		if err == nil && st.ProjectedAt != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker never projected the sealed scan: %+v %v", st, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	page, err := store.ListFindings(context.Background(), inventory.FindingQuery{Limit: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("findings after projection: %+v %v", page, err)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("worker exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("worker did not stop after cancellation")
	}
}

func TestRunReportsAnUnusableDatabase(t *testing.T) {
	var logs bytes.Buffer
	if code := run(context.Background(), []string{"-database-url", "::not a url::"}, &logs); code != 1 || !strings.Contains(logs.String(), "invalid database URL") {
		t.Fatalf("bad URL: %d %q", code, logs.String())
	}
	logs.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if code := run(ctx, []string{"-database-url", "postgres://nobody@127.0.0.1:1/none?connect_timeout=1"}, &logs); code != 1 {
		t.Fatalf("unreachable database: %d %q", code, logs.String())
	}
}

func TestRunReadsTheDatabaseURLFile(t *testing.T) {
	t.Setenv("QR_DATABASE_URL", "")
	dir := t.TempDir()
	open := filepath.Join(dir, "open")
	if err := os.WriteFile(open, []byte("postgres://x/qr\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QR_DATABASE_URL_FILE", open)
	var logs bytes.Buffer
	if code := run(context.Background(), nil, &logs); code != 1 || !strings.Contains(logs.String(), "group or others") {
		t.Fatalf("readable URL file: %d %q", code, logs.String())
	}
	// A private file's URL is used: this one names a database that is not
	// there, so the run fails after reading it.
	private := filepath.Join(dir, "private")
	if err := os.WriteFile(private, []byte("postgres://nobody@127.0.0.1:1/none?connect_timeout=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QR_DATABASE_URL_FILE", private)
	logs.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if code := run(ctx, nil, &logs); code != 1 || strings.Contains(logs.String(), "usage") {
		t.Fatalf("private URL file: %d %q", code, logs.String())
	}
}
