// Package workertest supplies a queued projection for integration tests.
package workertest

import (
	"context"
	"fmt"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

const (
	testAsset = "aaaaaaaa-0000-4000-8000-000000000001"
	testScope = "bbbbbbbb-0000-4000-8000-000000000001"
	ScanID    = "cccccccc-0000-4000-8000-000000000001"
)

// SealedScan records one complete scan with one certificate, leaving its
// projection job queued for the worker.
func SealedScan(t *testing.T, store *inventory.Store) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	admin := inventory.Principal{Kind: "local_admin", ID: "test"}
	check(store.PutAsset(ctx, admin, testAsset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "h1", DisplayHandle: "h1"}))
	check(store.PutScope(ctx, admin, testAsset, testScope, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}))
	grant, err := store.CreateEnrollment(ctx, admin, testAsset)
	check(err)
	_, csr := identitytest.CSR(t, nil)
	cert, err := store.Enroll(ctx, fmt.Appendf(nil, `{"authorization":%q,"csr":%q,"version":"0.1.0"}`, grant.Authorization, csr))
	check(err)
	steps := []func() error{
		func() error {
			_, err := store.StartScan(ctx, cert.CollectorID, ScanID, fmt.Appendf(nil, `{"assetId":%q,"scopeId":%q,"revision":1,"contractVersion":1,"mode":"full","source":"host","commit":null,"startedAt":"2026-12-07T00:00:00Z"}`, testAsset, testScope))
			return err
		},
		func() error {
			_, err := store.PutBatch(ctx, cert.CollectorID, ScanID, 0, []byte(`{"observations":[{"detector":"x509","detectorVersion":"1","artifactKind":"certificate","source":"host","locator":"loc-1","line":null,"observedAt":"2026-12-07T00:00:00Z","evidenceType":"public_metadata","confidence":"high","algorithm":"RSA","purpose":null,"keyBits":3072,"curve":null,"library":null,"libraryVersion":null}]}`))
			return err
		},
		func() error {
			_, err := store.FinalizeScan(ctx, cert.CollectorID, ScanID, []byte(`{"batchCount":1,"outcome":"complete","finishedAt":"2026-12-07T00:01:00Z","coverage":[{"detector":"x509","detectorVersion":"1","eligible":1,"visited":1,"skipped":0,"inaccessible":0,"unsupported":0,"budgetExceeded":0}],"omissions":[]}`))
			return err
		},
	}
	for _, step := range steps {
		check(step())
	}
}
