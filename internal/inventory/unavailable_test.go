package inventory_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

// TestLostDatabaseIsNeverReportedAsAnAnswer closes the pool under the store
// and checks that every call reports a failure: none turns the outage into
// a domain answer such as not found, conflict or an empty page.
func TestLostDatabaseIsNeverReportedAsAnAnswer(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collectorID, peer := f.enroll(t, hostAsset)
	grant, err := f.store.CreateEnrollment(ctx, admin, hostAsset)
	must(t, err)
	enroll := enrollBody(t, grant.Authorization)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	csr := csrFor(t, key)
	f.pool.Close()

	scanID := "ffffffff-0000-4000-8000-0000000000a1"
	expires := f.clock.now().Add(time.Hour)
	hash := make([]byte, 32)
	calls := map[string]func() error{
		"RecordAudit": func() error { return f.store.RecordAudit(ctx, admin, "asset.register", hostAsset, "success") },
		"RegisterAsset": func() error {
			_, err := f.store.RegisterAsset(ctx, admin, hostAsset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "host-1", DisplayHandle: "host-1"})
			return err
		},
		"ReviseScope": func() error {
			_, err := f.store.ReviseScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"})
			return err
		},
		"CreateEnrollment": func() error { _, err := f.store.CreateEnrollment(ctx, admin, hostAsset); return err },
		"Enroll":           func() error { _, err := f.store.Enroll(ctx, enroll); return err },
		"Authenticate":     func() error { _, err := f.store.Authenticate(ctx, peer); return err },
		"ChangeCollectorStatus": func() error {
			_, err := f.store.ChangeCollectorStatus(ctx, admin, collectorID, "suspended", "operator_request")
			return err
		},
		"Heartbeat": func() error {
			_, err := f.store.Heartbeat(ctx, collectorID, []byte(`{"version":"0.2.0","capabilities":["x509:1"],"spoolBytes":10,"lastScanId":null}`))
			return err
		},
		"StartScan": func() error {
			_, err := f.store.StartScan(ctx, collectorID, scanID, startBody(hostAsset, "host", nil))
			return err
		},
		"PutBatch": func() error {
			_, err := f.store.PutBatch(ctx, collectorID, scanID, 0, batchBody("host", "loc-1"))
			return err
		},
		"FinalizeScan": func() error {
			_, err := f.store.FinalizeScan(ctx, collectorID, scanID, finalizeBody(1, "complete"))
			return err
		},
		"ExpireOpenScans": func() error { _, err := f.store.ExpireOpenScans(ctx); return err },
		"RevokeEnrollment": func() error {
			_, err := f.store.RevokeEnrollment(ctx, admin, hostAsset, grant.EnrollmentID)
			return err
		},
		"GetEnrollment": func() error { _, err := f.store.GetEnrollment(ctx, hostAsset, grant.EnrollmentID); return err },
		"AssignCollector": func() error {
			_, err := f.store.AssignCollector(ctx, admin, collectorID, repoAsset, &expires)
			return err
		},
		"UnassignCollector": func() error {
			_, err := f.store.UnassignCollector(ctx, admin, collectorID, hostAsset)
			return err
		},
		"ListCollectors":    func() error { _, err := f.store.ListCollectors(ctx, "", 10, nil); return err },
		"ListAssets":        func() error { _, err := f.store.ListAssets(ctx, "", 10); return err },
		"ListPlans":         func() error { _, err := f.store.ListPlans(ctx, collectorID); return err },
		"RetryProjection":   func() error { return f.store.RetryProjection(ctx, admin, scanID) },
		"MarkStaleFindings": func() error { _, err := f.store.MarkStaleFindings(ctx); return err },
		"ListFindings": func() error {
			_, err := f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 10})
			return err
		},
		"SummarizeFindings": func() error { _, err := f.store.SummarizeFindings(ctx); return err },
		"Coverage":          func() error { _, err := f.store.Coverage(ctx); return err },
		"GetScan":           func() error { _, err := f.store.GetScan(ctx, scanID); return err },
		"ListScans":         func() error { _, err := f.store.ListScans(ctx, inventory.ScanQuery{Limit: 10}); return err },
		"ListAudit":         func() error { _, err := f.store.ListAudit(ctx, "", 10); return err },
		"Renew": func() error {
			_, err := f.store.Renew(ctx, identity.Peer{IssuerID: peer.IssuerID, Serial: peer.Serial}, renewalBody(csr))
			return err
		},
		"BeginLogin":   func() error { return f.store.BeginLogin(ctx, hash, "verifier") },
		"ConsumeLogin": func() error { _, err := f.store.ConsumeLogin(ctx, hash); return err },
		"CreateSession": func() error {
			_, err := f.store.CreateSession(ctx, admin, hash, hash, "subject", "administrator", "")
			return err
		},
		"LookupSession": func() error { _, err := f.store.LookupSession(ctx, hash, true); return err },
		"EndSession":    func() error { _, err := f.store.EndSession(ctx, admin, hash); return err },
		"PurgeSessions": func() error { _, err := f.store.PurgeSessions(ctx); return err },
	}
	for name, call := range calls {
		err := call()
		if err == nil {
			t.Errorf("%s: succeeded without a database", name)
			continue
		}
		if e, ok := inventory.AsError(err); ok {
			t.Errorf("%s: outage reported as %s", name, fmt.Sprint(e.Code))
		}
	}
}
