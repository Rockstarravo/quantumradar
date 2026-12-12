package inventory_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

const (
	hostAsset = "aaaaaaaa-0000-4000-8000-000000000001"
	repoAsset = "aaaaaaaa-0000-4000-8000-000000000002"
	scopeID   = "bbbbbbbb-0000-4000-8000-000000000001"
	commit    = "0123456789abcdef0123456789abcdef01234567"
)

var admin = inventory.Principal{Kind: "local_admin", ID: "test"}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fixture struct {
	pool   *pgxpool.Pool
	store  *inventory.Store
	clock  *clock
	issuer *identity.Issuer
}

func setup(t *testing.T) *fixture {
	t.Helper()
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Now().UTC()}
	f := &fixture{pool: pool, store: inventory.New(pool, issuer, c.now), clock: c, issuer: issuer}
	ctx := context.Background()
	must(t, f.store.PutAsset(ctx, admin, hostAsset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "host-1", DisplayHandle: "host-1"}))
	must(t, f.store.PutAsset(ctx, admin, repoAsset, inventory.AssetInput{Kind: "repository", Namespace: "git", ExternalIdentity: "repo-1", DisplayHandle: "repo-1"}))
	for _, a := range []string{hostAsset, repoAsset} {
		must(t, f.store.PutScope(ctx, admin, a, scopeID, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}))
	}
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantCode(t *testing.T, err error, kind inventory.Kind, code string) {
	t.Helper()
	e, ok := inventory.AsError(err)
	if !ok || e.Kind != kind || e.Code != code {
		t.Fatalf("expected %s (%d), got %v", code, kind, err)
	}
}

func enrollBody(t *testing.T, secret string) []byte {
	_, csr := identitytest.CSR(t, nil)
	return fmt.Appendf(nil, `{"authorization":%q,"csr":%q,"version":"0.1.0"}`, secret, csr)
}

// enroll creates an enrollment for asset and returns the collector ID and
// its authenticated peer identity.
func (f *fixture) enroll(t *testing.T, asset string) (string, identity.Peer) {
	t.Helper()
	ctx := context.Background()
	grant, err := f.store.CreateEnrollment(ctx, admin, asset)
	must(t, err)
	cert, err := f.store.Enroll(ctx, enrollBody(t, grant.Authorization))
	must(t, err)
	block, _ := pem.Decode([]byte(cert.CertificateChain[0]))
	leaf, err := x509.ParseCertificate(block.Bytes)
	must(t, err)
	return cert.CollectorID, identity.Peer{IssuerID: f.issuer.ID(), Serial: identity.SerialString(leaf.SerialNumber)}
}

func startBody(asset, source string, commitValue *string) []byte {
	c := "null"
	if commitValue != nil {
		c = fmt.Sprintf("%q", *commitValue)
	}
	return fmt.Appendf(nil, `{"assetId":%q,"scopeId":%q,"revision":1,"contractVersion":1,"mode":"full","source":%q,"commit":%s,"startedAt":"2026-12-07T00:00:00Z"}`,
		asset, scopeID, source, c)
}

func observation(source, locator string) string {
	return fmt.Sprintf(`{"detector":"x509","detectorVersion":"1","artifactKind":"certificate","source":%q,"locator":%q,"line":null,"observedAt":"2026-12-07T00:00:00Z","evidenceType":"public_metadata","confidence":"high","algorithm":"RSA","purpose":null,"keyBits":3072,"curve":null,"library":null,"libraryVersion":null}`, source, locator)
}

func batchBody(source string, locators ...string) []byte {
	items := make([]string, len(locators))
	for i, l := range locators {
		items[i] = observation(source, l)
	}
	return []byte(`{"observations":[` + strings.Join(items, ",") + `]}`)
}

func finalizeBody(batches int, outcome string) []byte {
	return fmt.Appendf(nil, `{"batchCount":%d,"outcome":%q,"finishedAt":"2026-12-07T00:01:00Z","coverage":[{"detector":"x509","detectorVersion":"1","eligible":3,"visited":3,"skipped":0,"inaccessible":0,"unsupported":0,"budgetExceeded":0}],"omissions":[]}`, batches, outcome)
}

func TestEnrollmentIsOneUseScopedAndExpiring(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	grant, err := f.store.CreateEnrollment(ctx, admin, hostAsset)
	must(t, err)
	var stored int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM enrollment WHERE authorization_digest = convert_to($1, 'UTF8')`, grant.Authorization).Scan(&stored))
	if stored != 0 {
		t.Fatal("authorization secret stored in clear")
	}
	cert, err := f.store.Enroll(ctx, enrollBody(t, grant.Authorization))
	must(t, err)
	if cert.CollectorID == "" || len(cert.CertificateChain) != 2 {
		t.Fatalf("unexpected certificate response %+v", cert)
	}
	_, err = f.store.Enroll(ctx, enrollBody(t, grant.Authorization))
	wantCode(t, err, inventory.KindUnauthenticated, "enrollment_rejected")
	_, err = f.store.Enroll(ctx, enrollBody(t, "never-issued"))
	wantCode(t, err, inventory.KindUnauthenticated, "enrollment_rejected")

	expiring, err := f.store.CreateEnrollment(ctx, admin, hostAsset)
	must(t, err)
	f.clock.advance(inventory.EnrollmentTTL)
	_, err = f.store.Enroll(ctx, enrollBody(t, expiring.Authorization))
	wantCode(t, err, inventory.KindUnauthenticated, "enrollment_rejected")

	_, err = f.store.Enroll(ctx, []byte(`{"authorization":"x","csr":"not a csr","version":"1"}`))
	wantCode(t, err, inventory.KindUnprocessable, "csr_rejected")
	_, err = f.store.CreateEnrollment(ctx, admin, "aaaaaaaa-0000-4000-8000-00000000ffff")
	wantCode(t, err, inventory.KindNotFound, "asset_not_found")
}

func TestConcurrentEnrollmentConsumesAuthorizationOnce(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	grant, err := f.store.CreateEnrollment(ctx, admin, hostAsset)
	must(t, err)
	const attempts = 8
	var wg sync.WaitGroup
	results := make([]error, attempts)
	bodies := make([][]byte, attempts)
	for i := range bodies {
		bodies[i] = enrollBody(t, grant.Authorization)
	}
	for i := range attempts {
		wg.Add(1)
		go func() { defer wg.Done(); _, results[i] = f.store.Enroll(ctx, bodies[i]) }()
	}
	wg.Wait()
	succeeded := 0
	for _, err := range results {
		if err == nil {
			succeeded++
		} else {
			wantCode(t, err, inventory.KindUnauthenticated, "enrollment_rejected")
		}
	}
	var collectors int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM collector`).Scan(&collectors))
	if succeeded != 1 || collectors != 1 {
		t.Fatalf("%d enrollments succeeded, %d collectors stored", succeeded, collectors)
	}
}

func TestAuthenticationFollowsStatusAndRevocation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collectorID, peer := f.enroll(t, hostAsset)
	if got, err := f.store.Authenticate(ctx, peer); err != nil || got != collectorID {
		t.Fatalf("authenticate: %q %v", got, err)
	}
	_, err := f.store.Authenticate(ctx, identity.Peer{IssuerID: peer.IssuerID, Serial: "00"})
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
	must(t, f.store.SetCollectorStatus(ctx, admin, collectorID, "suspended"))
	_, err = f.store.Authenticate(ctx, peer)
	wantCode(t, err, inventory.KindForbidden, "collector_inactive")
	must(t, f.store.SetCollectorStatus(ctx, admin, collectorID, "active"))
	must(t, f.store.SetCollectorStatus(ctx, admin, collectorID, "revoked"))
	_, err = f.store.Authenticate(ctx, peer)
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
	wantCode(t, f.store.SetCollectorStatus(ctx, admin, collectorID, "active"), inventory.KindConflict, "collector_revoked")

	_, peer2 := f.enroll(t, hostAsset)
	f.clock.advance(identity.CertificateValidity)
	_, err = f.store.Authenticate(ctx, peer2)
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
}

func TestScanLifecycleIsIdempotentAndSealed(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collectorID, _ := f.enroll(t, hostAsset)
	scanID := "cccccccc-0000-4000-8000-000000000001"

	ack, err := f.store.StartScan(ctx, collectorID, scanID, startBody(hostAsset, "host", nil))
	if err != nil || ack.Replayed || ack.ResourceID != scanID {
		t.Fatalf("start: %+v %v", ack, err)
	}
	reordered := fmt.Appendf(nil, `{ "startedAt":"2026-12-07T00:00:00Z", "mode":"full", "commit":null, "source":"host",
		"contractVersion":1, "revision":1, "scopeId":%q, "assetId":%q }`, scopeID, hostAsset)
	if ack, err := f.store.StartScan(ctx, collectorID, scanID, reordered); err != nil || !ack.Replayed {
		t.Fatalf("canonically identical start not replayed: %+v %v", ack, err)
	}
	_, err = f.store.StartScan(ctx, collectorID, scanID, []byte(strings.Replace(string(startBody(hostAsset, "host", nil)), `"full"`, `"incremental"`, 1)))
	wantCode(t, err, inventory.KindConflict, "operation_identity_reused")

	if ack, err := f.store.PutBatch(ctx, collectorID, scanID, 0, batchBody("host", "loc-a", "loc-b", "loc-a")); err != nil || ack.Replayed {
		t.Fatalf("batch 0: %+v %v", ack, err)
	}
	if ack, err := f.store.PutBatch(ctx, collectorID, scanID, 0, batchBody("host", "loc-a", "loc-b", "loc-a")); err != nil || !ack.Replayed {
		t.Fatalf("batch replay: %+v %v", ack, err)
	}
	_, err = f.store.PutBatch(ctx, collectorID, scanID, 0, batchBody("host", "loc-c"))
	wantCode(t, err, inventory.KindConflict, "operation_identity_reused")
	_, err = f.store.PutBatch(ctx, collectorID, scanID, 1, batchBody("git", "loc-c"))
	wantCode(t, err, inventory.KindUnprocessable, "source_mismatch")

	_, err = f.store.FinalizeScan(ctx, collectorID, scanID, finalizeBody(2, "complete"))
	wantCode(t, err, inventory.KindConflict, "batch_sequence_incomplete")
	if ack, err := f.store.FinalizeScan(ctx, collectorID, scanID, finalizeBody(1, "complete")); err != nil || ack.Replayed {
		t.Fatalf("finalize: %+v %v", ack, err)
	}
	if ack, err := f.store.FinalizeScan(ctx, collectorID, scanID, finalizeBody(1, "complete")); err != nil || !ack.Replayed {
		t.Fatalf("finalize replay: %+v %v", ack, err)
	}
	_, err = f.store.FinalizeScan(ctx, collectorID, scanID, finalizeBody(1, "partial"))
	wantCode(t, err, inventory.KindConflict, "operation_identity_reused")
	if ack, err := f.store.PutBatch(ctx, collectorID, scanID, 0, batchBody("host", "loc-a", "loc-b", "loc-a")); err != nil || !ack.Replayed {
		t.Fatalf("exact batch replay after seal: %+v %v", ack, err)
	}
	_, err = f.store.PutBatch(ctx, collectorID, scanID, 1, batchBody("host", "loc-c"))
	wantCode(t, err, inventory.KindConflict, "scan_sealed")

	var observations, artifacts, jobs int
	var state, outcome string
	must(t, f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM observation), (SELECT count(*) FROM artifact),
		(SELECT count(*) FROM job WHERE kind = 'project_scan' AND dedupe_key = $1::text), state, outcome FROM scan WHERE id = $1::uuid`, scanID).
		Scan(&observations, &artifacts, &jobs, &state, &outcome))
	if observations != 3 || artifacts != 2 || jobs != 1 || state != "sealed" || outcome != "complete" {
		t.Fatalf("stored %d observations, %d artifacts, %d jobs, state %s/%s", observations, artifacts, jobs, state, outcome)
	}
}

func TestScanAuthorizationAndScopeChecks(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	hostCollector, _ := f.enroll(t, hostAsset)
	repoCollector, _ := f.enroll(t, repoAsset)
	id := func(n int) string { return fmt.Sprintf("cccccccc-0000-4000-8000-%012d", n) }

	_, err := f.store.StartScan(ctx, hostCollector, id(1), startBody(repoAsset, "git", ptr(commit)))
	wantCode(t, err, inventory.KindForbidden, "asset_not_assigned")
	_, err = f.store.StartScan(ctx, hostCollector, id(2), startBody(hostAsset, "git", ptr(commit)))
	wantCode(t, err, inventory.KindUnprocessable, "source_mismatch")
	_, err = f.store.StartScan(ctx, repoCollector, id(3), startBody(repoAsset, "git", nil))
	wantCode(t, err, inventory.KindInvalid, "invalid_request")
	_, err = f.store.StartScan(ctx, hostCollector, id(4), []byte(strings.Replace(string(startBody(hostAsset, "host", nil)), scopeID, "bbbbbbbb-0000-4000-8000-00000000ffff", 1)))
	wantCode(t, err, inventory.KindNotFound, "scope_not_found")

	_, err = f.store.StartScan(ctx, repoCollector, id(5), startBody(repoAsset, "git", ptr(commit)))
	must(t, err)
	_, err = f.store.StartScan(ctx, hostCollector, id(5), startBody(hostAsset, "host", nil))
	wantCode(t, err, inventory.KindConflict, "scan_id_in_use")
	_, err = f.store.PutBatch(ctx, hostCollector, id(5), 0, batchBody("git", "x"))
	wantCode(t, err, inventory.KindNotFound, "scan_not_found")
	_, err = f.store.FinalizeScan(ctx, hostCollector, id(5), finalizeBody(0, "failed"))
	wantCode(t, err, inventory.KindNotFound, "scan_not_found")

	must(t, f.store.PutScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"root"}, Detectors: []string{"x509", "dpkg"}, FreshnessHours: 24, Origin: "manual"}))
	_, err = f.store.StartScan(ctx, hostCollector, id(6), startBody(hostAsset, "host", nil))
	wantCode(t, err, inventory.KindConflict, "scope_revision_inactive")
	wantCode(t, f.store.PutScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{}, Detectors: []string{}, FreshnessHours: 1, Origin: "manual"}),
		inventory.KindConflict, "scope_revision_stale")

	// Revision 2 expects dpkg too, so a complete outcome without it is refused.
	rev2 := []byte(strings.Replace(string(startBody(hostAsset, "host", nil)), `"revision":1`, `"revision":2`, 1))
	_, err = f.store.StartScan(ctx, hostCollector, id(7), rev2)
	must(t, err)
	_, err = f.store.FinalizeScan(ctx, hostCollector, id(7), finalizeBody(0, "complete"))
	wantCode(t, err, inventory.KindUnprocessable, "coverage_incomplete")
	_, err = f.store.FinalizeScan(ctx, hostCollector, id(7), finalizeBody(0, "partial"))
	must(t, err)
}

func TestGenerationsAreMonotonicUnderConcurrentStarts(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collectorID, _ := f.enroll(t, hostAsset)
	const scans = 10
	var wg sync.WaitGroup
	errs := make([]error, scans)
	for i := range scans {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = f.store.StartScan(ctx, collectorID, fmt.Sprintf("dddddddd-0000-4000-8000-%012d", i), startBody(hostAsset, "host", nil))
		}()
	}
	wg.Wait()
	for _, err := range errs {
		must(t, err)
	}
	var distinct, maxGen int
	must(t, f.pool.QueryRow(ctx, `SELECT count(DISTINCT generation), max(generation) FROM scan`).Scan(&distinct, &maxGen))
	if distinct != scans || maxGen != scans {
		t.Fatalf("generations: %d distinct, max %d", distinct, maxGen)
	}
}

func TestOpenScansExpireAndRejectLateInput(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collectorID, _ := f.enroll(t, hostAsset)
	scanID := "eeeeeeee-0000-4000-8000-000000000001"
	_, err := f.store.StartScan(ctx, collectorID, scanID, startBody(hostAsset, "host", nil))
	must(t, err)
	f.clock.advance(inventory.OpenScanTTL)
	n, err := f.store.ExpireOpenScans(ctx)
	if err != nil || n != 1 {
		t.Fatalf("expired %d, %v", n, err)
	}
	_, err = f.store.PutBatch(ctx, collectorID, scanID, 0, batchBody("host", "x"))
	wantCode(t, err, inventory.KindGone, "scan_expired")
	_, err = f.store.FinalizeScan(ctx, collectorID, scanID, finalizeBody(0, "failed"))
	wantCode(t, err, inventory.KindGone, "scan_expired")
}

func TestHeartbeatRecordsHealthOnlyForOwnedScans(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collectorID, _ := f.enroll(t, hostAsset)
	other, _ := f.enroll(t, hostAsset)
	scanID := "ffffffff-0000-4000-8000-000000000001"
	_, err := f.store.StartScan(ctx, other, scanID, startBody(hostAsset, "host", nil))
	must(t, err)
	_, err = f.store.Heartbeat(ctx, collectorID, fmt.Appendf(nil, `{"version":"0.2.0","capabilities":["x509:1"],"spoolBytes":10,"lastScanId":%q}`, scanID))
	wantCode(t, err, inventory.KindUnprocessable, "scan_not_owned")
	_, err = f.store.Heartbeat(ctx, collectorID, []byte(`{"version":"0.2.0","capabilities":["x509:1"],"spoolBytes":10,"lastScanId":null}`))
	must(t, err)
	var version string
	var heartbeat *time.Time
	must(t, f.pool.QueryRow(ctx, `SELECT version, last_heartbeat FROM collector WHERE id = $1`, collectorID).Scan(&version, &heartbeat))
	if version != "0.2.0" || heartbeat == nil {
		t.Fatalf("heartbeat not recorded: %s %v", version, heartbeat)
	}
}

func TestRegistryIdempotenceAndConflicts(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	must(t, f.store.PutAsset(ctx, admin, hostAsset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "host-1", DisplayHandle: "host-1"}))
	wantCode(t, f.store.PutAsset(ctx, admin, hostAsset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "host-1", DisplayHandle: "renamed"}),
		inventory.KindConflict, "asset_identity_conflict")
	wantCode(t, f.store.PutAsset(ctx, admin, "aaaaaaaa-0000-4000-8000-000000000009", inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "host-1", DisplayHandle: "dup"}),
		inventory.KindConflict, "asset_identity_conflict")
	must(t, f.store.PutScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}))
	wantCode(t, f.store.PutScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"other"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}),
		inventory.KindConflict, "scope_revision_conflict")
	var events int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event WHERE action = 'asset.register'`).Scan(&events))
	if events != 2 {
		t.Fatalf("expected 2 asset audit events, got %d", events)
	}
	wantCode(t, f.store.PutAsset(ctx, admin, "not-a-uuid", inventory.AssetInput{}), inventory.KindInvalid, "invalid_request")
	// Names may hold single spaces; identifiers may not.
	spaced := "aaaaaaaa-0000-4000-8000-00000000000a"
	must(t, f.store.PutAsset(ctx, admin, spaced, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "web-9", DisplayHandle: "Web server 9"}))
	for _, in := range []inventory.AssetInput{
		{Kind: "host", Namespace: "site", ExternalIdentity: "web 10", DisplayHandle: "Web server 10"},
		{Kind: "host", Namespace: "site", ExternalIdentity: "web-10", DisplayHandle: "Web  server 10"},
		{Kind: "host", Namespace: "site", ExternalIdentity: "web-10", DisplayHandle: "Web\u202eserver"},
	} {
		wantCode(t, f.store.PutAsset(ctx, admin, "aaaaaaaa-0000-4000-8000-00000000000b", in), inventory.KindInvalid, "invalid_request")
	}
}

func ptr(s string) *string { return &s }

// An open scan keeps no right to write once the assignment that allowed it
// has ended, whether by expiry or by an operator.
func TestScanWritesRequireALiveAssignment(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collectorID, _ := f.enroll(t, hostAsset)
	id := func(n int) string { return fmt.Sprintf("cccccccc-0000-4000-8000-%012d", n) }
	open := func(scanID string) {
		t.Helper()
		_, err := f.store.StartScan(ctx, collectorID, scanID, startBody(hostAsset, "host", nil))
		must(t, err)
		_, err = f.store.PutBatch(ctx, collectorID, scanID, 0, batchBody("host", "loc-a"))
		must(t, err)
	}
	refused := func(scanID string) {
		t.Helper()
		_, err := f.store.PutBatch(ctx, collectorID, scanID, 1, batchBody("host", "loc-b"))
		wantCode(t, err, inventory.KindForbidden, "asset_not_assigned")
		_, err = f.store.FinalizeScan(ctx, collectorID, scanID, finalizeBody(1, "complete"))
		wantCode(t, err, inventory.KindForbidden, "asset_not_assigned")
		// What was accepted before stays answerable: an exact replay
		// changes nothing.
		if ack, err := f.store.PutBatch(ctx, collectorID, scanID, 0, batchBody("host", "loc-a")); err != nil || !ack.Replayed {
			t.Fatalf("replay of an accepted batch: %+v %v", ack, err)
		}
		var state string
		var jobs int
		must(t, f.pool.QueryRow(ctx, `SELECT state, (SELECT count(*) FROM job WHERE dedupe_key = $1::text) FROM scan WHERE id = $1::uuid`, scanID).Scan(&state, &jobs))
		if state != "open" || jobs != 0 {
			t.Fatalf("scan %s is %s with %d jobs", scanID, state, jobs)
		}
	}

	// Expiry: the assignment runs out while the scan is open.
	until := f.clock.now().Add(time.Hour)
	_, err := f.store.AssignCollector(ctx, operator, collectorID, hostAsset, &until)
	must(t, err)
	open(id(1))
	f.clock.advance(time.Hour)
	refused(id(1))

	// Unassignment: an operator ends the assignment while the scan is open.
	_, err = f.store.AssignCollector(ctx, operator, collectorID, hostAsset, nil)
	must(t, err)
	open(id(2))
	_, err = f.store.UnassignCollector(ctx, operator, collectorID, hostAsset)
	must(t, err)
	refused(id(2))

	// A new assignment does not revive scans opened under an ended one...
	f.clock.advance(time.Second)
	_, err = f.store.AssignCollector(ctx, operator, collectorID, hostAsset, nil)
	must(t, err)
	refused(id(1))
	refused(id(2))
	// ...but a scan opened under the live one completes, and extending a
	// live assignment does not interrupt it.
	open(id(3))
	later := f.clock.now().Add(48 * time.Hour)
	_, err = f.store.AssignCollector(ctx, operator, collectorID, hostAsset, &later)
	must(t, err)
	_, err = f.store.FinalizeScan(ctx, collectorID, id(3), finalizeBody(1, "complete"))
	must(t, err)
}

// An unassignment that commits while a write waits on it wins, and a
// retired asset takes no more writes.
func TestScanWritesWaitForAConcurrentUnassignment(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collectorID, _ := f.enroll(t, hostAsset)
	scanID := "cccccccc-0000-4000-8000-000000000001"
	_, err := f.store.StartScan(ctx, collectorID, scanID, startBody(hostAsset, "host", nil))
	must(t, err)

	tx, err := f.pool.Begin(ctx)
	must(t, err)
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `UPDATE collector_assignment SET valid_until = $3 WHERE collector_id = $1 AND asset_id = $2`,
		collectorID, hostAsset, f.clock.now())
	must(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := f.store.PutBatch(ctx, collectorID, scanID, 0, batchBody("host", "loc-a"))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the write did not wait for the unassignment: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	must(t, tx.Commit(ctx))
	wantCode(t, <-done, inventory.KindForbidden, "asset_not_assigned")

	// Retirement: a scan opened before it takes no more writes.
	_, err = f.store.AssignCollector(ctx, operator, collectorID, hostAsset, nil)
	must(t, err)
	retired := "cccccccc-0000-4000-8000-000000000002"
	_, err = f.store.StartScan(ctx, collectorID, retired, startBody(hostAsset, "host", nil))
	must(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE asset SET status = 'retired' WHERE id = $1`, hostAsset)
	must(t, err)
	_, err = f.store.FinalizeScan(ctx, collectorID, retired, finalizeBody(0, "complete"))
	wantCode(t, err, inventory.KindForbidden, "asset_not_assigned")
}
