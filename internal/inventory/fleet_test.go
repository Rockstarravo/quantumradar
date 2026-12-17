package inventory_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

var operator = inventory.Principal{Kind: "operator", ID: "oidc:alice"}

func expectReplay(t *testing.T, step string, replayed bool, err error, want bool) {
	t.Helper()
	if err != nil || replayed != want {
		t.Fatalf("%s: replayed=%v err=%v, want replayed=%v", step, replayed, err, want)
	}
}

// auditTrail lists "principal action target outcome" newest first.
func (f *fixture) auditTrail(t *testing.T) []string {
	t.Helper()
	page, err := f.store.ListAudit(context.Background(), "", inventory.MaxPageSize)
	must(t, err)
	out := make([]string, len(page.Items))
	for i, e := range page.Items {
		out[i] = fmt.Sprintf("%s %s %s %s", e.PrincipalID, e.Action, e.TargetID, e.Outcome)
	}
	return out
}

func TestRegistryWritesReportReplays(t *testing.T) {
	f := setup(t)
	ctx := inventory.WithRequestID(context.Background(), "dddddddd-0000-4000-8000-000000000001")
	newAsset := "aaaaaaaa-0000-4000-8000-0000000000ff"
	f.clock.advance(time.Second) // after setup's events
	in := inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "h9", DisplayHandle: "h9"}
	r, err := f.store.RegisterAsset(ctx, operator, newAsset, in)
	expectReplay(t, "register", r, err, false)
	r, err = f.store.RegisterAsset(ctx, operator, newAsset, in)
	expectReplay(t, "register again", r, err, true)
	in.DisplayHandle = "other"
	_, err = f.store.RegisterAsset(ctx, operator, newAsset, in)
	wantCode(t, err, inventory.KindConflict, "asset_identity_conflict")
	for _, bad := range []inventory.AssetInput{
		{Kind: "host", Namespace: "has space", ExternalIdentity: "x", DisplayHandle: "x"},
		{Kind: "host", Namespace: "x", ExternalIdentity: "", DisplayHandle: "x"},
		{Kind: "vm", Namespace: "x", ExternalIdentity: "x", DisplayHandle: "x"},
	} {
		_, err := f.store.RegisterAsset(ctx, operator, "aaaaaaaa-0000-4000-8000-0000000000fe", bad)
		wantCode(t, err, inventory.KindInvalid, "invalid_request")
	}

	f.clock.advance(time.Second)
	scope := inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "api"}
	r, err = f.store.ReviseScope(ctx, operator, newAsset, scopeID, scope)
	expectReplay(t, "scope", r, err, false)
	r, err = f.store.ReviseScope(ctx, operator, newAsset, scopeID, scope)
	expectReplay(t, "scope again", r, err, true)
	tooMany := make([]string, 101)
	for i := range tooMany {
		tooMany[i] = "d"
	}
	for _, bad := range []inventory.ScopeInput{
		{Revision: 2, SelectorHandles: []string{"a b"}, Detectors: []string{}, FreshnessHours: 1, Origin: "api"},
		{Revision: 2, SelectorHandles: []string{}, Detectors: tooMany, FreshnessHours: 1, Origin: "api"},
		{Revision: 2, SelectorHandles: []string{}, Detectors: []string{}, FreshnessHours: 1, Origin: "email"},
		{Revision: 100000001, SelectorHandles: []string{}, Detectors: []string{}, FreshnessHours: 1, Origin: "api"},
	} {
		_, err := f.store.ReviseScope(ctx, operator, newAsset, scopeID, bad)
		wantCode(t, err, inventory.KindInvalid, "invalid_request")
	}

	trail := f.auditTrail(t)
	if len(trail) < 2 || trail[0] != "operator:oidc:alice scope.revise "+newAsset+":"+scopeID+" allowed" ||
		trail[1] != "operator:oidc:alice asset.register "+newAsset+" allowed" {
		t.Fatalf("audit trail: %v", trail)
	}
	page, err := f.store.ListAudit(ctx, "", 1)
	must(t, err)
	if page.Items[0].RequestID != "dddddddd-0000-4000-8000-000000000001" || page.NextCursor == nil {
		t.Fatalf("request ID or cursor: %+v", page)
	}
}

func TestCollectorStatusChanges(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, _ := f.enroll(t, hostAsset)
	r, err := f.store.ChangeCollectorStatus(ctx, operator, c, "active", "noop")
	expectReplay(t, "same status", r, err, true)
	r, err = f.store.ChangeCollectorStatus(ctx, operator, c, "suspended", "maintenance")
	expectReplay(t, "suspend", r, err, false)
	r, err = f.store.ChangeCollectorStatus(ctx, operator, c, "revoked", "decommissioned")
	expectReplay(t, "revoke", r, err, false)
	r, err = f.store.ChangeCollectorStatus(ctx, operator, c, "revoked", "decommissioned")
	expectReplay(t, "revoke again", r, err, true)
	_, err = f.store.ChangeCollectorStatus(ctx, operator, c, "active", "undo")
	wantCode(t, err, inventory.KindConflict, "collector_revoked")
	_, err = f.store.ChangeCollectorStatus(ctx, operator, c, "suspended", "bad reason!")
	wantCode(t, err, inventory.KindInvalid, "invalid_request")
	var reason string
	must(t, f.pool.QueryRow(ctx, `SELECT reason_code FROM audit_event WHERE action = 'collector.status.revoked'`).Scan(&reason))
	if reason != "decommissioned" {
		t.Fatalf("reason %q", reason)
	}
}

func TestEnrollmentRevocation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	grant, err := f.store.CreateEnrollment(ctx, operator, hostAsset)
	must(t, err)
	_, err = f.store.RevokeEnrollment(ctx, operator, repoAsset, grant.EnrollmentID)
	wantCode(t, err, inventory.KindNotFound, "enrollment_not_found") // wrong asset
	r, err := f.store.RevokeEnrollment(ctx, operator, hostAsset, grant.EnrollmentID)
	expectReplay(t, "revoke", r, err, false)
	r, err = f.store.RevokeEnrollment(ctx, operator, hostAsset, grant.EnrollmentID)
	expectReplay(t, "revoke again", r, err, true)
	_, err = f.store.Enroll(ctx, enrollBody(t, grant.Authorization))
	wantCode(t, err, inventory.KindUnauthenticated, "enrollment_rejected")

	used, err := f.store.CreateEnrollment(ctx, operator, hostAsset)
	must(t, err)
	_, err = f.store.Enroll(ctx, enrollBody(t, used.Authorization))
	must(t, err)
	_, err = f.store.RevokeEnrollment(ctx, operator, hostAsset, used.EnrollmentID)
	wantCode(t, err, inventory.KindConflict, "enrollment_consumed")
	_, err = f.store.RevokeEnrollment(ctx, operator, hostAsset, "not-a-uuid")
	wantCode(t, err, inventory.KindNotFound, "enrollment_not_found")
}

func TestAssignmentsGateScans(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, _ := f.enroll(t, hostAsset)
	scanN := 0
	start := func(asset, source string, commitValue *string) error {
		scanN++
		_, err := f.store.StartScan(ctx, c, fmt.Sprintf("eeeeeeee-0000-4000-8000-%012d", scanN), startBody(asset, source, commitValue))
		return err
	}
	wantCode(t, start(repoAsset, "git", ptr(commit)), inventory.KindForbidden, "asset_not_assigned")

	r, err := f.store.AssignCollector(ctx, operator, c, repoAsset, nil)
	expectReplay(t, "assign", r, err, false)
	r, err = f.store.AssignCollector(ctx, operator, c, repoAsset, nil)
	expectReplay(t, "assign again", r, err, true)
	must(t, start(repoAsset, "git", ptr(commit)))

	// Changing the expiry is a change, not a replay.
	until := f.clock.now().Add(time.Hour + 123*time.Nanosecond) // sub-microsecond part, as a client may send
	r, err = f.store.AssignCollector(ctx, operator, c, repoAsset, &until)
	expectReplay(t, "set expiry", r, err, false)
	r, err = f.store.AssignCollector(ctx, operator, c, repoAsset, &until)
	expectReplay(t, "same expiry", r, err, true)
	f.clock.advance(time.Hour + time.Microsecond) // past the expiry whatever its rounding
	wantCode(t, start(repoAsset, "git", ptr(commit)), inventory.KindForbidden, "asset_not_assigned")

	// Reassigning after expiry starts a new period.
	r, err = f.store.AssignCollector(ctx, operator, c, repoAsset, nil)
	expectReplay(t, "reassign", r, err, false)
	var validFrom time.Time
	must(t, f.pool.QueryRow(ctx, `SELECT valid_from FROM collector_assignment WHERE collector_id = $1 AND asset_id = $2`, c, repoAsset).Scan(&validFrom))
	if !validFrom.Equal(f.clock.now().Truncate(time.Microsecond)) {
		t.Fatalf("reassignment kept the old validity start %v", validFrom)
	}
	must(t, start(repoAsset, "git", ptr(commit)))

	r, err = f.store.UnassignCollector(ctx, operator, c, repoAsset)
	expectReplay(t, "unassign", r, err, false)
	r, err = f.store.UnassignCollector(ctx, operator, c, repoAsset)
	expectReplay(t, "unassign again", r, err, true)
	wantCode(t, start(repoAsset, "git", ptr(commit)), inventory.KindForbidden, "asset_not_assigned")

	past := f.clock.now()
	_, err = f.store.AssignCollector(ctx, operator, c, repoAsset, &past)
	wantCode(t, err, inventory.KindUnprocessable, "assignment_expiry_past")
	_, err = f.store.AssignCollector(ctx, operator, "cccccccc-0000-4000-8000-00000000ffff", repoAsset, nil)
	wantCode(t, err, inventory.KindNotFound, "assignment_target_not_found")
	_, err = f.store.UnassignCollector(ctx, operator, c, "aaaaaaaa-0000-4000-8000-00000000ffff")
	wantCode(t, err, inventory.KindNotFound, "assignment_not_found")
	_, err = f.store.ChangeCollectorStatus(ctx, operator, c, "revoked", "gone")
	must(t, err)
	_, err = f.store.AssignCollector(ctx, operator, c, repoAsset, nil)
	wantCode(t, err, inventory.KindConflict, "collector_revoked")
}

func TestListCollectorsAndAuditPaging(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var ids []string
	for range 5 {
		c, _ := f.enroll(t, hostAsset)
		ids = append(ids, c)
	}
	var listed []inventory.Collector
	cursor := ""
	for {
		page, err := f.store.ListCollectors(ctx, cursor, 2, nil)
		must(t, err)
		listed = append(listed, page.Items...)
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	listedIDs := make([]string, len(listed))
	for i, c := range listed {
		listedIDs[i] = c.ID
	}
	slices.Sort(ids)
	if !slices.Equal(listedIDs, ids) {
		t.Fatalf("listed %v, enrolled %v", listedIDs, ids)
	}
	for i, c := range listed {
		if c.Status != "active" || c.Version != "0.1.0" || c.Capabilities == nil || c.Heartbeat != nil || c.LastScanID != nil {
			t.Fatalf("collector %d: %+v", i, c)
		}
		if i > 0 && listed[i-1].ID >= c.ID {
			t.Fatal("collectors not in ID order")
		}
	}

	// Audit paging: events written in the same microsecond still page
	// exactly once each, newest first, by (at, id).
	total := 0
	seen := map[string]bool{}
	cursor = ""
	for {
		page, err := f.store.ListAudit(ctx, cursor, 3)
		must(t, err)
		for _, e := range page.Items {
			if seen[e.ID] {
				t.Fatalf("event %s listed twice", e.ID)
			}
			seen[e.ID] = true
		}
		total += len(page.Items)
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	var stored int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event`).Scan(&stored))
	if total != stored || stored < 10 {
		t.Fatalf("paged %d of %d events", total, stored)
	}
	for _, bad := range []string{"x", base64.RawURLEncoding.EncodeToString(make([]byte, 23))} {
		_, err := f.store.ListAudit(ctx, bad, 10)
		wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
		_, err = f.store.ListCollectors(ctx, bad, 10, nil)
		wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
	}
	// A well-formed cursor with a line break inside is refused, though Go's
	// base64 decoder would skip it: each position has one cursor.
	audit, collector := base64.RawURLEncoding.EncodeToString(make([]byte, 24)), base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	if _, err := f.store.ListAudit(ctx, audit, 10); err != nil {
		t.Fatalf("well-formed audit cursor: %v", err)
	}
	if _, err := f.store.ListCollectors(ctx, collector, 10, nil); err != nil {
		t.Fatalf("well-formed collector cursor: %v", err)
	}
	for _, br := range []string{"\n", "\r"} {
		_, err := f.store.ListAudit(ctx, audit[:8]+br+audit[8:], 10)
		wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
		_, err = f.store.ListCollectors(ctx, collector[:8]+br+collector[8:], 10, nil)
		wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
	}
	// A time past the int64 range is refused rather than wrapped negative.
	negative := make([]byte, 24)
	negative[0] = 0x80
	_, err := f.store.ListAudit(ctx, base64.RawURLEncoding.EncodeToString(negative), 10)
	wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
}

func TestRecordAuditStandalone(t *testing.T) {
	f := setup(t)
	ctx := inventory.WithRequestID(context.Background(), "dddddddd-0000-4000-8000-000000000002")
	f.clock.advance(time.Second)
	must(t, f.store.RecordAudit(ctx, operator, "asset.register", hostAsset, inventory.OutcomeDenied))
	page, err := f.store.ListAudit(ctx, "", 1)
	must(t, err)
	if e := page.Items[0]; e.Outcome != "denied" || e.RequestID != "dddddddd-0000-4000-8000-000000000002" || e.PrincipalID != "operator:oidc:alice" {
		t.Fatalf("%+v", e)
	}
	if err := f.store.RecordAudit(ctx, operator, "x", "y", "success"); err == nil {
		t.Fatal("invalid outcome accepted")
	}
}

func TestListAssetsWithScopesAndAssignments(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c1, _ := f.enroll(t, hostAsset)
	c2, _ := f.enroll(t, hostAsset)
	// A new revision replaces the active one; only it is listed.
	must(t, f.store.PutScope(ctx, operator, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"etc", "opt"}, Detectors: []string{"x509", "dpkg"}, FreshnessHours: 12, Origin: "api"}))
	expires := f.clock.now().Add(time.Hour)
	_, err := f.store.AssignCollector(ctx, operator, c1, repoAsset, &expires)
	must(t, err)
	_, err = f.store.AssignCollector(ctx, operator, c2, repoAsset, nil)
	must(t, err)
	_, err = f.store.UnassignCollector(ctx, operator, c2, repoAsset)
	must(t, err)

	var listed []inventory.Asset
	cursor := ""
	for {
		page, err := f.store.ListAssets(ctx, cursor, 1)
		must(t, err)
		if len(page.Items) != 1 {
			t.Fatalf("page of %d", len(page.Items))
		}
		listed = append(listed, page.Items...)
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	if len(listed) != 2 || listed[0].ID != hostAsset || listed[1].ID != repoAsset {
		t.Fatalf("assets: %+v", listed)
	}
	host, repo := listed[0], listed[1]
	if host.Kind != "host" || host.Namespace != "site" || host.ExternalIdentity != "host-1" || host.DisplayHandle != "host-1" ||
		host.Status != "expected" || host.CreatedAt == "" || host.RetiredAt != nil || host.ScopesTruncated || host.CollectorsTruncated {
		t.Fatalf("host: %+v", host)
	}
	if len(host.Scopes) != 1 || host.Scopes[0].ScopeID != scopeID || host.Scopes[0].Revision != 2 ||
		!slices.Equal(host.Scopes[0].SelectorHandles, []string{"etc", "opt"}) || !slices.Equal(host.Scopes[0].Detectors, []string{"x509", "dpkg"}) ||
		host.Scopes[0].FreshnessHours != 12 || host.Scopes[0].Origin != "api" {
		t.Fatalf("host scopes: %+v", host.Scopes)
	}
	// Enrolling assigns each collector to its asset with no end.
	hostCollectors := []string{c1, c2}
	slices.Sort(hostCollectors)
	if len(host.Collectors) != 2 || host.Collectors[0].CollectorID != hostCollectors[0] || host.Collectors[1].CollectorID != hostCollectors[1] ||
		host.Collectors[0].ExpiresAt != nil {
		t.Fatalf("host collectors: %+v", host.Collectors)
	}
	// An ended assignment is not listed; one with an end in the future is.
	if len(repo.Collectors) != 1 || repo.Collectors[0].CollectorID != c1 || repo.Collectors[0].ExpiresAt == nil ||
		*repo.Collectors[0].ExpiresAt != expires.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano) {
		t.Fatalf("repo collectors: %+v", repo.Collectors)
	}
	f.clock.advance(2 * time.Hour)
	page, err := f.store.ListAssets(ctx, "", 10)
	must(t, err)
	if len(page.Items[1].Collectors) != 0 {
		t.Fatalf("expired assignment listed: %+v", page.Items[1].Collectors)
	}

	// Past the bound, an asset's scopes and assignments are cut off and
	// flagged, never silently dropped.
	_, err = f.pool.Exec(ctx, `INSERT INTO expected_scope (asset_id, scope_id, revision, selector_handles, detectors, freshness_hours, origin, active, created_at)
		SELECT $1, gen_random_uuid(), 1, '{root}', '{x509}', 24, 'manual', true, now() FROM generate_series(1, $2)`, repoAsset, inventory.MaxAssetChildren+5)
	must(t, err)
	_, err = f.pool.Exec(ctx, `WITH c AS (INSERT INTO collector (id, status, version, created_at)
		SELECT gen_random_uuid(), 'active', '0.1.0', now() FROM generate_series(1, $2) RETURNING id)
		INSERT INTO collector_assignment (collector_id, asset_id, valid_from) SELECT id, $1, now() FROM c`, repoAsset, inventory.MaxAssetChildren+5)
	must(t, err)
	page, err = f.store.ListAssets(ctx, "", 10)
	must(t, err)
	repo, host = page.Items[1], page.Items[0]
	if len(repo.Scopes) != inventory.MaxAssetChildren || !repo.ScopesTruncated || len(repo.Collectors) != inventory.MaxAssetChildren || !repo.CollectorsTruncated ||
		host.ScopesTruncated || host.CollectorsTruncated || len(host.Collectors) != 2 {
		t.Fatalf("bounded: %d scopes (%v), %d collectors (%v)", len(repo.Scopes), repo.ScopesTruncated, len(repo.Collectors), repo.CollectorsTruncated)
	}
	// The listed scopes are the first ones by ID, in order.
	var firstScopes []string
	rows, err := f.pool.Query(ctx, `SELECT scope_id::text FROM expected_scope WHERE asset_id = $1 AND active ORDER BY scope_id LIMIT $2`, repoAsset, inventory.MaxAssetChildren)
	must(t, err)
	for rows.Next() {
		var id string
		must(t, rows.Scan(&id))
		firstScopes = append(firstScopes, id)
	}
	must(t, rows.Err())
	for i, sc := range repo.Scopes {
		if sc.ScopeID != firstScopes[i] {
			t.Fatalf("scope %d is %s, want %s", i, sc.ScopeID, firstScopes[i])
		}
	}

	var firstCollectors []string
	rows, err = f.pool.Query(ctx, `SELECT collector_id::text FROM collector_assignment WHERE asset_id = $1 AND (valid_until IS NULL OR valid_until > $3)
		ORDER BY collector_id LIMIT $2`, repoAsset, inventory.MaxAssetChildren, f.clock.now())
	must(t, err)
	for rows.Next() {
		var id string
		must(t, rows.Scan(&id))
		firstCollectors = append(firstCollectors, id)
	}
	must(t, rows.Err())
	for i, c := range repo.Collectors {
		if c.CollectorID != firstCollectors[i] {
			t.Fatalf("collector %d is %s, want %s", i, c.CollectorID, firstCollectors[i])
		}
	}

	// A retired asset is still listed, with when it was retired.
	retired := f.clock.now().Add(-time.Minute).Truncate(time.Microsecond)
	_, err = f.pool.Exec(ctx, `UPDATE asset SET status = 'retired', retired_at = $2 WHERE id = $1`, hostAsset, retired)
	must(t, err)
	page, err = f.store.ListAssets(ctx, "", 10)
	must(t, err)
	if h := page.Items[0]; h.Status != "retired" || h.RetiredAt == nil || *h.RetiredAt != retired.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("retired asset: %+v", h)
	}

	zero := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	if _, err := f.store.ListAssets(ctx, zero, 10); err != nil {
		t.Fatalf("well-formed asset cursor: %v", err)
	}
	for _, bad := range []string{"x", base64.RawURLEncoding.EncodeToString(make([]byte, 15)), zero[:4] + "\n" + zero[4:]} {
		_, err := f.store.ListAssets(ctx, bad, 10)
		wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
	}
	for _, bad := range []int{0, inventory.MaxPageSize + 1} {
		_, err := f.store.ListAssets(ctx, "", bad)
		wantCode(t, err, inventory.KindInvalid, "invalid_limit")
	}
	// Past the last asset, the page is empty.
	last := base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	if page, err := f.store.ListAssets(ctx, last, 10); err != nil || len(page.Items) != 0 || page.NextCursor != nil {
		t.Fatalf("past the end: %+v %v", page, err)
	}
}

func TestEnrollmentStatus(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	state := func(enrollmentID string) inventory.EnrollmentStatus {
		t.Helper()
		st, err := f.store.GetEnrollment(ctx, hostAsset, enrollmentID)
		must(t, err)
		return st
	}
	g, err := f.store.CreateEnrollment(ctx, operator, hostAsset)
	must(t, err)
	if st := state(g.EnrollmentID); st.State != "waiting" || st.CollectorID != nil || st.ExpiresAt != g.ExpiresAt.UTC().Format(time.RFC3339) || st.ID != g.EnrollmentID {
		t.Fatalf("new enrollment: %+v", st)
	}
	_, err = f.store.GetEnrollment(ctx, repoAsset, g.EnrollmentID)
	wantCode(t, err, inventory.KindNotFound, "enrollment_not_found") // wrong asset
	_, err = f.store.GetEnrollment(ctx, hostAsset, "not-a-uuid")
	wantCode(t, err, inventory.KindNotFound, "enrollment_not_found")
	_, err = f.store.GetEnrollment(ctx, "not-a-uuid", g.EnrollmentID)
	wantCode(t, err, inventory.KindNotFound, "enrollment_not_found")

	cert, err := f.store.Enroll(ctx, enrollBody(t, g.Authorization))
	must(t, err)
	if st := state(g.EnrollmentID); st.State != "enrolled" || st.CollectorID == nil || *st.CollectorID != cert.CollectorID {
		t.Fatalf("used enrollment: %+v", st)
	}

	revoked, err := f.store.CreateEnrollment(ctx, operator, hostAsset)
	must(t, err)
	_, err = f.store.RevokeEnrollment(ctx, operator, hostAsset, revoked.EnrollmentID)
	must(t, err)
	if st := state(revoked.EnrollmentID); st.State != "revoked" {
		t.Fatalf("revoked enrollment: %+v", st)
	}

	late, err := f.store.CreateEnrollment(ctx, operator, hostAsset)
	must(t, err)
	f.clock.advance(inventory.EnrollmentTTL - time.Second)
	if st := state(late.EnrollmentID); st.State != "waiting" {
		t.Fatalf("just before expiry: %+v", st)
	}
	f.clock.advance(time.Second)
	if st := state(late.EnrollmentID); st.State != "expired" {
		t.Fatalf("at expiry: %+v", st)
	}
}

func TestListCollectorsNamesTheirAssets(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c1, _ := f.enroll(t, hostAsset)
	c2, _ := f.enroll(t, hostAsset)
	expires := f.clock.now().Add(time.Hour)
	_, err := f.store.AssignCollector(ctx, operator, c1, repoAsset, &expires)
	must(t, err)
	_, err = f.store.AssignCollector(ctx, operator, c2, repoAsset, nil)
	must(t, err)
	_, err = f.store.UnassignCollector(ctx, operator, c2, repoAsset)
	must(t, err)

	byID := func() map[string]inventory.Collector {
		page, err := f.store.ListCollectors(ctx, "", 10, nil)
		must(t, err)
		m := map[string]inventory.Collector{}
		for _, c := range page.Items {
			m[c.ID] = c
		}
		return m
	}
	got := byID()
	one, two := got[c1], got[c2]
	// In name order, with each assignment's end, or none.
	if len(one.Assets) != 2 || one.Assets[0].Name != "host-1" || one.Assets[0].AssetID != hostAsset || one.Assets[0].ExpiresAt != nil ||
		one.Assets[1].Name != "repo-1" || one.Assets[1].AssetID != repoAsset || one.Assets[1].ExpiresAt == nil ||
		*one.Assets[1].ExpiresAt != expires.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano) || one.AssetsTruncated {
		t.Fatalf("c1: %+v", one.Assets)
	}
	// An ended assignment is not listed.
	if len(two.Assets) != 1 || two.Assets[0].AssetID != hostAsset {
		t.Fatalf("c2: %+v", two.Assets)
	}
	f.clock.advance(2 * time.Hour)
	if got := byID()[c1]; len(got.Assets) != 1 || got.Assets[0].AssetID != hostAsset {
		t.Fatalf("expired assignment listed: %+v", got.Assets)
	}

	// Past the bound, a collector's assets are cut off and flagged.
	_, err = f.pool.Exec(ctx, `WITH a AS (INSERT INTO asset (id, kind, namespace, external_identity, display_handle, created_at)
		SELECT gen_random_uuid(), 'host', 'bulk', 'h' || n, 'bulk ' || lpad(n::text, 3, '0'), now() FROM generate_series(1, $2) n RETURNING id)
		INSERT INTO collector_assignment (collector_id, asset_id, valid_from) SELECT $1, id, now() FROM a`, c1, inventory.MaxAssetChildren+5)
	must(t, err)
	got = byID()
	one = got[c1]
	// The first by name are kept: bulk 001 to bulk 100, before host-1.
	if len(one.Assets) != inventory.MaxAssetChildren || !one.AssetsTruncated || one.Assets[0].Name != "bulk 001" ||
		one.Assets[inventory.MaxAssetChildren-1].Name != "bulk 100" || got[c2].AssetsTruncated {
		t.Fatalf("bounded: %d (%v), first %q", len(one.Assets), one.AssetsTruncated, one.Assets[0].Name)
	}
	// A collector with no assignment lists none, as an empty list.
	lone := "dddddddd-0000-4000-8000-000000000001"
	_, err = f.pool.Exec(ctx, `INSERT INTO collector (id, status, version, created_at) VALUES ($1, 'active', '0.1.0', now())`, lone)
	must(t, err)
	if c := byID()[lone]; c.Assets == nil || len(c.Assets) != 0 || c.AssetsTruncated {
		t.Fatalf("unassigned: %+v", c)
	}
	if empty, err := f.store.ListCollectors(ctx, "zzzz", 1, nil); err == nil || len(empty.Items) != 0 {
		t.Fatalf("bad cursor: %+v %v", empty, err)
	}
}
