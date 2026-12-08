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
		page, err := f.store.ListCollectors(ctx, cursor, 2)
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
		_, err = f.store.ListCollectors(ctx, bad, 10)
		wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
	}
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
