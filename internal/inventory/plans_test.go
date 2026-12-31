package inventory_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

func plansFor(t *testing.T, f *fixture, collectorID string) []contracts.Plan {
	t.Helper()
	plans, err := f.store.ListPlans(context.Background(), collectorID)
	must(t, err)
	// Whatever the store returns must pass the collector's strict decoder.
	data, err := json.Marshal(plans)
	must(t, err)
	if _, err := contracts.DecodePlans(data); err != nil {
		t.Fatalf("plans fail the contract: %v: %s", err, data)
	}
	return plans
}

func TestPlansFollowAssignmentsAndActiveRevisions(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collector, _ := f.enroll(t, hostAsset)
	created := f.clock.now()

	plans := plansFor(t, f, collector)
	if len(plans) != 1 {
		t.Fatalf("plans %+v", plans)
	}
	p := plans[0]
	want := contracts.Plan{PlanID: inventory.PlanID(hostAsset, scopeID, 1), AssetID: hostAsset, ScopeID: scopeID, Revision: 1,
		Mode: "full", SelectorHandles: []string{"root"}, Detectors: []string{"x509"}}
	if p.PlanID != want.PlanID || p.AssetID != want.AssetID || p.ScopeID != want.ScopeID || p.Revision != 1 || p.Mode != "full" ||
		len(p.SelectorHandles) != 1 || p.SelectorHandles[0] != "root" || len(p.Detectors) != 1 || p.Detectors[0] != "x509" {
		t.Fatalf("plan %+v", p)
	}
	if nb, _ := time.Parse(time.RFC3339Nano, p.NotBefore); nb.After(created) {
		t.Fatalf("an unscanned revision must be due now: %s", p.NotBefore)
	}

	// A new revision replaces the old one with a new plan ID, due at once.
	must(t, f.store.PutScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"etc", "opt"}, Detectors: []string{"x509", "crypto-config"}, FreshnessHours: 24, Origin: "manual"}))
	plans = plansFor(t, f, collector)
	if len(plans) != 1 || plans[0].Revision != 2 || plans[0].PlanID == want.PlanID || len(plans[0].SelectorHandles) != 2 {
		t.Fatalf("after revision 2: %+v", plans)
	}

	// Another collector, assigned to another asset, sees only its own.
	other, _ := f.enroll(t, repoAsset)
	if plans := plansFor(t, f, other); len(plans) != 0 {
		t.Fatalf("repository assets are not host plans: %+v", plans)
	}

	// Unassigned: nothing.
	_, err := f.store.UnassignCollector(ctx, admin, collector, hostAsset)
	must(t, err)
	if plans := plansFor(t, f, collector); len(plans) != 0 {
		t.Fatalf("unassigned collector still has plans: %+v", plans)
	}
}

func TestPlansExpireWithTheAssignmentAndSkipRetiredAssets(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collector, _ := f.enroll(t, hostAsset)
	_, err := f.store.UnassignCollector(ctx, admin, collector, hostAsset)
	must(t, err)
	until := f.clock.now().Add(time.Hour)
	_, err = f.store.AssignCollector(ctx, admin, collector, hostAsset, &until)
	must(t, err)
	if len(plansFor(t, f, collector)) != 1 {
		t.Fatal("assignment with a future end must give a plan")
	}
	f.clock.advance(time.Hour)
	if len(plansFor(t, f, collector)) != 0 {
		t.Fatal("expired assignment still gives a plan")
	}

	g, _ := f.enroll(t, hostAsset)
	if len(plansFor(t, f, g)) != 1 {
		t.Fatal("fresh enrollment has no plan")
	}
	_, err = f.pool.Exec(ctx, `UPDATE asset SET status = 'retired' WHERE id = $1`, hostAsset)
	must(t, err)
	if len(plansFor(t, f, g)) != 0 {
		t.Fatal("retired asset still planned")
	}
}

func TestPlanBecomesDueHalfAFreshnessWindowAfterAFullScan(t *testing.T) {
	f := setup(t)
	collector, _ := f.enroll(t, hostAsset)
	dueAt := func() time.Time {
		plans := plansFor(t, f, collector)
		if len(plans) != 1 {
			t.Fatalf("plans %+v", plans)
		}
		nb, err := time.Parse(time.RFC3339Nano, plans[0].NotBefore)
		must(t, err)
		return nb
	}
	before := dueAt()

	// Neither failed nor incremental nor unfinished scans postpone the plan.
	f.clock.advance(time.Minute)
	f.scan(t, collector, scanSpec{outcome: "failed"})
	f.scan(t, collector, scanSpec{mode: "incremental"})
	f.scan(t, collector, scanSpec{mode: "incremental", outcome: "partial"})
	f.startScan(t, collector, scanSpec{})
	if got := dueAt(); !got.Equal(before) {
		t.Fatalf("failed, incremental or unfinished scan moved notBefore: %s -> %s", before, got)
	}

	for _, outcome := range []string{"complete", "partial"} {
		f.clock.advance(time.Minute)
		sealed := f.clock.now().Truncate(time.Microsecond)
		f.scan(t, collector, scanSpec{outcome: outcome})
		if got, want := dueAt(), sealed.Add(12*time.Hour); !got.Equal(want) {
			t.Fatalf("after a %s full scan: notBefore %s, want %s", outcome, got, want)
		}
	}
}

func TestPlanIDsAreStableAndDistinct(t *testing.T) {
	a := inventory.PlanID(hostAsset, scopeID, 1)
	if a != inventory.PlanID(hostAsset, scopeID, 1) || !contracts.ValidUUID(a) {
		t.Fatalf("plan ID %q", a)
	}
	for _, other := range []string{inventory.PlanID(hostAsset, scopeID, 2), inventory.PlanID(repoAsset, scopeID, 1), inventory.PlanID(hostAsset, repoAsset, 1)} {
		if other == a {
			t.Fatal("plan IDs collide")
		}
	}
}

func TestPlansIgnoreFutureAssignmentsAndOtherRevisionsScans(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collector, _ := f.enroll(t, hostAsset)
	f.scan(t, collector, scanSpec{})
	if nb, _ := time.Parse(time.RFC3339Nano, plansFor(t, f, collector)[0].NotBefore); !nb.After(f.clock.now()) {
		t.Fatal("a complete full scan must postpone the plan")
	}
	// A new revision needs its own reconciliation: due at once.
	f.clock.advance(time.Minute)
	must(t, f.store.PutScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}))
	if nb, _ := time.Parse(time.RFC3339Nano, plansFor(t, f, collector)[0].NotBefore); nb.After(f.clock.now()) {
		t.Fatalf("revision 2 inherited revision 1's scan: %s", nb)
	}
	// An assignment that has not started yet gives no plan.
	_, err := f.pool.Exec(ctx, `UPDATE collector_assignment SET valid_from = $2 WHERE collector_id = $1`, collector, f.clock.now().Add(time.Hour))
	must(t, err)
	if plans := plansFor(t, f, collector); len(plans) != 0 {
		t.Fatalf("future assignment gave plans: %+v", plans)
	}
}

func TestScheduledAndManualPlans(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collector, _ := f.enroll(t, hostAsset)
	_, err := f.pool.Exec(ctx, `UPDATE expected_scope SET scan_hours = 24, freshness_hours = 30
		WHERE asset_id = $1 AND scope_id = $2`, hostAsset, scopeID)
	must(t, err)
	due := func() time.Time {
		at, err := time.Parse(time.RFC3339Nano, plansFor(t, f, collector)[0].NotBefore)
		must(t, err)
		return at
	}
	next := due().Add(24 * time.Hour)
	f.clock.advance(time.Minute)
	f.scan(t, collector, scanSpec{})
	if got := due(); !got.Equal(next) {
		t.Fatalf("first scheduled scan due %s, want %s", got, next)
	}
	f.clock.advance(time.Hour)
	must(t, f.store.RequestScan(ctx, admin, hostAsset, scopeID))
	f.clock.advance(time.Minute)
	must(t, f.store.RequestScan(ctx, admin, hostAsset, scopeID))
	f.clock.advance(time.Minute)
	f.scan(t, collector, scanSpec{outcome: "failed"})
	f.scan(t, collector, scanSpec{mode: "incremental"})
	if due().After(f.clock.now()) {
		t.Fatal("manual scan did not become due")
	}
	f.clock.advance(time.Minute)
	f.scan(t, collector, scanSpec{})
	if got := due(); !got.Equal(next) {
		t.Fatalf("manual scan moved schedule to %s, want %s", got, next)
	}
	_, err = f.pool.Exec(ctx, `UPDATE expected_scope SET daily_utc = '04:30' WHERE asset_id = $1`, hostAsset)
	must(t, err)
	if got := due().UTC(); got.Hour() != 4 || got.Minute() != 30 || !got.After(f.clock.now()) {
		t.Fatalf("unexpected daily UTC slot %s", got)
	}
}

// A partial full scan counts for every kind of schedule, and answers Scan
// now; a failed one counts for none.
func TestPartialScansKeepTheSchedule(t *testing.T) {
	for name, c := range map[string]struct {
		hours int
		daily string
	}{"fixed interval": {24, ""}, "daily time": {24, "04:30"}, "older scope": {0, ""}} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			ctx := context.Background()
			collector, _ := f.enroll(t, hostAsset)
			_, err := f.pool.Exec(ctx, `UPDATE expected_scope SET scan_hours = $3, daily_utc = $4, freshness_hours = 30
				WHERE asset_id = $1 AND scope_id = $2`, hostAsset, scopeID, c.hours, c.daily)
			must(t, err)
			due := func() time.Time {
				at, err := time.Parse(time.RFC3339Nano, plansFor(t, f, collector)[0].NotBefore)
				must(t, err)
				return at
			}
			waits := func(when string) time.Time {
				t.Helper()
				at := due()
				if !at.After(f.clock.now()) || at.After(f.clock.now().Add(24*time.Hour)) {
					t.Fatalf("%s: next scan %s, now %s", when, at, f.clock.now())
				}
				return at
			}
			f.clock.advance(time.Minute)
			f.scan(t, collector, scanSpec{outcome: "failed"})
			if due().After(f.clock.now()) {
				t.Fatal("a failed scan postponed the next one")
			}
			f.scan(t, collector, scanSpec{outcome: "partial"})
			first := waits("after a partial scan")
			f.clock.advance(time.Minute)
			f.scan(t, collector, scanSpec{outcome: "failed"})
			if got := due(); !got.Equal(first) {
				t.Fatalf("a failed scan moved the next one from %s to %s", first, got)
			}
			must(t, f.store.RequestScan(ctx, admin, hostAsset, scopeID))
			f.clock.advance(time.Second)
			f.scan(t, collector, scanSpec{outcome: "failed"})
			if due().After(f.clock.now()) {
				t.Fatal("Scan now was answered by a failed scan")
			}
			f.scan(t, collector, scanSpec{outcome: "partial"})
			waits("after Scan now")
		})
	}
}

func TestMissedSlotsCatchUpOnce(t *testing.T) {
	f := setup(t)
	collector, _ := f.enroll(t, hostAsset)
	_, err := f.pool.Exec(context.Background(), `UPDATE expected_scope SET scan_hours = 12, freshness_hours = 15
		WHERE asset_id = $1 AND scope_id = $2`, hostAsset, scopeID)
	must(t, err)
	due := func() time.Time {
		at, err := time.Parse(time.RFC3339Nano, plansFor(t, f, collector)[0].NotBefore)
		must(t, err)
		return at
	}
	start := due()
	f.clock.advance(time.Minute)
	f.scan(t, collector, scanSpec{})
	f.clock.advance(37 * time.Hour)
	if got := due(); !got.Equal(start.Add(12 * time.Hour)) {
		t.Fatalf("missed slot changed before catch-up: %s", got)
	}
	f.scan(t, collector, scanSpec{})
	if got := due(); !got.Equal(start.Add(48 * time.Hour)) {
		t.Fatalf("expected the next anchored slot after catch-up, got %s", got)
	}
}

func TestWeeklyHostPlan(t *testing.T) {
	f := setup(t)
	collector, _ := f.enroll(t, hostAsset)
	_, err := f.pool.Exec(context.Background(), `UPDATE expected_scope SET scan_hours = 168, freshness_hours = 210
		WHERE asset_id = $1 AND scope_id = $2`, hostAsset, scopeID)
	must(t, err)
	start, err := time.Parse(time.RFC3339Nano, plansFor(t, f, collector)[0].NotBefore)
	must(t, err)
	f.clock.advance(time.Minute)
	f.scan(t, collector, scanSpec{})
	next, err := time.Parse(time.RFC3339Nano, plansFor(t, f, collector)[0].NotBefore)
	must(t, err)
	if want := start.Add(7 * 24 * time.Hour); !next.Equal(want) {
		t.Fatalf("weekly scan due %s, want %s", next, want)
	}
}
