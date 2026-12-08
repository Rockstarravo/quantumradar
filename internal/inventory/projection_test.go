package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
)

var scanCounter atomic.Int64

func nextScanID() string {
	return fmt.Sprintf("99999999-0000-4000-8000-%012d", scanCounter.Add(1))
}

// sighting is a compact observation for projection tests.
type sighting struct {
	detector, kind, locator string
	algorithm, library      string
	keyBits                 int
}

func (s sighting) json() string {
	str := func(v string) string {
		if v == "" {
			return "null"
		}
		return fmt.Sprintf("%q", v)
	}
	bits := "null"
	if s.keyBits > 0 {
		bits = fmt.Sprint(s.keyBits)
	}
	evidence := map[string]string{"certificate": "public_metadata", "package": "installed", "library": "linked", "config": "configured"}[s.kind]
	return fmt.Sprintf(`{"detector":%q,"detectorVersion":"1","artifactKind":%q,"source":"host","locator":%q,"line":null,"observedAt":"2026-12-07T00:00:00Z","evidenceType":%q,"confidence":"high","algorithm":%s,"purpose":null,"keyBits":%s,"curve":null,"library":%s,"libraryVersion":null}`,
		s.detector, s.kind, s.locator, evidence, str(s.algorithm), bits, str(s.library))
}

type scanSpec struct {
	revision int
	mode     string // full or incremental
	outcome  string // complete, partial, failed
	covered  []string
	units    []string // raw coverage units, replacing covered
	seen     []sighting
}

func cert(locator, algorithm string, bits int) sighting {
	return sighting{detector: "x509", kind: "certificate", locator: locator, algorithm: algorithm, keyBits: bits}
}

// startScan opens a scan; sealScan uploads and finalizes it.
func (f *fixture) startScan(t *testing.T, collectorID string, spec scanSpec) string {
	t.Helper()
	id := nextScanID()
	if spec.mode == "" {
		spec.mode = "full"
	}
	if spec.revision == 0 {
		spec.revision = 1
	}
	body := fmt.Appendf(nil, `{"assetId":%q,"scopeId":%q,"revision":%d,"contractVersion":1,"mode":%q,"source":"host","commit":null,"startedAt":"2026-12-07T00:00:00Z"}`,
		hostAsset, scopeID, spec.revision, spec.mode)
	if _, err := f.store.StartScan(context.Background(), collectorID, id, body); err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *fixture) sealScan(t *testing.T, collectorID, id string, spec scanSpec) {
	t.Helper()
	ctx := context.Background()
	items := make([]string, len(spec.seen))
	for i, s := range spec.seen {
		items[i] = s.json()
	}
	if _, err := f.store.PutBatch(ctx, collectorID, id, 0, []byte(`{"observations":[`+strings.Join(items, ",")+`]}`)); err != nil {
		t.Fatal(err)
	}
	if spec.covered == nil {
		spec.covered = []string{"x509"}
	}
	if spec.outcome == "" {
		spec.outcome = "complete"
	}
	units := spec.units
	if units == nil {
		for _, d := range spec.covered {
			units = append(units, fmt.Sprintf(`{"detector":%q,"detectorVersion":"1","eligible":1,"visited":1,"skipped":0,"inaccessible":0,"unsupported":0,"budgetExceeded":0}`, d))
		}
	}
	body := fmt.Appendf(nil, `{"batchCount":1,"outcome":%q,"finishedAt":"2026-12-07T00:01:00Z","coverage":[%s],"omissions":[]}`, spec.outcome, strings.Join(units, ","))
	if _, err := f.store.FinalizeScan(ctx, collectorID, id, body); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) scan(t *testing.T, collectorID string, spec scanSpec) string {
	t.Helper()
	id := f.startScan(t, collectorID, spec)
	f.sealScan(t, collectorID, id, spec)
	return id
}

func (f *fixture) queue() *jobs.Queue { return jobs.New(f.pool, f.clock.now) }

// drain runs projection until no job is due.
func (f *fixture) drain(t *testing.T) {
	t.Helper()
	q := f.queue()
	for range 1000 {
		worked, err := f.store.ProjectNext(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		if !worked {
			return
		}
	}
	t.Fatal("projection did not drain")
}

// findings maps "detector/locator[/identity]" to status.
func (f *fixture) findings(t *testing.T) map[string]string {
	t.Helper()
	rows, err := f.pool.Query(context.Background(), `SELECT f.detector || '/' || a.stable_locator || coalesce('/' || f.identity, ''), f.status
		FROM finding f JOIN artifact a ON a.id = f.artifact_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var key, status string
		if err := rows.Scan(&key, &status); err != nil {
			t.Fatal(err)
		}
		out[key] = status
	}
	return out
}

func expectFindings(t *testing.T, got map[string]string, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("findings %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("finding %s: %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
}

func TestProjectionLifecycle(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048), cert("b", "RSA", 2048), cert("b", "RSA", 2048)}})
	f.drain(t)
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "new", "x509/b": "new"})

	// a rotates to a new key size (same identity, changed facts); b disappears.
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 3072)}})
	f.drain(t)
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "changed", "x509/b": "confirmed_removed"})

	// b reappears; a unchanged is present.
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 3072), cert("b", "RSA", 2048)}})
	f.drain(t)
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "present", "x509/b": "new"})

	var cursor int64
	var unprojected int
	must(t, f.pool.QueryRow(context.Background(), `SELECT (SELECT last_generation FROM projection_cursor),
		(SELECT count(*) FROM scan WHERE projected_at IS NULL)`).Scan(&cursor, &unprojected))
	if cursor != 3 || unprojected != 0 {
		t.Fatalf("cursor %d, unprojected %d", cursor, unprojected)
	}
}

func TestIncompleteRunsNeverRemoveFindings(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048), cert("b", "RSA", 2048)}})
	f.drain(t)
	for _, spec := range []scanSpec{
		{outcome: "partial", seen: []sighting{cert("a", "RSA", 2048), {detector: "dpkg", kind: "package", locator: "p", library: "openssl"}}},
		{outcome: "failed"},
		{mode: "incremental", seen: []sighting{cert("a", "RSA", 2048)}},
	} {
		f.scan(t, c, spec)
		f.drain(t)
		if got := f.findings(t)["x509/b"]; got == "confirmed_removed" {
			t.Fatalf("finding removed by %+v", spec)
		}
	}
	// A complete full run that covers only x509 cannot remove the dpkg finding.
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048), cert("b", "RSA", 2048)}})
	f.drain(t)
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "present", "x509/b": "present", "dpkg/p/openssl": "new"})
}

func TestScopeRevisionChangeDoesNotConfirmRemoval(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048)}})
	f.drain(t)
	must(t, f.store.PutScope(context.Background(), admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"other-root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}))
	f.scan(t, c, scanSpec{revision: 2})
	f.drain(t)
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "new"})
}

func TestProjectionFollowsGenerationOrder(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	first := scanSpec{seen: []sighting{cert("a", "RSA", 2048)}}
	second := scanSpec{seen: []sighting{cert("b", "RSA", 2048)}}
	s1 := f.startScan(t, c, first)
	s2 := f.startScan(t, c, second)
	f.sealScan(t, c, s2, second) // sealed out of order
	f.drain(t)
	if got := f.findings(t); len(got) != 0 {
		t.Fatalf("generation 2 projected before generation 1: %v", got)
	}
	var code string
	must(t, f.pool.QueryRow(context.Background(), `SELECT diagnostic_code FROM job WHERE dedupe_key = $1`, s2).Scan(&code))
	if code != "awaiting_open_predecessor" {
		t.Fatalf("diagnostic %q", code)
	}
	f.sealScan(t, c, s1, first)
	f.drain(t) // s1 projects now; s2 is still deferred for an open predecessor
	f.clock.advance(5 * time.Minute)
	f.drain(t)
	// Generation 2 (complete, full) applies last and removes a.
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "confirmed_removed", "x509/b": "new"})
}

func TestSealedPredecessorPullsSuccessorForward(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	specs := []scanSpec{{seen: []sighting{cert("a", "RSA", 2048)}}, {seen: []sighting{cert("a", "RSA", 2048)}}}
	s1 := f.startScan(t, c, specs[0])
	s2 := f.startScan(t, c, specs[1])
	f.sealScan(t, c, s1, specs[0])
	f.sealScan(t, c, s2, specs[1])
	ctx := context.Background()
	q := f.queue()
	// Force s2 to be claimed first: it defers for a sealed predecessor.
	_, err := f.pool.Exec(ctx, `UPDATE job SET next_attempt_at = next_attempt_at + interval '1 second' WHERE dedupe_key = $1`, s1)
	must(t, err)
	if worked, err := f.store.ProjectNext(ctx, q); !worked || err != nil {
		t.Fatalf("project s2: %v %v", worked, err)
	}
	f.clock.advance(time.Second)
	if worked, err := f.store.ProjectNext(ctx, q); !worked || err != nil {
		t.Fatalf("project s1: %v %v", worked, err)
	}
	// Without waiting out the 15 s deferral, s2 is due again.
	if worked, err := f.store.ProjectNext(ctx, q); !worked || err != nil {
		t.Fatalf("successor not pulled forward: %v %v", worked, err)
	}
	var unprojected int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE projected_at IS NULL`).Scan(&unprojected))
	if unprojected != 0 {
		t.Fatalf("%d scans unprojected", unprojected)
	}
}

func TestExpiredPredecessorUnblocksProjection(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	f.startScan(t, c, scanSpec{}) // abandoned
	f.clock.advance(inventory.OpenScanTTL - time.Hour)
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048)}})
	f.drain(t)
	if len(f.findings(t)) != 0 {
		t.Fatal("projected past an open predecessor")
	}
	f.clock.advance(time.Hour)
	if n, err := f.store.ExpireOpenScans(context.Background()); err != nil || n != 1 {
		t.Fatalf("expire: %d %v", n, err)
	}
	f.clock.advance(5 * time.Minute)
	f.drain(t)
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "new"})
}

func TestStaleLeaseCannotCommitProjection(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048)}})
	ctx := context.Background()
	q := f.queue()
	stale, err := q.Claim(ctx, inventory.ProjectJob, time.Minute)
	if err != nil || stale == nil {
		t.Fatalf("claim: %v %v", stale, err)
	}
	f.clock.advance(time.Minute)
	f.drain(t) // another worker reclaims and projects
	if err := f.store.ProjectLease(ctx, stale); !errors.Is(err, jobs.ErrLeaseLost) && err != nil {
		t.Fatalf("stale lease: %v", err)
	}
	var findings, cursor int
	must(t, f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM finding), (SELECT last_generation FROM projection_cursor)`).Scan(&findings, &cursor))
	if findings != 1 || cursor != 1 {
		t.Fatalf("findings %d cursor %d", findings, cursor)
	}
	// A stale lease on an unprojected scan must roll back entirely.
	s2 := f.scan(t, c, scanSpec{seen: []sighting{cert("z", "RSA", 2048)}})
	stale2, _ := q.Claim(ctx, inventory.ProjectJob, time.Minute)
	f.clock.advance(time.Minute)
	fresh, _ := q.Claim(ctx, inventory.ProjectJob, time.Minute)
	if stale2 == nil || fresh == nil || stale2.Key != s2 {
		t.Fatal("could not set up competing leases")
	}
	if err := f.store.ProjectLease(ctx, stale2); !errors.Is(err, jobs.ErrLeaseLost) {
		t.Fatalf("stale lease committed: %v", err)
	}
	if _, ok := f.findings(t)["x509/z"]; ok {
		t.Fatal("stale lease's projection was committed")
	}
	must(t, f.store.ProjectLease(ctx, fresh))
	if f.findings(t)["x509/z"] != "new" {
		t.Fatal("current lease did not project")
	}
}

func TestConcurrentWorkersProjectDeterministically(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	const scans = 12
	for i := range scans {
		// Each scan sees only locator i; each complete full scan removes the previous one.
		f.scan(t, c, scanSpec{seen: []sighting{cert(fmt.Sprint(i), "RSA", 2048)}})
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := f.queue()
			for range 500 {
				worked, err := f.store.ProjectNext(context.Background(), q)
				if err != nil {
					t.Error(err)
					return
				}
				if !worked {
					time.Sleep(2 * time.Millisecond) // no clock advance: progress must come from pull-forward alone
				}
				var left int
				if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM scan WHERE projected_at IS NULL`).Scan(&left); err != nil || left == 0 {
					return
				}
			}
		}()
	}
	wg.Wait()
	got := f.findings(t)
	want := map[string]string{}
	for i := range scans {
		want["x509/"+fmt.Sprint(i)] = "confirmed_removed"
	}
	want["x509/"+fmt.Sprint(scans-1)] = "new"
	expectFindings(t, got, want)
}

func TestStalenessSweepAndRecovery(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048)}})
	f.drain(t)
	ctx := context.Background()
	f.clock.advance(23 * time.Hour)
	if n, err := f.store.MarkStaleFindings(ctx); err != nil || n != 0 {
		t.Fatalf("marked %d early: %v", n, err)
	}
	f.clock.advance(2 * time.Hour)
	if n, err := f.store.MarkStaleFindings(ctx); err != nil || n != 1 {
		t.Fatalf("marked %d: %v", n, err)
	}
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "stale"})
	f.scan(t, c, scanSpec{outcome: "partial", seen: []sighting{cert("a", "RSA", 2048)}})
	f.drain(t)
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "present"})
}

// unit is a coverage unit for x509 with the given version and counts.
func unit(version string, visited, skipped, unsupported int) string {
	return fmt.Sprintf(`{"detector":"x509","detectorVersion":%q,"eligible":%d,"visited":%d,"skipped":%d,"inaccessible":0,"unsupported":%d,"budgetExceeded":0}`,
		version, visited+skipped+unsupported, visited, skipped, unsupported)
}

// Removal needs every eligible unit of the finding's detector visited, by
// the same detector version that produced the finding.
func TestRemovalNeedsCompleteCompatibleCoverage(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048), cert("b", "RSA", 2048)}})
	f.drain(t)
	for name, u := range map[string]string{
		"skipped units":     unit("1", 1, 1, 0),
		"unsupported units": unit("1", 1, 0, 1),
		"another version":   unit("2", 1, 0, 0),
	} {
		f.scan(t, c, scanSpec{units: []string{u}, seen: []sighting{cert("a", "RSA", 2048)}})
		f.drain(t)
		if got := f.findings(t)["x509/b"]; got == "confirmed_removed" {
			t.Fatalf("%s confirmed a removal", name)
		}
	}
	f.scan(t, c, scanSpec{units: []string{unit("1", 1, 0, 0)}, seen: []sighting{cert("a", "RSA", 2048)}})
	f.drain(t)
	expectFindings(t, f.findings(t), map[string]string{"x509/a": "present", "x509/b": "confirmed_removed"})
}
