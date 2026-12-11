package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

// The M3 exit gate asks for zero false removals across partial, late and
// failed runs. This test drives the real store and projection through
// random histories: a host whose certificates come, go and rotate, scanned
// by complete, partial, failed, incremental, skipped, unsupported and
// other-version runs. Scans start and seal out of order, are abandoned or
// replayed, or have projections that fail for good and are later retried,
// across scope revisions, while workers crash holding leases.
//
// After every projection pass it checks that each removal was confirmed by
// a complete, compatible run that did not see the certificate, and that no
// finding was rewound by late input. At the end it checks that every scan
// owed an in-order projection got one, that failed projections did not
// hold the rest back, that replays stored nothing twice, and that removals
// were not merely suppressed: one more complete run converges on the
// host's real state.
//
// QR_REMOVAL_GATE_RUNS sets the number of seeded histories (default 20);
// QR_REMOVAL_GATE_SEED replays one.

const gateSteps = 120

var gateLocators = []string{"c0", "c1", "c2", "c3", "c4", "c5"}

// gateScan is one scan in the model, with what the host held when it ran.
type gateScan struct {
	id         string
	kind       string
	revision   int
	generation int64
	snapshot   map[string]int // locator -> key bits on the host
	spec       scanSpec
	poisoned   []byte // the real coverage, while the stored one is corrupt
	sealed     bool
	// inOrder is set when nothing may pass the scan by: it was sealed
	// sound, or repaired before any later generation was applied. Such a
	// scan must be applied in generation order, not kept as late input.
	inOrder bool
}

// removes reports the detector version whose findings the scan may confirm
// removed, or "" if it may confirm none.
func (s *gateScan) removes() string {
	switch s.kind {
	case "complete":
		return "1"
	case "other_version":
		return "2"
	}
	return ""
}

type gateModel struct {
	t         *testing.T
	f         *fixture
	r         *rand.Rand
	collector string
	revision  int
	host      map[string]int
	scans     map[string]*gateScan
	byGen     map[int64]*gateScan
	open      []*gateScan
	log       []string
	removed   int // most findings confirmed removed at one check
	lastGen   map[string]int64
	events    map[string]int
}

func TestZeroFalseRemovals(t *testing.T) {
	// Every history needs the database; without it the guard below would
	// report zero removals instead of a skip.
	pgtest.RequireDatabase(t)
	runs := 20
	if v := os.Getenv("QR_REMOVAL_GATE_RUNS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("QR_REMOVAL_GATE_RUNS=%q", v)
		}
		runs = n
	}
	seeds := make([]uint64, runs)
	for i := range seeds {
		seeds[i] = uint64(i + 1)
	}
	if v := os.Getenv("QR_REMOVAL_GATE_SEED"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			t.Fatalf("QR_REMOVAL_GATE_SEED=%q", v)
		}
		seeds = []uint64{n}
	}
	total, maxRemoved := 0, 0
	events := map[string]int{}
	for _, seed := range seeds {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			n := runGate(t, seed, events)
			total += n
			maxRemoved = max(maxRemoved, n)
		})
	}
	t.Logf("%d histories; up to %d removed findings each, summing to %d; events %v", len(seeds), maxRemoved, total, events)
	if t.Failed() || len(seeds) == 1 {
		return
	}
	// Guard the gate itself: histories that never remove anything, or
	// never exercise a hazard, prove nothing about it. One replayed
	// history need not cover everything.
	if total < len(seeds) {
		t.Fatalf("only %d removals across %d histories", total, len(seeds))
	}
	for _, e := range []string{"late", "replayed", "poisoned", "failed", "retried", "expired", "crashed", "revised"} {
		if events[e] == 0 {
			t.Errorf("no history exercised %q", e)
		}
	}
}

func runGate(t *testing.T, seed uint64, events map[string]int) int {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	m := &gateModel{t: t, f: f, r: rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15)), collector: c, revision: 1,
		host: map[string]int{}, scans: map[string]*gateScan{}, byGen: map[int64]*gateScan{}, lastGen: map[string]int64{}, events: map[string]int{}}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("seed %d, last events:\n  %s", seed, strings.Join(m.log[max(0, len(m.log)-40):], "\n  "))
		}
	})
	for _, l := range gateLocators[:3] {
		m.host[l] = 2048
	}
	for range gateSteps {
		m.step()
		if t.Failed() {
			return m.removed
		}
	}
	m.settle()
	m.checkApplied()
	m.converge()
	m.checkObservations()
	for k, v := range m.events {
		events[k] += v
	}
	return m.removed
}

func (m *gateModel) logf(format string, args ...any) {
	m.log = append(m.log, fmt.Sprintf(format, args...))
}

func (m *gateModel) step() {
	switch n := m.r.IntN(100); {
	case n < 22:
		m.changeHost()
	case n < 45 && len(m.open) < 4:
		m.start()
	case n < 75 && len(m.open) > 0:
		m.seal(m.open[m.r.IntN(len(m.open))])
	case n < 85:
		m.drain()
	case n < 93:
		m.f.clock.advance(time.Duration(1+m.r.IntN(20)) * time.Minute)
		m.logf("clock +minutes")
		m.drain()
	case n < 95:
		m.revise()
	case n < 97:
		m.expire()
	case n < 99:
		m.crashWorker()
	default:
		m.retryFailed()
	}
}

func (m *gateModel) changeHost() {
	l := gateLocators[m.r.IntN(len(gateLocators))]
	switch _, ok := m.host[l]; {
	case !ok:
		m.host[l] = 2048
		m.logf("host adds %s", l)
	case m.r.IntN(3) == 0:
		m.host[l] += 1024
		m.logf("host rotates %s to %d", l, m.host[l])
	default:
		delete(m.host, l)
		m.logf("host removes %s", l)
	}
}

// subset is a random part of the snapshot, as a run that missed units sees it.
func (m *gateModel) subset(snapshot map[string]int) []string {
	var out []string
	for _, l := range slices.Sorted(maps.Keys(snapshot)) {
		if m.r.IntN(2) == 0 {
			out = append(out, l)
		}
	}
	return out
}

func sightings(snapshot map[string]int, locators []string, version string) []sighting {
	out := make([]sighting, 0, len(locators))
	for _, l := range locators {
		s := cert(l, "RSA", snapshot[l])
		s.version = version
		out = append(out, s)
	}
	return out
}

func (m *gateModel) start() {
	snapshot := maps.Clone(m.host)
	all := slices.Sorted(maps.Keys(snapshot))
	kinds := []string{"complete", "complete", "complete", "partial", "failed", "incremental", "skipped", "unsupported", "other_version"}
	s := &gateScan{kind: kinds[m.r.IntN(len(kinds))], revision: m.revision, snapshot: snapshot}
	spec := scanSpec{revision: m.revision}
	switch s.kind {
	case "complete":
		spec.seen = sightings(snapshot, all, "1")
		spec.units = []string{unit("1", len(all), 0, 0)}
	case "other_version":
		// A newer detector build saw everything, but its coverage says
		// nothing about what version 1 found.
		spec.seen = sightings(snapshot, all, "2")
		spec.units = []string{unit("2", len(all), 0, 0)}
	case "partial", "failed":
		seen := m.subset(snapshot)
		spec.outcome = s.kind
		spec.seen = sightings(snapshot, seen, "1")
		spec.units = []string{unit("1", len(seen), 0, 0)}
	case "incremental":
		seen := m.subset(snapshot)
		spec.mode = "incremental"
		spec.seen = sightings(snapshot, seen, "1")
		spec.units = []string{unit("1", len(seen), 0, 0)}
	case "skipped", "unsupported":
		// The collector says complete, but its coverage admits units it
		// did not read; those may still hold the missing certificates.
		seen := m.subset(snapshot)
		missed := len(all) - len(seen) + 1
		spec.seen = sightings(snapshot, seen, "1")
		if s.kind == "skipped" {
			spec.units = []string{unit("1", len(seen), missed, 0)}
		} else {
			spec.units = []string{unit("1", len(seen), 0, missed)}
		}
	}
	s.spec = spec
	s.id = m.f.startScan(m.t, m.collector, spec)
	must(m.t, m.f.pool.QueryRow(context.Background(), `SELECT generation FROM scan WHERE id = $1`, s.id).Scan(&s.generation))
	m.scans[s.id] = s
	m.byGen[s.generation] = s
	m.open = append(m.open, s)
	m.logf("start g%d %s r%d host=%v", s.generation, s.kind, s.revision, snapshot)
}

// seal uploads and finalizes a scan, sometimes replaying requests as a
// collector retrying after a lost response would, and sometimes leaves it
// open a while longer.
func (m *gateModel) seal(s *gateScan) {
	if m.r.IntN(5) == 0 {
		return
	}
	ctx := context.Background()
	batch, final := s.spec.batchBody(), s.spec.finalizeBody()
	if len(m.open) > 1 && m.open[0] != s {
		m.events["late"]++ // an older scan is still open
	}
	replays := m.r.IntN(2) + m.r.IntN(2)
	m.events["replayed"] += replays
	for i := range 2 {
		if i == 1 && replays == 0 {
			break
		}
		if _, err := m.f.store.PutBatch(ctx, m.collector, s.id, 0, batch); err != nil {
			m.t.Fatalf("batch g%d: %v", s.generation, err)
		}
	}
	for i := range 2 {
		if i == 1 && replays < 2 {
			break
		}
		if _, err := m.f.store.FinalizeScan(ctx, m.collector, s.id, final); err != nil {
			m.t.Fatalf("finalize g%d: %v", s.generation, err)
		}
	}
	if m.r.IntN(3) == 0 {
		m.events["replayed"]++
		if _, err := m.f.store.PutBatch(ctx, m.collector, s.id, 0, batch); err != nil {
			m.t.Fatalf("batch replay after seal g%d: %v", s.generation, err)
		}
	}
	s.sealed = true
	m.open = slices.DeleteFunc(m.open, func(o *gateScan) bool { return o == s })
	// Corrupt some sealed scans so their projection fails until an operator
	// repairs and retries them: the successors must not wait on them.
	if s.spec.outcome == "" && s.spec.mode == "" && m.r.IntN(6) == 0 {
		must(m.t, m.f.pool.QueryRow(ctx, `SELECT coverage FROM scan WHERE id = $1`, s.id).Scan(&s.poisoned))
		_, err := m.f.pool.Exec(ctx, `UPDATE scan SET coverage = '{}'::jsonb WHERE id = $1`, s.id)
		must(m.t, err)
		m.events["poisoned"]++
		m.logf("seal g%d (poisoned)", s.generation)
		return
	}
	s.inOrder = true
	m.logf("seal g%d", s.generation)
}

func (m *gateModel) revise() {
	m.revision++
	must(m.t, m.f.store.PutScope(context.Background(), admin, hostAsset, scopeID, inventory.ScopeInput{
		Revision: int64(m.revision), SelectorHandles: []string{fmt.Sprintf("root-%d", m.revision)}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}))
	m.events["revised"]++
	m.logf("scope revision %d", m.revision)
}

// expire lets abandoned scans lapse, and runs the staleness sweep.
func (m *gateModel) expire() {
	ctx := context.Background()
	m.f.clock.advance(inventory.OpenScanTTL + time.Minute)
	expired, err := m.f.store.ExpireOpenScans(ctx)
	must(m.t, err)
	m.events["expired"] += int(expired)
	if _, err := m.f.store.MarkStaleFindings(ctx); err != nil {
		m.t.Fatal(err)
	}
	m.logf("clock +TTL; %d open scans expire", len(m.open))
	m.open = nil
	m.drain()
}

// crashWorker claims a due projection and abandons it, as a worker that
// dies mid-transaction would. The lease must lapse and the job come back.
// Each crash uses an attempt, so it is skipped for jobs that have had a few.
func (m *gateModel) crashWorker() {
	ctx := context.Background()
	var worst int
	must(m.t, m.f.pool.QueryRow(ctx, `SELECT coalesce(max(attempts), 0) FROM job WHERE kind = $1 AND state = 'pending' AND next_attempt_at <= $2`,
		inventory.ProjectJob, m.f.clock.now()).Scan(&worst))
	if worst >= 3 {
		return
	}
	lease, err := m.f.queue().Claim(ctx, inventory.ProjectJob, time.Minute)
	must(m.t, err)
	if lease == nil {
		return
	}
	m.events["crashed"]++
	m.logf("worker crashes holding %s", lease.Key)
	m.f.clock.advance(time.Minute + time.Second)
	m.drain()
}

// retryFailed repairs one scan whose projection failed for good and asks
// for it again, as an operator would.
func (m *gateModel) retryFailed() {
	ctx := context.Background()
	for _, id := range slices.Sorted(maps.Keys(m.scans)) {
		s := m.scans[id]
		if s.poisoned == nil {
			continue
		}
		var state string
		must(m.t, m.f.pool.QueryRow(ctx, `SELECT state FROM job WHERE kind = $1 AND dedupe_key = $2`, inventory.ProjectJob, id).Scan(&state))
		if state != "failed" {
			continue
		}
		_, err := m.f.pool.Exec(ctx, `UPDATE scan SET coverage = $2 WHERE id = $1`, id, s.poisoned)
		must(m.t, err)
		var cursor int64
		must(m.t, m.f.pool.QueryRow(ctx, `SELECT coalesce((SELECT last_generation FROM projection_cursor), 0)`).Scan(&cursor))
		s.inOrder = cursor < s.generation
		must(m.t, m.f.store.RetryProjection(ctx, admin, id))
		s.poisoned = nil
		m.events["retried"]++
		m.logf("operator retries g%d", s.generation)
		m.drain()
		return
	}
}

// drain projects every due job. Poisoned scans fail and back off; the clock
// moves past their backoff until each is retried or has failed for good.
func (m *gateModel) drain() {
	ctx := context.Background()
	q := m.f.queue()
	for range 500 {
		worked, err := m.f.store.ProjectNext(ctx, q)
		var permanent *inventory.ProjectionFailedError
		switch {
		case errors.As(err, &permanent):
			if s := m.scans[permanent.ScanID]; s == nil || s.poisoned == nil {
				m.t.Fatalf("projection failed for a sound scan: %v", err)
			}
			m.events["failed"]++
			m.logf("projection of g%d failed for good", m.scans[permanent.ScanID].generation)
		case err != nil:
			if !strings.Contains(err.Error(), "cannot unmarshal object") {
				m.t.Fatalf("projection: %v", err)
			}
			m.f.clock.advance(jobs.Backoff(jobs.MaxAttempts))
		case !worked:
			m.check()
			return
		}
	}
	m.t.Fatal("projection did not drain")
}

// check is the gate: every confirmed removal names the complete scan that
// confirmed it, whose coverage came from the detector version and scope
// revision that last saw the finding, and that scan's host really lacked
// the certificate.
func (m *gateModel) check() {
	rows, err := m.f.pool.Query(context.Background(), `SELECT a.stable_locator, f.updated_generation, f.last_revision, o.detector_version
		FROM finding f JOIN artifact a ON a.id = f.artifact_id JOIN observation o ON o.id = f.last_observation_id
		WHERE f.status = 'confirmed_removed'`)
	must(m.t, err)
	defer rows.Close()
	n := 0
	for rows.Next() {
		var locator, version string
		var generation, revision int64
		must(m.t, rows.Scan(&locator, &generation, &revision, &version))
		s := m.byGen[generation]
		switch {
		case s == nil:
			m.t.Fatalf("%s removed at unknown generation %d", locator, generation)
		case s.removes() == "":
			m.t.Fatalf("%s removed by a %s scan (g%d)", locator, s.kind, generation)
		case s.removes() != version:
			m.t.Fatalf("%s last seen by version %s, removed by version %s coverage (g%d)", locator, version, s.removes(), generation)
		case int64(s.revision) != revision:
			m.t.Fatalf("%s removed by g%d of revision %d, last seen under revision %d", locator, generation, s.revision, revision)
		}
		if _, held := s.snapshot[locator]; held {
			m.t.Fatalf("false removal: %s removed by g%d while the host held it (%v)", locator, generation, s.snapshot)
		}
		n++
	}
	must(m.t, rows.Err())
	m.removed = max(m.removed, n)
	m.checkMonotonic()
}

// checkMonotonic confirms that late input never rewinds a finding: the
// generation that last saw it only moves forward.
func (m *gateModel) checkMonotonic() {
	rows, err := m.f.pool.Query(context.Background(), `SELECT a.stable_locator, f.last_generation
		FROM finding f JOIN artifact a ON a.id = f.artifact_id`)
	must(m.t, err)
	defer rows.Close()
	for rows.Next() {
		var locator string
		var generation int64
		must(m.t, rows.Scan(&locator, &generation))
		if generation < m.lastGen[locator] {
			m.t.Fatalf("%s rewound from g%d to g%d", locator, m.lastGen[locator], generation)
		}
		m.lastGen[locator] = generation
	}
	must(m.t, rows.Err())
}

// checkApplied confirms that no scan owed an in-order projection was
// passed over: each certificate it saw was last seen by it or a later one.
func (m *gateModel) checkApplied() {
	for _, id := range slices.Sorted(maps.Keys(m.scans)) {
		s := m.scans[id]
		if !s.inOrder {
			continue
		}
		for _, seen := range s.spec.seen {
			if m.lastGen[seen.locator] < s.generation {
				m.t.Fatalf("g%d saw %s but was not applied in order (last seen at g%d)", s.generation, seen.locator, m.lastGen[seen.locator])
			}
		}
	}
}

// settle seals what is still open and lets projection run out without any
// operator help: scans that failed for good must not hold back the rest.
// Then it repairs and retries the failed ones, and waits for those too.
func (m *gateModel) settle() {
	for len(m.open) > 0 {
		s := m.open[0]
		for !s.sealed {
			m.seal(s)
		}
	}
	m.awaitProjection(false)
	for range len(m.scans) {
		m.retryFailed()
	}
	m.awaitProjection(true)
}

func (m *gateModel) awaitProjection(retry bool) {
	ctx := context.Background()
	for range 50 {
		m.drain()
		if retry {
			m.retryFailed()
		}
		var pending int
		must(m.t, m.f.pool.QueryRow(ctx, `SELECT count(*) FROM scan s WHERE s.state = 'sealed' AND s.projected_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM job j WHERE j.kind = $1 AND j.dedupe_key = s.id::text AND j.state = 'failed')`,
			inventory.ProjectJob).Scan(&pending))
		if pending == 0 {
			return
		}
		m.f.clock.advance(5 * time.Minute)
	}
	m.t.Fatalf("sealed scans were never projected (operator retries: %v)", retry)
}

// converge runs one more complete scan and checks that the findings now
// match the host: nothing it holds is removed, and everything it lacks is
// removed unless a different detector version or scope revision last saw it.
func (m *gateModel) converge() {
	m.drainAfter(scanSpec{revision: m.revision, seen: sightings(m.host, slices.Sorted(maps.Keys(m.host)), "1"),
		units: []string{unit("1", len(m.host), 0, 0)}})
	rows, err := m.f.pool.Query(context.Background(), `SELECT a.stable_locator, f.status, o.detector_version, f.last_revision
		FROM finding f JOIN artifact a ON a.id = f.artifact_id JOIN observation o ON o.id = f.last_observation_id`)
	must(m.t, err)
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var locator, status, version string
		var revision int64
		must(m.t, rows.Scan(&locator, &status, &version, &revision))
		seen[locator] = true
		_, held := m.host[locator]
		switch {
		case held && !slices.Contains([]string{"new", "changed", "present"}, status):
			m.t.Fatalf("%s is on the host but %s", locator, status)
		case !held && status != "confirmed_removed" && version == "1" && revision == int64(m.revision):
			m.t.Fatalf("%s left the host but is still %s after a complete scan", locator, status)
		}
	}
	must(m.t, rows.Err())
	for l := range m.host {
		if !seen[l] {
			m.t.Fatalf("%s is on the host but has no finding", l)
		}
	}
}

func (m *gateModel) drainAfter(spec scanSpec) {
	s := &gateScan{kind: "complete", revision: m.revision, snapshot: maps.Clone(m.host), spec: spec}
	s.id = m.f.startScan(m.t, m.collector, spec)
	must(m.t, m.f.pool.QueryRow(context.Background(), `SELECT generation FROM scan WHERE id = $1`, s.id).Scan(&s.generation))
	m.scans[s.id], m.byGen[s.generation] = s, s
	m.f.sealScan(m.t, m.collector, s.id, spec)
	s.sealed = true
	m.logf("final scan g%d host=%v", s.generation, s.snapshot)
	m.drain()
}

// checkObservations confirms that replayed batches stored nothing twice.
func (m *gateModel) checkObservations() {
	ctx := context.Background()
	for _, id := range slices.Sorted(maps.Keys(m.scans)) {
		s := m.scans[id]
		if !s.sealed {
			continue
		}
		var n int
		must(m.t, m.f.pool.QueryRow(ctx, `SELECT count(*) FROM observation WHERE scan_id = $1`, id).Scan(&n))
		if n != len(s.spec.seen) {
			m.t.Fatalf("g%d stored %d observations, sent %d", s.generation, n, len(s.spec.seen))
		}
	}
}
