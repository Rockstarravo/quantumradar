package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestUsage(t *testing.T) {
	t.Setenv("QR_DATABASE_URL", "")
	for _, args := range [][]string{nil, {"-poll", "0"}, {"extra"}} {
		var out bytes.Buffer
		if code := run(context.Background(), args, &out); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestWorkerStopsOnCancelAndRunsMaintenance(t *testing.T) {
	pool := pgtest.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		rules, err := knowledge.Baseline()
		if err != nil {
			panic(err)
		}
		work(ctx, inventory.New(pool, nil, nil), rules, jobs.New(pool, nil), config{poll: 10 * time.Millisecond, maintenance: time.Hour},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop after cancellation")
	}
}

func TestLogProjectionNamesPermanentFailures(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logProjection(logger, &inventory.ProjectionFailedError{ScanID: "cccccccc-0000-4000-8000-000000000001", Cause: errors.New("secret detail")})
	logProjection(logger, errors.New("transient"))
	logProjection(logger, context.Canceled)
	logProjection(logger, nil)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"scan":"cccccccc-0000-4000-8000-000000000001"`) ||
		!strings.Contains(lines[0], "permanently") || !strings.Contains(lines[1], "scheduled for retry") {
		t.Fatalf("log %q", buf.String())
	}
	// Causes are not logged: they may carry stored data.
	if strings.Contains(buf.String(), "secret detail") {
		t.Fatalf("log leaks the cause: %q", buf.String())
	}
}

// runFor runs the worker against pool until d has passed.
func runFor(t *testing.T, pool *pgxpool.Pool, d time.Duration) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	var out bytes.Buffer
	code := run(ctx, []string{"-database-url", pool.Config().ConnString(), "-poll", "10ms"}, &out)
	return code, out.String()
}

func TestRunRecordsTheRulesOnce(t *testing.T) {
	pool := pgtest.New(t)
	code, out := runFor(t, pool, 2*time.Second)
	if code != 0 || !strings.Contains(out, "ranking every finding again") {
		t.Fatalf("first start: exit %d, %q", code, out)
	}
	code, out = runFor(t, pool, 2*time.Second)
	if code != 0 || strings.Contains(out, "ranking every finding again") {
		t.Fatalf("second start: exit %d, %q", code, out)
	}
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `UPDATE assessment_basis SET ruleset_digest = 'sha256:' || repeat('a', 64)`); err != nil {
		t.Fatal(err)
	}
	rules, err := knowledge.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	if step(ctx, inventory.New(pool, nil, nil), rules, jobs.New(pool, nil), logger) || !strings.Contains(logs.String(), "ranking paused") {
		t.Fatalf("inactive worker should pause: %q", logs.String())
	}
	if code, out := runFor(t, pool, 2*time.Second); code != 0 || !strings.Contains(out, "ranking every finding again") {
		t.Fatalf("restart after digest change: exit %d, %q", code, out)
	}
}

func TestRunRefusesWhatItCannotRankBy(t *testing.T) {
	pool := pgtest.New(t)
	saved := loadRules
	t.Cleanup(func() { loadRules = saved })
	loadRules = func() (*knowledge.Ruleset, error) { return nil, errors.New("digest mismatch") }
	if code, out := runFor(t, pool, time.Second); code != 1 || !strings.Contains(out, "assessment rules cannot be used") {
		t.Fatalf("broken rules: exit %d, %q", code, out)
	}
	loadRules = saved

	_, err := pool.Exec(context.Background(), `DROP TABLE assessment_basis`)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := runFor(t, pool, time.Second); code != 1 || !strings.Contains(out, "cannot record the assessment rules") {
		t.Fatalf("no basis table: exit %d, %q", code, out)
	}
}

func TestWorkerRanksFindingsAndLogsFailures(t *testing.T) {
	pool := pgtest.New(t)
	ctx := context.Background()
	store := inventory.New(pool, nil, nil)
	admin := inventory.Principal{Kind: "local_admin", ID: "test"}
	const asset, scope = "aaaaaaaa-0000-4000-8000-000000000001", "bbbbbbbb-0000-4000-8000-000000000001"
	if err := store.PutAsset(ctx, admin, asset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "h", DisplayHandle: "h"}); err != nil {
		t.Fatal(err)
	}
	// 501 findings without evidence: more than one ranking pass.
	_, err := pool.Exec(ctx, `INSERT INTO artifact (id, asset_id, kind, stable_locator, created_at)
		VALUES ('cccccccc-0000-4000-8000-000000000001', $1, 'certificate', 'x', now())`, asset)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO finding (asset_id, scope_id, fingerprint, artifact_id, detector, evidence_type, fact_digest,
			status, first_seen, last_seen, last_generation, last_revision, updated_generation)
		SELECT $1, $2, sha256(i::text::bytea), 'cccccccc-0000-4000-8000-000000000001', 'x509', 'certificate', sha256('f'::bytea),
			'new', now(), now(), 1, 1, 1
		FROM generate_series(1, $3::int) AS i`, asset, scope, assessBatch+1)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := knowledge.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	var logs lockedBuffer
	// worker runs the loop until done reports true, so a slow runner only
	// takes longer; a minute is the most it may take.
	worker := func(done func() bool) {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		stopped := make(chan struct{})
		go func() {
			work(ctx, store, rules, jobs.New(pool, nil), config{poll: 10 * time.Millisecond, maintenance: time.Hour},
				slog.New(slog.NewJSONHandler(&logs, nil)))
			close(stopped)
		}()
		for !done() && ctx.Err() == nil {
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		<-stopped
	}
	counts := func() (waiting, ranked int) {
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM finding WHERE needs_assessment), (SELECT count(*) FROM finding_assessment)`).
			Scan(&waiting, &ranked); err != nil {
			t.Error(err)
		}
		return waiting, ranked
	}
	worker(func() bool { w, _ := counts(); return w == 0 })
	if waiting, ranked := counts(); waiting != 0 || ranked != assessBatch+1 {
		t.Fatalf("%d waiting, %d ranked", waiting, ranked)
	}

	// A ranking failure is logged without detail, and the worker goes on.
	if _, err := pool.Exec(ctx, `UPDATE finding SET needs_assessment = true; DROP TABLE finding_assessment`); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	worker(func() bool { return strings.Contains(logs.String(), "ranking findings failed") })
	if !strings.Contains(logs.String(), "ranking findings failed; will retry") || strings.Contains(logs.String(), "finding_assessment") {
		t.Fatalf("log %q", logs.String())
	}
}

func TestMaintenanceLogsCountsAndFailures(t *testing.T) {
	pool := pgtest.New(t)
	ctx := context.Background()
	store := inventory.New(pool, nil, nil)
	admin := inventory.Principal{Kind: "local_admin", ID: "test"}
	const asset, scope = "aaaaaaaa-0000-4000-8000-000000000001", "bbbbbbbb-0000-4000-8000-000000000001"
	if err := store.PutAsset(ctx, admin, asset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "h", DisplayHandle: "h"}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutScope(ctx, admin, asset, scope, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 1, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO artifact (id, asset_id, kind, stable_locator, created_at)
		VALUES ('cccccccc-0000-4000-8000-000000000001', $1, 'certificate', 'x', now())`, asset); err != nil {
		t.Fatal(err)
	}
	// Seen two hours ago, in a scope fresh for one hour.
	if _, err := pool.Exec(ctx, `INSERT INTO finding (asset_id, scope_id, fingerprint, artifact_id, detector, evidence_type, fact_digest,
			status, first_seen, last_seen, last_generation, last_revision, updated_generation)
		VALUES ($1, $2, sha256('a'::bytea), 'cccccccc-0000-4000-8000-000000000001', 'x509', 'certificate', sha256('f'::bytea),
			'new', now() - interval '2 hours', now() - interval '2 hours', 1, 1, 1)`, asset, scope); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	maintain(ctx, store, logger)
	if !strings.Contains(logs.String(), "marked findings stale") {
		t.Fatalf("log %q", logs.String())
	}

	// With the database gone, both steps say so, without detail.
	logs.Reset()
	pool.Close()
	maintain(ctx, store, logger)
	if !strings.Contains(logs.String(), "expire open scans failed") || !strings.Contains(logs.String(), "mark stale findings failed") {
		t.Fatalf("log %q", logs.String())
	}
}

// lockedBuffer is a log the worker writes while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}
