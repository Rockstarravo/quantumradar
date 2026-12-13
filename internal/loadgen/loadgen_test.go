package loadgen

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

func TestHostChurnsAndScansAreValid(t *testing.T) {
	h := newHost(7, 200, 1)
	before := map[string]int64{}
	for _, c := range h.certs {
		before[c.locator] = c.bits
	}
	h.evolve(0.1)
	var replaced, rotated int
	for _, c := range h.certs {
		bits, kept := before[c.locator]
		switch {
		case !kept:
			replaced++
		case bits != c.bits:
			rotated++
		}
	}
	if replaced == 0 || rotated == 0 || replaced+rotated > 100 {
		t.Fatalf("churn replaced %d and rotated %d of 200", replaced, rotated)
	}
	scan, err := h.scan(time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if !contracts.ValidUUID(scan.ID) || scan.Start.AssetID != AssetID(7) || len(scan.Observations) != 200 {
		t.Fatalf("scan %+v", scan.Start)
	}
	for _, o := range scan.Observations {
		if !contracts.ValidObservation(o) {
			t.Fatalf("invalid observation %+v", o)
		}
	}
	u := scan.Finalize.Coverage[0]
	if scan.Finalize.Outcome != "complete" || u.Eligible == nil || *u.Eligible != 200 || u.Visited != 200 {
		t.Fatalf("finalize %+v", scan.Finalize)
	}
}

func TestSummarizeUsesNearestRank(t *testing.T) {
	var samples []time.Duration
	for i := 100; i >= 1; i-- {
		samples = append(samples, time.Duration(i)*time.Millisecond)
	}
	got := summarize(samples)
	if got != (Latency{Count: 100, P50: 50, P95: 95, P99: 99, Max: 100}) {
		t.Fatalf("summary %+v", got)
	}
	if samples[0] != 100*time.Millisecond {
		t.Fatal("summarize reordered its input")
	}
	if one := summarize([]time.Duration{3 * time.Millisecond}); one.P50 != 3 || one.P99 != 3 {
		t.Fatalf("single sample %+v", one)
	}
	if summarize(nil) != (Latency{}) {
		t.Fatal("empty summary")
	}
}

func TestStepOf(t *testing.T) {
	for path, want := range map[string]string{
		"/v1/collector/scans/x":              "start",
		"/v1/collector/scans/x/batches/3":    "batch",
		"/v1/collector/scans/x/finalization": "finalize",
		"/v1/collector/heartbeat":            "other",
	} {
		if got := stepOf(path); got != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
}

func TestJudgeAppliesEveryThreshold(t *testing.T) {
	cfg := Config{Rate: 1000}
	good := Report{Scans: 10, Projected: 10, Observations: 5000, StoredObservations: 5000, AchievedRate: 995,
		Ack: Latency{P95: 499}, ProjectionLag: Latency{P95: 59999}}
	r := good
	r.judge(cfg)
	if !r.Pass || len(r.Failures) != 0 {
		t.Fatalf("good run failed: %v", r.Failures)
	}
	for name, spoil := range map[string]func(*Report){
		"rate":        func(r *Report) { r.AchievedRate = 989 },
		"ack":         func(r *Report) { r.Ack.P95 = 500 },
		"unprojected": func(r *Report) { r.Projected = 9 },
		"lag":         func(r *Report) { r.ProjectionLag.P95 = 60000 },
		"failed":      func(r *Report) { r.FailedScans = 1 },
		"duplicates":  func(r *Report) { r.Duplicates = 1 },
		"lost":        func(r *Report) { r.StoredObservations = 4999 },
	} {
		r := good
		spoil(&r)
		r.judge(cfg)
		if r.Pass || len(r.Failures) != 1 {
			t.Errorf("%s: pass %v, failures %v", name, r.Pass, r.Failures)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	good := Config{Collectors: 1, Rate: 1, Duration: time.Second, ScanSize: 1, Churn: 0.1, DrainTimeout: time.Second, Interval: time.Second}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*Config){
		"collectors": func(c *Config) { c.Collectors = 0 },
		"rate":       func(c *Config) { c.Rate = 0 },
		"duration":   func(c *Config) { c.Duration = 0 },
		"scan size":  func(c *Config) { c.ScanSize = 0 },
		"churn":      func(c *Config) { c.Churn = 0.6 },
		"seed":       func(c *Config) { c.Seed = -1 },
		"drain":      func(c *Config) { c.DrainTimeout = 0 },
		"interval":   func(c *Config) { c.Interval = 0 },
	} {
		c := good
		spoil(&c)
		if c.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLabPKIServesTheProtocol(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	now := time.Now()
	if err := WriteLabPKI(dir, now); err != nil {
		t.Fatal(err)
	}
	if err := WriteLabPKI(dir, now); err == nil {
		t.Fatal("overwrote an existing lab PKI")
	}
	for name, mode := range map[string]os.FileMode{RootFile: 0o644, IssuerFile: 0o644, IssuerKeyFile: 0o600, ServerFile: 0o644, ServerKeyFile: 0o600} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", name, info, err)
		}
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if _, err := identity.NewIssuer(read(IssuerFile), read(IssuerKeyFile)); err != nil {
		t.Fatalf("issuer: %v", err)
	}
	server, err := tls.X509KeyPair(read(ServerFile), read(ServerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read(RootFile)) {
		t.Fatal("root")
	}
	leaf, _ := pem.Decode(read(ServerFile))
	cert, err := x509.ParseCertificate(leaf.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "localhost"}); err != nil {
		t.Fatalf("server certificate: %v", err)
	}
	if len(server.Certificate) != 1 {
		t.Fatal("server chain")
	}
}

// lab runs the real enrollment and collector listeners and a projection
// worker over a fresh database, as a load run sees them.
type lab struct {
	enrollURL, collectorURL string
	roots                   *x509.CertPool
}

func newLab(t *testing.T, ctx context.Context, worker bool) (*lab, *pgxpool.Pool) {
	t.Helper()
	pool := pgtest.New(t)
	dir := filepath.Join(t.TempDir(), "pki")
	if err := WriteLabPKI(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	issuer, err := identity.NewIssuer(read(IssuerFile), read(IssuerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	server, err := tls.X509KeyPair(read(ServerFile), read(ServerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(read(RootFile))
	store := inventory.New(pool, issuer, nil)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	limits := httpapi.DefaultLimits(nil)
	enroll := httptest.NewUnstartedServer(httpapi.EnrollmentHandler(store, logger, limits))
	enroll.TLS = httpapi.EnrollmentTLS(server)
	enroll.StartTLS()
	t.Cleanup(enroll.Close)
	collector := httptest.NewUnstartedServer(httpapi.CollectorHandler(store, logger, limits))
	collector.TLS = httpapi.CollectorTLS(server, roots)
	collector.StartTLS()
	t.Cleanup(collector.Close)

	l := &lab{enrollURL: enroll.URL, collectorURL: collector.URL, roots: roots}
	if !worker {
		return l, pool
	}
	workCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		q := jobs.New(pool, nil)
		for workCtx.Err() == nil {
			if worked, _ := store.ProjectNext(workCtx, q); !worked {
				select {
				case <-workCtx.Done():
				case <-time.After(20 * time.Millisecond):
				}
			}
		}
	}()
	t.Cleanup(func() { stop(); <-done })
	return l, pool
}

func TestPrepareAndRunAgainstTheRealProtocol(t *testing.T) {
	ctx := context.Background()
	l, pool := newLab(t, ctx, true)
	state := filepath.Join(t.TempDir(), "fleet")
	var log strings.Builder
	if err := Prepare(ctx, pool, l.enrollURL, l.roots, state, 3, &log); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(log.String(), "enrolled collector"); got != 3 {
		t.Fatalf("enrolled %d", got)
	}
	// Preparing again keeps the fleet: no new enrollments.
	log.Reset()
	if err := Prepare(ctx, pool, l.enrollURL, l.roots, state, 3, &log); err != nil || log.Len() != 0 {
		t.Fatalf("second prepare: %v %q", err, log.String())
	}

	cfg := Config{CollectorURL: l.collectorURL, Roots: l.roots, Dir: state, Collectors: 3, Rate: 300, Duration: 3 * time.Second,
		ScanSize: 50, Churn: 0.1, Seed: 600, DrainTimeout: 30 * time.Second, Interval: time.Second, RandomSeed: 1}
	report, err := Run(ctx, pool, cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Pass {
		t.Fatalf("lab run failed the gate: %v (%+v)", report.Failures, report)
	}
	if report.SeedObservations < 600 || report.Scans == 0 || report.Projected != report.Scans || report.Duplicates != 0 ||
		report.StoredObservations != report.Observations || report.Ack.Count != 3*report.Scans || report.Statuses["200"] != report.Ack.Count {
		t.Fatalf("report %+v", report)
	}
	// Findings exist and churn removed some: projection did real work.
	var findings, removed int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE status = 'confirmed_removed') FROM finding`).Scan(&findings, &removed); err != nil {
		t.Fatal(err)
	}
	if findings < 150 || removed == 0 {
		t.Fatalf("%d findings, %d removed", findings, removed)
	}

	// A fleet that was never prepared is refused before anything is sent.
	cfg.Dir = filepath.Join(t.TempDir(), "missing")
	if _, err := Run(ctx, pool, cfg, io.Discard); err == nil || !strings.Contains(err.Error(), "run prepare first") {
		t.Fatalf("unprepared fleet: %v", err)
	}
	cfg.Rate = 0
	if _, err := Run(ctx, pool, cfg, io.Discard); err == nil {
		t.Fatal("invalid config accepted")
	}
}

// Without a worker nothing is projected: the run waits out its drain
// timeout and the gate fails on it rather than hanging or erroring.
func TestUnprojectedScansFailTheGate(t *testing.T) {
	ctx := context.Background()
	l, pool := newLab(t, ctx, false)
	state := filepath.Join(t.TempDir(), "fleet")
	if err := Prepare(ctx, pool, l.enrollURL, l.roots, state, 1, io.Discard); err != nil {
		t.Fatal(err)
	}
	report, err := Run(ctx, pool, Config{CollectorURL: l.collectorURL, Roots: l.roots, Dir: state, Collectors: 1, Rate: 100,
		Duration: time.Second, ScanSize: 20, DrainTimeout: time.Second, Interval: time.Second}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if report.Pass || report.Scans == 0 || report.Projected != 0 || len(report.Failures) != 1 || !strings.Contains(report.Failures[0], "not projected") {
		t.Fatalf("report %+v", report)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := awaitProjection(cancelled, pool, nil, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait: %v", err)
	}
}

// A scan due just before the window closes still counts when its start is
// delayed a little past the end; a scan far behind its slot does not. The
// fixed seed in the lab test puts one collector's last slot 1.4 ms before
// the end, which a slow wake-up used to drop.
func TestStartsInWindow(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	end := base.Add(3 * time.Second)
	interval := 500 * time.Millisecond
	cases := []struct {
		slot, now time.Duration
		want      bool
	}{
		{2 * time.Second, 2 * time.Second, true},
		{2998 * time.Millisecond, 3005 * time.Millisecond, true},
		{2998 * time.Millisecond, 2998*time.Millisecond + interval, true},
		{2998 * time.Millisecond, 2998*time.Millisecond + interval + time.Millisecond, false},
		{time.Second, 3100 * time.Millisecond, false},
	}
	for _, c := range cases {
		if got := startsInWindow(base.Add(c.slot), base.Add(c.now), end, interval); got != c.want {
			t.Errorf("slot %v at %v: %v", c.slot, c.now, got)
		}
	}
}
