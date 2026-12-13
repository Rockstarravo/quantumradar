package loadgen

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/agent"
)

// Gate thresholds from the M3 exit criteria.
const (
	MaxAckP95        = 500 * time.Millisecond
	MaxProjectionP95 = 60 * time.Second
	// MinRateShare is the share of the target rate the run must sustain.
	MinRateShare = 0.99
)

// Config is one load run.
type Config struct {
	CollectorURL string
	Roots        *x509.CertPool
	Dir          string // state directories written by Prepare
	Collectors   int
	Rate         float64       // target observations per second, across all collectors
	Duration     time.Duration // measured window
	ScanSize     int           // observations per scan
	Churn        float64       // share of certificates replaced between scans
	Seed         int64         // database observation count to reach before measuring
	DrainTimeout time.Duration // how long to wait for projection after the window
	Interval     time.Duration // progress report period
	RandomSeed   uint64
}

func (c Config) validate() error {
	switch {
	case c.Collectors < 1:
		return errors.New("loadgen: at least one collector")
	case c.Rate <= 0 || c.Duration <= 0:
		return errors.New("loadgen: rate and duration must be positive")
	case c.ScanSize < 1 || c.ScanSize > 100000:
		return errors.New("loadgen: scan size out of range")
	case c.Churn < 0 || c.Churn > 0.5:
		return errors.New("loadgen: churn must be between 0 and 0.5")
	case c.Seed < 0 || c.DrainTimeout <= 0 || c.Interval <= 0:
		return errors.New("loadgen: seed, drain timeout and interval out of range")
	}
	return nil
}

// Latency summarizes acknowledged requests.
type Latency struct {
	Count int64   `json:"count"`
	P50   float64 `json:"p50Ms"`
	P95   float64 `json:"p95Ms"`
	P99   float64 `json:"p99Ms"`
	Max   float64 `json:"maxMs"`
}

// Report is the outcome of a run, measured over its window only.
type Report struct {
	Collectors         int                `json:"collectors"`
	TargetRate         float64            `json:"targetRate"`
	WindowSeconds      float64            `json:"windowSeconds"`
	SeedObservations   int64              `json:"seedObservations"`
	Scans              int64              `json:"scans"`
	FailedScans        int64              `json:"failedScans"`
	Observations       int64              `json:"observations"`
	AchievedRate       float64            `json:"achievedRate"`
	LateStarts         int64              `json:"lateStarts"`
	Ack                Latency            `json:"ack"`
	AckByStep          map[string]Latency `json:"ackByStep"`
	Statuses           map[string]int64   `json:"statuses"`
	Projected          int64              `json:"projected"`
	ProjectionLag      Latency            `json:"projectionLag"`
	StoredObservations int64              `json:"storedObservations"`
	Duplicates         int64              `json:"duplicates"`
	FirstError         string             `json:"firstError,omitempty"`
	Pass               bool               `json:"pass"`
	Failures           []string           `json:"failures"`
}

// recorder collects acknowledgement latencies and statuses.
type recorder struct {
	mu       sync.Mutex
	on       bool
	acks     map[string][]time.Duration
	statuses map[string]int64
}

func newRecorder() *recorder {
	return &recorder{acks: map[string][]time.Duration{}, statuses: map[string]int64{}}
}

func stepOf(path string) string {
	switch {
	case strings.HasSuffix(path, "/finalization"):
		return "finalize"
	case strings.Contains(path, "/batches/"):
		return "batch"
	case strings.HasPrefix(path, "/v1/collector/scans/"):
		return "start"
	}
	return "other"
}

func (r *recorder) observe(_, path string, status int, elapsed time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.on {
		return
	}
	r.statuses[fmt.Sprint(status)]++
	if status == 200 {
		step := stepOf(path)
		r.acks[step] = append(r.acks[step], elapsed)
	}
}

func (r *recorder) set(on bool) {
	r.mu.Lock()
	r.on = on
	r.mu.Unlock()
}

// summarize uses nearest-rank percentiles over every sample.
func summarize(samples []time.Duration) Latency {
	if len(samples) == 0 {
		return Latency{}
	}
	s := slices.Clone(samples)
	slices.Sort(s)
	rank := func(p float64) float64 {
		i := int(p*float64(len(s))+0.999999) - 1
		return float64(s[min(max(i, 0), len(s)-1)]) / float64(time.Millisecond)
	}
	return Latency{Count: int64(len(s)), P50: rank(0.50), P95: rank(0.95), P99: rank(0.99), Max: float64(s[len(s)-1]) / float64(time.Millisecond)}
}

type uploaded struct {
	id           string
	observations int
}

// Run seeds the database if asked, waits for projection to catch up, then
// drives the target rate for the window and measures it.
func Run(ctx context.Context, pool *pgxpool.Pool, cfg Config, log io.Writer) (*Report, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	rec := newRecorder()
	clients := make([]*agent.Client, cfg.Collectors)
	hosts := make([]*host, cfg.Collectors)
	for i := range clients {
		state, err := agent.OpenState(stateDir(cfg.Dir, i))
		if err != nil {
			return nil, fmt.Errorf("collector %d: %w (run prepare first)", i, err)
		}
		c, err := agent.NewClient(state, cfg.CollectorURL, cfg.Roots, version, agent.Retry{}, nil)
		if err != nil {
			return nil, fmt.Errorf("collector %d: %w", i, err)
		}
		c.Observe(rec.observe)
		clients[i] = c
		hosts[i] = newHost(i, cfg.ScanSize, cfg.RandomSeed)
	}

	report := &Report{Collectors: cfg.Collectors, TargetRate: cfg.Rate, Statuses: map[string]int64{}, AckByStep: map[string]Latency{}}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM observation`).Scan(&report.SeedObservations); err != nil {
		return nil, err
	}
	if missing := cfg.Seed - report.SeedObservations; missing > 0 {
		fmt.Fprintf(log, "seeding %d observations\n", missing)
		if err := seed(ctx, clients, hosts, cfg, missing); err != nil {
			return nil, fmt.Errorf("seed: %w", err)
		}
		if err := awaitProjection(ctx, pool, nil, cfg.DrainTimeout*4); err != nil {
			return nil, fmt.Errorf("seed projection: %w", err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM observation`).Scan(&report.SeedObservations); err != nil {
			return nil, err
		}
	}

	fmt.Fprintf(log, "measuring %v at %.0f observations/s across %d collectors\n", cfg.Duration, cfg.Rate, cfg.Collectors)
	rec.set(true)
	done, err := drive(ctx, clients, hosts, cfg, report, log)
	rec.set(false)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(done))
	for i, u := range done {
		ids[i] = u.id
		report.Observations += int64(u.observations)
	}
	report.Scans = int64(len(done))
	report.AchievedRate = float64(report.Observations) / report.WindowSeconds

	rec.mu.Lock()
	var all []time.Duration
	for step, samples := range rec.acks {
		report.AckByStep[step] = summarize(samples)
		all = append(all, samples...)
	}
	maps.Copy(report.Statuses, rec.statuses)
	rec.mu.Unlock()
	report.Ack = summarize(all)

	fmt.Fprintf(log, "window over; waiting for projection of %d scans\n", len(ids))
	if err := awaitProjection(ctx, pool, ids, cfg.DrainTimeout); err != nil && !errors.Is(err, errDrainTimeout) {
		return nil, err
	}
	if err := measureDatabase(ctx, pool, ids, report); err != nil {
		return nil, err
	}
	report.judge(cfg)
	return report, nil
}

// seed uploads unpaced scans until missing observations have been sent.
// It is not measured.
func seed(ctx context.Context, clients []*agent.Client, hosts []*host, cfg Config, missing int64) error {
	var sent atomic.Int64
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(clients))
	var wg sync.WaitGroup
	for i := range clients {
		wg.Go(func() {
			for ctx.Err() == nil && sent.Load() < missing {
				hosts[i].evolve(cfg.Churn)
				scan, err := hosts[i].scan(time.Now())
				if err == nil {
					err = clients[i].Upload(ctx, scan)
				}
				if err != nil {
					if ctx.Err() == nil {
						errs <- err
						cancel()
					}
					return
				}
				sent.Add(int64(len(scan.Observations)))
			}
		})
	}
	wg.Wait()
	close(errs)
	return <-errs
}

// startsInWindow reports whether a scan due at slot, inside the window,
// still starts at now. A scan woken a little after the window closed was
// due inside it and counts; one that is more than an interval behind its
// slot means the server is not keeping up, and is not sent.
func startsInWindow(slot, now, end time.Time, interval time.Duration) bool {
	return now.Before(end) || now.Sub(slot) <= interval
}

// drive runs every collector on a fixed schedule for the window. Each
// collector starts one scan every interval, at a random offset, so the
// fleet's combined rate is the target. A scan that starts late because the
// previous upload overran is counted, and the schedule catches up. The
// rate counts every scan that started inside the window, wherever it
// finished. A scan due inside the window may start just after it closes,
// but no scan more than one interval behind its slot starts after the
// window, so a server that cannot keep up shows as a shortfall rather than
// a longer run.
//
//nolint:gocognit // the command's steps, in the order it runs them; each step reports its own error.
func drive(ctx context.Context, clients []*agent.Client, hosts []*host, cfg Config, report *Report, log io.Writer) ([]uploaded, error) {
	interval := time.Duration(float64(cfg.ScanSize*cfg.Collectors) / cfg.Rate * float64(time.Second))
	start := time.Now()
	end := start.Add(cfg.Duration)
	var (
		mu      sync.Mutex
		done    []uploaded
		late    atomic.Int64
		failed  atomic.Int64
		sentObs atomic.Int64
		first   atomic.Pointer[string]
	)
	r := rand.New(rand.NewPCG(cfg.RandomSeed, 1)) //nolint:gosec // reproducible send offsets, not secrets.
	offsets := make([]time.Duration, len(clients))
	for i := range offsets {
		offsets[i] = time.Duration(r.Int64N(int64(interval)))
	}
	stopProgress := make(chan struct{})
	var progress sync.WaitGroup
	progress.Go(func() {
		t := time.NewTicker(cfg.Interval)
		defer t.Stop()
		last, lastAt := int64(0), start
		for {
			select {
			case <-stopProgress:
				return
			case now := <-t.C:
				n := sentObs.Load()
				fmt.Fprintf(log, "%5.0fs  %8d observations  %7.1f/s  failed scans %d  late starts %d\n",
					now.Sub(start).Seconds(), n, float64(n-last)/now.Sub(lastAt).Seconds(), failed.Load(), late.Load())
				last, lastAt = n, now
			}
		}
	})
	var wg sync.WaitGroup
	for i := range clients {
		wg.Go(func() {
			next := start.Add(offsets[i])
			for next.Before(end) {
				if wait := time.Until(next); wait > 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(wait):
					}
				} else if wait < -time.Second {
					late.Add(1)
				}
				if !startsInWindow(next, time.Now(), end, interval) {
					return
				}
				next = next.Add(interval)
				hosts[i].evolve(cfg.Churn)
				scan, err := hosts[i].scan(time.Now())
				if err == nil {
					err = clients[i].Upload(ctx, scan)
				}
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					failed.Add(1)
					msg := err.Error()
					first.CompareAndSwap(nil, &msg)
					continue
				}
				sentObs.Add(int64(len(scan.Observations)))
				mu.Lock()
				done = append(done, uploaded{id: scan.ID, observations: len(scan.Observations)})
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	close(stopProgress)
	progress.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	report.WindowSeconds = cfg.Duration.Seconds()
	report.LateStarts = late.Load()
	report.FailedScans = failed.Load()
	if p := first.Load(); p != nil {
		report.FirstError = *p
	}
	return done, nil
}

var errDrainTimeout = errors.New("loadgen: projection did not catch up in time")

// awaitProjection waits until the given scans, or every sealed scan when
// ids is nil, have been projected.
func awaitProjection(ctx context.Context, pool *pgxpool.Pool, ids []string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		var pending int64
		var err error
		if ids == nil {
			err = pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE state = 'sealed' AND projected_at IS NULL`).Scan(&pending)
		} else {
			err = pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE id = ANY($1::uuid[]) AND projected_at IS NULL`, ids).Scan(&pending)
		}
		if err != nil || pending == 0 {
			return err
		}
		if time.Now().After(deadline) {
			return errDrainTimeout
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// measureDatabase reads projection lag, from sealing to projection, and
// checks that every acknowledged observation was stored exactly once.
func measureDatabase(ctx context.Context, pool *pgxpool.Pool, ids []string, report *Report) error {
	var p50, p95, p99, worst *float64
	err := pool.QueryRow(ctx, `SELECT count(projected_at),
			percentile_disc(0.50) WITHIN GROUP (ORDER BY lag), percentile_disc(0.95) WITHIN GROUP (ORDER BY lag),
			percentile_disc(0.99) WITHIN GROUP (ORDER BY lag), max(lag)
		FROM (SELECT projected_at, extract(epoch FROM projected_at - sealed_at) * 1000 AS lag FROM scan WHERE id = ANY($1::uuid[])) s`,
		ids).Scan(&report.Projected, &p50, &p95, &p99, &worst)
	if err != nil {
		return err
	}
	deref := func(v *float64) float64 {
		if v == nil {
			return 0
		}
		return *v
	}
	report.ProjectionLag = Latency{Count: report.Projected, P50: deref(p50), P95: deref(p95), P99: deref(p99), Max: deref(worst)}
	var distinct int64
	if err := pool.QueryRow(ctx, `SELECT count(*), count(DISTINCT (scan_id, sequence, item_ordinal)) FROM observation WHERE scan_id = ANY($1::uuid[])`,
		ids).Scan(&report.StoredObservations, &distinct); err != nil {
		return err
	}
	report.Duplicates = report.StoredObservations - distinct
	return nil
}

// judge applies the gate's thresholds.
func (r *Report) judge(cfg Config) {
	r.Failures = []string{}
	fail := func(format string, args ...any) { r.Failures = append(r.Failures, fmt.Sprintf(format, args...)) }
	if r.AchievedRate < cfg.Rate*MinRateShare {
		fail("achieved %.1f observations/s, below %.0f%% of the %.0f target", r.AchievedRate, MinRateShare*100, cfg.Rate)
	}
	if r.Ack.P95 >= float64(MaxAckP95/time.Millisecond) {
		fail("p95 acknowledgement %.1f ms, limit %v", r.Ack.P95, MaxAckP95)
	}
	if r.Projected < r.Scans {
		fail("%d of %d scans not projected within the drain timeout", r.Scans-r.Projected, r.Scans)
	}
	if r.ProjectionLag.P95 >= float64(MaxProjectionP95/time.Millisecond) {
		fail("p95 projection lag %.1f ms, limit %v", r.ProjectionLag.P95, MaxProjectionP95)
	}
	if r.FailedScans > 0 {
		fail("%d scans failed to upload", r.FailedScans)
	}
	if r.Duplicates > 0 || r.StoredObservations != r.Observations {
		fail("stored %d observations (%d duplicates) for %d acknowledged", r.StoredObservations, r.Duplicates, r.Observations)
	}
	r.Pass = len(r.Failures) == 0
}
