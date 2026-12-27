// Package worker runs projection, assessment and maintenance for both commands.
package worker

import (
	"context"
	"errors"

	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
	"github.com/Rockstarravo/quantumradar/internal/postgres"
)

const (
	DefaultPoll        = 2 * time.Second
	DefaultMaintenance = 5 * time.Minute
)

type config struct {
	poll, maintenance time.Duration
}

// loadRules loads the built-in assessment rules; the worker refuses to
// start without them. Tests replace it.
var loadRules = knowledge.Baseline

// Run is the standalone worker command.
func Run(ctx context.Context, dbURL string, poll, maintenance time.Duration, stderr io.Writer) int {
	rules, err := loadRules()
	if err != nil {
		fmt.Fprintln(stderr, "error: the built-in assessment rules cannot be used:", err)
		return 1
	}
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		fmt.Fprintln(stderr, "error: invalid database URL")
		return 1
	}
	defer pool.Close()
	if _, err := postgres.Migrate(ctx, pool); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	done, err := start(ctx, pool, rules, config{poll: poll, maintenance: maintenance}, logger)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	<-done
	return 0
}

// Start refreshes the assessment basis before accepting work. The caller
// must cancel ctx and wait for done before closing the pool.
func Start(ctx context.Context, pool *pgxpool.Pool, rules *knowledge.Ruleset, logger *slog.Logger) (done <-chan struct{}, err error) {
	return start(ctx, pool, rules, config{poll: DefaultPoll, maintenance: DefaultMaintenance}, logger)
}

func start(ctx context.Context, pool *pgxpool.Pool, rules *knowledge.Ruleset, cfg config, logger *slog.Logger) (<-chan struct{}, error) {
	store := inventory.New(pool, nil, nil)
	// New rules or a new policy rank every finding again.
	if changed, err := store.RefreshAssessmentBasis(ctx, rules); err != nil {
		return nil, errors.New("cannot record the assessment rules in the database")
	} else if changed {
		logger.Info("assessment rules or policy changed; ranking every finding again", "rules", rules.ReleaseVersion())
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		work(ctx, store, rules, jobs.New(pool, nil), cfg, logger)
	}()
	return done, nil
}

// assessBatch is how many findings one ranking pass takes.
const assessBatch = 500

// work drains due projection jobs, then ranks findings waiting for it,
// sleeps when idle and runs periodic maintenance until ctx ends. Errors are
// logged with bounded fields only.
func work(ctx context.Context, store *inventory.Store, rules *knowledge.Ruleset, q *jobs.Queue, cfg config, logger *slog.Logger) {
	nextMaintenance := time.Time{}
	for ctx.Err() == nil {
		if now := time.Now(); !now.Before(nextMaintenance) {
			maintain(ctx, store, logger)
			nextMaintenance = now.Add(cfg.maintenance)
		}
		if step(ctx, store, rules, q, logger) {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(cfg.poll):
		}
	}
}

// maintain expires abandoned scans and marks findings not seen lately.
func maintain(ctx context.Context, store *inventory.Store, logger *slog.Logger) {
	if n, err := store.ExpireOpenScans(ctx); err != nil && ctx.Err() == nil {
		logger.Error("expire open scans failed")
	} else if n > 0 {
		logger.Info("expired open scans", "count", n)
	}
	if n, err := store.MarkStaleFindings(ctx); err != nil && ctx.Err() == nil {
		logger.Error("mark stale findings failed")
	} else if n > 0 {
		logger.Info("marked findings stale", "count", n)
	}
}

// step projects one due scan or, with none due, ranks one batch of
// findings. It reports whether it did anything, so the loop goes on
// without sleeping. Projection comes first: ranking uses its facts.
func step(ctx context.Context, store *inventory.Store, rules *knowledge.Ruleset, q *jobs.Queue, logger *slog.Logger) bool {
	worked, err := store.ProjectNext(ctx, q)
	logProjection(logger, err)
	if worked {
		return true
	}
	ranked, err := store.AssessPending(ctx, rules, assessBatch)
	if errors.Is(err, inventory.ErrInactiveBasis) {
		logger.Error("ranking paused until worker version matches active rules and policy")
	} else if err != nil && ctx.Err() == nil {
		logger.Error("ranking findings failed; will retry")
	}
	return ranked > 0
}

// logProjection reports a projection error with bounded fields only. A
// permanent failure names its scan, so an operator can retry it.
func logProjection(logger *slog.Logger, err error) {
	var failed *inventory.ProjectionFailedError
	switch {
	case errors.As(err, &failed):
		logger.Error("projection failed permanently; later scans of its scope go on without it until an operator retries it",
			"scan", failed.ScanID)
	case err != nil && !errors.Is(err, context.Canceled):
		logger.Error("projection failed; job scheduled for retry")
	}
}
