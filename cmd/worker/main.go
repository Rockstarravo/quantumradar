// Command worker leases durable jobs: it projects sealed scans into
// findings, expires abandoned scans and marks unseen findings stale.
// Run one or more workers next to the server; leases keep them safe to scale.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
	"github.com/Rockstarravo/quantumradar/internal/postgres"
)

const usage = `usage: worker -database-url URL [-poll DURATION] [-maintenance DURATION]

The database URL may also come from QR_DATABASE_URL, or from the file named
by QR_DATABASE_URL_FILE, which group and others must not be able to read.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

type config struct {
	poll, maintenance time.Duration
}

// loadRules loads the built-in assessment rules; the worker refuses to
// start without them. Tests replace it.
var loadRules = knowledge.Baseline

func run(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbURL := fs.String("database-url", "", "")
	poll := fs.Duration("poll", 2*time.Second, "")
	maintenance := fs.Duration("maintenance", 5*time.Minute, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *poll <= 0 || *maintenance <= 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if *dbURL == "" {
		u, err := postgres.URLFromEnv()
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		*dbURL = u
	}
	if *dbURL == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	rules, err := loadRules()
	if err != nil {
		fmt.Fprintln(stderr, "error: the built-in assessment rules cannot be used:", err)
		return 1
	}
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	pool, err := pgxpool.New(ctx, *dbURL)
	if err != nil {
		fmt.Fprintln(stderr, "error: invalid database URL")
		return 1
	}
	defer pool.Close()
	if _, err := postgres.Migrate(ctx, pool); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	store := inventory.New(pool, nil, nil)
	// New rules or a new policy rank every finding again.
	if changed, err := store.StartAssessment(ctx, rules); err != nil {
		if errors.Is(err, inventory.ErrInactiveBasis) {
			fmt.Fprintln(stderr, "error: worker rules or policy are inactive, deploy the active worker version")
			return 1
		}
		fmt.Fprintln(stderr, "error: cannot record the assessment rules in the database")
		return 1
	} else if changed {
		logger.Info("assessment rules or policy changed; ranking every finding again", "rules", rules.ReleaseVersion())
	}
	work(ctx, store, rules, jobs.New(pool, nil), config{poll: *poll, maintenance: *maintenance}, logger)
	return 0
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
