// Package jobs leases durable PostgreSQL jobs with fencing. A worker's
// results are committed only while its fencing token is current, so a worker
// that lost its lease (crash, pause, partition) cannot commit stale work.
package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// MaxAttempts bounds failed executions and abandoned leases per job.
	MaxAttempts = 10
	maxBackoff  = 10 * time.Minute
	baseBackoff = 5 * time.Second
)

// ErrLeaseLost reports that another worker now owns the job.
var ErrLeaseLost = errors.New("job lease lost")

// ErrExhausted reports that Retry recorded the job's last allowed attempt
// and marked it failed. The job stays failed until an operator retries it.
var ErrExhausted = errors.New("job attempts exhausted")

// Queue claims and settles jobs.
type Queue struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// New returns a queue. now may be nil to use the wall clock.
func New(pool *pgxpool.Pool, now func() time.Time) *Queue {
	if now == nil {
		now = time.Now
	}
	return &Queue{pool: pool, now: func() time.Time { return now().UTC() }}
}

// Lease is a claimed job. Fencing identifies this claim.
type Lease struct {
	ID       string
	Kind     string
	Key      string
	Fencing  int64
	Attempts int
}

// Claim leases the next due job of kind, or returns nil when none is due.
// A job whose previous lease expired counts that abandoned lease as an
// attempt; a job past MaxAttempts is marked failed instead of leased.
func (q *Queue) Claim(ctx context.Context, kind string, leaseFor time.Duration) (*Lease, error) {
	for {
		now := q.now()
		lease := &Lease{Kind: kind}
		err := q.pool.QueryRow(ctx, `UPDATE job SET
				attempts = attempts + CASE WHEN state = 'leased' THEN 1 ELSE 0 END,
				state = 'leased', lease_until = $3, fencing = fencing + 1
			WHERE id = (SELECT id FROM job
				WHERE kind = $1 AND next_attempt_at <= $2
				  AND (state = 'pending' OR (state = 'leased' AND lease_until <= $2))
				ORDER BY next_attempt_at, id
				FOR UPDATE SKIP LOCKED LIMIT 1)
			RETURNING id, dedupe_key, fencing, attempts`, kind, now, now.Add(leaseFor)).
			Scan(&lease.ID, &lease.Key, &lease.Fencing, &lease.Attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if lease.Attempts < MaxAttempts {
			return lease, nil
		}
		if _, err := q.pool.Exec(ctx, `UPDATE job SET state = 'failed', lease_until = NULL, diagnostic_code = 'attempts_exhausted'
			WHERE id = $1 AND fencing = $2`, lease.ID, lease.Fencing); err != nil {
			return nil, err
		}
	}
}

// Complete marks the job done inside the caller's transaction, so the job
// state and the work it guards commit or roll back together.
func (l *Lease) Complete(ctx context.Context, tx pgx.Tx) error {
	tag, err := tx.Exec(ctx, `UPDATE job SET state = 'done', lease_until = NULL, diagnostic_code = NULL
		WHERE id = $1 AND fencing = $2 AND state = 'leased'`, l.ID, l.Fencing)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseLost
	}
	return nil
}

func (q *Queue) settle(ctx context.Context, l *Lease, sql string, args ...any) error {
	tag, err := q.pool.Exec(ctx, sql, append([]any{l.ID, l.Fencing}, args...)...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseLost
	}
	return nil
}

// Defer returns the job to the queue without counting an attempt, for work
// that is waiting on another job rather than failing.
func (q *Queue) Defer(ctx context.Context, l *Lease, delay time.Duration, code string) error {
	return q.settle(ctx, l, `UPDATE job SET state = 'pending', lease_until = NULL, next_attempt_at = $3, diagnostic_code = $4
		WHERE id = $1 AND fencing = $2 AND state = 'leased'`, q.now().Add(delay), code)
}

// DeferTx is Defer inside the caller's transaction, so the decision to wait
// and the state it was based on are committed atomically.
func (l *Lease) DeferTx(ctx context.Context, tx pgx.Tx, until time.Time, code string) error {
	tag, err := tx.Exec(ctx, `UPDATE job SET state = 'pending', lease_until = NULL, next_attempt_at = $3, diagnostic_code = $4
		WHERE id = $1 AND fencing = $2 AND state = 'leased'`, l.ID, l.Fencing, until, code)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseLost
	}
	return nil
}

// Backoff is the delay before retry number attempts (1-based).
func Backoff(attempts int) time.Duration {
	d := baseBackoff
	for i := 1; i < attempts && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}

// Retry records a failed execution with a bounded diagnostic code and
// schedules a retry with exponential backoff, or, after MaxAttempts, fails
// the job permanently and returns ErrExhausted.
func (q *Queue) Retry(ctx context.Context, l *Lease, code string) error {
	attempts := l.Attempts + 1
	state := "pending"
	if attempts >= MaxAttempts {
		state = "failed"
	}
	err := q.settle(ctx, l, `UPDATE job SET state = $3, attempts = $4, lease_until = NULL, next_attempt_at = $5, diagnostic_code = $6
		WHERE id = $1 AND fencing = $2 AND state = 'leased'`, state, attempts, q.now().Add(Backoff(attempts)), code)
	if err == nil && state == "failed" {
		return ErrExhausted
	}
	return err
}
