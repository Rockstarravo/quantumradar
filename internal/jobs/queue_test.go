package jobs_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/jobs"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

func enqueue(t *testing.T, pool *pgxpool.Pool, key string, at time.Time) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `INSERT INTO job (id, kind, dedupe_key, state, next_attempt_at, created_at)
		VALUES (gen_random_uuid(), 'test', $1, 'pending', $2, $2)`, key, at); err != nil {
		t.Fatal(err)
	}
}

func state(t *testing.T, pool *pgxpool.Pool, key string) (string, int, string) {
	t.Helper()
	var s string
	var attempts int
	var code *string
	if err := pool.QueryRow(context.Background(), `SELECT state, attempts, diagnostic_code FROM job WHERE dedupe_key = $1`, key).Scan(&s, &attempts, &code); err != nil {
		t.Fatal(err)
	}
	if code == nil {
		return s, attempts, ""
	}
	return s, attempts, *code
}

func complete(t *testing.T, pool *pgxpool.Pool, l *jobs.Lease) error {
	t.Helper()
	return pgx.BeginFunc(context.Background(), pool, func(tx pgx.Tx) error { return l.Complete(context.Background(), tx) })
}

func TestExpiredLeaseIsFencedOut(t *testing.T) {
	pool := pgtest.New(t)
	c := &clock{t: time.Now().UTC()}
	q := jobs.New(pool, c.now)
	ctx := context.Background()
	enqueue(t, pool, "a", c.now())

	first, err := q.Claim(ctx, "test", time.Minute)
	if err != nil || first == nil {
		t.Fatalf("claim: %v %v", first, err)
	}
	if again, _ := q.Claim(ctx, "test", time.Minute); again != nil {
		t.Fatal("a leased job was claimed twice")
	}
	c.advance(time.Minute)
	second, err := q.Claim(ctx, "test", time.Minute)
	if err != nil || second == nil || second.Fencing <= first.Fencing || second.Attempts != 1 {
		t.Fatalf("reclaim after expiry: %+v %v", second, err)
	}
	if err := complete(t, pool, first); !errors.Is(err, jobs.ErrLeaseLost) {
		t.Fatalf("stale worker completed the job: %v", err)
	}
	if err := q.Defer(ctx, first, time.Second, "x"); !errors.Is(err, jobs.ErrLeaseLost) {
		t.Fatalf("stale worker deferred the job: %v", err)
	}
	if err := complete(t, pool, second); err != nil {
		t.Fatal(err)
	}
	if s, _, _ := state(t, pool, "a"); s != "done" {
		t.Fatalf("state %s", s)
	}
}

func TestConcurrentClaimsNeverShareAJob(t *testing.T) {
	pool := pgtest.New(t)
	q := jobs.New(pool, nil)
	ctx := context.Background()
	const n = 40
	for i := range n {
		enqueue(t, pool, fmt.Sprint(i), time.Now().Add(-time.Second))
	}
	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				l, err := q.Claim(ctx, "test", time.Minute)
				if err != nil {
					t.Error(err)
					return
				}
				if l == nil {
					return
				}
				mu.Lock()
				seen[l.Key]++
				mu.Unlock()
				if err := complete(t, pool, l); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if len(seen) != n {
		t.Fatalf("claimed %d distinct jobs, want %d", len(seen), n)
	}
	for key, count := range seen {
		if count != 1 {
			t.Fatalf("job %s claimed %d times", key, count)
		}
	}
}

func TestDeferRetryAndExhaustion(t *testing.T) {
	pool := pgtest.New(t)
	c := &clock{t: time.Now().UTC()}
	q := jobs.New(pool, c.now)
	ctx := context.Background()
	enqueue(t, pool, "d", c.now())

	l, _ := q.Claim(ctx, "test", time.Minute)
	if err := q.Defer(ctx, l, 30*time.Second, "waiting"); err != nil {
		t.Fatal(err)
	}
	if s, attempts, code := state(t, pool, "d"); s != "pending" || attempts != 0 || code != "waiting" {
		t.Fatalf("after defer: %s %d %s", s, attempts, code)
	}
	if early, _ := q.Claim(ctx, "test", time.Minute); early != nil {
		t.Fatal("deferred job claimed before its time")
	}
	for i := 1; i <= jobs.MaxAttempts; i++ {
		c.advance(jobs.Backoff(i) + 30*time.Second)
		l, err := q.Claim(ctx, "test", time.Minute)
		if err != nil || l == nil {
			t.Fatalf("attempt %d: %v %v", i, l, err)
		}
		err = q.Retry(ctx, l, "boom")
		if last := i == jobs.MaxAttempts; last != errors.Is(err, jobs.ErrExhausted) || (!last && err != nil) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if s, _, _ := state(t, pool, "d"); s == "failed" {
			if i != jobs.MaxAttempts {
				t.Fatalf("failed after %d attempts", i)
			}
			break
		}
	}
	if s, attempts, code := state(t, pool, "d"); s != "failed" || attempts != jobs.MaxAttempts || code != "boom" {
		t.Fatalf("after exhaustion: %s %d %s", s, attempts, code)
	}
}

func TestAbandonedLeasesExhaustAttempts(t *testing.T) {
	pool := pgtest.New(t)
	c := &clock{t: time.Now().UTC()}
	q := jobs.New(pool, c.now)
	ctx := context.Background()
	enqueue(t, pool, "crash", c.now())
	for range jobs.MaxAttempts + 2 {
		if _, err := q.Claim(ctx, "test", time.Second); err != nil {
			t.Fatal(err)
		}
		c.advance(time.Second)
	}
	if s, _, code := state(t, pool, "crash"); s != "failed" || code != "attempts_exhausted" {
		t.Fatalf("crash-looping job not failed: %s %s", s, code)
	}
}

func TestBackoffIsBounded(t *testing.T) {
	if jobs.Backoff(1) != 5*time.Second || jobs.Backoff(2) != 10*time.Second || jobs.Backoff(100) != 10*time.Minute {
		t.Fatal("unexpected backoff schedule")
	}
}
