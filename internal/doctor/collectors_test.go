package doctor

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

// seedCollector adds an active collector assigned to a host of that name
// ("" for none), with the given heartbeat age (negative for never), backlog
// and spool size.
func seedCollector(t *testing.T, pool *pgxpool.Pool, now time.Time, n int, host string, heard time.Duration, waiting *int, oldest time.Duration, spool int64) string {
	t.Helper()
	ctx := context.Background()
	id := fmt.Sprintf("%08x-0000-4000-8000-000000000000", n)
	var heartbeat, oldestAt any
	if heard >= 0 {
		heartbeat = now.Add(-heard)
	}
	if waiting != nil && *waiting > 0 {
		oldestAt = now.Add(-oldest)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO collector (id, status, version, last_heartbeat, scans_waiting, oldest_waiting_at, spool_bytes, created_at)
		VALUES ($1, 'active', '1', $2, $3, $4, $5, $6)`, id, heartbeat, waiting, oldestAt, spool, now.Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if host != "" {
		asset := fmt.Sprintf("%08x-0000-4000-8000-0000000000aa", n)
		if _, err := pool.Exec(ctx, `INSERT INTO asset (id, kind, namespace, external_identity, display_handle, created_at)
			VALUES ($1, 'host', 'test', $2, $2, $3)`, asset, host, now); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO collector_assignment (collector_id, asset_id, valid_from) VALUES ($1, $2, $3)`,
			id, asset, now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func ip(n int) *int { return &n }

func messages(checks []Check) string {
	var b strings.Builder
	for _, c := range checks {
		fmt.Fprintf(&b, "%s %s %s [%s]\n", c.Area, c.Status, c.Message, c.Link)
	}
	return b.String()
}

func TestCollectorWarningsNameTheHosts(t *testing.T) {
	pool := pgtest.New(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	day := 24 * time.Hour
	// The expiry boundary: five days and a minute warns; 4 days 23 hours
	// does not.
	seedCollector(t, pool, now, 1, "web-1", time.Minute, ip(3), 5*day+time.Minute, 1<<20)
	seedCollector(t, pool, now, 2, "web-2", time.Minute, ip(1), 4*day+23*time.Hour, 1<<20)
	// The spool boundary: 80% of 256 MiB is 214748364 bytes; one more warns.
	seedCollector(t, pool, now, 3, "db-1", time.Minute, ip(0), 0, 214748365)
	seedCollector(t, pool, now, 4, "db-2", time.Minute, ip(0), 0, 214748364)
	dropped := seedCollector(t, pool, now, 5, "mail", time.Minute, ip(0), 0, 0)
	if _, err := pool.Exec(ctx, `INSERT INTO collector_drop (collector_id, reported_at, dropped, expired, damaged, refused)
		VALUES ($1, $2, 2, 2, 0, 0)`, dropped, now.Add(-6*day)); err != nil {
		t.Fatal(err)
	}
	// Dropped more than 7 days ago: no longer warned about.
	old := seedCollector(t, pool, now, 6, "old-drop", time.Minute, ip(0), 0, 0)
	if _, err := pool.Exec(ctx, `INSERT INTO collector_drop (collector_id, reported_at, dropped, expired, damaged, refused)
		VALUES ($1, $2, 1, 0, 0, 1)`, old, now.Add(-7*day-time.Minute)); err != nil {
		t.Fatal(err)
	}
	seedCollector(t, pool, now, 7, "quiet", 25*time.Hour, nil, 0, 0)
	seedCollector(t, pool, now, 8, "slow", 31*time.Minute, nil, 0, 0)
	seedCollector(t, pool, now, 9, "", -1, nil, 0, 0)
	// Suspended on purpose: not warned about, however stale.
	if _, err := pool.Exec(ctx, `INSERT INTO collector (id, status, version, created_at, scans_waiting, oldest_waiting_at)
		VALUES ('0000000a-0000-4000-8000-000000000000', 'suspended', '1', $1, 5, $2)`, now, now.Add(-6*day)); err != nil {
		t.Fatal(err)
	}

	got := messages(collectorChecks(ctx, pool, now))
	want := []string{
		"collectors warn Scans on 1 host expire within 2 days unless they're delivered: web-1. [collectors?state=dropping,offline,late,behind]",
		"collectors warn Waiting scans on 1 host fill over 80% of the collector's space for them; it stops taking new scans when full: db-1. [collectors?state=dropping,offline,late,behind]",
		"collectors warn Scans from 1 host were dropped in the last 7 days, so their findings may be out of date: mail. [collectors?state=dropping]",
		"collectors warn 1 collector not heard from in a day: quiet. [collectors?state=offline]",
		"collectors warn 1 collector not heard from in 30 minutes, two missed runs: slow. [collectors?state=late]",
		"collectors warn 1 collector enrolled but never reported: collector 00000009. [collectors?state=never_connected]",
	}
	if got != strings.Join(want, "\n")+"\n" {
		t.Fatalf("checks:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}

func TestCollectorWarningsListFiveHostsThenCount(t *testing.T) {
	pool := pgtest.New(t)
	now := time.Now().UTC()
	for i := 1; i <= 7; i++ {
		seedCollector(t, pool, now, i, fmt.Sprintf("host-%d", i), 2*time.Hour, nil, 0, 0)
	}
	got := messages(collectorChecks(context.Background(), pool, now))
	if got != "collectors warn 7 collectors not heard from in 30 minutes, two missed runs: host-1, host-2, host-3, host-4, host-5 and 2 more. [collectors?state=late]\n" {
		t.Fatalf("checks: %s", got)
	}
}

func TestCollectorChecksWhenAllIsWell(t *testing.T) {
	pool := pgtest.New(t)
	now := time.Now().UTC()
	if got := messages(collectorChecks(context.Background(), pool, now)); got != "collectors ok none yet; add a host in the console (Fleet) []\n" {
		t.Fatalf("none: %s", got)
	}
	seedCollector(t, pool, now, 1, "web-1", time.Minute, ip(0), 0, 10)
	seedCollector(t, pool, now, 2, "web-2", time.Minute, nil, 0, 0)
	if got := messages(collectorChecks(context.Background(), pool, now)); got != "collectors ok 2 active, all heard from in the last 30 minutes with nothing stuck []\n" {
		t.Fatalf("well: %s", got)
	}
	pool.Close()
	if got := messages(collectorChecks(context.Background(), pool, now)); got != "collectors fail cannot read them []\n" {
		t.Fatalf("closed: %s", got)
	}
}
