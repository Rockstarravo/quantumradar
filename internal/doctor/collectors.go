package doctor

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/collectorhealth"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

// When doctor warns about scans waiting on hosts: two days before the
// collector would remove them unsent, and once a spool passes 80% of the
// default limit, past which the collector stops taking new scans.
const (
	spoolExpiryWarning = contracts.SpoolRetention - 48*time.Hour
	spoolWarning       = contracts.DefaultSpoolLimit * 8 / 10
	// namesListed is how many hosts a warning names.
	namesListed = 5
)

// collectorFacts is what the collectors check reads about one collector.
type collectorFacts struct {
	name   string
	facts  collectorhealth.Facts
	oldest *time.Time
	spool  *int64
}

// readCollectors reads every collector with its first assigned host's
// name and its drops within the window.
func readCollectors(ctx context.Context, pool *pgxpool.Pool, now time.Time) ([]collectorFacts, error) {
	rows, err := pool.Query(ctx, `SELECT c.id::text, c.status, c.last_heartbeat, c.scans_waiting, c.oldest_waiting_at, c.spool_bytes,
		c.last_error,
		coalesce((SELECT sum(d.dropped) FROM collector_drop d WHERE d.collector_id = c.id AND d.reported_at > $1), 0),
		(SELECT h.display_handle FROM collector_assignment a JOIN asset h ON h.id = a.asset_id
		 WHERE a.collector_id = c.id AND (a.valid_until IS NULL OR a.valid_until > $2) ORDER BY h.display_handle LIMIT 1)
		FROM collector c ORDER BY c.id`, now.Add(-collectorhealth.DropWindow), now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []collectorFacts
	for rows.Next() {
		var c collectorFacts
		var id string
		var waiting *int32
		var host *string
		if err := rows.Scan(&id, &c.facts.Status, &c.facts.Heartbeat, &waiting, &c.oldest, &c.spool, &c.facts.LastError,
			&c.facts.DroppedRecent, &host); err != nil {
			return nil, err
		}
		if waiting != nil {
			w := int64(*waiting)
			c.facts.Waiting = &w
		}
		// A collector assigned to no host is named by its ID.
		c.name = "collector " + id[:8]
		if host != nil {
			c.name = *host
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// names lists up to namesListed hosts, and how many more there are.
func names(list []string) string {
	if len(list) <= namesListed {
		return strings.Join(list, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(list[:namesListed], ", "), len(list)-namesListed)
}

// collectorChecks is the "collectors" check: a warning for each kind of
// trouble, naming the hosts, by collectorhealth's rule, so that it agrees
// with the Collectors page. Suspended and revoked collectors were stopped
// on purpose and are not warned about.
func collectorChecks(ctx context.Context, pool *pgxpool.Pool, now time.Time) []Check {
	all, err := readCollectors(ctx, pool, now)
	if err != nil {
		return []Check{{Area: "collectors", Status: StatusFail, Message: "cannot read them"}}
	}
	var active int
	var expiring, full []string
	byState := map[collectorhealth.State][]string{}
	for _, c := range all {
		if c.facts.Status != "active" {
			continue
		}
		active++
		st := collectorhealth.Of(c.facts, now)
		byState[st] = append(byState[st], c.name)
		if c.oldest != nil && now.Sub(*c.oldest) > spoolExpiryWarning {
			expiring = append(expiring, c.name)
		}
		if c.spool != nil && *c.spool > spoolWarning {
			full = append(full, c.name)
		}
	}
	if active == 0 {
		return []Check{{Area: "collectors", Status: StatusOK, Message: "none yet; add a host in the console (Fleet)"}}
	}
	var out []Check
	warn := func(list []string, filter, format string) {
		if len(list) > 0 {
			out = append(out, Check{Area: "collectors", Status: StatusWarn, Message: fmt.Sprintf(format, len(list), plural(len(list)), names(list)),
				Link: "collectors?state=" + filter})
		}
	}
	warn(expiring, "dropping,offline,late,behind",
		"Scans on %d host%s expire within 2 days unless they're delivered: %s.")
	warn(full, "dropping,offline,late,behind",
		"Waiting scans on %d host%s fill over 80%% of the collector's space for them; it stops taking new scans when full: %s.")
	warn(byState[collectorhealth.Dropping], string(collectorhealth.Dropping),
		"Scans from %d host%s were dropped in the last 7 days, so their findings may be out of date: %s.")
	warn(byState[collectorhealth.Offline], string(collectorhealth.Offline),
		"%d collector%s not heard from in a day: %s.")
	warn(byState[collectorhealth.Late], string(collectorhealth.Late),
		"%d collector%s not heard from in 30 minutes, two missed runs: %s.")
	warn(byState[collectorhealth.NeverConnected], string(collectorhealth.NeverConnected),
		"%d collector%s enrolled but never reported: %s.")
	if len(out) == 0 {
		return []Check{{Area: "collectors", Status: StatusOK, Message: fmt.Sprintf("%s, all heard from in the last 30 minutes with nothing stuck", count(active, "active", "active"))}}
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
