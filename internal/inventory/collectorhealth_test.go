package inventory_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

// beat sends a heartbeat with the backlog fields given, as JSON members.
func (f *fixture) beat(t *testing.T, collectorID, backlog string) {
	t.Helper()
	body := `{"version":"0.3.0","capabilities":["x509:1"],"spoolBytes":2048,"lastScanId":null`
	if backlog != "" {
		body += "," + backlog
	}
	if _, err := f.store.Heartbeat(context.Background(), collectorID, []byte(body+"}")); err != nil {
		t.Fatalf("heartbeat %s: %v", backlog, err)
	}
}

func (f *fixture) collector(t *testing.T, id string) inventory.Collector {
	t.Helper()
	page, err := f.store.ListCollectors(context.Background(), "", inventory.MaxPageSize, nil)
	must(t, err)
	for _, c := range page.Items {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("collector %s not listed", id)
	return inventory.Collector{}
}

func TestHeartbeatStoresTheBacklog(t *testing.T) {
	f := setup(t)
	id, _ := f.enroll(t, hostAsset)
	if c := f.collector(t, id); c.State != "never_connected" || c.ScansWaiting != nil || c.SpoolBytes != nil {
		t.Fatalf("enrolled: %+v", c)
	}

	// Three scans waiting, the oldest saved two hours ago: Behind.
	oldest := f.clock.now().Add(-2 * time.Hour).Format(time.RFC3339)
	f.beat(t, id, fmt.Sprintf(`"scansWaiting":3,"oldestWaitingAt":%q,"scansDropped":{"count":0,"reasons":[]},"lastError":"unavailable"`, oldest))
	c := f.collector(t, id)
	if c.State != "behind" || *c.ScansWaiting != 3 || *c.OldestWaitingAt != oldest || *c.LastError != "unavailable" || *c.SpoolBytes != 2048 {
		t.Fatalf("behind: %+v", c)
	}
	// They are delivered: Healthy on the next heartbeat, and the earlier
	// error and time are cleared.
	f.beat(t, id, `"scansWaiting":0,"scansDropped":{"count":0,"reasons":[]}`)
	c = f.collector(t, id)
	if c.State != "healthy" || *c.ScansWaiting != 0 || c.OldestWaitingAt != nil || c.LastError != nil {
		t.Fatalf("delivered: %+v", c)
	}

	// A heartbeat in the old form is accepted and leaves the backlog unknown.
	f.beat(t, id, `"scansWaiting":4,"oldestWaitingAt":"2026-01-01T00:00:00Z"`)
	f.beat(t, id, "")
	c = f.collector(t, id)
	if c.State != "healthy" || c.ScansWaiting != nil || c.OldestWaitingAt != nil || c.Version != "0.3.0" {
		t.Fatalf("old form: %+v", c)
	}

	// A host whose clock runs ahead reports a future time: stored as now.
	f.beat(t, id, fmt.Sprintf(`"scansWaiting":1,"oldestWaitingAt":%q`, f.clock.now().Add(time.Hour).Format(time.RFC3339)))
	if c = f.collector(t, id); *c.OldestWaitingAt != f.clock.now().Truncate(time.Microsecond).Format(time.RFC3339Nano) {
		t.Fatalf("future time: %s at %s", *c.OldestWaitingAt, f.clock.now())
	}
}

func TestDroppedScansAreCountedForSevenDays(t *testing.T) {
	f := setup(t)
	id, _ := f.enroll(t, hostAsset)
	f.beat(t, id, `"scansWaiting":0,"scansDropped":{"count":3,"reasons":["expired","expired","damaged"]}`)
	// More dropped than listed: the rest are counted without a reason.
	f.clock.advance(time.Hour)
	f.beat(t, id, `"scansWaiting":0,"scansDropped":{"count":25,"reasons":["refused"]}`)
	c := f.collector(t, id)
	if c.State != "dropping" || c.ScansDropped != (inventory.DroppedScans{Dropped: 28, Expired: 2, Damaged: 1, Refused: 1}) {
		t.Fatalf("dropping: %+v", c)
	}
	// A heartbeat with nothing dropped adds nothing.
	f.beat(t, id, `"scansWaiting":0,"scansDropped":{"count":0,"reasons":[]}`)
	var rows int
	must(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM collector_drop`).Scan(&rows))
	if rows != 2 {
		t.Fatalf("%d drop rows", rows)
	}
	// Seven days after the first report it no longer counts; the second
	// still does until seven days after it.
	f.clock.advance(7*24*time.Hour - time.Hour)
	if c = f.collector(t, id); c.ScansDropped.Dropped != 25 || c.State != "dropping" {
		t.Fatalf("after 7 days: %+v", c)
	}
	f.clock.advance(time.Hour)
	f.beat(t, id, `"scansWaiting":0`)
	if c = f.collector(t, id); c.ScansDropped.Dropped != 0 || c.State != "healthy" {
		t.Fatalf("after the window: %+v", c)
	}
	// The next report removes reports older than the window.
	f.beat(t, id, `"scansDropped":{"count":1,"reasons":["expired"]}`)
	must(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM collector_drop`).Scan(&rows))
	if rows != 1 {
		t.Fatalf("%d drop rows after pruning", rows)
	}
}

func TestCollectorStatesFollowTheSharedRule(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	// The database keeps microseconds; a clock on one makes the boundaries exact.
	f.clock.mu.Lock()
	f.clock.t = f.clock.t.Truncate(time.Microsecond)
	f.clock.mu.Unlock()
	id, _ := f.enroll(t, hostAsset)
	f.beat(t, id, `"scansWaiting":0`)
	steps := []struct {
		advance time.Duration
		want    string
	}{
		{30 * time.Minute, "healthy"},
		{time.Microsecond, "late"},
		{24*time.Hour - 30*time.Minute - time.Microsecond, "late"},
		{time.Microsecond, "offline"},
	}
	for _, s := range steps {
		f.clock.advance(s.advance)
		if c := f.collector(t, id); c.State != s.want {
			t.Fatalf("after %v: %s, want %s", s.advance, c.State, s.want)
		}
	}
	f.beat(t, id, `"lastError":"rejected"`)
	if c := f.collector(t, id); c.State != "refused" {
		t.Fatalf("rejected: %s", c.State)
	}
	f.beat(t, id, "")
	must(t, f.store.SetCollectorStatus(ctx, admin, id, "suspended"))
	if c := f.collector(t, id); c.State != "refused" {
		t.Fatalf("suspended: %s", c.State)
	}
	must(t, f.store.SetCollectorStatus(ctx, admin, id, "active"))
	if c := f.collector(t, id); c.State != "healthy" {
		t.Fatalf("reactivated: %s", c.State)
	}
}

func TestCollectorFilterAndSummary(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	// Seven collectors: behind, healthy, never connected, late, behind,
	// dropping, healthy, in ID order.
	ids := make([]string, 7)
	for i := range ids {
		ids[i], _ = f.enroll(t, hostAsset)
	}
	ordered := append([]string(nil), ids...)
	slices.Sort(ordered)
	f.beat(t, ordered[3], `"scansWaiting":0`)
	f.clock.advance(time.Hour)
	f.beat(t, ordered[0], `"scansWaiting":2,"oldestWaitingAt":"2026-01-01T00:00:00Z"`)
	f.beat(t, ordered[1], `"scansWaiting":0`)
	f.beat(t, ordered[4], `"scansWaiting":1`)
	f.beat(t, ordered[5], `"scansDropped":{"count":1,"reasons":["expired"]}`)
	f.beat(t, ordered[6], "")

	sum, err := f.store.SummarizeCollectors(ctx)
	must(t, err)
	if sum.Total != 7 || sum.Attention != 5 || sum.ByState["behind"] != 2 || sum.ByState["healthy"] != 2 || sum.ByState["late"] != 1 ||
		sum.ByState["dropping"] != 1 || sum.ByState["never_connected"] != 1 || sum.ByState["offline"] != 0 || sum.ByState["refused"] != 0 ||
		len(sum.ByState) != 7 {
		t.Fatalf("summary %+v", sum)
	}

	list := func(raw, cursor string, limit int) ([]string, *string) {
		t.Helper()
		states, err := inventory.ParseCollectorStates(raw)
		must(t, err)
		page, err := f.store.ListCollectors(ctx, cursor, limit, states)
		must(t, err)
		var got []string
		for _, c := range page.Items {
			got = append(got, c.ID)
		}
		return got, page.NextCursor
	}
	got, next := list("attention", "", 2)
	if strings.Join(got, ",") != ordered[0]+","+ordered[2] || next == nil {
		t.Fatalf("attention page 1: %v", got)
	}
	got, next = list("attention", *next, 2)
	if strings.Join(got, ",") != ordered[3]+","+ordered[4] || next == nil {
		t.Fatalf("attention page 2: %v", got)
	}
	got, next = list("attention", *next, 2)
	if strings.Join(got, ",") != ordered[5] || next != nil {
		t.Fatalf("attention page 3: %v %v", got, next)
	}
	if got, _ = list("behind,late", "", 10); strings.Join(got, ",") != ordered[0]+","+ordered[3]+","+ordered[4] {
		t.Fatalf("behind,late: %v", got)
	}
	if got, _ = list("offline", "", 10); len(got) != 0 {
		t.Fatalf("offline: %v", got)
	}
	if got, _ = list("", "", 10); len(got) != 7 {
		t.Fatalf("all: %v", got)
	}
	for _, bad := range []string{"online", "behind,", ",", "Behind", "behind,behind,behind,behind,behind,behind,behind,behind",
		strings.Repeat("a", 201)} {
		if _, err := inventory.ParseCollectorStates(bad); err == nil {
			t.Errorf("accepted filter %q", bad)
		} else {
			wantCode(t, err, inventory.KindInvalid, "invalid_filter")
		}
	}
}

// The filter reads collectors in batches; a page needing more than one
// batch to fill still comes back whole and in order.
func TestCollectorFilterReadsPastABatch(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	_, err := f.pool.Exec(ctx, `INSERT INTO collector (id, status, version, created_at, last_heartbeat)
		SELECT ('00000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid, 'active', '1', $1, $1 FROM generate_series(1, 1200) n`,
		f.clock.now())
	must(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE collector SET scans_waiting = 1 WHERE id IN
		('00000000-0000-4000-8000-000000000002', '00000000-0000-4000-8000-0000000004b0')`)
	must(t, err)
	states, _ := inventory.ParseCollectorStates("behind")
	page, err := f.store.ListCollectors(ctx, "", 50, states)
	must(t, err)
	if len(page.Items) != 2 || page.Items[1].ID != "00000000-0000-4000-8000-0000000004b0" || page.NextCursor != nil {
		t.Fatalf("page %+v", page)
	}
	sum, err := f.store.SummarizeCollectors(ctx)
	must(t, err)
	if sum.Total != 1200 || sum.ByState["behind"] != 2 || sum.ByState["healthy"] != 1198 {
		t.Fatalf("summary %+v", sum.ByState)
	}
}

func TestCollectorHealthColumnsRefuseWhatTheContractRefuses(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	id, _ := f.enroll(t, hostAsset)
	for _, stmt := range []string{
		`UPDATE collector SET scans_waiting = -1 WHERE id = $1`,
		`UPDATE collector SET scans_waiting = 1000001 WHERE id = $1`,
		`UPDATE collector SET scans_waiting = 0, oldest_waiting_at = now() WHERE id = $1`,
		`UPDATE collector SET last_error = '/etc/passwd' WHERE id = $1`,
		`INSERT INTO collector_drop VALUES ($1, now(), 0, 0, 0, 0)`,
		`INSERT INTO collector_drop VALUES ($1, now(), 1, 1, 1, 0)`,
		`INSERT INTO collector_drop VALUES ($1, now(), 2, -1, 0, 0)`,
	} {
		if _, err := f.pool.Exec(ctx, stmt, id); err == nil || !strings.Contains(err.Error(), "check constraint") {
			t.Errorf("%s: %v", stmt, err)
		}
	}
}
