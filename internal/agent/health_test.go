package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func discards(reasons ...string) []Discard {
	out := make([]Discard, len(reasons))
	for i, r := range reasons {
		out[i] = Discard{ScanID: "s", Reason: r}
	}
	return out
}

func TestDropReasons(t *testing.T) {
	for in, want := range map[string]string{"expired": "expired", "damaged": "damaged", "asset_not_assigned": "refused",
		"scope_revision_conflict": "refused", "unknown": "refused"} {
		if got := DropReason(Discard{Reason: in}); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestDroppedScansStayUntilAcknowledged(t *testing.T) {
	s := newState(t)
	if r, err := s.PendingDrops(); err != nil || r.Count != 0 || len(r.Reasons) != 0 {
		t.Fatalf("empty: %+v %v", r, err)
	}
	if err := s.RecordDrops(nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDrops(discards("expired", "damaged", "asset_not_assigned")); err != nil {
		t.Fatal(err)
	}
	report, err := s.PendingDrops()
	if err != nil || report.Count != 3 || !slices.Equal(report.Reasons, []string{"expired", "damaged", "refused"}) {
		t.Fatalf("report: %+v %v", report, err)
	}
	// A drop recorded after the report was read is kept for the next one.
	if err := s.RecordDrops(discards("expired")); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeDrops(report); err != nil {
		t.Fatal(err)
	}
	next, _ := s.PendingDrops()
	if next.Count != 1 || !slices.Equal(next.Reasons, []string{"expired"}) {
		t.Fatalf("after acknowledging: %+v", next)
	}
	// Acknowledging nothing changes nothing; acknowledging the rest empties
	// the log and removes its file.
	if err := s.AcknowledgeDrops(DropReport{}); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeDrops(next); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.path(dropFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("log kept: %v", err)
	}
	if r, _ := s.PendingDrops(); r.Count != 0 {
		t.Fatalf("not emptied: %+v", r)
	}
}

func TestDroppedScansListTwentyAndCountTheRest(t *testing.T) {
	s := newState(t)
	var many []string
	for i := range 25 {
		many = append(many, []string{"expired", "damaged"}[i%2])
	}
	if err := s.RecordDrops(discards(many...)); err != nil {
		t.Fatal(err)
	}
	report, _ := s.PendingDrops()
	if report.Count != 25 || len(report.Reasons) != 20 || report.kept != 25 {
		t.Fatalf("report %+v", report)
	}
	// The heartbeat carries all 25: acknowledging it forgets all of them.
	if err := s.AcknowledgeDrops(report); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.PendingDrops(); r.Count != 0 {
		t.Fatalf("left %+v", r)
	}
	// Past the kept bound, drops are counted without a reason.
	for range 3 {
		if err := s.RecordDrops(discards(slices.Repeat([]string{"expired"}, 400)...)); err != nil {
			t.Fatal(err)
		}
	}
	if l := s.readDrops(); l.Count != 1200 || len(l.Reasons) != maxDropsKept {
		t.Fatalf("bounded log %d %d", l.Count, len(l.Reasons))
	}
}

func TestADamagedDropLogStartsOver(t *testing.T) {
	s := newState(t)
	for _, body := range []string{"{", `{"count":-1,"reasons":[]}`, `{"count":1,"reasons":["expired","expired"]}`,
		`{"count":1,"reasons":["/etc/passwd"]}`} {
		if err := s.writePrivate(dropFile, []byte(body)); err != nil {
			t.Fatal(err)
		}
		if r, err := s.PendingDrops(); err != nil || r.Count != 0 {
			t.Fatalf("%s: %+v %v", body, r, err)
		}
	}
	// A log others can read is not trusted either.
	if err := os.Chmod(s.path(dropFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.PendingDrops(); r.Count != 0 {
		t.Fatalf("readable log used: %+v", r)
	}
}

func TestDropLogNeedsItsLock(t *testing.T) {
	s := newState(t)
	// A directory where the lock file belongs makes every use fail.
	if err := os.Mkdir(s.path(dropLockFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDrops(discards("expired")); err == nil {
		t.Fatal("recorded without the lock")
	}
	if _, err := s.PendingDrops(); err == nil {
		t.Fatal("read without the lock")
	}
	if err := s.AcknowledgeDrops(DropReport{Count: 1}); err == nil {
		t.Fatal("acknowledged without the lock")
	}
}

func TestBacklogCountsWaitingScans(t *testing.T) {
	s := newState(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	at := now
	sp, err := s.Spool(DefaultSpoolLimit, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	if n, oldest, err := sp.Backlog(); err != nil || n != 0 || !oldest.IsZero() {
		t.Fatalf("empty: %d %v %v", n, oldest, err)
	}
	for _, age := range []time.Duration{2 * time.Hour, time.Hour, 3 * time.Hour} {
		at = now.Add(-age)
		if err := sp.Put(scanOf(t, nil)); err != nil {
			t.Fatal(err)
		}
	}
	// A damaged entry counts as waiting but has no time.
	if err := os.Mkdir(filepath.Join(sp.dir, "not-a-scan"), 0o700); err != nil {
		t.Fatal(err)
	}
	n, oldest, err := sp.Backlog()
	if err != nil || n != 4 || !oldest.Equal(now.Add(-3*time.Hour)) {
		t.Fatalf("backlog: %d %v %v", n, oldest, err)
	}
	if err := os.Chmod(sp.dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sp.dir, 0o700) })
	if os.Geteuid() != 0 {
		if _, _, err := sp.Backlog(); err == nil {
			t.Fatal("unreadable spool read")
		}
	}
}

func TestDrainRecordsEachDropBeforeRemovingIt(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	now := e.clock.now()
	at := now.Add(-SpoolRetention - time.Hour)
	sp, err := state.Spool(DefaultSpoolLimit, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Put(scanOf(t, nil)); err != nil {
		t.Fatal(err)
	}
	at = now
	res, err := c.Drain(context.Background(), sp)
	if err != nil || len(res.Discarded) != 1 || res.Discarded[0].Reason != "expired" {
		t.Fatalf("drain: %+v %v", res, err)
	}
	if r, _ := state.PendingDrops(); r.Count != 1 || r.Reasons[0] != "expired" {
		t.Fatalf("not recorded: %+v", r)
	}
	// A drop that cannot be recorded stops the drain and keeps the scan.
	at = now.Add(-SpoolRetention - time.Hour)
	if err := sp.Put(scanOf(t, nil)); err != nil {
		t.Fatal(err)
	}
	at = now
	if err := os.Mkdir(state.path(dropLockFile), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err := os.Remove(state.path(dropLockFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(state.path(dropLockFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Drain(context.Background(), sp); err == nil {
		t.Fatal("drained without recording")
	}
	if n, _, _ := sp.Backlog(); n != 1 {
		t.Fatalf("scan removed unrecorded: %d left", n)
	}
}

func TestHeartbeatCarriesTheBacklog(t *testing.T) {
	e := newEnv(t)
	_, c := e.enrolled(t)
	oldest := e.clock.now().Add(-time.Hour).UTC().Truncate(time.Second)
	h := Health{Capabilities: []string{"x509:1"}, SpoolBytes: 10, Waiting: 2, OldestWaiting: oldest,
		Dropped: DropReport{Count: 3, Reasons: []string{"expired"}}, LastError: "unavailable"}
	legacy, err := c.Heartbeat(context.Background(), h, false)
	if err != nil || legacy {
		t.Fatalf("heartbeat: %v %v", legacy, err)
	}
	var waiting int
	var at time.Time
	var code string
	var dropped int
	if err := e.pool.QueryRow(context.Background(), `SELECT scans_waiting, oldest_waiting_at, last_error,
		(SELECT dropped FROM collector_drop) FROM collector`).Scan(&waiting, &at, &code, &dropped); err != nil {
		t.Fatal(err)
	}
	if waiting != 2 || !at.Equal(oldest) || code != "unavailable" || dropped != 3 {
		t.Fatalf("stored %d %v %s %d", waiting, at, code, dropped)
	}
	// Nothing waiting: no time is sent even if one is set, and no error.
	if _, err := c.Heartbeat(context.Background(), Health{OldestWaiting: oldest}, false); err != nil {
		t.Fatal(err)
	}
}

func TestHeartbeatFallsBackForAnOlderServer(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	// An older server refuses the backlog fields as an invalid request.
	e.faults.queue("/heartbeat", "400")
	legacy, err := c.Heartbeat(context.Background(), Health{Waiting: 1}, false)
	if err != nil || !legacy {
		t.Fatalf("fallback: %v %v", legacy, err)
	}
	var waiting *int
	if err := e.pool.QueryRow(context.Background(), `SELECT scans_waiting FROM collector`).Scan(&waiting); err != nil || waiting != nil {
		t.Fatalf("old form stored a backlog: %v %v", waiting, err)
	}
	// It is noted once, then not again until the server takes the new form.
	if !state.NoteLegacy(true) || state.NoteLegacy(true) {
		t.Fatal("legacy noted more than once")
	}
	if state.NoteLegacy(false) || !state.NoteLegacy(true) {
		t.Fatal("legacy not forgotten once the new form was taken")
	}
	// When the older form is refused too, that refusal is the answer.
	e.faults.queue("/heartbeat", "400", "400")
	if legacy, err := c.Heartbeat(context.Background(), Health{}, false); err == nil || legacy {
		t.Fatalf("both refused: %v %v", legacy, err)
	}
}

func TestHeartbeatOnceDoesNotRetry(t *testing.T) {
	e := newEnv(t)
	_, c := e.enrolled(t)
	e.faults.queue("/heartbeat", "503", "503")
	before := len(e.faults.seen)
	if _, err := c.Heartbeat(context.Background(), Health{}, true); err == nil || !strings.Contains(err.Error(), "gave up after 1 attempts") {
		t.Fatalf("once: %v", err)
	}
	if n := len(e.faults.seen) - before; n != 1 || len(*e.sleeps) != 0 {
		t.Fatalf("%d attempts, slept %v", n, *e.sleeps)
	}
	// The client's own policy is unchanged.
	if c.t.retry.Attempts == 1 {
		t.Fatal("the client was left trying once")
	}
}
