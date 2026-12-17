//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

// age moves a spooled scan's saved time back by d.
func age(t *testing.T, state, scanID string, d time.Duration) {
	t.Helper()
	file := filepath.Join(state, "spool", scanID, "meta.json")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	at, err := time.Parse(time.RFC3339Nano, meta["spooledAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	meta["spooledAt"] = at.Add(-d).Format(time.RFC3339Nano)
	data, _ = json.Marshal(meta)
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *managedEnv) collector(t *testing.T, id string) inventory.Collector {
	t.Helper()
	page, err := e.store.ListCollectors(context.Background(), "", 50, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range page.Items {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("collector %s not listed", id)
	return inventory.Collector{}
}

func TestCheckReportsWhatWaitsAndTellsTheServer(t *testing.T) {
	e := newManagedEnv(t)
	dir, id := e.enrolled(t)
	policy := writePolicy(t, map[string]string{"root": t.TempDir()})
	check := func() (int, string, string) {
		return runCmd("check", "-state", dir, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
	}
	// Before the first run there is no spool; check creates none, and the
	// server hears from the collector.
	if code, out, diag := check(); code != exitOK || !strings.Contains(out, "ok    spool: no scans waiting to be sent") || diag != "" {
		t.Fatalf("no spool: %d %q %q", code, out, diag)
	}
	if _, err := os.Stat(filepath.Join(dir, "spool")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("check made the spool: %v", err)
	}
	if c := e.collector(t, id); c.State != "healthy" || *c.ScansWaiting != 0 {
		t.Fatalf("after the first check: %+v", c)
	}

	state, err := agent.OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(state, 256)
	if err != nil {
		t.Fatal(err)
	}
	first := spooledScan(t, sp, 2)
	spooledScan(t, sp, 3)
	spooledScan(t, sp, 4)
	age(t, dir, first, 2*time.Hour)
	if err := state.RecordDrops([]agent.Discard{{ScanID: "x", Reason: "expired"}, {ScanID: "y", Reason: "asset_not_assigned"}}); err != nil {
		t.Fatal(err)
	}
	code, out, diag := check()
	if code != exitOK || diag != "" || !strings.Contains(out, "warn  spool: 3 scans waiting to be sent, the oldest from ") ||
		!strings.Contains(out, "; the next run sends them\n") ||
		!strings.Contains(out, "warn  spool: 2 scans were removed unsent since the server last heard from this collector (expired 1, refused 1); the console shows them once it does") {
		t.Fatalf("waiting: %d %q %q", code, out, diag)
	}
	// The console now shows what check found, and the drops are not
	// reported twice.
	c := e.collector(t, id)
	if c.State != "dropping" || *c.ScansWaiting != 3 || c.ScansDropped != (inventory.DroppedScans{Dropped: 2, Expired: 1, Refused: 1}) {
		t.Fatalf("after check: %+v", c)
	}
	if r, _ := state.PendingDrops(); r.Count != 0 {
		t.Fatalf("drops kept after the server took them: %+v", r)
	}
	if _, out, _ = check(); strings.Contains(out, "removed unsent") {
		t.Fatalf("drops reported twice: %q", out)
	}

	// Two days before the oldest would be removed, check says when.
	age(t, dir, first, 5*24*time.Hour)
	if _, out, _ = check(); !strings.Contains(out, "; it is removed unsent on ") {
		t.Fatalf("near expiry: %q", out)
	}
	// A damaged entry is waiting but has no time.
	if err := os.RemoveAll(filepath.Join(dir, "spool")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "spool", "damaged"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, out, _ = check(); !strings.Contains(out, "warn  spool: 1 scan waiting to be sent; the next run sends them") {
		t.Fatalf("no time: %q", out)
	}
	// A spool others can open is refused, and nothing is sent.
	if err := os.Chmod(filepath.Join(dir, "spool"), 0o755); err != nil {
		t.Fatal(err)
	}
	before := e.collector(t, id).Heartbeat
	if code, out, _ = check(); code != exitPartial || !strings.Contains(out, "FAIL  spool: the spool folder must be private to this user") {
		t.Fatalf("open spool: %d %q", code, out)
	}
	if after := e.collector(t, id).Heartbeat; *after != *before {
		t.Fatalf("heartbeat sent with an unreadable spool")
	}
}

func TestARunReportsExpiredScansOnce(t *testing.T) {
	e := newManagedEnv(t)
	dir, id := e.enrolled(t)
	state, err := agent.OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(state, 256)
	if err != nil {
		t.Fatal(err)
	}
	// Saved eight days ago, and never delivered.
	old := spooledScan(t, sp, 2)
	age(t, dir, old, 8*24*time.Hour)
	root := t.TempDir()
	code, _, diag := runCmd("managed-scan", "-state", dir, "-server", e.scanURL, "-ca", e.caFile,
		"-asset", managedAsset, "-scope", managedScope, "-revision", "1", "-root", root)
	if code != exitPartial || !strings.Contains(diag, "Discarded spooled scan "+old+": expired") {
		t.Fatalf("run: %d %q", code, diag)
	}
	c := e.collector(t, id)
	if c.State != "dropping" || c.ScansDropped != (inventory.DroppedScans{Dropped: 1, Expired: 1}) || *c.ScansWaiting != 0 || c.LastError != nil {
		t.Fatalf("after the run: %+v", c)
	}
	// The next run has nothing new to report: the count stays at one.
	if code, _, diag := runCmd("managed-scan", "-state", dir, "-server", e.scanURL, "-ca", e.caFile,
		"-asset", managedAsset, "-scope", managedScope, "-revision", "1", "-root", root); code != exitOK {
		t.Fatalf("second run: %d %q", code, diag)
	}
	if c := e.collector(t, id); c.ScansDropped.Dropped != 1 || c.LastScanID == nil {
		t.Fatalf("after the second run: %+v", c)
	}
}

func TestDeferredHeartbeatSaysWhyAndStaysQuiet(t *testing.T) {
	e := newManagedEnv(t)
	dir, id := e.enrolled(t)
	state, err := agent.OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(state, 256)
	if err != nil {
		t.Fatal(err)
	}
	spooledScan(t, sp, 2)
	roots, err := readCABundle(e.caFile)
	if err != nil {
		t.Fatal(err)
	}
	client, err := agent.NewClient(state, e.scanURL, roots, collectorVersion, retryPolicy, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var diag strings.Builder
	heartbeat(context.Background(), client, state, sp, &spoolSummary{deferred: true, lastError: "unavailable"}, &diag)
	c := e.collector(t, id)
	if diag.Len() != 0 || c.State != "behind" || *c.ScansWaiting != 1 || *c.LastError != "unavailable" {
		t.Fatalf("deferred: %q %+v", diag.String(), c)
	}
	// A refused collector, or one that cannot trust the server, sends
	// nothing: a nil client panics if it is used at all.
	for _, code := range []string{"rejected", "server_untrusted"} {
		heartbeat(context.Background(), nil, state, sp, &spoolSummary{deferred: true, lastError: code}, &diag)
	}
	// A stopped run asks nothing more either.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	heartbeat(ctx, nil, state, sp, &spoolSummary{}, &diag)
	// Once delivery failed, a failed heartbeat adds no second report.
	down, err := agent.NewClient(state, "https://127.0.0.1:1", roots, collectorVersion, agent.Retry{Attempts: 1}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	heartbeat(context.Background(), down, state, sp, &spoolSummary{deferred: true, lastError: "unavailable"}, &diag)
	if diag.Len() != 0 {
		t.Fatalf("diagnostics %q", diag.String())
	}
	heartbeat(context.Background(), down, state, sp, &spoolSummary{}, &diag)
	if !strings.HasPrefix(diag.String(), "heartbeat: ") {
		t.Fatalf("a failed heartbeat went unreported: %q", diag.String())
	}
}

func TestFailureCodesMatchTheContract(t *testing.T) {
	cases := map[string]error{
		"rejected":         &agent.RejectedError{Status: 403, Code: "collector_suspended"},
		"server_untrusted": &agent.StatusError{Code: "server_certificate_rejected"},
		"server_refused":   &agent.StatusError{Status: 409, Code: "conflict"},
		"stopped":          context.DeadlineExceeded,
		"spool_full":       fmt.Errorf("put: %w", agent.ErrSpoolFull),
		"unavailable":      fmt.Errorf("%w after 8 attempts", agent.ErrGaveUp),
		"failed":           errors.New("disk on fire"),
	}
	for want, err := range cases {
		if got := failureCode(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
	var sum spoolSummary
	sum.noteRefusal(agent.SkipSpooled)
	if sum.lastError != "" {
		t.Fatalf("a waiting scan is not an error: %q", sum.lastError)
	}
	sum.noteRefusal(agent.SkipSpoolFull)
	sum.failed("unavailable")
	if sum.lastError != "spool_full" {
		t.Fatalf("the first failure is kept: %q", sum.lastError)
	}
}
