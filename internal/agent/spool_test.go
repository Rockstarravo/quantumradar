package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

func manyObservations(n int) []contracts.Observation {
	out := make([]contracts.Observation, n)
	for i := range out {
		out[i] = observation(fmt.Sprintf("loc-%06d", i))
	}
	return out
}

func openSpool(t *testing.T, state *State, limit int64, now func() time.Time) *Spool {
	t.Helper()
	sp, err := state.Spool(limit, now)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func sealed(t *testing.T, e *env, scanID string) bool {
	t.Helper()
	st, err := e.store.GetScan(context.Background(), scanID)
	return err == nil && st.State == "sealed"
}

func entryIDs(t *testing.T, sp *Spool) []string {
	t.Helper()
	entries, err := sp.Entries()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range entries {
		ids = append(ids, e.ScanID)
	}
	return ids
}

func TestSpoolResumesAfterARestartWithoutResendingAcknowledgedSteps(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)
	scan := scanOf(t, manyObservations(2*contracts.MaxBatchObservations+1)) // three batches
	if err := sp.Put(scan); err != nil {
		t.Fatal(err)
	}
	if held, err := sp.Holds(assetID, scopeID, 1); err != nil || !held {
		t.Fatalf("spool holds the scope: %v %v", held, err)
	}
	// The server stops answering after start and the first batch.
	c.t.retry.Attempts = 2
	e.faults.queue("/batches/1", "503", "503")
	if _, err := c.Drain(context.Background(), sp); !errors.Is(err, ErrGaveUp) {
		t.Fatalf("drain during an outage: %v", err)
	}
	if ids := entryIDs(t, sp); !slices.Equal(ids, []string{scan.ID}) || sealed(t, e, scan.ID) {
		t.Fatalf("scan must stay spooled and unsealed: %v", ids)
	}

	// Restart: a new client and spool over the same state directory.
	reopened, err := OpenState(filepath.Dir(sp.dir))
	if err != nil {
		t.Fatal(err)
	}
	sp = openSpool(t, reopened, DefaultSpoolLimit, e.clock.now)
	c2, err := NewClient(reopened, e.collector.URL, e.pki.RootPool, "0.1.0", e.retry, e.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	before := len(e.faults.seen)
	res, err := c2.Drain(context.Background(), sp)
	if err != nil || !slices.Equal(res.Delivered, []string{scan.ID}) || len(res.Discarded) != 0 {
		t.Fatalf("drain after restart: %+v %v", res, err)
	}
	sent := e.faults.seen[before:]
	if len(sent) != 3 || !strings.HasSuffix(sent[0], "/batches/1") || !strings.HasSuffix(sent[2], "/finalization") {
		t.Fatalf("resumed at the wrong step: %v", sent)
	}
	if !sealed(t, e, scan.ID) || len(entryIDs(t, sp)) != 0 {
		t.Fatal("delivered scan must be sealed and removed from the spool")
	}
	if held, _ := sp.Holds(assetID, scopeID, 1); held {
		t.Fatal("a delivered scan no longer holds its scope")
	}
}

func TestSpoolWithLostProgressResendsEverythingAsReplays(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)
	scan := scanOf(t, manyObservations(contracts.MaxBatchObservations+1))
	if err := sp.Put(scan); err != nil {
		t.Fatal(err)
	}
	// The server commits the finalization but the answer is lost, and the
	// retries run out: the collector cannot know the scan was sealed.
	c.t.retry.Attempts = 1
	e.faults.queue("/finalization", "drop")
	if _, err := c.Drain(context.Background(), sp); err == nil {
		t.Fatal("a lost answer with no retries left must fail the drain")
	}
	if !sealed(t, e, scan.ID) {
		t.Fatal("the server sealed the scan")
	}
	if err := os.Remove(filepath.Join(sp.dir, scan.ID, progressFile)); err != nil {
		t.Fatal(err)
	}
	c.t.retry.Attempts = 0
	before := len(e.faults.seen)
	res, err := c.Drain(context.Background(), sp)
	if err != nil || !slices.Equal(res.Delivered, []string{scan.ID}) {
		t.Fatalf("replayed drain: %+v %v", res, err)
	}
	if n := len(e.faults.seen) - before; n != 4 {
		t.Fatalf("expected start, two batches and finalization to be resent, got %d requests", n)
	}
}

func TestSpoolDeliversOldestFirstAndPreservesBytes(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)
	older, newer := scanOf(t, manyObservations(2)), scanOf(t, manyObservations(1))
	// Spooled out of name order so that sorting by ID alone would be wrong.
	if older.ID < newer.ID {
		older.ID, newer.ID = newer.ID, older.ID
	}
	if err := sp.Put(older); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(time.Second)
	if err := sp.Put(newer); err != nil {
		t.Fatal(err)
	}
	if ids := entryIDs(t, sp); !slices.Equal(ids, []string{older.ID, newer.ID}) {
		t.Fatalf("entries %v", ids)
	}
	before := len(e.faults.seen)
	res, err := c.Drain(context.Background(), sp)
	if err != nil || !slices.Equal(res.Delivered, []string{older.ID, newer.ID}) {
		t.Fatalf("drain: %+v %v", res, err)
	}
	sent := e.faults.seen[before:]
	if len(sent) != 6 || !strings.Contains(sent[0], older.ID) || !strings.HasSuffix(sent[2], older.ID+"/finalization") ||
		!strings.Contains(sent[3], newer.ID) {
		t.Fatalf("delivery order %v", sent)
	}
	// What the spool sent is exactly what a direct upload sends: resending
	// it directly is a replay, not a conflict.
	if err := c.Upload(context.Background(), older); err != nil {
		t.Fatalf("direct resend of a spooled scan: %v", err)
	}
}

func TestSpoolLimitRefusesWithoutStoring(t *testing.T) {
	e := newEnv(t)
	state, _ := e.enrolled(t)
	scan := scanOf(t, manyObservations(3))
	steps, err := encodeSteps(scan)
	if err != nil {
		t.Fatal(err)
	}
	var size int64
	for _, s := range steps {
		size += int64(len(s))
	}
	// Room for the bodies but not the metadata.
	sp := openSpool(t, state, size, e.clock.now)
	if err := sp.Put(scan); !errors.Is(err, ErrSpoolFull) {
		t.Fatalf("over the limit: %v", err)
	}
	if used, err := sp.Bytes(); err != nil || used != 0 || len(entryIDs(t, sp)) != 0 {
		t.Fatalf("a refused scan must leave nothing: %d %v", used, err)
	}
	if full, err := sp.Full(); err != nil || full {
		t.Fatalf("empty spool reported full: %v", err)
	}
	sp = openSpool(t, state, size+4<<10, e.clock.now)
	if err := sp.Put(scan); err != nil {
		t.Fatal(err)
	}
	used, err := sp.Bytes()
	if err != nil || used <= size || used > size+4<<10 {
		t.Fatalf("spool bytes %d", used)
	}
	if err := sp.Put(scan); err == nil {
		t.Fatal("the same scan must not be spooled twice")
	}
	sp = openSpool(t, state, used, e.clock.now)
	if full, err := sp.Full(); err != nil || !full {
		t.Fatalf("a spool at its limit is full: %v", err)
	}
	if _, err := state.Spool(0, e.clock.now); err == nil {
		t.Fatal("a zero limit must be refused")
	}
}

func TestSpoolDiscardsOnlyWhatCanNeverBeAcceptedAndKeepsGoing(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)

	// 1. Delivered once, then spooled again with different content under
	//    the same ID: the server refuses it for good.
	first := scanOf(t, manyObservations(2))
	if err := c.Upload(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	changed := first
	changed.Observations = manyObservations(1)
	// 2. A damaged step file.
	damaged := scanOf(t, manyObservations(1))
	// 3. A scan that is fine and must still be delivered behind the others.
	good := scanOf(t, manyObservations(1))
	for _, s := range []Scan{changed, damaged, good} {
		if err := sp.Put(s); err != nil {
			t.Fatal(err)
		}
		e.clock.advance(time.Second)
	}
	if err := os.WriteFile(filepath.Join(sp.dir, damaged.ID, stepName(1)), []byte(`{"observations":[{}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := c.Drain(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	want := []Discard{{ScanID: changed.ID, Reason: "operation_identity_reused"}, {ScanID: damaged.ID, Reason: "damaged"}}
	if !slices.Equal(res.Discarded, want) || !slices.Equal(res.Delivered, []string{good.ID}) || len(entryIDs(t, sp)) != 0 {
		t.Fatalf("drain %+v", res)
	}
	if sealed(t, e, damaged.ID) {
		t.Fatal("a damaged scan must not be finalized")
	}
}

func TestSpoolDiscardsExpiredScansWithoutSending(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)
	scan := scanOf(t, manyObservations(1))
	if err := sp.Put(scan); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(SpoolRetention + time.Minute)
	before := len(e.faults.seen)
	res, err := c.Drain(context.Background(), sp)
	if err != nil || !slices.Equal(res.Discarded, []Discard{{ScanID: scan.ID, Reason: "expired"}}) || len(res.Delivered) != 0 {
		t.Fatalf("drain %+v %v", res, err)
	}
	if len(e.faults.seen) != before {
		t.Fatal("an expired scan must not be sent")
	}
}

func TestSpoolDiscardsScansOfAnUnassignedAsset(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)
	scan := scanOf(t, manyObservations(1))
	if err := sp.Put(scan); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.UnassignCollector(context.Background(), admin, c.CollectorID(), assetID); err != nil {
		t.Fatal(err)
	}
	res, err := c.Drain(context.Background(), sp)
	if err != nil || !slices.Equal(res.Discarded, []Discard{{ScanID: scan.ID, Reason: "asset_not_assigned"}}) {
		t.Fatalf("drain %+v %v", res, err)
	}
}

func TestSpoolKeepsEverythingWhenTheCollectorIsRejected(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)
	a, b := scanOf(t, manyObservations(1)), scanOf(t, manyObservations(1))
	for _, s := range []Scan{a, b} {
		if err := sp.Put(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.store.SetCollectorStatus(context.Background(), admin, c.CollectorID(), "revoked"); err != nil {
		t.Fatal(err)
	}
	res, err := c.Drain(context.Background(), sp)
	if !errors.Is(err, ErrRejected) || len(res.Delivered)+len(res.Discarded) != 0 || len(entryIDs(t, sp)) != 2 {
		t.Fatalf("drain of a revoked collector: %+v %v", res, err)
	}
}

func TestSpoolRefusesUnsafeFilesAndClearsHalfWrittenEntries(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)

	// An interrupted Put leaves a hidden directory; reopening removes it.
	leftover := filepath.Join(sp.dir, ".tmp-interrupted")
	if err := os.Mkdir(leftover, 0o700); err != nil {
		t.Fatal(err)
	}
	sp = openSpool(t, state, DefaultSpoolLimit, e.clock.now)
	if _, err := os.Lstat(leftover); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("half-written entry survived reopening")
	}

	// A step swapped for a link, and metadata made readable by others.
	linked, exposed := scanOf(t, manyObservations(1)), scanOf(t, manyObservations(1))
	for _, s := range []Scan{linked, exposed} {
		if err := sp.Put(s); err != nil {
			t.Fatal(err)
		}
	}
	// The link points at a private copy of the step's own bytes: only the
	// refusal to follow links stops it from being sent.
	step := filepath.Join(sp.dir, linked.ID, stepName(0))
	outside := filepath.Join(t.TempDir(), "start.json")
	if err := os.WriteFile(outside, mustReadFile(t, step), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(step); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, step); err != nil {
		t.Fatal(err)
	}
	// A Put still in progress is hidden and must be left alone.
	inflight := filepath.Join(sp.dir, ".tmp-inflight")
	if err := os.Mkdir(inflight, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(sp.dir, exposed.ID, metaFile), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := c.Drain(context.Background(), sp)
	if err != nil || len(res.Delivered) != 0 || len(res.Discarded) != 2 {
		t.Fatalf("unsafe entries must be discarded, not sent: %+v %v", res, err)
	}
	for _, d := range res.Discarded {
		if d.Reason != "damaged" {
			t.Fatalf("discard %+v", d)
		}
	}
	if _, err := os.Lstat(inflight); err != nil {
		t.Fatal("a Put in progress was disturbed")
	}

	// The spool directory itself must be private.
	if err := os.Chmod(sp.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := state.Spool(DefaultSpoolLimit, e.clock.now); err == nil {
		t.Fatal("a spool directory others can read must be refused")
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSpoolRejectsDamagedEntriesBeforeSendingAndAnImpossibleProgressMarker(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)
	badStart, badBatch, altered, short, overrun := scanOf(t, manyObservations(1)), scanOf(t, manyObservations(1)),
		scanOf(t, manyObservations(1)), scanOf(t, manyObservations(1)), scanOf(t, manyObservations(1))
	for _, s := range []Scan{badStart, badBatch, altered, short, overrun} {
		if err := sp.Put(s); err != nil {
			t.Fatal(err)
		}
		e.clock.advance(time.Second)
	}
	// Invalid bodies are refused even when their digest matches.
	forge(t, sp, badStart.ID, 0, []byte(`{"assetId":"x"}`))
	forge(t, sp, badBatch.ID, 1, []byte(`{"observations":[{}]}`))
	// One changed character in a locator still parses, but delivering it
	// would make the real artifact look removed.
	batch := filepath.Join(sp.dir, altered.ID, stepName(1))
	data, err := os.ReadFile(batch)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(data, []byte(`"locator":"`)) + len(`"locator":"`)
	data[i] ^= 1
	if _, _, err := contracts.DecodeBatch(data); err != nil {
		t.Fatalf("the altered batch must still be valid: %v", err)
	}
	if err := os.WriteFile(batch, data, 0o600); err != nil {
		t.Fatal(err)
	}
	// Metadata that lists fewer digests than steps is damaged too.
	metaPath := filepath.Join(sp.dir, short.ID, metaFile)
	var m map[string]any
	if data, err := os.ReadFile(metaPath); err != nil || json.Unmarshal(data, &m) != nil {
		t.Fatalf("meta: %v", err)
	}
	m["digests"] = m["digests"].([]any)[:1]
	if data, err := json.Marshal(m); err != nil || os.WriteFile(metaPath, data, 0o600) != nil {
		t.Fatal("rewrite meta")
	}
	// A marker past the last step must not count as delivered.
	if err := os.WriteFile(filepath.Join(sp.dir, overrun.ID, progressFile), []byte("99"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := c.Drain(context.Background(), sp)
	if err != nil || !slices.Equal(res.Discarded, []Discard{
		// Unreadable metadata lists first, with no spooling time.
		{ScanID: short.ID, Reason: "damaged"},
		{ScanID: badStart.ID, Reason: "damaged"}, {ScanID: badBatch.ID, Reason: "damaged"},
		{ScanID: altered.ID, Reason: "damaged"}}) ||
		!slices.Equal(res.Delivered, []string{overrun.ID}) {
		t.Fatalf("drain %+v %v", res, err)
	}
	if !sealed(t, e, overrun.ID) {
		t.Fatal("a scan reported delivered must be sealed on the server")
	}
	// Nothing of a damaged entry was sent, not even its start.
	if _, err := e.store.GetScan(context.Background(), altered.ID); err == nil {
		t.Fatal("a damaged entry opened a scan on the server")
	}
}

// forge replaces a step and records its digest, as a matching write of
// both files would.
func forge(t *testing.T, sp *Spool, scanID string, step int, body []byte) {
	t.Helper()
	m, err := sp.readMeta(scanID)
	if err != nil {
		t.Fatal(err)
	}
	m.Digests[step] = stepDigest(body)
	meta, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{stepName(step): body, metaFile: meta} {
		if err := os.WriteFile(filepath.Join(sp.dir, scanID, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSpoolTreatsClientErrorsAsFinalAndServerErrorsAsTransient(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	sp := openSpool(t, state, DefaultSpoolLimit, e.clock.now)
	scan := scanOf(t, manyObservations(1))
	if err := sp.Put(scan); err != nil {
		t.Fatal(err)
	}
	e.faults.queue("/scans/"+scan.ID, "500")
	if _, err := c.Drain(context.Background(), sp); err == nil || len(entryIDs(t, sp)) != 1 {
		t.Fatalf("a server error must keep the scan: %v", err)
	}
	e.faults.queue("/scans/"+scan.ID, "400")
	res, err := c.Drain(context.Background(), sp)
	if err != nil || !slices.Equal(res.Discarded, []Discard{{ScanID: scan.ID, Reason: "invalid_request"}}) {
		t.Fatalf("a refused request is final: %+v %v", res, err)
	}
}

func TestTerminalReasonsAreNeverEmpty(t *testing.T) {
	// Drain treats an empty reason as a delivery, so a final refusal
	// without a code must still name one.
	if reason, ok := terminal(&StatusError{Status: http.StatusNotFound}); !ok || reason != "unknown" {
		t.Fatalf("%q %v", reason, ok)
	}
	if _, ok := terminal(&StatusError{Status: http.StatusBadGateway, Code: "x"}); ok {
		t.Fatal("a server error is not final")
	}
}
