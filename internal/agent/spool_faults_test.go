package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func bareSpool(t *testing.T) *Spool {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &Spool{dir: dir, limit: DefaultSpoolLimit, now: time.Now}
}

// TestVanishedSpoolIsReportedNotEmpty removes the spool directory under a
// running collector: every call reports the loss rather than an empty spool.
func TestVanishedSpoolIsReportedNotEmpty(t *testing.T) {
	sp := bareSpool(t)
	if err := os.Remove(sp.dir); err != nil {
		t.Fatal(err)
	}
	if err := sp.Put(scanOf(t, manyObservations(1))); err == nil {
		t.Error("Put stored into a missing spool")
	}
	if _, err := sp.Bytes(); err == nil {
		t.Error("Bytes read a missing spool")
	}
	if _, err := sp.Full(); err == nil {
		t.Error("Full read a missing spool")
	}
	if _, err := sp.Entries(); err == nil {
		t.Error("Entries read a missing spool")
	}
	if _, err := sp.Holds(assetID, scopeID, 1); err == nil {
		t.Error("Holds read a missing spool")
	}
	if _, err := (&Client{}).Drain(context.Background(), sp); err == nil {
		t.Error("Drain read a missing spool")
	}
	if err := sp.remove("00000000-0000-4000-8000-000000000001"); err == nil {
		t.Error("removed an entry that is not there")
	}
	if err := sp.setProgress("00000000-0000-4000-8000-000000000001", 1); err == nil {
		t.Error("recorded progress for an entry that is not there")
	}
}

func TestSpoolRefusesABadScanAndASecondCopy(t *testing.T) {
	sp := bareSpool(t)
	bad := scanOf(t, manyObservations(1))
	bad.ID = "not-a-uuid"
	if err := sp.Put(bad); err == nil {
		t.Error("spooled a scan without a UUID")
	}
	scan := scanOf(t, manyObservations(1))
	if err := sp.Put(scan); err != nil {
		t.Fatal(err)
	}
	if err := sp.Put(scan); err == nil {
		t.Error("spooled the same scan twice")
	}
	if ids := entryIDs(t, sp); len(ids) != 1 || ids[0] != scan.ID {
		t.Errorf("entries %v", ids)
	}
}

// An entry whose directory others can read is treated as damaged: its
// metadata is not trusted, so it sorts first with no scope.
func TestSharedEntryDirectoryIsDamaged(t *testing.T) {
	sp := bareSpool(t)
	scan := scanOf(t, manyObservations(1))
	if err := sp.Put(scan); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(sp.dir, scan.ID), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.readMeta(scan.ID); !errors.Is(err, errCorrupt) {
		t.Fatalf("readMeta: %v", err)
	}
	held, err := sp.Holds(assetID, scopeID, 1)
	if err != nil || held {
		t.Fatalf("damaged entry holds its scope: %v %v", held, err)
	}
}
