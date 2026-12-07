//go:build linux

package host

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestProcessMapsAllowlistAndRedaction(t *testing.T) {
	data := "1000-2000 r-xp 00000000 08:01 7 /synthetic token/libcrypto.so.3\n" +
		"2000-3000 r--p 00001000 08:01 7 /synthetic token/libcrypto.so.3 (deleted)\n" +
		"3000-4000 r-xp 00000000 08:01 8 /secret/libunknown.so.1\n" +
		"4000-5000 rw-p 00000000 00:00 0 [heap]\n" +
		"5000-6000 rw-p 00000000 00:00 0 /synthetic/libssl.so.3\n" +
		"6000-7000 rw-p 00000000 00:00 0\n"
	facts, err := InspectProcessMaps(strings.NewReader(data))
	wire, marshalErr := json.Marshal(facts)
	if err != nil || marshalErr != nil || string(wire) != `[{"name":"libcrypto.so.3"}]` {
		t.Fatalf("unexpected process map result: %s, %v", wire, err)
	}
}

func TestProcessMapsRejectsMalformedAndOversize(t *testing.T) {
	for _, data := range []string{
		"synthetic-token",
		"1000-2000 r-xp 00000000 08:01 synthetic-token /libcrypto.so.3",
	} {
		if facts, err := InspectProcessMaps(strings.NewReader(data)); facts != nil || err != ErrProcessMapsFormat {
			t.Fatalf("unexpected format result: %v, %v", facts, err)
		}
	}
	if facts, err := InspectProcessMaps(strings.NewReader(strings.Repeat("a", MaxProcessMapsInput+1))); facts != nil || err != ErrProcessMapsSize {
		t.Fatalf("unexpected size result: %v, %v", facts, err)
	}
	if facts, err := InspectProcessMaps(failingCertificateReader{}); facts != nil || err != ErrProcessMapsRead {
		t.Fatalf("unexpected reader result: %v, %v", facts, err)
	}
}

func TestProcessMapsNativeSelf(t *testing.T) {
	maps, err := openProcessMaps(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer maps.Close()
	if _, err := InspectProcessMaps(maps); err != nil {
		t.Fatal(err)
	}
	if _, err := openProcessMaps(-1); err != ErrProcessMapsRead {
		t.Fatalf("unexpected invalid PID result: %v", err)
	}
}

func TestScanProcessSelectionAndCoverage(t *testing.T) {
	root := t.TempDir()
	limits := Limits{MaxEntries: 10, MaxDepth: 1}
	report, err := Scan(context.Background(), root, limits, 1<<20, 10, os.Getpid(), os.Getpid(), 2147483647)
	if err != nil || report.Outcome != "partial" || report.Processes != (ProcessCoverage{
		Requested: 2, Inspected: 1, Inaccessible: 1,
	}) {
		t.Fatalf("unexpected process coverage: %+v, %v", report.Processes, err)
	}
	report, err = Scan(context.Background(), root, limits, 1, 10, os.Getpid())
	if err != nil || report.Outcome != "partial" || report.Processes != (ProcessCoverage{
		Requested: 1, OverBudget: 1,
	}) || len(report.Observations) != 0 {
		t.Fatalf("unexpected budget coverage: %+v, %v", report, err)
	}
}
