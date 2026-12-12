package inventory_test

import (
	"context"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

func TestListScansNewestFirstWithProgress(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, _ := f.enroll(t, hostAsset)
	sealed := f.scan(t, c, scanSpec{outcome: "partial", seen: []sighting{cert("a.pem", "RSA", 2048), cert("b.pem", "RSA", 4096)},
		units: []string{
			`{"detector":"x509","detectorVersion":"1","eligible":5,"visited":2,"skipped":1,"inaccessible":2,"unsupported":0,"budgetExceeded":0}`,
			`{"detector":"tls","detectorVersion":"1","eligible":3,"visited":3,"skipped":0,"inaccessible":0,"unsupported":0,"budgetExceeded":0}`,
		}, covered: []string{"x509", "tls"}})
	f.clock.advance(time.Minute)
	unknown := f.scan(t, c, scanSpec{outcome: "partial", units: []string{
		`{"detector":"x509","detectorVersion":"1","eligible":null,"visited":4,"skipped":0,"inaccessible":0,"unsupported":0,"budgetExceeded":0}`,
	}})
	f.clock.advance(time.Minute)
	open := f.startScan(t, c, scanSpec{})
	if _, err := f.store.PutBatch(ctx, c, open, 0, scanSpec{seen: []sighting{cert("c.pem", "EC", 256)}}.batchBody()); err != nil {
		t.Fatal(err)
	}

	all, err := f.store.ListScans(ctx, inventory.ScanQuery{Limit: 10})
	if err != nil || len(all.Items) != 3 || all.NextCursor != nil {
		t.Fatalf("%+v %v", all, err)
	}
	if got := []string{all.Items[0].ID, all.Items[1].ID, all.Items[2].ID}; got[0] != open || got[1] != unknown || got[2] != sealed {
		t.Fatalf("order: %v", got)
	}
	o := all.Items[0]
	if o.State != "open" || o.Batches != 1 || o.Observations != 1 || o.Visited != 0 || o.Eligible != nil || o.FinishedAt != nil ||
		o.Projection != nil || o.AssetName == "" || o.CollectorID != c || o.Mode != "full" || o.Source != "host" ||
		o.StartedAt != "2026-12-07T00:00:00Z" || o.ReceivedAt == "" {
		t.Fatalf("open: %+v", o)
	}
	if u := all.Items[1]; u.Visited != 4 || u.Eligible != nil {
		t.Fatalf("unknown eligible: %+v", u)
	}
	s := all.Items[2]
	if s.State != "sealed" || s.Outcome == nil || *s.Outcome != "partial" || s.Batches != 1 || s.Observations != 2 ||
		s.Visited != 5 || s.Eligible == nil || *s.Eligible != 8 || s.FinishedAt == nil || *s.FinishedAt != "2026-12-07T00:01:00Z" || s.Projection == nil || *s.Projection != "pending" {
		t.Fatalf("sealed: %+v", s)
	}
	// GetScan reports the same facts as the list.
	if one, err := f.store.GetScan(ctx, sealed); err != nil || one.Visited != 5 || *one.Eligible != 8 || one.Observations != 2 || one.AssetName != s.AssetName {
		t.Fatalf("get: %+v %v", one, err)
	}

	// Paging walks the same order without repeats.
	var walked []string
	cursor := ""
	for range 4 {
		p, err := f.store.ListScans(ctx, inventory.ScanQuery{Limit: 1, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range p.Items {
			walked = append(walked, it.ID)
		}
		if p.NextCursor == nil {
			break
		}
		cursor = *p.NextCursor
	}
	if len(walked) != 3 || walked[0] != open || walked[1] != unknown || walked[2] != sealed {
		t.Fatalf("paged: %v", walked)
	}

	// An open scan that runs out of time expires, with no projection.
	f.clock.advance(inventory.OpenScanTTL)
	if _, err := f.store.ExpireOpenScans(ctx); err != nil {
		t.Fatal(err)
	}
	if e, err := f.store.GetScan(ctx, open); err != nil || e.State != "expired" || e.Projection != nil || e.Outcome != nil {
		t.Fatalf("expired: %+v %v", e, err)
	}

	for q, want := range map[inventory.ScanQuery][]string{
		{Limit: 10, State: "open"}:                       {},
		{Limit: 10, State: "sealed"}:                     {unknown, sealed},
		{Limit: 10, State: "expired"}:                    {open},
		{Limit: 10, AssetID: hostAsset}:                  {open, unknown, sealed},
		{Limit: 10, AssetID: repoAsset}:                  {},
		{Limit: 10, AssetID: hostAsset, State: "sealed"}: {unknown, sealed},
	} {
		p, err := f.store.ListScans(ctx, q)
		if err != nil || len(p.Items) != len(want) {
			t.Fatalf("%+v: %+v %v", q, p, err)
		}
		for i, id := range want {
			if p.Items[i].ID != id {
				t.Fatalf("%+v: item %d is %s", q, i, p.Items[i].ID)
			}
		}
	}
}

func TestListScansValidation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, tc := range []struct {
		q    inventory.ScanQuery
		code string
	}{
		{inventory.ScanQuery{Limit: 0}, "invalid_limit"},
		{inventory.ScanQuery{Limit: inventory.MaxPageSize + 1}, "invalid_limit"},
		{inventory.ScanQuery{Limit: 1, State: "done"}, "invalid_filter"},
		{inventory.ScanQuery{Limit: 1, AssetID: "not-a-uuid"}, "invalid_filter"},
		{inventory.ScanQuery{Limit: 1, Cursor: "!!"}, "invalid_cursor"},
		{inventory.ScanQuery{Limit: 1, Cursor: "AAAA"}, "invalid_cursor"},
		// The right length with the top bit of the time set.
		{inventory.ScanQuery{Limit: 1, Cursor: "gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, "invalid_cursor"},
		// A well-formed cursor (accepted below) with a line break inside.
		{inventory.ScanQuery{Limit: 1, Cursor: "AAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAA"}, "invalid_cursor"},
	} {
		_, err := f.store.ListScans(ctx, tc.q)
		wantCode(t, err, inventory.KindInvalid, tc.code)
	}
	if _, err := f.store.ListScans(ctx, inventory.ScanQuery{Limit: 1, Cursor: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}); err != nil {
		t.Fatalf("well-formed cursor: %v", err)
	}
	if p, err := f.store.ListScans(ctx, inventory.ScanQuery{Limit: inventory.MaxPageSize}); err != nil || p.Items == nil || len(p.Items) != 0 {
		t.Fatalf("empty: %+v %v", p, err)
	}
}
