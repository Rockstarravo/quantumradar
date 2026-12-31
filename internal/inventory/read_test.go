package inventory_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

var hex64 = regexp.MustCompile(`^[a-f0-9]{64}$`)

func TestListFindingsPagesInStableOrder(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	var seen []sighting
	for i := range 7 {
		seen = append(seen, cert(fmt.Sprintf("loc-%d", i), "RSA", 2048))
	}
	f.scan(t, c, scanSpec{seen: seen})
	f.drain(t)
	ctx := context.Background()

	var all []inventory.Finding
	cursor, pages := "", 0
	for {
		page, err := f.store.ListFindings(ctx, inventory.FindingQuery{Cursor: cursor, Limit: 3})
		if err != nil {
			t.Fatal(err)
		}
		pages++
		all = append(all, page.Items...)
		if page.NextCursor == nil {
			if len(page.Items) != 1 {
				t.Fatalf("last page has %d items", len(page.Items))
			}
			break
		}
		if len(page.Items) != 3 || pages > 3 {
			t.Fatalf("page %d: %d items", pages, len(page.Items))
		}
		cursor = *page.NextCursor
	}
	if len(all) != 7 {
		t.Fatalf("listed %d findings, want 7", len(all))
	}
	for i, fd := range all {
		if fd.AssetID != hostAsset || fd.ScopeID != scopeID || fd.State != "new" || !hex64.MatchString(fd.Fingerprint) ||
			fd.ObservationID == nil || fd.LastSeen == "" {
			t.Fatalf("finding %d: %+v", i, fd)
		}
		if _, err := time.Parse(time.RFC3339Nano, fd.LastSeen); err != nil {
			t.Fatalf("lastSeen %q: %v", fd.LastSeen, err)
		}
		if i > 0 && all[i-1].Fingerprint >= fd.Fingerprint {
			t.Fatalf("not strictly ordered at %d", i)
		}
		e := fd.Evidence
		if fd.Detector != "x509" || fd.ArtifactKind != "certificate" || fd.EvidenceType == "" || fd.Identity != nil || fd.FirstSeen != fd.LastSeen ||
			e == nil || e.Algorithm == nil || *e.Algorithm != "RSA" || e.KeyBits == nil || *e.KeyBits != 2048 || e.Source != "host" ||
			e.Confidence == "" || e.DetectorVersion == "" || e.Library != nil || e.ObservedAt == "" {
			t.Fatalf("finding %d details: %+v %+v", i, fd, e)
		}
	}

	// A package finding is told apart from others in its artifact by its
	// library, which is its identity.
	lib := setup(t)
	lc, _ := lib.enroll(t, hostAsset)
	lib.scan(t, lc, scanSpec{seen: []sighting{{detector: "dpkg", kind: "package", locator: "p", library: "openssl"}}})
	lib.drain(t)
	if page, err := lib.store.ListFindings(ctx, inventory.FindingQuery{Limit: 10}); err != nil || len(page.Items) != 1 || page.Items[0].Identity == nil ||
		*page.Items[0].Identity != "openssl" || page.Items[0].ArtifactKind != "package" || page.Items[0].Evidence == nil ||
		page.Items[0].Evidence.Library == nil || *page.Items[0].Evidence.Library != "openssl" || page.Items[0].Evidence.KeyBits != nil {
		t.Fatalf("package finding: %+v %v", page.Items, err)
	}

	// Once retention has removed the observation, the finding stays and
	// its evidence is null.
	if _, err := f.pool.Exec(ctx, `UPDATE finding SET last_observation_id = NULL, first_seen = last_seen - interval '1 day' WHERE fingerprint = decode($1, 'hex')`, all[0].Fingerprint); err != nil {
		t.Fatal(err)
	}
	if page, err := f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1}); err != nil || page.Items[0].Evidence != nil || page.Items[0].ObservationID != nil || page.Items[0].Detector != "x509" ||
		page.Items[0].FirstSeen >= page.Items[0].LastSeen {
		t.Fatalf("finding without its observation: %+v %v", page.Items, err)
	}

	// An exact page boundary ends with a null cursor, not an empty page.
	page, err := f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 7})
	if err != nil || len(page.Items) != 7 || page.NextCursor != nil {
		t.Fatalf("exact page: %d items, cursor %v, %v", len(page.Items), page.NextCursor, err)
	}

	valid := make([]byte, 64)
	for _, bad := range []string{
		"!!", "AAAA", base64.RawURLEncoding.EncodeToString(valid[:63]),
		base64.RawURLEncoding.EncodeToString(append(valid, 0)),
		base64.URLEncoding.EncodeToString(valid), // padded
		base64.StdEncoding.EncodeToString(append(valid[:61], 0xfb, 0xff, 0xff)),
		base64.RawURLEncoding.EncodeToString(valid)[:85] + "B", // non-canonical trailing bits
	} {
		_, err := f.store.ListFindings(ctx, inventory.FindingQuery{Cursor: bad, Limit: 10})
		wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
	}
	for _, limit := range []int{0, -1, inventory.MaxPageSize + 1} {
		_, err := f.store.ListFindings(ctx, inventory.FindingQuery{Limit: limit})
		wantCode(t, err, inventory.KindInvalid, "invalid_limit")
	}
	// An empty inventory returns an empty array, not null.
	empty := setup(t)
	if page, err := empty.store.ListFindings(ctx, inventory.FindingQuery{Limit: 10}); err != nil || page.Items == nil || len(page.Items) != 0 || page.NextCursor != nil {
		t.Fatalf("empty: %+v %v", page, err)
	}
}

func TestCoverageClassifiesEachScopeOnce(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	check := func(step string, want inventory.Coverage) {
		t.Helper()
		got, err := f.store.Coverage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got.Complete+got.Partial+got.Failed+got.Stale+got.Unknown != got.Expected {
			t.Fatalf("%s: classes do not sum to expected: %+v", step, got)
		}
		if _, err := time.Parse(time.RFC3339Nano, got.AsOf); err != nil {
			t.Fatalf("%s: asOf %q", step, got.AsOf)
		}
		got.AsOf = ""
		if got != want {
			t.Fatalf("%s: got %+v, want %+v", step, got, want)
		}
	}
	// setup registers two assets, each with one active scope and no collector.
	check("initial", inventory.Coverage{Expected: 2, Unknown: 2})

	c, _ := f.enroll(t, hostAsset)
	check("enrolled", inventory.Coverage{Expected: 2, Registered: 1, Unknown: 2})

	open := f.startScan(t, c, scanSpec{})
	check("open scans do not count", inventory.Coverage{Expected: 2, Registered: 1, Unknown: 2})
	f.sealScan(t, c, open, scanSpec{})
	check("complete", inventory.Coverage{Expected: 2, Registered: 1, Complete: 1, Unknown: 1})

	f.scan(t, c, scanSpec{outcome: "partial"})
	check("partial", inventory.Coverage{Expected: 2, Registered: 1, Partial: 1, Unknown: 1})

	f.scan(t, c, scanSpec{outcome: "failed", covered: []string{}})
	check("failed", inventory.Coverage{Expected: 2, Registered: 1, Failed: 1, Unknown: 1})

	f.scan(t, c, scanSpec{})
	f.startScan(t, c, scanSpec{})
	f.clock.advance(inventory.OpenScanTTL)
	if n, err := f.store.ExpireOpenScans(ctx); err != nil || n != 1 {
		t.Fatalf("expired %d: %v", n, err)
	}
	// The expired scan is the newest result, but it was received a full
	// OpenScanTTL ago, beyond the 24-hour freshness window: stale wins.
	check("expired and old", inventory.Coverage{Expected: 2, Registered: 1, Stale: 1, Unknown: 1})

	f.scan(t, c, scanSpec{})
	check("fresh complete", inventory.Coverage{Expected: 2, Registered: 1, Complete: 1, Unknown: 1})
	f.startScan(t, c, scanSpec{})
	check("open scan keeps the last result", inventory.Coverage{Expected: 2, Registered: 1, Complete: 1, Unknown: 1})
	f.clock.advance(23 * time.Hour)
	check("within freshness", inventory.Coverage{Expected: 2, Registered: 1, Complete: 1, Unknown: 1})
	f.clock.advance(2 * time.Hour)
	check("stale", inventory.Coverage{Expected: 2, Registered: 1, Stale: 1, Unknown: 1})

	// A new scope revision is unknown until a scan of that revision ends.
	must(t, f.store.PutScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"root"},
		Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}))
	check("revision change", inventory.Coverage{Expected: 2, Registered: 1, Unknown: 2})
	f.scan(t, c, scanSpec{revision: 2})
	check("new revision", inventory.Coverage{Expected: 2, Registered: 1, Complete: 1, Unknown: 1})

	// An assignment that has ended no longer registers the asset.
	if _, err := f.pool.Exec(ctx, `UPDATE collector_assignment SET valid_until = $1`, f.clock.now()); err != nil {
		t.Fatal(err)
	}
	check("assignment ended", inventory.Coverage{Expected: 2, Complete: 1, Unknown: 1})
}

func TestCoverageCountsExpiredScanAsFailedWhileFresh(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	// A long freshness window keeps the expired scan inside it.
	must(t, f.store.PutScope(ctx, admin, hostAsset, scopeID, inventory.ScopeInput{Revision: 2, SelectorHandles: []string{"root"},
		Detectors: []string{"x509"}, FreshnessHours: 24 * 30, Origin: "manual"}))
	c, _ := f.enroll(t, hostAsset)
	f.startScan(t, c, scanSpec{revision: 2})
	f.clock.advance(inventory.OpenScanTTL)
	if _, err := f.store.ExpireOpenScans(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := f.store.Coverage(ctx)
	if err != nil || got.Failed != 1 || got.Unknown != 1 || got.Expected != 2 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestGetScanReportsLifecycle(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	ctx := context.Background()
	id := f.startScan(t, c, scanSpec{})
	st, err := f.store.GetScan(ctx, id)
	if err != nil || st.ID != id || st.AssetID != hostAsset || st.State != "open" || st.Outcome != nil ||
		st.ProjectedAt != nil || st.Coverage == nil || len(st.Coverage) != 0 || st.Omissions == nil || len(st.Omissions) != 0 {
		t.Fatalf("open: %+v %v", st, err)
	}
	// A partial scan says why: the omissions its collector reported.
	f.sealScan(t, c, id, scanSpec{outcome: "partial", omits: []string{"unsupported", "inaccessible"}})
	st, err = f.store.GetScan(ctx, id)
	if err != nil || st.State != "sealed" || st.Outcome == nil || *st.Outcome != "partial" || st.ProjectedAt != nil ||
		len(st.Coverage) != 1 || st.Coverage[0].Detector != "x509" || st.Coverage[0].Eligible == nil || *st.Coverage[0].Eligible != 1 ||
		!slices.Equal(st.Omissions, []string{"unsupported", "inaccessible"}) {
		t.Fatalf("sealed: %+v %v", st, err)
	}
	list, err := f.store.ListScans(ctx, inventory.ScanQuery{Limit: 10})
	if err != nil || len(list.Items) != 1 || !slices.Equal(list.Items[0].Omissions, []string{"unsupported", "inaccessible"}) {
		t.Fatalf("list: %+v %v", list, err)
	}
	f.drain(t)
	if st, err = f.store.GetScan(ctx, id); err != nil || st.ProjectedAt == nil {
		t.Fatalf("projected: %+v %v", st, err)
	}
	for _, missing := range []string{"99999999-0000-4000-8000-ffffffffffff", "not-a-uuid", "", "'; DROP TABLE scan; --"} {
		_, err := f.store.GetScan(ctx, missing)
		wantCode(t, err, inventory.KindNotFound, "scan_not_found")
	}
}

// A host scan's note is stored as its collector sent it, and read back. A
// complete scan must account for every folder and detector of its scope.
func TestScanNotes(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collector, _ := f.enroll(t, hostAsset)
	const note = `{"folders":[{"name":"root","state":"read","sameAs":null}],"detectors":[{"detector":"x509","reads":[".crt"],"files":1}],"notLookedFor":["proc-maps"],"skipped":[],"passedOver":7}`
	seal := func(note string) (string, error) {
		id := f.startScan(t, collector, scanSpec{})
		if _, err := f.store.PutBatch(ctx, collector, id, 0, scanSpec{}.batchBody()); err != nil {
			t.Fatal(err)
		}
		body := scanSpec{}.finalizeBody()
		if note != "" {
			body = append(body[:len(body)-1], (`,"note":` + note + `}`)...)
		}
		_, err := f.store.FinalizeScan(ctx, collector, id, body)
		return id, err
	}
	for name, bad := range map[string]string{
		"other folder":   strings.Replace(note, `"root"`, `"opt"`, 1),
		"other detector": strings.Replace(note, `"x509"`, `"crypto-config"`, 1),
	} {
		if _, err := seal(bad); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			wantCode(t, err, inventory.KindUnprocessable, "coverage_incomplete")
		}
	}
	noted, err := seal(note)
	must(t, err)
	st, err := f.store.GetScan(ctx, noted)
	must(t, err)
	if got, _ := json.Marshal(st.Note); string(got) != note {
		t.Fatalf("note %s", got)
	}
	// An older collector sends none, and the reader is told so.
	plain, err := seal("")
	must(t, err)
	if st, err = f.store.GetScan(ctx, plain); err != nil || st.Note != nil {
		t.Fatalf("no note: %+v %v", st.Note, err)
	}
	if got, _ := json.Marshal(st); !strings.Contains(string(got), `"note":null`) {
		t.Fatalf("status %s", got)
	}
}
