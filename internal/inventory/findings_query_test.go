package inventory_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

const alphaAsset = "aaaaaaaa-0000-4000-8000-000000000003"

// queryFixture has the same six findings on two hosts, host-1 and
// alpha host, with distinct first- and last-seen times.
func queryFixture(t *testing.T) *fixture {
	t.Helper()
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{
		cert("weak-rsa", "RSA", 1024), cert("strong-rsa", "RSA", 4096), cert("weak-ec", "EC", 160),
		cert("strong-ec", "ECDSA", 256), cert("legacy", "SHA-1", 0), cert("other", "Ed25519", 256),
	}})
	f.drain(t)
	ctx := context.Background()
	must(t, f.store.PutAsset(ctx, admin, alphaAsset, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "alpha", DisplayHandle: "alpha host"}))
	// Copy host-1's artifacts and findings to alpha host.
	_, err := f.pool.Exec(ctx, `INSERT INTO artifact (id, asset_id, kind, stable_locator, created_at)
		SELECT gen_random_uuid(), $2, kind, stable_locator, created_at FROM artifact WHERE asset_id = $1`, hostAsset, alphaAsset)
	must(t, err)
	_, err = f.pool.Exec(ctx, `INSERT INTO finding (asset_id, scope_id, fingerprint, artifact_id, detector, evidence_type, identity, fact_digest,
			status, first_seen, last_seen, first_observation_id, last_observation_id, last_generation, last_revision, updated_generation)
		SELECT $2, f.scope_id, f.fingerprint, b.id, f.detector, f.evidence_type, f.identity, f.fact_digest,
			f.status, f.first_seen, f.last_seen, f.first_observation_id, f.last_observation_id, f.last_generation, f.last_revision, f.updated_generation
		FROM finding f JOIN artifact a ON a.id = f.artifact_id JOIN artifact b ON b.asset_id = $2 AND b.kind = a.kind AND b.stable_locator = a.stable_locator
		WHERE f.asset_id = $1`, hostAsset, alphaAsset)
	must(t, err)
	// Distinct times: last seen decreases and first seen increases along a
	// fixed order, so each sort has one right answer.
	_, err = f.pool.Exec(ctx, `WITH n AS (SELECT asset_id, scope_id, fingerprint,
			row_number() OVER (ORDER BY asset_id DESC, fingerprint) AS i FROM finding)
		UPDATE finding f SET last_seen = f.last_seen - make_interval(mins => n.i::int),
			first_seen = f.first_seen - interval '1 day' + make_interval(secs => n.i::int)
		FROM n WHERE (f.asset_id, f.scope_id, f.fingerprint) = (n.asset_id, n.scope_id, n.fingerprint)`)
	must(t, err)
	return f
}

// listAll pages through q two at a time.
func listAll(t *testing.T, f *fixture, q inventory.FindingQuery) []inventory.Finding {
	t.Helper()
	q.Limit = 2
	var all []inventory.Finding
	for pages := 0; ; pages++ {
		if pages > 20 {
			t.Fatal("paging does not end")
		}
		page, err := f.store.ListFindings(context.Background(), q)
		must(t, err)
		all = append(all, page.Items...)
		if page.NextCursor == nil {
			return all
		}
		q.Cursor = *page.NextCursor
	}
}

func algorithms(fs []inventory.Finding) []string {
	out := []string{}
	for _, f := range fs {
		a := "-"
		if f.Evidence != nil && f.Evidence.Algorithm != nil {
			a = *f.Evidence.Algorithm
		}
		out = append(out, f.AssetName+"/"+a)
	}
	slices.Sort(out)
	return out
}

func TestFindingFiltersAndConcerns(t *testing.T) {
	f := queryFixture(t)
	// Concerns come from the ranking (TestConcernsFollowTheRating).
	f.rankAll(t)
	for name, tc := range map[string]struct {
		q    inventory.FindingQuery
		want []string
	}{
		"weak keys": {inventory.FindingQuery{Concern: inventory.ConcernWeakKey},
			[]string{"alpha host/EC", "alpha host/RSA", "host-1/EC", "host-1/RSA"}},
		// A certificate's SHA-1 of unknown use: NIST "can't tell", so the
		// rating raises no concern of its own.
		"legacy algorithms": {inventory.FindingQuery{Concern: inventory.ConcernLegacyAlgorithm}, []string{}},
		"algorithm, any case": {inventory.FindingQuery{Algorithm: "rsa"},
			[]string{"alpha host/RSA", "alpha host/RSA", "host-1/RSA", "host-1/RSA"}},
		"one host": {inventory.FindingQuery{AssetID: alphaAsset, Concern: inventory.ConcernWeakKey},
			[]string{"alpha host/EC", "alpha host/RSA"}},
		"search host name":        {inventory.FindingQuery{Search: "ALPHA", Algorithm: "Ed25519"}, []string{"alpha host/Ed25519"}},
		"search algorithm":        {inventory.FindingQuery{Search: "ec"}, []string{"alpha host/EC", "alpha host/ECDSA", "host-1/EC", "host-1/ECDSA"}},
		"search is not a pattern": {inventory.FindingQuery{Search: "%"}, []string{}},
		"current":                 {inventory.FindingQuery{State: "current", AssetID: hostAsset, Algorithm: "SHA-1"}, []string{"host-1/SHA-1"}},
		"stale, none yet":         {inventory.FindingQuery{State: "stale"}, []string{}},
	} {
		if got := algorithms(listAll(t, f, tc.q)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}

	// Concerns come with each finding.
	for _, fd := range listAll(t, f, inventory.FindingQuery{AssetID: hostAsset}) {
		alg := *fd.Evidence.Algorithm
		bits := int64(0)
		if fd.Evidence.KeyBits != nil {
			bits = *fd.Evidence.KeyBits
		}
		want := []string{}
		if bits < 2048 && alg == "RSA" || bits < 224 && alg == "EC" {
			want = []string{inventory.ConcernWeakKey}
		}
		if !slices.Equal(fd.Concerns, want) || fd.AssetName != "host-1" {
			t.Errorf("%s %d: concerns %v, name %q", alg, bits, fd.Concerns, fd.AssetName)
		}
	}

	// A stale finding leaves the current set; one without evidence keeps
	// the concerns of its ranking.
	ctx := context.Background()
	_, err := f.pool.Exec(ctx, `UPDATE finding f SET status = 'stale' FROM observation o
		WHERE o.id = f.last_observation_id AND f.asset_id = $1 AND o.algorithm = 'SHA-1'`, hostAsset)
	must(t, err)
	if got := algorithms(listAll(t, f, inventory.FindingQuery{State: "current", Algorithm: "SHA-1"})); !slices.Equal(got, []string{"alpha host/SHA-1"}) {
		t.Errorf("current after stale: %v", got)
	}
	_, err = f.pool.Exec(ctx, `UPDATE finding SET last_observation_id = NULL WHERE asset_id = $1`, alphaAsset)
	must(t, err)
	weak := 0
	for _, fd := range listAll(t, f, inventory.FindingQuery{AssetID: alphaAsset}) {
		if fd.Evidence != nil {
			t.Errorf("finding without evidence: %+v", fd)
		}
		weak += len(fd.Concerns)
	}
	if weak != 2 {
		t.Errorf("alpha host without evidence: %d concerns, want 2", weak)
	}
}

func TestFindingSortsPageInOrder(t *testing.T) {
	f := queryFixture(t)
	every := listAll(t, f, inventory.FindingQuery{})
	if len(every) != 12 {
		t.Fatalf("listed %d findings", len(every))
	}
	key := func(fd inventory.Finding) string { return fd.AssetID + "/" + fd.ScopeID + "/" + fd.Fingerprint }
	for _, sort := range []string{inventory.SortAsset, inventory.SortRecent, inventory.SortOldest} {
		got := listAll(t, f, inventory.FindingQuery{Sort: sort})
		want := slices.Clone(every)
		slices.SortFunc(want, func(a, b inventory.Finding) int {
			var c int
			switch sort {
			case inventory.SortAsset:
				c = strings.Compare(a.AssetName, b.AssetName)
			case inventory.SortRecent:
				c = strings.Compare(b.LastSeen, a.LastSeen)
			case inventory.SortOldest:
				c = strings.Compare(a.FirstSeen, b.FirstSeen)
			}
			if c == 0 {
				c = strings.Compare(key(a), key(b))
			}
			return c
		})
		if len(got) != len(want) {
			t.Fatalf("%s: %d findings", sort, len(got))
		}
		for i := range got {
			if key(got[i]) != key(want[i]) {
				t.Fatalf("%s: position %d is %s, want %s", sort, i, key(got[i]), key(want[i]))
			}
		}
	}
	if every[0].AssetName != "alpha host" {
		t.Fatalf("host-name order starts with %q", every[0].AssetName)
	}

	// A cursor belongs to its sort order.
	ctx := context.Background()
	page, err := f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Sort: inventory.SortRecent})
	must(t, err)
	for _, other := range []string{inventory.SortAsset, inventory.SortOldest} {
		_, err = f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Sort: other, Cursor: *page.NextCursor})
		wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
	}
	// The same cursor with a line break inside is refused, though Go's base64
	// decoder would skip it: each position has exactly one cursor.
	next := *page.NextCursor
	_, err = f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Sort: inventory.SortRecent, Cursor: next})
	must(t, err)
	_, err = f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Sort: inventory.SortRecent, Cursor: next[:10] + "\n" + next[10:]})
	wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
}

func TestFindingQueryValidation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for name, q := range map[string]inventory.FindingQuery{
		"sort":              {Sort: "name"},
		"state":             {State: "removed"},
		"asset":             {AssetID: "host-1"},
		"algorithm":         {Algorithm: "RSA 2048"},
		"concern":           {Concern: "quantum"},
		"long search":       {Search: strings.Repeat("a", inventory.MaxSearch+1)},
		"control in search": {Search: "a\nb"},
		"invalid UTF-8":     {Search: "\xff"},
	} {
		q.Limit = 10
		_, err := f.store.ListFindings(ctx, q)
		code := "invalid_filter"
		if name == "sort" {
			code = "invalid_sort"
		}
		e, ok := inventory.AsError(err)
		if !ok || e.Kind != inventory.KindInvalid || e.Code != code {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 10, Search: strings.Repeat("é", 50)}); err != nil {
		t.Errorf("a 100-byte search: %v", err)
	}
}

func TestSummarizeFindings(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	_, err := f.pool.Exec(ctx, `UPDATE finding f SET status = 'stale' FROM observation o
		WHERE o.id = f.last_observation_id AND f.asset_id = $1 AND o.algorithm = 'Ed25519'`, hostAsset)
	must(t, err)
	// Unranked, nothing is known to be weak; ranked, the RSA and EC keys
	// under their sizes are (TestConcernsFollowTheRating).
	s, err := f.store.SummarizeFindings(ctx)
	must(t, err)
	if s.WeakKeys != 0 || s.LegacyAlgorithms != 0 {
		t.Fatalf("unranked concerns: %+v", s)
	}
	f.rankAll(t)
	s, err = f.store.SummarizeFindings(ctx)
	must(t, err)
	if s.Total != 11 || s.New != 11 || s.Changed != 0 || s.Stale != 1 || s.WeakKeys != 4 || s.LegacyAlgorithms != 0 || s.AsOf == "" {
		t.Fatalf("summary: %+v", s)
	}
	// Grouped without regard to case, each named as the evidence spells it.
	wantAlg := []inventory.Count{{Key: "RSA", Name: "RSA", Count: 4}, {Key: "EC", Name: "EC", Count: 2}, {Key: "ECDSA", Name: "ECDSA", Count: 2},
		{Key: "SHA-1", Name: "SHA-1", Count: 2}, {Key: "ED25519", Name: "Ed25519", Count: 1}}
	if !slices.Equal(s.ByAlgorithm, wantAlg) {
		t.Fatalf("by algorithm: %+v", s.ByAlgorithm)
	}
	wantAsset := []inventory.Count{{Key: alphaAsset, Name: "alpha host", Count: 6}, {Key: hostAsset, Name: "host-1", Count: 5}}
	if !slices.Equal(s.ByAsset, wantAsset) {
		t.Fatalf("by asset: %+v", s.ByAsset)
	}

	empty := setup(t)
	s, err = empty.store.SummarizeFindings(ctx)
	must(t, err)
	if s.Total != 0 || s.ByAlgorithm == nil || s.ByAsset == nil || len(s.ByAlgorithm)+len(s.ByAsset) != 0 {
		t.Fatalf("empty summary: %+v", s)
	}
}
