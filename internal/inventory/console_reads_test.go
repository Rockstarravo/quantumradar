package inventory_test

import (
	"context"
	"slices"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

func headline(fd inventory.Finding) string {
	if fd.Assessment == nil {
		return inventory.PriorityPending
	}
	return string(fd.Assessment.Classical)
}

// The rating filter selects by headline rating. For every rating the list
// holds exactly the findings the summary counts, whether ranked or not.
func TestRatingFilterAgreesWithTheSummary(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	check := func(when string) {
		t.Helper()
		s, err := f.store.SummarizeFindings(ctx)
		must(t, err)
		var sum int64
		for _, c := range s.ByHeadline {
			got := listAll(t, f, inventory.FindingQuery{State: "current", Rating: c.Key, Sort: inventory.SortRating})
			if int64(len(got)) != c.Count {
				t.Errorf("%s, %s: listed %d, counted %d", when, c.Key, len(got), c.Count)
			}
			for _, fd := range got {
				if headline(fd) != c.Key {
					t.Errorf("%s: the %s list holds a finding rated %s", when, c.Key, headline(fd))
				}
			}
			sum += c.Count
		}
		if sum != s.Total {
			t.Errorf("%s: ratings add up to %d of %d", when, sum, s.Total)
		}
	}
	check("unranked")
	_, err := f.store.AssessPending(ctx, baseline(t), 5)
	must(t, err)
	check("partly ranked")
	f.rankAll(t)
	check("ranked")

	// With another filter, both apply.
	both := listAll(t, f, inventory.FindingQuery{Rating: "disallowed", Priority: "high", AssetID: hostAsset})
	if len(both) == 0 {
		t.Fatal("no disallowed, high-priority finding on host-1")
	}
	for _, fd := range both {
		if headline(fd) != "disallowed" || fd.Assessment.Priority != "high" || fd.AssetID != hostAsset {
			t.Errorf("both filters: %s %s %s", headline(fd), fd.Assessment.Priority, fd.AssetName)
		}
	}
	if got := listAll(t, f, inventory.FindingQuery{Rating: "disallowed", Priority: inventory.PriorityPending}); len(got) != 0 {
		t.Errorf("rated but not ranked: %d", len(got))
	}
	_, err = f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Rating: "weak"})
	wantCode(t, err, inventory.KindInvalid, "invalid_filter")
}

// Each listed asset counts its own current findings by priority, and the
// counts add up to the summary's.
func TestAssetsCountFindingsByPriority(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	read := func() map[string][]inventory.Count {
		t.Helper()
		out := map[string][]inventory.Count{}
		for cursor := ""; ; {
			page, err := f.store.ListAssets(ctx, cursor, 1)
			must(t, err)
			for _, a := range page.Items {
				out[a.ID] = a.FindingsByPriority
			}
			if page.NextCursor == nil {
				return out
			}
			cursor = *page.NextCursor
		}
	}
	zero := []inventory.Count{{Key: "high"}, {Key: "medium"}, {Key: "low"}, {Key: "unknown"}, {Key: inventory.PriorityPending}}
	unranked := slices.Clone(zero)
	unranked[4].Count = 6
	if got := read(); !slices.Equal(got[hostAsset], unranked) || !slices.Equal(got[repoAsset], zero) {
		t.Fatalf("unranked: %v", got)
	}
	f.rankAll(t)
	// Stale and removed findings are not current.
	_, err := f.pool.Exec(ctx, `UPDATE finding f SET status = CASE o.algorithm WHEN 'SHA-1' THEN 'stale' ELSE 'confirmed_removed' END
		FROM observation o WHERE o.id = f.last_observation_id AND f.asset_id = $1 AND o.algorithm IN ('SHA-1', 'Ed25519')`, hostAsset)
	must(t, err)
	got := read()
	sum := slices.Clone(zero)
	for id, counts := range got {
		listed := map[string]int64{}
		for _, fd := range listAll(t, f, inventory.FindingQuery{AssetID: id, State: "current"}) {
			listed[string(fd.Assessment.Priority)]++
		}
		for i, c := range counts {
			if c.Key != zero[i].Key || c.Count != listed[c.Key] {
				t.Errorf("%s %s: counted %d, listed %d", id, c.Key, c.Count, listed[c.Key])
			}
			sum[i].Count += c.Count
		}
	}
	s, err := f.store.SummarizeFindings(ctx)
	must(t, err)
	if !slices.Equal(sum, s.ByPriority) || s.Total != 10 {
		t.Fatalf("hosts add up to %v, summary says %v of %d", sum, s.ByPriority, s.Total)
	}
}

// The summary says how many hosts have a current finding a source
// deprecates, disallows or rates broken, out of how many. Repositories and
// retired hosts are in neither number.
func TestSummaryCountsAffectedHosts(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	want := func(when string, affected, total int64) {
		t.Helper()
		s, err := f.store.SummarizeFindings(ctx)
		must(t, err)
		if s.Hosts != (inventory.HostCount{Affected: affected, Total: total}) {
			t.Errorf("%s: %+v, want %d of %d", when, s.Hosts, affected, total)
		}
	}
	want("unranked", 0, 2)
	f.rankAll(t)
	want("ranked", 2, 2)
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := f.pool.Exec(ctx, q, args...)
		must(t, err)
	}
	exec(`UPDATE finding f SET status = 'stale' FROM finding_assessment fa
		WHERE (fa.asset_id, fa.scope_id, fa.fingerprint) = (f.asset_id, f.scope_id, f.fingerprint)
		AND f.asset_id = $1 AND fa.headline_severity >= 2`, alphaAsset)
	want("alpha's weak findings gone stale", 1, 2)
	exec(`UPDATE asset SET status = 'retired' WHERE id = $1`, hostAsset)
	want("host-1 retired", 0, 1)
	exec(`UPDATE asset SET status = 'expected', kind = 'repository' WHERE id = $1`, hostAsset)
	want("host-1 a repository", 0, 1)
}

func TestSummaryNamesTheRulesInUse(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	s, err := f.store.SummarizeFindings(ctx)
	must(t, err)
	if s.RulesVersion != "" {
		t.Fatalf("with no rules loaded: %q", s.RulesVersion)
	}
	rules := baseline(t)
	f.store.UseRules(rules)
	s, err = f.store.SummarizeFindings(ctx)
	must(t, err)
	if s.RulesVersion == "" || s.RulesVersion != rules.ReleaseVersion() {
		t.Fatalf("rules %q, want %q", s.RulesVersion, rules.ReleaseVersion())
	}
}

// A count that could not be read is an error, never a zero that would look
// like a clean host.
func TestCountsThatCannotBeReadAreErrors(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	listAssets := func() error { _, err := f.store.ListAssets(ctx, "", 10); return err }
	summarize := func() error { _, err := f.store.SummarizeFindings(ctx); return err }
	for _, c := range []struct {
		name, broken, mended string
		read                 func() error
	}{
		{"findings by host", `ALTER TABLE finding_assessment RENAME TO away`, `ALTER TABLE away RENAME TO finding_assessment`, listAssets},
		{"collectors by host", `ALTER TABLE collector_assignment RENAME TO away`, `ALTER TABLE away RENAME TO collector_assignment`, listAssets},
		{"affected hosts", `ALTER TABLE asset RENAME COLUMN kind TO away`, `ALTER TABLE asset RENAME COLUMN away TO kind`, summarize},
	} {
		must(t, c.read())
		_, err := f.pool.Exec(ctx, c.broken)
		must(t, err)
		if c.read() == nil {
			t.Errorf("%s: no error", c.name)
		}
		_, err = f.pool.Exec(ctx, c.mended)
		must(t, err)
	}
}
