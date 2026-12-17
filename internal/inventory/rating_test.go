package inventory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// Findings sort by headline rating, most severe first, then by priority,
// with unranked findings last; the cursor pages without repeats and
// belongs to its order.
func TestRatingSort(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	_, err := f.store.AssessPending(ctx, baseline(t), 5)
	must(t, err)
	mixed := listAll(t, f, inventory.FindingQuery{Sort: inventory.SortRating})
	seen := map[string]bool{}
	for i, fd := range mixed {
		seen[fd.AssetID+fd.Fingerprint] = true
		if i > 0 && fd.Assessment != nil && mixed[i-1].Assessment == nil {
			t.Fatalf("a ranked finding at %d follows an unranked one", i)
		}
	}
	if len(mixed) != 12 || len(seen) != 12 {
		t.Fatalf("paging: %d listed, %d distinct", len(mixed), len(seen))
	}
	f.rankAll(t)
	ranked := listAll(t, f, inventory.FindingQuery{Sort: inventory.SortRating})
	for i := 1; i < len(ranked); i++ {
		a, b := ranked[i-1].Assessment, ranked[i].Assessment
		sa, sb := knowledge.Severity(a.Classical), knowledge.Severity(b.Classical)
		if sa < sb || sa == sb && a.Priority != b.Priority && b.Priority == "high" {
			t.Fatalf("position %d (%s %s) sorts before %d (%s %s)", i-1, a.Classical, a.Priority, i, b.Classical, b.Priority)
		}
	}
	// Weak RSA and EC certificates on both hosts are disallowed by NIST;
	// SHA-1 of unknown use is unrated and last.
	if first := ranked[0].Assessment; first.Classical != knowledge.ClassicalDisallowed || first.HeadlineAuthority != "NIST" {
		t.Fatalf("first: %s by %s", first.Classical, first.HeadlineAuthority)
	}
	if last := ranked[11].Assessment; last.Classical != knowledge.ClassicalUnknown || last.HeadlineAuthority != "" {
		t.Fatalf("last: %s by %s", last.Classical, last.HeadlineAuthority)
	}
	page, err := f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Sort: inventory.SortRating})
	must(t, err)
	_, err = f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Sort: inventory.SortPriority, Cursor: *page.NextCursor})
	wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
	_, err = f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Sort: "headline"})
	wantCode(t, err, inventory.KindInvalid, "invalid_sort")
}

// A finding's quotes carry their text and source, from the ruleset its
// assessment was made with, and none when that ruleset is not loaded.
func TestFindingQuotes(t *testing.T) {
	f := queryFixture(t)
	f.rankAll(t)
	rules := baseline(t)
	without := listAll(t, f, inventory.FindingQuery{Sort: inventory.SortRating})
	if len(without[0].Quotes) != 0 {
		t.Fatalf("quotes with no ruleset: %v", without[0].Quotes)
	}
	f.store.UseRules(rules)
	all := listAll(t, f, inventory.FindingQuery{Sort: inventory.SortRating})
	for _, fd := range all {
		a := fd.Assessment
		for _, r := range a.Ratings {
			q, ok := fd.Quotes[r.Basis]
			if !ok || q.Quote == "" || q.URL == "" || q.Title == "" || q.Authority != r.Authority || q.AuthorityLabel == "" {
				t.Errorf("%s: rating %s basis %q: %+v", *fd.Evidence.Algorithm, r.Authority, r.Basis, q)
			}
		}
		if a.ExposureBasis != "" && fd.Quotes[a.ExposureBasis].Quote == "" {
			t.Errorf("%s: no exposure basis text", *fd.Evidence.Algorithm)
		}
	}
	// An assessment made with other rules gets no text: it is waiting to be
	// ranked again.
	_, err := f.pool.Exec(context.Background(), `UPDATE finding_assessment
		SET assessment = jsonb_set(assessment, '{rulesetDigest}', to_jsonb('sha256:' || repeat('0', 64)))`)
	must(t, err)
	if again := listAll(t, f, inventory.FindingQuery{}); len(again[0].Quotes) != 0 {
		t.Fatalf("quotes from another ruleset: %v", again[0].Quotes)
	}
}

// Findings ranked by the earlier rules (schema 2, policy 1, no ratings,
// no headline column) are read, then all ranked again under the new
// basis; a worker with the new rules starts and ranks them.
func TestOldBasisIsRankedAgain(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	rules := baseline(t)
	_, err := f.store.RefreshAssessmentBasis(ctx, rules)
	must(t, err)
	f.rankAll(t)
	// Make every stored assessment look like one from before this change.
	_, err = f.pool.Exec(ctx, `UPDATE finding_assessment SET headline_severity = 0, policy_version = '1; purposes 1',
		ruleset_digest = 'sha256:' || repeat('1', 64),
		assessment = (assessment - 'ratings' - 'headlineAuthority' - 'exposureBasis')
			|| jsonb_build_object('classical', 'deprecated', 'policyVersion', '1', 'rulesetDigest', 'sha256:' || repeat('1', 64))`)
	must(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE assessment_basis SET ruleset_digest = 'sha256:' || repeat('1', 64), policy_version = '1; purposes 1'`)
	must(t, err)
	// An old-basis worker's writes are refused until the basis is refreshed.
	if _, err := f.store.AssessPending(ctx, rules, 1); !errors.Is(err, inventory.ErrInactiveBasis) {
		t.Fatalf("ranked under an inactive basis: %v", err)
	}
	old := listAll(t, f, inventory.FindingQuery{Sort: inventory.SortRating})
	if len(old) != 12 || old[0].Assessment == nil || len(old[0].Assessment.Ratings) != 0 {
		t.Fatalf("old assessments: %d %+v", len(old), old[0].Assessment)
	}
	changed, err := f.store.RefreshAssessmentBasis(ctx, rules)
	if err != nil || !changed || f.marked(t, "") != 12 {
		t.Fatalf("refresh: %v %v %d marked", changed, err, f.marked(t, ""))
	}
	if n := f.rankAll(t); n != 12 {
		t.Fatalf("ranked %d", n)
	}
	var unset int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM finding_assessment
		WHERE policy_version <> '2' OR ruleset_digest <> $1 OR NOT assessment ? 'ratings'
		OR headline_severity <> CASE assessment->>'classical' WHEN 'broken' THEN 4 WHEN 'disallowed' THEN 3
			WHEN 'deprecated' THEN 2 WHEN 'acceptable' THEN 1 ELSE 0 END`, rules.Digest()).Scan(&unset))
	if unset != 0 {
		t.Fatalf("%d findings keep the old basis", unset)
	}
}
