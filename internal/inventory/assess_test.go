package inventory_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

func baseline(t *testing.T) *knowledge.Ruleset {
	t.Helper()
	rules, err := knowledge.Baseline()
	must(t, err)
	return rules
}

// rankAll ranks every finding marked for ranking and reports how many.
func (f *fixture) rankAll(t *testing.T) int {
	t.Helper()
	n, err := f.store.AssessPending(context.Background(), baseline(t), inventory.MaxAssessBatch)
	must(t, err)
	return n
}

// marked counts the findings waiting to be ranked, on one asset or all.
func (f *fixture) marked(t *testing.T, assetID string) int {
	t.Helper()
	var n int
	must(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM finding
		WHERE needs_assessment AND ($1 = '' OR asset_id::text = $1)`, assetID).Scan(&n))
	return n
}

func years(n int) *int { return &n }

func internetHost(revision int64) inventory.HostContext {
	return inventory.HostContext{Sensitivity: "high", ConfidentialityYears: years(10), Exposure: "internet", Criticality: "high", Revision: revision}
}

func TestSetHostContextRevisions(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	if f.rankAll(t) != 12 || f.marked(t, "") != 0 {
		t.Fatal("the fixture's findings were not all ranked")
	}

	replayed, err := f.store.SetHostContext(ctx, admin, hostAsset, internetHost(1))
	expectReplay(t, "first revision", replayed, err, false)
	if f.marked(t, hostAsset) != 6 || f.marked(t, alphaAsset) != 0 {
		t.Fatalf("a context change marks its own host's findings only: %d, %d", f.marked(t, hostAsset), f.marked(t, alphaAsset))
	}
	replayed, err = f.store.SetHostContext(ctx, admin, hostAsset, internetHost(1))
	expectReplay(t, "same revision, same values", replayed, err, true)

	changed := internetHost(1)
	changed.Criticality = "low"
	_, err = f.store.SetHostContext(ctx, admin, hostAsset, changed)
	wantCode(t, err, inventory.KindConflict, "context_revision_stale")
	nullYears := internetHost(1)
	nullYears.ConfidentialityYears = nil
	_, err = f.store.SetHostContext(ctx, admin, hostAsset, nullYears)
	wantCode(t, err, inventory.KindConflict, "context_revision_stale")
	_, err = f.store.SetHostContext(ctx, admin, hostAsset, internetHost(3))
	wantCode(t, err, inventory.KindConflict, "context_revision_conflict")
	_, err = f.store.SetHostContext(ctx, admin, "aaaaaaaa-0000-4000-8000-0000000000ff", internetHost(1))
	wantCode(t, err, inventory.KindNotFound, "asset_not_found")

	for name, in := range map[string]inventory.HostContext{
		"revision 0":         {Sensitivity: "low", Exposure: "internal", Criticality: "low", Revision: 0},
		"revision too large": {Sensitivity: "low", Exposure: "internal", Criticality: "low", Revision: 100000001},
		"empty sensitivity":  {Exposure: "internal", Criticality: "low", Revision: 2},
		"empty exposure":     {Sensitivity: "low", Criticality: "low", Revision: 2},
		"empty criticality":  {Sensitivity: "low", Exposure: "internal", Revision: 2},
		"unknown word":       {Sensitivity: "secret", Exposure: "internal", Criticality: "low", Revision: 2},
		"negative years":     {Sensitivity: "low", ConfidentialityYears: years(-1), Exposure: "internal", Criticality: "low", Revision: 2},
	} {
		_, err := f.store.SetHostContext(ctx, admin, hostAsset, in)
		if e, ok := inventory.AsError(err); !ok || e.Kind != inventory.KindInvalid || e.Code != "invalid_request" {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = f.store.SetHostContext(ctx, admin, "host-1", internetHost(2))
	wantCode(t, err, inventory.KindInvalid, "invalid_request")

	// Unknown is a value of its own; the next revision may say it.
	unknown := inventory.HostContext{Sensitivity: "unknown", Exposure: "unknown", Criticality: "unknown", Revision: 2}
	replayed, err = f.store.SetHostContext(ctx, admin, hostAsset, unknown)
	expectReplay(t, "back to unknown", replayed, err, false)

	trail := f.auditTrail(t)
	var writes []string
	for _, e := range trail {
		if e == "local_admin:test asset.context "+hostAsset+" allowed" {
			writes = append(writes, e)
		}
	}
	if len(writes) != 2 {
		t.Fatalf("each accepted revision is audited once, replays are not: %q", trail)
	}
}

func TestContextChangeRanksAgain(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	f.rankAll(t)
	_, err := f.store.SetHostContext(ctx, admin, hostAsset, internetHost(1))
	must(t, err)

	// Until the worker ranks again, the previous assessment shows, marked.
	before := listAll(t, f, inventory.FindingQuery{AssetID: hostAsset, Sort: inventory.SortPriority})
	for _, fd := range before {
		if !fd.RankingPending || fd.Assessment == nil || fd.Assessment.ContextRevision != 0 {
			t.Fatalf("before ranking: pending=%v %+v", fd.RankingPending, fd.Assessment)
		}
	}
	if n := f.rankAll(t); n != 6 {
		t.Fatalf("ranked %d findings, want host-1's 6", n)
	}
	for _, fd := range listAll(t, f, inventory.FindingQuery{AssetID: hostAsset, Sort: inventory.SortPriority}) {
		a := fd.Assessment
		if fd.RankingPending || a.ContextRevision != 1 || a.Context.Exposure != assessment.ReachInternet || a.Context.Revision != 1 {
			t.Fatalf("after ranking: pending=%v %+v", fd.RankingPending, a)
		}
		// A certificate does not say what its key is for, so only the
		// purpose can still be assumed: the host's facts were all given.
		if slices.ContainsFunc(a.AssumedFacts, func(f string) bool { return f != "purpose" }) {
			t.Fatalf("the host context was given, yet %s rests on %v", *fd.Evidence.Algorithm, a.AssumedFacts)
		}
	}
	// High exposure on host-1 ranks its strong RSA key above alpha host's.
	var hostRSA, alphaRSA int
	for i, fd := range listAll(t, f, inventory.FindingQuery{Sort: inventory.SortPriority}) {
		if *fd.Evidence.Algorithm == "RSA" && *fd.Evidence.KeyBits == 4096 {
			if fd.AssetID == hostAsset {
				hostRSA = i
			} else {
				alphaRSA = i
			}
		}
	}
	if hostRSA >= alphaRSA {
		t.Fatalf("host-1's internet-facing RSA key is at %d, alpha host's at %d", hostRSA, alphaRSA)
	}
}

func TestAssessPendingRanksEachFindingOnce(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	rules := baseline(t)
	for _, limit := range []int{0, -1, inventory.MaxAssessBatch + 1} {
		_, err := f.store.AssessPending(ctx, rules, limit)
		wantCode(t, err, inventory.KindInvalid, "invalid_limit")
	}

	// Another transaction holds every finding: nothing is ranked twice
	// and nobody waits.
	tx, err := f.pool.Begin(ctx)
	must(t, err)
	_, err = tx.Exec(ctx, `SELECT 1 FROM finding FOR UPDATE`)
	must(t, err)
	n, err := f.store.AssessPending(ctx, rules, 5)
	must(t, err)
	must(t, tx.Rollback(ctx))
	if n != 0 {
		t.Fatalf("ranked %d locked findings", n)
	}

	if n, err = f.store.AssessPending(ctx, rules, 5); err != nil || n != 5 {
		t.Fatalf("first batch: %d, %v", n, err)
	}
	if f.marked(t, "") != 7 {
		t.Fatalf("%d left", f.marked(t, ""))
	}
	if f.rankAll(t) != 7 || f.rankAll(t) != 0 {
		t.Fatal("the rest are ranked once")
	}
	var rows int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM finding_assessment`).Scan(&rows))
	if rows != 12 {
		t.Fatalf("%d stored assessments", rows)
	}
}

func TestRankingKeepsFactsAfterEvidenceIsGone(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	f.rankAll(t)
	before := listAll(t, f, inventory.FindingQuery{AssetID: hostAsset, Sort: inventory.SortPriority})

	// Retention removes the evidence; the host context then changes.
	_, err := f.pool.Exec(ctx, `UPDATE finding SET last_observation_id = NULL, first_observation_id = NULL WHERE asset_id = $1`, hostAsset)
	must(t, err)
	_, err = f.store.SetHostContext(ctx, admin, hostAsset, internetHost(1))
	must(t, err)
	if f.rankAll(t) != 6 {
		t.Fatal("host-1 not ranked again")
	}
	after := listAll(t, f, inventory.FindingQuery{AssetID: hostAsset, Sort: inventory.SortPriority})
	if len(after) != len(before) {
		t.Fatalf("%d findings after, %d before", len(after), len(before))
	}
	rules := map[string]string{}
	for _, fd := range before {
		rules[fd.Fingerprint] = fd.Assessment.RuleID
	}
	for _, fd := range after {
		if fd.Evidence != nil {
			t.Fatal("the evidence was meant to be gone")
		}
		if fd.Assessment.RuleID != rules[fd.Fingerprint] || fd.Assessment.ContextRevision != 1 {
			t.Fatalf("ranked without its kept facts: %+v", fd.Assessment)
		}
	}

	// A finding never ranked and without evidence has nothing to go on.
	_, err = f.pool.Exec(ctx, `DELETE FROM finding_assessment WHERE asset_id = $1`, hostAsset)
	must(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE finding SET needs_assessment = true WHERE asset_id = $1`, hostAsset)
	must(t, err)
	f.rankAll(t)
	for _, fd := range listAll(t, f, inventory.FindingQuery{AssetID: hostAsset}) {
		if fd.Assessment.Priority != assessment.TierUnknown || fd.Assessment.Exposure != knowledge.ExposureUnknown {
			t.Fatalf("no facts, yet %+v", fd.Assessment)
		}
	}
}

func TestProjectionMarksOnlyChangedFacts(t *testing.T) {
	f := setup(t)
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048), cert("b", "RSA", 2048)}})
	f.drain(t)
	if f.marked(t, "") != 2 || f.rankAll(t) != 2 {
		t.Fatal("new findings wait to be ranked")
	}
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 2048), cert("b", "RSA", 2048)}})
	f.drain(t)
	if f.marked(t, "") != 0 {
		t.Fatal("seeing the same facts again does not rank again")
	}
	f.scan(t, c, scanSpec{seen: []sighting{cert("a", "RSA", 1024), cert("b", "RSA", 2048)}})
	f.drain(t)
	if f.marked(t, "") != 1 || f.rankAll(t) != 1 {
		t.Fatal("a changed key size ranks that finding again")
	}
	for _, fd := range listAll(t, f, inventory.FindingQuery{}) {
		if *fd.Evidence.KeyBits == 1024 && fd.Assessment.Priority != assessment.TierHigh {
			t.Fatalf("a 1024-bit RSA key ranks %s", fd.Assessment.Priority)
		}
	}
}

func TestRefreshAssessmentBasis(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	rules := baseline(t)
	changed, err := f.store.RefreshAssessmentBasis(ctx, rules)
	if err != nil || !changed {
		t.Fatalf("first basis: %v, %v", changed, err)
	}
	f.rankAll(t)
	changed, err = f.store.RefreshAssessmentBasis(ctx, rules)
	if err != nil || changed || f.marked(t, "") != 0 {
		t.Fatalf("same basis: %v, %v, %d marked", changed, err, f.marked(t, ""))
	}
	// Another ruleset digest ranks everything again.
	_, err = f.pool.Exec(ctx, `UPDATE assessment_basis SET ruleset_digest = 'sha256:' || repeat('0', 64)`)
	must(t, err)
	changed, err = f.store.RefreshAssessmentBasis(ctx, rules)
	if err != nil || !changed || f.marked(t, "") != 12 {
		t.Fatalf("new rules: %v, %v, %d marked", changed, err, f.marked(t, ""))
	}
	f.rankAll(t)
	_, err = f.pool.Exec(ctx, `UPDATE assessment_basis SET policy_version = '0'`)
	must(t, err)
	if changed, err = f.store.RefreshAssessmentBasis(ctx, rules); err != nil || !changed || f.marked(t, "") != 12 {
		t.Fatalf("new policy: %v, %v", changed, err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.store.RefreshAssessmentBasis(canceled, rules); err == nil {
		t.Fatal("a canceled context records nothing")
	}
	if _, err := f.store.AssessPending(canceled, rules, 1); err == nil {
		t.Fatal("a canceled context ranks nothing")
	}
}

func TestPriorityFilterSortAndSummary(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()

	// Before ranking, every finding is pending and the sort still pages.
	if got := listAll(t, f, inventory.FindingQuery{Priority: inventory.PriorityPending}); len(got) != 12 {
		t.Fatalf("%d pending", len(got))
	}
	unranked := listAll(t, f, inventory.FindingQuery{Sort: inventory.SortPriority})
	if len(unranked) != 12 || unranked[0].Assessment != nil || !unranked[0].RankingPending {
		t.Fatalf("unranked: %d, %+v", len(unranked), unranked[0])
	}
	s, err := f.store.SummarizeFindings(ctx)
	must(t, err)
	want := []inventory.Count{{Key: "high"}, {Key: "medium"}, {Key: "low"}, {Key: "unknown"}, {Key: "pending", Count: 12}}
	if !slices.Equal(s.ByPriority, want) {
		t.Fatalf("by priority before ranking: %+v", s.ByPriority)
	}
	wantHeadline := []inventory.Count{{Key: "broken"}, {Key: "disallowed"}, {Key: "deprecated"}, {Key: "acceptable"}, {Key: "unknown"}, {Key: "pending", Count: 12}}
	if !slices.Equal(s.ByHeadline, wantHeadline) {
		t.Fatalf("by headline before ranking: %+v", s.ByHeadline)
	}

	// Rank five, so one page holds both ranked and unranked findings.
	_, err = f.store.AssessPending(ctx, baseline(t), 5)
	must(t, err)
	mixed := listAll(t, f, inventory.FindingQuery{Sort: inventory.SortPriority})
	seen := map[string]bool{}
	for i, fd := range mixed {
		seen[fd.AssetID+fd.Fingerprint] = true
		if i > 0 && fd.Assessment != nil && mixed[i-1].Assessment == nil {
			t.Fatalf("a ranked finding at %d follows an unranked one", i)
		}
	}
	if len(mixed) != 12 || len(seen) != 12 {
		t.Fatalf("paging across ranked and unranked: %d listed, %d distinct", len(mixed), len(seen))
	}

	f.rankAll(t)
	ranked := listAll(t, f, inventory.FindingQuery{Sort: inventory.SortPriority})
	for i := 1; i < len(ranked); i++ {
		a, b := ranked[i-1], ranked[i]
		ka := a.Assessment.SortKey(a.Evidence.KeyBits, "", "")
		kb := b.Assessment.SortKey(b.Evidence.KeyBits, "", "")
		if c := assessment.Compare(ka, kb); c > 0 || (c == 0 && a.AssetName > b.AssetName) {
			t.Fatalf("position %d (%s %s) sorts after %d (%s %s)", i-1, a.AssetName, *a.Evidence.Algorithm, i, b.AssetName, *b.Evidence.Algorithm)
		}
	}
	// SHA-1 on a certificate, its use unknown, cannot be ranked: it sorts
	// last (owner's spec, N3; a guessed use would rate it).
	if ranked[0].Assessment.Priority != assessment.TierHigh || ranked[11].Assessment.Priority != assessment.TierUnknown {
		t.Fatalf("high first: %s … %s", ranked[0].Assessment.Priority, ranked[11].Assessment.Priority)
	}

	high := listAll(t, f, inventory.FindingQuery{Priority: "high"})
	medium := listAll(t, f, inventory.FindingQuery{Priority: "medium"})
	if len(high) != 4 || len(medium) != 6 {
		t.Fatalf("%d high, %d medium", len(high), len(medium))
	}
	for _, fd := range high {
		if fd.Assessment.Priority != assessment.TierHigh {
			t.Fatalf("the high filter returned %s", fd.Assessment.Priority)
		}
	}
	if got := listAll(t, f, inventory.FindingQuery{Priority: "low"}); len(got) != 0 {
		t.Fatalf("%d low", len(got))
	}

	// The summary counts current findings only: one is made stale.
	_, err = f.pool.Exec(ctx, `UPDATE finding f SET status = 'stale' FROM observation o
		WHERE o.id = f.last_observation_id AND f.asset_id = $1 AND o.algorithm = 'Ed25519'`, hostAsset)
	must(t, err)
	s, err = f.store.SummarizeFindings(ctx)
	must(t, err)
	want = []inventory.Count{{Key: "high", Count: 4}, {Key: "medium", Count: 5}, {Key: "low"}, {Key: "unknown", Count: 2}, {Key: "pending"}}
	if !slices.Equal(s.ByPriority, want) {
		t.Fatalf("by priority: %+v", s.ByPriority)
	}
	// The headline counts agree with the current findings' own headlines.
	headlines := map[string]int64{}
	for _, fd := range listAll(t, f, inventory.FindingQuery{State: "current"}) {
		headlines[string(fd.Assessment.Classical)]++
	}
	wantHeadline = []inventory.Count{{Key: "broken", Count: headlines["broken"]}, {Key: "disallowed", Count: headlines["disallowed"]},
		{Key: "deprecated", Count: headlines["deprecated"]}, {Key: "acceptable", Count: headlines["acceptable"]},
		{Key: "unknown", Count: headlines["unknown"]}, {Key: "pending"}}
	if !slices.Equal(s.ByHeadline, wantHeadline) || headlines["disallowed"] == 0 || headlines["acceptable"] == 0 {
		t.Fatalf("by headline: %+v, listed %v", s.ByHeadline, headlines)
	}

	// A cursor belongs to its sort order.
	page, err := f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Sort: inventory.SortPriority})
	must(t, err)
	_, err = f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Sort: inventory.SortAsset, Cursor: *page.NextCursor})
	wantCode(t, err, inventory.KindInvalid, "invalid_cursor")
	_, err = f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 1, Priority: "urgent"})
	wantCode(t, err, inventory.KindInvalid, "invalid_filter")
}

func TestListAssetsShowsHostContext(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	_, err := f.store.SetHostContext(ctx, admin, hostAsset, internetHost(1))
	must(t, err)
	page, err := f.store.ListAssets(ctx, "", 10)
	must(t, err)
	got := map[string]inventory.HostContext{}
	for _, a := range page.Items {
		got[a.ID] = a.Context
	}
	if c := got[hostAsset]; c.Revision != 1 || c.Exposure != "internet" || c.ConfidentialityYears == nil || *c.ConfidentialityYears != 10 {
		t.Fatalf("host-1: %+v", c)
	}
	if c := got[repoAsset]; c.Revision != 0 || c.Sensitivity != "unknown" || c.ConfidentialityYears != nil {
		t.Fatalf("repo-1 starts unknown: %+v", c)
	}
}

// The database refuses a context outside the vocabulary, so a stored one
// always ranks.
func TestDatabaseChecksHostContext(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, stmt := range []string{
		`UPDATE asset SET context_sensitivity = 'secret'`,
		`UPDATE asset SET context_exposure = ''`,
		`UPDATE asset SET context_criticality = 'urgent'`,
		`UPDATE asset SET context_confidentiality_years = 201`,
		`UPDATE asset SET context_confidentiality_years = -1`,
	} {
		err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, stmt)
			return err
		})
		if err == nil {
			t.Errorf("accepted: %s", stmt)
		}
	}
}

// refuse makes the database raise on one kind of write to table, until
// the returned function removes it.
func (f *fixture) refuse(t *testing.T, table, event string) func() {
	t.Helper()
	ctx := context.Background()
	_, err := f.pool.Exec(ctx, `CREATE OR REPLACE FUNCTION qr_test_refuse() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'refused by test'; END $$`)
	must(t, err)
	_, err = f.pool.Exec(ctx, `CREATE TRIGGER qr_test_refuse BEFORE `+event+` ON `+table+` FOR EACH ROW EXECUTE FUNCTION qr_test_refuse()`)
	must(t, err)
	return func() {
		_, err := f.pool.Exec(ctx, `DROP TRIGGER qr_test_refuse ON `+table)
		must(t, err)
	}
}

// Every database refusal while ranking or recording a context is
// reported, and leaves nothing half done.
func TestRankingReportsDatabaseRefusals(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	rules := baseline(t)
	expectFailure := func(step string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: no error", step)
		}
		if _, ok := inventory.AsError(err); ok {
			t.Fatalf("%s: a database refusal reported as %v", step, err)
		}
	}

	undo := f.refuse(t, "finding_assessment", "INSERT")
	_, err := f.store.AssessPending(ctx, rules, 5)
	expectFailure("storing an assessment", err)
	undo()
	if f.marked(t, "") != 12 {
		t.Fatal("a failed batch ranked some findings")
	}
	undo = f.refuse(t, "finding", "UPDATE")
	_, err = f.store.AssessPending(ctx, rules, 5)
	expectFailure("clearing the mark", err)
	undo()
	f.rankAll(t)

	undo = f.refuse(t, "asset", "UPDATE")
	_, err = f.store.SetHostContext(ctx, admin, hostAsset, internetHost(1))
	expectFailure("updating the asset", err)
	undo()
	undo = f.refuse(t, "finding", "UPDATE")
	_, err = f.store.SetHostContext(ctx, admin, hostAsset, internetHost(1))
	expectFailure("marking the host's findings", err)
	_, err = f.pool.Exec(ctx, `UPDATE assessment_basis SET policy_version = '0'`)
	must(t, err)
	_, err = f.store.RefreshAssessmentBasis(ctx, rules)
	expectFailure("marking every finding", err)
	undo()
	var revision int64
	must(t, f.pool.QueryRow(ctx, `SELECT context_revision FROM asset WHERE id = $1`, hostAsset).Scan(&revision))
	if revision != 0 || f.marked(t, "") != 0 {
		t.Fatalf("a refused context change left revision %d and %d marked", revision, f.marked(t, ""))
	}

	_, err = f.pool.Exec(ctx, `ALTER TABLE assessment_basis RENAME COLUMN policy_version TO policy`)
	must(t, err)
	_, err = f.store.RefreshAssessmentBasis(ctx, rules)
	expectFailure("reading the basis", err)
	_, err = f.pool.Exec(ctx, `ALTER TABLE asset RENAME COLUMN context_revision TO revision`)
	must(t, err)
	_, err = f.store.SetHostContext(ctx, admin, hostAsset, internetHost(1))
	expectFailure("reading the context", err)
	_, err = f.pool.Exec(ctx, `ALTER TABLE asset RENAME COLUMN revision TO context_revision`)
	must(t, err)

	// Should the database's own check ever be lifted, the engine still
	// refuses a context outside its vocabulary rather than guess.
	_, err = f.pool.Exec(ctx, `ALTER TABLE asset DROP CONSTRAINT asset_context_sensitivity_check`)
	must(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE asset SET context_sensitivity = 'secret' WHERE id = $1`, hostAsset)
	must(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE finding SET needs_assessment = true WHERE asset_id = $1`, hostAsset)
	must(t, err)
	_, err = f.store.AssessPending(ctx, rules, inventory.MaxAssessBatch)
	expectFailure("an unknown sensitivity", err)
}

// A stored assessment the console cannot read is an error, not a blank.
func TestCorruptStoredAssessmentIsAnError(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	f.rankAll(t)
	_, err := f.pool.Exec(ctx, `UPDATE finding_assessment SET assessment = '{"priority": 5}'`)
	must(t, err)
	if _, err := f.store.ListFindings(ctx, inventory.FindingQuery{Limit: 10}); err == nil {
		t.Fatal("a corrupt assessment was listed")
	}
	if _, err := f.pool.Exec(ctx, `UPDATE finding_assessment SET assessment = '[]'`); err == nil {
		t.Fatal("the database accepted an assessment that is not an object")
	}
}

func TestStaleBatchPausesAndRestartReassesses(t *testing.T) {
	f := queryFixture(t)
	ctx := context.Background()
	rules := baseline(t)
	if changed, err := f.store.RefreshAssessmentBasis(ctx, rules); err != nil || !changed {
		t.Fatalf("bootstrap: %v, %v", changed, err)
	}
	if changed, err := f.store.RefreshAssessmentBasis(ctx, rules); err != nil || changed {
		t.Fatalf("restart: %v, %v", changed, err)
	}
	f.rankAll(t)
	_, err := f.pool.Exec(ctx, `UPDATE assessment_basis SET ruleset_digest = 'sha256:' || repeat('a', 64)`)
	must(t, err)
	if n, err := f.store.AssessPending(ctx, rules, 3); n != 0 || !errors.Is(err, inventory.ErrInactiveBasis) {
		t.Fatalf("stale batch: %d, %v", n, err)
	}
	if changed, err := f.store.RefreshAssessmentBasis(ctx, rules); !changed || err != nil {
		t.Fatalf("digest change: %v, %v", changed, err)
	}
	if n := f.marked(t, ""); n != 12 {
		t.Fatalf("restart left %d pending", n)
	}
	if n := f.rankAll(t); n != 12 {
		t.Fatalf("active worker ranked %d", n)
	}
}
