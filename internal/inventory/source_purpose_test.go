package inventory_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

// Calls on the same algorithm in one file can require different migrations.
func TestSourceCallsKeepBothPurposes(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	collector, _ := f.enroll(t, repoAsset)
	id := nextScanID()
	_, err := f.store.StartScan(ctx, collector, id, startBody(repoAsset, "git", ptr(commit)))
	must(t, err)
	call := func(purpose string) string {
		return strings.NewReplacer(
			`"certificate"`, `"source"`,
			`"public_metadata"`, `"static_call"`,
			`"purpose":null`, `"purpose":"`+purpose+`"`,
		).Replace(observation("git", "same-file"))
	}
	body := `{"observations":[` + call("encryption") + "," + call("signature") + "," + call("signature") + "]}"
	_, err = f.store.PutBatch(ctx, collector, id, 0, []byte(body))
	must(t, err)
	_, err = f.store.FinalizeScan(ctx, collector, id, finalizeBody(1, "complete"))
	must(t, err)
	f.drain(t)
	if n := f.rankAll(t); n != 2 {
		t.Fatalf("got %d ranked uses, want two", n)
	}
	want := map[string]string{"signature": "ML-DSA", "encryption": "ML-KEM"}
	for _, fd := range listAll(t, f, inventory.FindingQuery{AssetID: repoAsset}) {
		a := fd.Assessment
		if a == nil || len(a.Purposes) != 1 || len(a.Recommendations) != 1 || a.Recommendations[0].Algorithms[0] != want[a.Purposes[0]] {
			t.Fatalf("wrong purpose or advice: %+v", a)
		}
		delete(want, a.Purposes[0])
	}
	if len(want) != 0 {
		t.Fatalf("missing %v", want)
	}
}
