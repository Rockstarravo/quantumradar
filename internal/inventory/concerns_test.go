package inventory_test

import (
	"context"
	"slices"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

// Concerns follow the finding's own rating, in one place on the server:
// the Concerns column, the concern filter and the summary tiles agree with
// each other and with the rating beside them.
func TestConcernsFollowTheRating(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{
		// Disallowed by NIST and IETF: a weak protocol, not a key size.
		{detector: "configuration", kind: "config", locator: "nginx", algorithm: "TLSv1", purpose: "other"},
		// Disallowed because the key is too short.
		cert("rsa-1024", "RSA", 1024),
		// Acceptable today.
		{detector: "configuration", kind: "config", locator: "aes", algorithm: "AES-256", purpose: "encryption"},
	}})
	f.drain(t)

	// Before ranking nothing is known, so nothing is claimed either way.
	for _, fd := range listAll(t, f, inventory.FindingQuery{AssetID: hostAsset}) {
		if fd.Assessment != nil || len(fd.Concerns) != 0 {
			t.Fatalf("unranked %s: concerns %v", *fd.Evidence.Algorithm, fd.Concerns)
		}
	}

	f.rankAll(t)
	want := map[string][]string{
		"TLSv1":   {inventory.ConcernLegacyAlgorithm},
		"RSA":     {inventory.ConcernWeakKey},
		"AES-256": {},
	}
	for _, fd := range listAll(t, f, inventory.FindingQuery{AssetID: hostAsset}) {
		alg := *fd.Evidence.Algorithm
		if !slices.Equal(fd.Concerns, want[alg]) {
			t.Errorf("%s rated %s: concerns %v, want %v", alg, fd.Assessment.Classical, fd.Concerns, want[alg])
		}
	}

	s, err := f.store.SummarizeFindings(ctx)
	must(t, err)
	for concern, tile := range map[string]int64{inventory.ConcernWeakKey: s.WeakKeys, inventory.ConcernLegacyAlgorithm: s.LegacyAlgorithms} {
		listed := listAll(t, f, inventory.FindingQuery{State: "current", Concern: concern})
		if int64(len(listed)) != tile || tile != 1 {
			t.Errorf("%s: tile %d, filtered list %d", concern, tile, len(listed))
		}
		for _, fd := range listed {
			if !slices.Contains(fd.Concerns, concern) {
				t.Errorf("%s filter returned %s with concerns %v", concern, *fd.Evidence.Algorithm, fd.Concerns)
			}
		}
	}

	// The rating, not the evidence, decides: with the evidence gone the
	// concerns stay.
	_, err = f.pool.Exec(ctx, `UPDATE finding SET last_observation_id = NULL WHERE asset_id = $1`, hostAsset)
	must(t, err)
	n := 0
	for _, fd := range listAll(t, f, inventory.FindingQuery{AssetID: hostAsset}) {
		n += len(fd.Concerns)
	}
	if n != 2 {
		t.Errorf("concerns without evidence: %d, want 2", n)
	}
}
