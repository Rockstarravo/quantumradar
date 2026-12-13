package inventory_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
	"github.com/Rockstarravo/quantumradar/internal/discovery/source"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

// The weak_key and legacy_algorithm concerns the inventory computes in SQL
// and the reason codes of the baseline ruleset agree on every name either
// side knows, in any case, at every key size around their edges.
func TestConcernsMatchTheBaselineRules(t *testing.T) {
	pool := pgtest.New(t)
	rules, err := knowledge.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	names := rules.Names(knowledge.KindAlgorithm)
	ha, _ := host.Vocabulary()
	sa, _ := source.Vocabulary()
	names = append(names, ha...)
	names = append(names, sa...)
	names = append(names, "RSA", "DSA", "DH", "EC", "ECDSA", "ECDH", "MD5", "SHA-1", "SHA1", "DES", "3DES",
		"DESEDE", "TRIPLEDES", "RC2", "RC4", "X25519", "unknown", "")
	var all []string
	for _, n := range names {
		all = append(all, n, strings.ToUpper(n), strings.ToLower(n))
	}
	slices.Sort(all)
	all = slices.Compact(all)
	sizes := []int64{0, 1, 223, 224, 225, 1023, 1024, 2047, 2048, 2049, 4096, 1000000}

	query := `SELECT coalesce(` + inventory.WeakKeySQL + `, false), coalesce(` + inventory.LegacyAlgorithmSQL + `, false)
		FROM (VALUES ($1::text, $2::integer)) o(algorithm, key_bits)`
	ctx := context.Background()
	checked := 0
	for _, name := range all {
		for _, size := range append(slices.Clone(sizes), -1) {
			var bits *int64
			if size >= 0 {
				bits = &size
			}
			var weak, legacy bool
			if err := pool.QueryRow(ctx, query, name, bits).Scan(&weak, &legacy); err != nil {
				t.Fatal(err)
			}
			got := rules.Lookup(knowledge.Evidence{ArtifactKind: "certificate", Algorithm: &name, KeyBits: bits})
			if slices.Contains(got.ReasonCodes, "weak_key_size") != weak || slices.Contains(got.ReasonCodes, "legacy_algorithm") != legacy {
				t.Errorf("%q at %v bits: SQL weak=%v legacy=%v, rules %v", name, size, weak, legacy, got.ReasonCodes)
			}
			checked++
		}
	}
	t.Logf("%d name and size pairs agree", checked)
}
