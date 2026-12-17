package inventory_test

import (
	"context"
	"slices"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

// byFact finds the one finding with this algorithm and wire purpose ("" for
// none) and key size (0 for none).
func byFact(t *testing.T, fs []inventory.Finding, algorithm, purpose string, bits int64) *assessment.Assessment {
	t.Helper()
	for _, f := range fs {
		e := f.Evidence
		if e == nil || e.Algorithm == nil || *e.Algorithm != algorithm {
			continue
		}
		if (purpose == "") != (e.Purpose == nil) || (e.Purpose != nil && *e.Purpose != purpose) {
			continue
		}
		if (bits == 0) != (e.KeyBits == nil) || (e.KeyBits != nil && *e.KeyBits != bits) {
			continue
		}
		if f.Assessment == nil {
			t.Fatalf("%s %s: not ranked", algorithm, purpose)
		}
		return f.Assessment
	}
	t.Fatalf("no finding %s %q %d", algorithm, purpose, bits)
	return nil
}

// F3 and F5 through ingest, the worker and the read model: the purpose a
// call showed and the key size an alias states reach the stored
// assessment, and a context change re-ranks from the stored facts with no
// new scan.
func TestPurposeAndKeySizeReachTheStoredAssessment(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, _ := f.enroll(t, hostAsset)
	f.scan(t, c, scanSpec{seen: []sighting{
		{detector: "go-stdlib", kind: "source", locator: "enc", algorithm: "RSA", purpose: "encryption"},
		{detector: "go-stdlib", kind: "source", locator: "sig", algorithm: "RSA", purpose: "signature"},
		{detector: "go-stdlib", kind: "source", locator: "gen", algorithm: "RSA"},
		{detector: "configuration", kind: "config", locator: "ssh", algorithm: "aes128-ctr", purpose: "encryption"},
		{detector: "configuration", kind: "config", locator: "bad", algorithm: "aes128-ctr", purpose: "encryption", keyBits: 256},
		{detector: "configuration", kind: "config", locator: "odd", algorithm: "AES", purpose: "encryption", keyBits: 255},
	}})
	f.drain(t)
	host := func(rev int64, years int) inventory.HostContext {
		return inventory.HostContext{Sensitivity: "unknown", ConfidentialityYears: &years, Exposure: "internal", Criticality: "unknown", Revision: rev}
	}
	_, err := f.store.SetHostContext(ctx, admin, hostAsset, host(1, 10))
	must(t, err)
	f.rankAll(t)
	all := listAll(t, f, inventory.FindingQuery{AssetID: hostAsset, Sort: inventory.SortPriority})

	enc, sig, gen := byFact(t, all, "RSA", "encryption", 0), byFact(t, all, "RSA", "signature", 0), byFact(t, all, "RSA", "", 0)
	if enc.Priority != assessment.TierHigh || !slices.Equal(enc.Purposes, []string{"encryption"}) ||
		len(enc.Recommendations) != 1 || enc.Recommendations[0].Purpose != "encryption" {
		t.Errorf("EncryptOAEP: %s %v %+v", enc.Priority, enc.Purposes, enc.Recommendations)
	}
	if sig.Priority != assessment.TierMedium || len(sig.Recommendations) != 1 || sig.Recommendations[0].Purpose != "signature" {
		t.Errorf("SignPSS: %s %+v", sig.Priority, sig.Recommendations)
	}
	if !slices.Equal(gen.Purposes, []string{"unknown"}) || !slices.Contains(gen.MissingFacts, "purpose") {
		t.Errorf("key generation: %v missing %v", gen.Purposes, gen.MissingFacts)
	}
	ssh := byFact(t, all, "aes128-ctr", "encryption", 0)
	if ssh.KeyBits == nil || *ssh.KeyBits != 128 || !ssh.KeyBitsFromName || ssh.RuleID != "aes-128-192" || len(ssh.Recommendations) != 0 {
		t.Errorf("aes128-ctr: %v %v %s %+v", ssh.KeyBits, ssh.KeyBitsFromName, ssh.RuleID, ssh.Recommendations)
	}
	bad := byFact(t, all, "aes128-ctr", "encryption", 256)
	if bad.Priority != assessment.TierUnknown || !slices.Contains(bad.ReasonCodes, "key_size_conflict") {
		t.Errorf("aes128-ctr with 256 bits: %s %v", bad.Priority, bad.ReasonCodes)
	}
	odd := byFact(t, all, "AES", "encryption", 255)
	if odd.Priority != assessment.TierUnknown || !slices.Contains(odd.ReasonCodes, "unsupported_key_size") {
		t.Errorf("AES-255: %s %v", odd.Priority, odd.ReasonCodes)
	}

	// 4 years, then 5: ranked again from the stored facts, no new scan.
	_, err = f.store.SetHostContext(ctx, admin, hostAsset, host(2, 4))
	must(t, err)
	f.rankAll(t)
	all = listAll(t, f, inventory.FindingQuery{AssetID: hostAsset, Sort: inventory.SortPriority})
	if a := byFact(t, all, "RSA", "encryption", 0); a.Priority != assessment.TierMedium || a.ContextRevision != 2 {
		t.Errorf("4 years: %s rev %d", a.Priority, a.ContextRevision)
	}
	_, err = f.store.SetHostContext(ctx, admin, hostAsset, host(3, 5))
	must(t, err)
	f.rankAll(t)
	all = listAll(t, f, inventory.FindingQuery{AssetID: hostAsset, Sort: inventory.SortPriority})
	if a := byFact(t, all, "RSA", "encryption", 0); a.Priority != assessment.TierHigh {
		t.Errorf("5 years: %s", a.Priority)
	}
	if a := byFact(t, all, "aes128-ctr", "encryption", 0); a.KeyBits == nil || *a.KeyBits != 128 {
		t.Errorf("reassessed aes128-ctr lost its size: %v", a.KeyBits)
	}
}
