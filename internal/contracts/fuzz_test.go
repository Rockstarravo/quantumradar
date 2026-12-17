package contracts

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// Every body these functions see comes from a collector or an operator's
// browser, so they must never panic, and what they accept must already meet
// the rules the rest of the server relies on.

func fuzzSeeds(f *testing.F) {
	for _, s := range []string{
		validStart,
		validPlan,
		`[` + validPlan + `]`,
		`{"observations":[` + validObservation + `]}`,
		`{"batchCount":1,"outcome":"complete","finishedAt":"2026-12-07T00:00:00Z","coverage":[{"detector":"x509","detectorVersion":"1","eligible":3,"visited":3,"skipped":0,"inaccessible":0,"unsupported":0,"budgetExceeded":0}],"omissions":[]}`,
		`{"version":"0.3.0","capabilities":["x509-certificate:1"],"spoolBytes":0,"lastScanId":null}`,
		`{"authorization":"a","csr":"-----BEGIN CERTIFICATE REQUEST-----","version":"0.3.0"}`,
		`{"kind":"host","namespace":"site","externalIdentity":"web-1","displayHandle":"Web server 1"}`,
		`{"revision":2,"selectorHandles":["etc"],"detectors":["x509-certificate"],"freshnessHours":24}`,
		`{"status":"suspended","reasonCode":"maintenance"}`,
		`{"expiresAt":null}`,
		`{"revision":1,"sensitivity":"high","confidentialityYears":10,"exposure":"internet","criticality":"unknown"}`,
		`{"revision":2,"sensitivity":"unknown","confidentialityYears":null,"exposure":"unknown","criticality":"low"}`,
		`{"a":"é😀","b":[1,-2,9007199254740992],"c":{"z":null,"a":true}}`,
		`{"a":1,"a":2}`,
		`{"a":1.0}`,
		`[]`, `null`, `"\ud800"`, ``,
	} {
		f.Add([]byte(s))
	}
}

// FuzzParse checks the RFC 8785 digest: canonical output parses again to
// the same canonical bytes and digest, so a retry that differs only in
// layout, key order or escapes is recognized as the same request.
func FuzzParse(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse(data)
		if err != nil {
			return
		}
		var canonical bytes.Buffer
		if err := canonicalize(&canonical, d.tree); err != nil {
			t.Fatalf("accepted body has no canonical form: %v", err)
		}
		if !utf8.Valid(canonical.Bytes()) {
			t.Fatalf("canonical form is not UTF-8: %q", canonical.Bytes())
		}
		again, err := Parse(canonical.Bytes())
		if err != nil {
			t.Fatalf("canonical form %q does not parse: %v", canonical.Bytes(), err)
		}
		if again.Digest != d.Digest {
			t.Fatalf("digest changed after canonicalizing %q", data)
		}
		var twice bytes.Buffer
		if err := canonicalize(&twice, again.tree); err != nil || !bytes.Equal(twice.Bytes(), canonical.Bytes()) {
			t.Fatalf("canonical form is not stable: %q then %q", canonical.Bytes(), twice.Bytes())
		}
	})
}

// FuzzDecoders feeds the same bytes to every request decoder. Each must
// either refuse or return a value its own validators accept, and a
// collector request's digest must be the one Parse gives the same body.
// hostScale is the vocabulary of a host's sensitivity and criticality.
var hostScale = []string{"low", "moderate", "high", "unknown"}

func FuzzDecoders(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		digest := func(name string, d Decoded) {
			p, err := Parse(data)
			if err != nil || p.Digest != d.Digest {
				t.Fatalf("%s accepted %q with a digest Parse does not give (%v)", name, data, err)
			}
		}
		if _, d, err := DecodeEnrollment(data); err == nil {
			digest("DecodeEnrollment", d)
		}
		if h, d, err := DecodeHeartbeat(data); err == nil {
			digest("DecodeHeartbeat", d)
			if h.SpoolBytes < 0 || (h.LastScanID != nil && !ValidUUID(*h.LastScanID)) {
				t.Fatalf("heartbeat %+v accepted", h)
			}
		}
		if s, d, err := DecodeScanStart(data); err == nil {
			digest("DecodeScanStart", d)
			// A scope revision starts at 0 (OpenAPI ScanStart.revision,
			// minimum 0), the same bound the scope write accepts.
			if !ValidUUID(s.AssetID) || !ValidUUID(s.ScopeID) || s.Revision < 0 || s.Revision > maxCount {
				t.Fatalf("scan start %+v accepted", s)
			}
		}
		if b, d, err := DecodeBatch(data); err == nil {
			digest("DecodeBatch", d)
			if len(b.Observations) > MaxBatchObservations {
				t.Fatalf("batch of %d accepted", len(b.Observations))
			}
			for _, o := range b.Observations {
				if !ValidObservation(o) {
					t.Fatalf("observation %+v accepted", o)
				}
			}
		}
		if fin, d, err := DecodeFinalize(data); err == nil {
			digest("DecodeFinalize", d)
			if fin.BatchCount < 0 {
				t.Fatalf("finalize %+v accepted", fin)
			}
		}
		if plans, err := DecodePlans(data); err == nil {
			for _, p := range plans {
				if !ValidPlan(p) {
					t.Fatalf("plan %+v accepted", p)
				}
			}
		}
		if a, err := DecodeAsset(data); err == nil {
			if !ValidToken(a.Namespace) || !ValidToken(a.ExternalIdentity) || !ValidDisplayName(a.DisplayHandle) {
				t.Fatalf("asset %+v accepted", a)
			}
		}
		// The schema allows revision 0, no selectors or detectors, and a
		// freshness of 0 hours; the decoder must hold its own bounds.
		if s, err := DecodeScope(data); err == nil &&
			(s.Revision < 0 || s.Revision > 100000000 || s.FreshnessHours < 0 || s.FreshnessHours > 8760 ||
				s.SelectorHandles == nil || s.Detectors == nil || len(s.SelectorHandles) > 100 || len(s.Detectors) > 100) {
			t.Fatalf("scope %+v accepted", s)
		}
		if c, err := DecodeCollectorStatus(data); err == nil && c.Status != "active" && c.Status != "suspended" && c.Status != "revoked" {
			t.Fatalf("collector status %+v accepted", c)
		}
		if h, err := DecodeHostContext(data); err == nil &&
			(h.Revision < 1 || h.Revision > 100000000 || (h.ConfidentialityYears != nil && (*h.ConfidentialityYears < 0 || *h.ConfidentialityYears > 200)) ||
				!slices.Contains(hostScale, h.Sensitivity) || !slices.Contains(hostScale, h.Criticality) ||
				!slices.Contains([]string{"internet", "internal", "isolated", "unknown"}, h.Exposure)) {
			t.Fatalf("host context %+v accepted", h)
		}
		_, _ = DecodeAssignment(data)
		_, _ = DecodeRenewal(data)
	})
}

// FuzzValidDisplayName checks the display-name rule against its own
// description, written out a second, simpler way.
func FuzzValidDisplayName(f *testing.F) {
	for _, s := range []string{"Web server 1", "web-01", "", " a", "a ", "a  b", "a\tb", "a\u00a0b", "a\u202eb", "\u6570\u636e\u5e93 2", strings.Repeat("\u00e9", 49)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidDisplayName(s) {
			return
		}
		switch {
		case !utf8.ValidString(s), s == "", len(s) > MaxDisplayName:
			t.Fatalf("%q accepted: not UTF-8, empty or too long", s)
		case strings.TrimSpace(s) != s, strings.Contains(s, "  "):
			t.Fatalf("%q accepted: spaces at an end or doubled", s)
		}
		for _, r := range s {
			if r != ' ' && (r < 0x21 || r == 0x7f || r == 0xa0 || r == 0x3000 || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)) {
				t.Fatalf("%q accepted: holds %U", s, r)
			}
		}
	})
}
