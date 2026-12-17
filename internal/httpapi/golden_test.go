package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/golden"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
)

// goldenDetector names, for each artifact kind, the detector and evidence
// type a collector reports it with. Ranking reads neither, so these only
// make the observations look like the ones collectors send.
var goldenDetector = map[string][2]string{
	"certificate": {"x509", "public_metadata"},
	"public_key":  {"public-key", "public_metadata"},
	"config":      {"crypto-config", "configured"},
	"source":      {"go-source", "static_call"},
	"package":     {"dpkg", "installed"},
	"library":     {"elf", "linked"},
	"manifest":    {"dependency-manifest", "manifest"},
}

// TestPipelineGivesTheReviewedAnswers sends every golden case that can
// travel the collector wire through enrollment, ingest, projection, ranking
// and the findings API, setting each host context through the operator API,
// and compares what an operator reads with the reviewed answer.
func TestPipelineGivesTheReviewedAnswers(t *testing.T) {
	m, err := golden.Load()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := knowledge.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t)
	ctx := context.Background()
	operator := httptest.NewServer(httpapi.OperatorHandler(withHealth{e.store},
		fakeVerifier{"operator": {Subject: "operator-1", Role: oidc.RoleOperator}},
		slog.New(slog.NewTextHandler(io.Discard, nil)), httpapi.DefaultLimits(nil), nil))
	t.Cleanup(operator.Close)

	var wire []golden.Case
	for _, c := range m.Cases {
		if c.EngineOnly == "" {
			wire = append(wire, c)
		}
	}
	uploadGoldenScan(t, e, wire)
	q := jobs.New(e.pool, nil)
	for {
		worked, err := e.store.ProjectNext(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		if !worked {
			break
		}
	}

	// The undescribed context is the one a new host has, so it is
	// checked before any context is set.
	order := []string{"undescribed", "internal-10y", "internal-4y", "internet-critical"}
	if len(order) != len(m.Contexts) {
		t.Fatalf("contexts %d, test covers %d", len(m.Contexts), len(order))
	}
	checked := 0
	for i, name := range order {
		hc, ok := m.Contexts[name]
		if !ok {
			t.Fatalf("context %q missing", name)
		}
		if i > 0 {
			setGoldenContext(t, operator.URL, i, hc)
		}
		for {
			n, err := e.store.AssessPending(ctx, rules, inventory.MaxAssessBatch)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				break
			}
		}
		findings := listGoldenFindings(t, operator.URL)
		for _, c := range wire {
			if c.Context != name {
				continue
			}
			checked++
			matched := 0
			for _, f := range findings {
				if !sameEvidence(c, f) {
					continue
				}
				matched++
				if f.Assessment == nil {
					t.Errorf("%s: finding not ranked", c.ID)
					continue
				}
				for _, d := range golden.Compare(c.Expect, *f.Assessment) {
					t.Errorf("%s: %s", c.ID, d)
				}
			}
			if matched == 0 {
				t.Errorf("%s: no finding through the API", c.ID)
			}
		}
	}
	if checked != len(wire) {
		t.Fatalf("checked %d of %d wire cases", checked, len(wire))
	}
}

// uploadGoldenScan sends one complete scan holding one observation per case;
// the case ID is the locator, so each case is its own artifact.
func uploadGoldenScan(t *testing.T, e *env, cases []golden.Case) {
	t.Helper()
	client, _ := e.enrollOverHTTP(t)
	base := e.collector.URL + "/v1/collector/scans/" + scanID
	start := fmt.Sprintf(`{"assetId":%q,"scopeId":%q,"revision":1,"contractVersion":1,"mode":"full","source":"host","commit":null,"startedAt":"2026-12-07T00:00:00Z"}`, assetID, scopeID)
	if r := do(t, client, "PUT", base, start); r.status != http.StatusOK {
		t.Fatalf("start: %d %s", r.status, r.body)
	}
	counts := map[string]int64{}
	obs := make([]map[string]any, 0, len(cases))
	for _, c := range cases {
		d, ok := goldenDetector[c.Evidence.Kind]
		if !ok {
			t.Fatalf("%s: no detector for kind %q", c.ID, c.Evidence.Kind)
		}
		counts[d[0]]++
		obs = append(obs, map[string]any{
			"detector": d[0], "detectorVersion": "1", "artifactKind": c.Evidence.Kind, "source": "host",
			"locator": c.ID, "line": nil, "observedAt": "2026-12-07T00:00:00Z", "evidenceType": d[1],
			"confidence": "high", "algorithm": optional(c.Evidence.Algorithm), "purpose": optional(c.Evidence.Purpose),
			"keyBits": c.Evidence.KeyBits, "curve": nil, "library": optional(c.Evidence.Library), "libraryVersion": nil,
		})
	}
	batch, err := json.Marshal(map[string]any{"observations": obs})
	if err != nil {
		t.Fatal(err)
	}
	if r := do(t, client, "PUT", base+"/batches/0", string(batch)); r.status != http.StatusOK {
		t.Fatalf("batch: %d %s", r.status, r.body)
	}
	coverage := make([]map[string]any, 0, len(counts))
	for _, det := range slices.Sorted(mapKeys(counts)) {
		n := counts[det]
		coverage = append(coverage, map[string]any{"detector": det, "detectorVersion": "1", "eligible": n,
			"visited": n, "skipped": 0, "inaccessible": 0, "unsupported": 0, "budgetExceeded": 0})
	}
	fin, err := json.Marshal(map[string]any{"batchCount": 1, "outcome": "complete", "finishedAt": "2026-12-07T00:01:00Z",
		"coverage": coverage, "omissions": []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if r := do(t, client, "PUT", base+"/finalization", string(fin)); r.status != http.StatusOK {
		t.Fatalf("finalize: %d %s", r.status, r.body)
	}
}

func mapKeys(m map[string]int64) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func optional(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func setGoldenContext(t *testing.T, base string, revision int, hc golden.Context) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"revision": revision, "sensitivity": hc.Sensitivity,
		"confidentialityYears": hc.ConfidentialityYears, "exposure": hc.Exposure, "criticality": hc.Criticality})
	if err != nil {
		t.Fatal(err)
	}
	r := operatorCall(t, http.MethodPut, base+"/v1/assets/"+assetID+"/context", string(body))
	if r.status != http.StatusOK {
		t.Fatalf("context revision %d: %d %s", revision, r.status, r.body)
	}
}

func listGoldenFindings(t *testing.T, base string) []inventory.Finding {
	t.Helper()
	var all []inventory.Finding
	cursor := ""
	for {
		url := base + "/v1/findings?assetId=" + assetID + "&limit=" + fmt.Sprint(inventory.MaxPageSize)
		if cursor != "" {
			url += "&cursor=" + cursor
		}
		r := operatorCall(t, http.MethodGet, url, "")
		if r.status != http.StatusOK {
			t.Fatalf("findings: %d %s", r.status, r.body)
		}
		var p inventory.FindingPage
		if err := json.Unmarshal(r.body, &p); err != nil {
			t.Fatal(err)
		}
		all = append(all, p.Items...)
		if p.NextCursor == nil {
			return all
		}
		cursor = *p.NextCursor
	}
}

func operatorCall(t *testing.T, method, url, body string) response {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer operator")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return response{resp.StatusCode, out}
}

// sameEvidence reports whether a finding holds exactly the case's facts.
func sameEvidence(c golden.Case, f inventory.Finding) bool {
	if f.ArtifactKind != c.Evidence.Kind || f.Evidence == nil {
		return false
	}
	ev := f.Evidence
	return deref(ev.Algorithm) == c.Evidence.Algorithm && deref(ev.Library) == c.Evidence.Library &&
		deref(ev.Purpose) == c.Evidence.Purpose && sameBits(ev.KeyBits, c.Evidence.KeyBits)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func sameBits(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
