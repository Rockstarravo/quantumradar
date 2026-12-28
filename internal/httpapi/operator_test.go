package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
)

type fakeVerifier map[string]oidc.Principal

func (f fakeVerifier) Verify(_ context.Context, raw string) (oidc.Principal, error) {
	if raw == "down" {
		return oidc.Principal{}, oidc.ErrUnavailable
	}
	if p, ok := f[raw]; ok {
		return p, nil
	}
	return oidc.Principal{}, oidc.ErrUnauthenticated
}

func TestOperatorScanList(t *testing.T) {
	svc := &fakeOperatorService{}
	srv := operatorServer(t, svc)
	r := call(t, srv, http.MethodGet, "/v1/scans", "Bearer viewer")
	if r.status != http.StatusOK || svc.scanQuery != (inventory.ScanQuery{Limit: 50}) || r.body["nextCursor"] != nil {
		t.Fatalf("default: %d %v %+v", r.status, r.body, svc.scanQuery)
	}
	if items, _ := r.body["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != scanID {
		t.Fatalf("items: %v", r.body["items"])
	}
	// Filters reach the store as given; it validates them.
	if r := call(t, srv, http.MethodGet, "/v1/scans?assetId="+assetID+"&state=open&limit=10&cursor=abc", "Bearer viewer"); r.status != http.StatusOK ||
		svc.scanQuery != (inventory.ScanQuery{Cursor: "abc", Limit: 10, AssetID: assetID, State: "open"}) {
		t.Fatalf("filters: %d %+v", r.status, svc.scanQuery)
	}
	before := svc.calls
	for query, code := range map[string]string{
		"?state=a&state=b": "invalid_query", "?assetId=a&assetId=b": "invalid_query", "?sort=recent": "invalid_query",
		"?limit=0": "invalid_limit", "?cursor=": "invalid_cursor",
	} {
		expectError(t, call(t, srv, http.MethodGet, "/v1/scans"+query, "Bearer viewer"), http.StatusBadRequest, code)
	}
	expectError(t, call(t, srv, http.MethodGet, "/v1/scans", ""), http.StatusUnauthorized, "unauthenticated")
	if svc.calls != before {
		t.Fatal("service called for a refused request")
	}
	svc.err = &inventory.Error{Kind: inventory.KindInvalid, Code: "invalid_filter"}
	expectError(t, call(t, srv, http.MethodGet, "/v1/scans?state=done", "Bearer viewer"), http.StatusBadRequest, "invalid_filter")
	svc.err = errors.New("down")
	expectError(t, call(t, srv, http.MethodGet, "/v1/scans", "Bearer viewer"), http.StatusServiceUnavailable, "unavailable")
}

// fakeOperatorService implements the read routes; the embedded nil
// interface makes any other call panic, which fails the test.
type fakeOperatorService struct {
	httpapi.OperatorService
	calls        int
	cursor       string
	limit        int
	findingQuery inventory.FindingQuery
	scanQuery    inventory.ScanQuery
	scanID       string
	err          error
}

func (f *fakeOperatorService) ListFindings(_ context.Context, q inventory.FindingQuery) (inventory.FindingPage, error) {
	f.calls++
	f.cursor, f.limit, f.findingQuery = q.Cursor, q.Limit, q
	next := "next"
	return inventory.FindingPage{Items: []inventory.Finding{{AssetID: assetID, ScopeID: scopeID, Fingerprint: strings.Repeat("a", 64),
		State: "new", LastSeen: "2026-12-07T00:00:00Z"}}, NextCursor: &next}, f.err
}

func (f *fakeOperatorService) SummarizeFindings(context.Context) (inventory.FindingSummary, error) {
	f.calls++
	return inventory.FindingSummary{Total: 2, WeakKeys: 1, ByAlgorithm: []inventory.Count{{Key: "RSA", Count: 2}}, ByAsset: []inventory.Count{},
		AsOf: "2026-12-07T00:00:00Z"}, f.err
}

func (f *fakeOperatorService) Coverage(context.Context) (inventory.Coverage, error) {
	f.calls++
	return inventory.Coverage{Expected: 3, Unknown: 3, AsOf: "2026-12-07T00:00:00Z"}, f.err
}

func (f *fakeOperatorService) GetScan(_ context.Context, id string) (inventory.ScanStatus, error) {
	f.calls++
	f.scanID = id
	return inventory.ScanStatus{ID: id, AssetID: assetID, State: "open"}, f.err
}

func (f *fakeOperatorService) ListScans(_ context.Context, q inventory.ScanQuery) (inventory.ScanPage, error) {
	f.calls++
	f.scanQuery = q
	return inventory.ScanPage{Items: []inventory.ScanStatus{{ID: scanID, AssetID: assetID, State: "open",
		Coverage: []contracts.CoverageUnit{}}}}, f.err
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func operatorServer(t *testing.T, svc *fakeOperatorService) *httptest.Server {
	t.Helper()
	v := fakeVerifier{
		"viewer":  {Subject: "v", Role: oidc.RoleViewer},
		"admin":   {Subject: "a", Role: oidc.RoleAdministrator},
		"no-role": {Subject: "n", Role: oidc.RoleNone},
	}
	srv := httptest.NewServer(httpapi.OperatorHandler(svc, v, slog.New(slog.NewTextHandler(io.Discard, nil)), httpapi.DefaultLimits(nil), nil))
	t.Cleanup(srv.Close)
	return srv
}

type reply struct {
	status int
	header http.Header
	body   map[string]any
}

func call(t *testing.T, srv *httptest.Server, method, path string, auth ...string) reply {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range auth {
		req.Header.Add("Authorization", a)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if method != http.MethodHead {
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("%s %s: non-JSON body: %v", method, path, err)
		}
	}
	return reply{resp.StatusCode, resp.Header, body}
}

func expectError(t *testing.T, r reply, status int, code string) {
	t.Helper()
	if r.status != status || r.body["code"] != code || len(r.body) != 2 {
		t.Fatalf("got %d %v, want %d %s", r.status, r.body, status, code)
	}
	if id, _ := r.body["requestId"].(string); !uuidPattern.MatchString(id) {
		t.Fatalf("bad request id %q", id)
	}
	if r.header.Get("Cache-Control") != "no-store" || r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", r.header)
	}
}

func TestOperatorAuthenticationPrecedesRouting(t *testing.T) {
	svc := &fakeOperatorService{}
	srv := operatorServer(t, svc)
	for _, tc := range []struct {
		name string
		auth []string
		want string // WWW-Authenticate
	}{
		{"missing", nil, "Bearer"},
		{"empty", []string{""}, "Bearer"},
		{"basic", []string{"Basic dXNlcjpwdw=="}, "Bearer"},
		{"no token", []string{"Bearer "}, "Bearer"},
		{"two credentials", []string{"Bearer viewer", "Bearer viewer"}, "Bearer"},
		{"embedded space", []string{"Bearer viewer extra"}, "Bearer"},
		{"invalid", []string{"Bearer forged"}, `Bearer error="invalid_token"`},
	} {
		for _, path := range []string{"/v1/findings", "/v1/coverage", "/v1/scans/" + scanID, "/v1/unknown", "/"} {
			r := call(t, srv, http.MethodGet, path, tc.auth...)
			expectError(t, r, http.StatusUnauthorized, "unauthenticated")
			if got := r.header.Get("WWW-Authenticate"); got != tc.want {
				t.Fatalf("%s %s: WWW-Authenticate %q", tc.name, path, got)
			}
		}
	}
	if svc.calls != 0 {
		t.Fatalf("service called %d times without authentication", svc.calls)
	}

	// The scheme is case-insensitive per RFC 9110.
	if r := call(t, srv, http.MethodGet, "/v1/coverage", "bearer viewer"); r.status != http.StatusOK {
		t.Fatalf("lowercase scheme: %d", r.status)
	}
	// Unknown routes and methods are 404 only after authentication.
	expectError(t, call(t, srv, http.MethodGet, "/v1/unknown", "Bearer viewer"), http.StatusNotFound, "not_found")
	expectError(t, call(t, srv, http.MethodPost, "/v1/findings", "Bearer viewer"), http.StatusNotFound, "not_found")

	// An unreachable issuer is a temporary server condition, not a bad token.
	r := call(t, srv, http.MethodGet, "/v1/coverage", "Bearer down")
	expectError(t, r, http.StatusServiceUnavailable, "unavailable")
	if r.header.Get("Retry-After") == "" || r.header.Get("WWW-Authenticate") != "" {
		t.Fatalf("unavailable headers: %v", r.header)
	}
}

func TestOperatorRolesAreEnforced(t *testing.T) {
	svc := &fakeOperatorService{}
	srv := operatorServer(t, svc)
	for _, path := range []string{"/v1/findings", "/v1/coverage", "/v1/scans/" + scanID} {
		expectError(t, call(t, srv, http.MethodGet, path, "Bearer no-role"), http.StatusForbidden, "forbidden")
	}
	if svc.calls != 0 {
		t.Fatalf("service called %d times without a role", svc.calls)
	}
	for _, token := range []string{"viewer", "admin"} {
		if r := call(t, srv, http.MethodGet, "/v1/coverage", "Bearer "+token); r.status != http.StatusOK || r.body["expected"] != 3.0 {
			t.Fatalf("%s: %d %v", token, r.status, r.body)
		}
	}
}

func TestOperatorFindingsQuery(t *testing.T) {
	svc := &fakeOperatorService{}
	srv := operatorServer(t, svc)
	r := call(t, srv, http.MethodGet, "/v1/findings", "Bearer viewer")
	if r.status != http.StatusOK || svc.limit != 50 || svc.cursor != "" || r.body["nextCursor"] != "next" {
		t.Fatalf("default: %d %v limit=%d", r.status, r.body, svc.limit)
	}
	if items, _ := r.body["items"].([]any); len(items) != 1 || items[0].(map[string]any)["observationId"] != nil {
		t.Fatalf("items: %v", r.body["items"])
	}
	if r := call(t, srv, http.MethodGet, "/v1/findings?limit=100&cursor=abc", "Bearer viewer"); r.status != http.StatusOK || svc.limit != 100 || svc.cursor != "abc" {
		t.Fatalf("explicit: %d limit=%d cursor=%q", r.status, svc.limit, svc.cursor)
	}
	// Filters and sort reach the store as given; it validates them.
	if r := call(t, srv, http.MethodGet, "/v1/findings?sort=recent&state=current&assetId="+assetID+"&algorithm=RSA&concern=weak_key&q=web%20server", "Bearer viewer"); r.status != http.StatusOK ||
		svc.findingQuery != (inventory.FindingQuery{Limit: 50, Sort: "recent", State: "current", AssetID: assetID, Algorithm: "RSA", Concern: "weak_key", Search: "web server"}) {
		t.Fatalf("filters: %d %+v", r.status, svc.findingQuery)
	}
	if r := call(t, srv, http.MethodGet, "/v1/findings?sort=priority&priority=pending", "Bearer viewer"); r.status != http.StatusOK ||
		svc.findingQuery != (inventory.FindingQuery{Limit: 50, Sort: "priority", Priority: "pending"}) {
		t.Fatalf("priority: %d %+v", r.status, svc.findingQuery)
	}
	if r := call(t, srv, http.MethodGet, "/v1/findings?rating=broken&priority=high", "Bearer viewer"); r.status != http.StatusOK ||
		svc.findingQuery != (inventory.FindingQuery{Limit: 50, Priority: "high", Rating: "broken"}) {
		t.Fatalf("rating: %d %+v", r.status, svc.findingQuery)
	}
	before := svc.calls
	for query, code := range map[string]string{
		"?priority=high&priority=low": "invalid_query", "?rating=broken&rating=unknown": "invalid_query",
		"?q=a&q=b": "invalid_query", "?concern=x&concern=y": "invalid_query",
		"?limit=0": "invalid_limit", "?limit=101": "invalid_limit", "?limit=-1": "invalid_limit", "?limit=05": "invalid_limit",
		"?limit=1e2": "invalid_limit", "?limit=": "invalid_limit",
		"?cursor=": "invalid_cursor", "?cursor=" + strings.Repeat("a", 513): "invalid_cursor",
		"?limit=1&limit=2": "invalid_query", "?cursor=a&cursor=b": "invalid_query", "?status=new": "invalid_query",
		"?limit=%zz": "invalid_query",
	} {
		expectError(t, call(t, srv, http.MethodGet, "/v1/findings"+query, "Bearer viewer"), http.StatusBadRequest, code)
	}
	if svc.calls != before {
		t.Fatal("service called for an invalid query")
	}
	// Domain errors keep their code; unexpected errors become 503.
	svc.err = &inventory.Error{Kind: inventory.KindInvalid, Code: "invalid_cursor"}
	expectError(t, call(t, srv, http.MethodGet, "/v1/findings?cursor=zz", "Bearer viewer"), http.StatusBadRequest, "invalid_cursor")
	svc.err = errors.New("database password=secret unreachable")
	r = call(t, srv, http.MethodGet, "/v1/findings", "Bearer viewer")
	expectError(t, r, http.StatusServiceUnavailable, "unavailable")
}

func TestOperatorFindingSummary(t *testing.T) {
	svc := &fakeOperatorService{}
	srv := operatorServer(t, svc)
	r := call(t, srv, http.MethodGet, "/v1/findings/summary", "Bearer viewer")
	if r.status != http.StatusOK || r.body["total"] != float64(2) || r.body["weakKeys"] != float64(1) {
		t.Fatalf("%d %v", r.status, r.body)
	}
	if byAsset, ok := r.body["byAsset"].([]any); !ok || len(byAsset) != 0 {
		t.Fatalf("byAsset must be an empty array: %v", r.body["byAsset"])
	}
	before := svc.calls
	expectError(t, call(t, srv, http.MethodGet, "/v1/findings/summary?state=new", "Bearer viewer"), http.StatusBadRequest, "invalid_query")
	expectError(t, call(t, srv, http.MethodGet, "/v1/findings/summary", ""), http.StatusUnauthorized, "unauthenticated")
	if svc.calls != before {
		t.Fatal("service called for a refused request")
	}
	svc.err = errors.New("down")
	expectError(t, call(t, srv, http.MethodGet, "/v1/findings/summary", "Bearer viewer"), http.StatusServiceUnavailable, "unavailable")
}

func TestOperatorScanStatus(t *testing.T) {
	svc := &fakeOperatorService{}
	srv := operatorServer(t, svc)
	if r := call(t, srv, http.MethodGet, "/v1/scans/"+scanID, "Bearer viewer"); r.status != http.StatusOK || svc.scanID != scanID || r.body["id"] != scanID {
		t.Fatalf("%d %v (service saw %q)", r.status, r.body, svc.scanID)
	}
	expectError(t, call(t, srv, http.MethodGet, "/v1/scans/"+scanID+"?x=1", "Bearer viewer"), http.StatusBadRequest, "invalid_query")
	expectError(t, call(t, srv, http.MethodGet, "/v1/coverage?x=1", "Bearer viewer"), http.StatusBadRequest, "invalid_query")
	svc.err = &inventory.Error{Kind: inventory.KindNotFound, Code: "scan_not_found"}
	expectError(t, call(t, srv, http.MethodGet, "/v1/scans/"+scanID, "Bearer viewer"), http.StatusNotFound, "scan_not_found")
}
