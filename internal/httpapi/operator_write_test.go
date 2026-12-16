package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/doctor"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

type writeEnv struct {
	store *inventory.Store
	srv   *httptest.Server
	pool  *pgxpool.Pool
}

func newWriteEnv(t *testing.T) *writeEnv {
	t.Helper()
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	store := inventory.New(pool, issuer, nil)
	v := fakeVerifier{
		"viewer":   {Subject: "viewer-1", Role: oidc.RoleViewer},
		"analyst":  {Subject: "analyst-1", Role: oidc.RoleAnalyst},
		"operator": {Subject: "operator-1", Role: oidc.RoleOperator},
		"admin":    {Subject: "admin-1", Role: oidc.RoleAdministrator},
		"odd":      {Subject: "CN=Some User,O=Example", Role: oidc.RoleOperator},
		"long":     {Subject: strings.Repeat("s", 90), Role: oidc.RoleOperator},
	}
	srv := httptest.NewServer(httpapi.OperatorHandler(withHealth{store}, v, slog.New(slog.NewTextHandler(io.Discard, nil)), httpapi.DefaultLimits(nil), nil))
	t.Cleanup(srv.Close)
	return &writeEnv{store: store, srv: srv, pool: pool}
}

// withHealth gives the store the checks cmd/server adds to it.
type withHealth struct{ *inventory.Store }

func (withHealth) Health(context.Context) []doctor.Check {
	return []doctor.Check{{Area: "database", Status: doctor.StatusOK, Message: "connected, schema version 6"},
		{Area: "worker", Status: doctor.StatusWarn, Message: "1 job waiting for more than 5 minutes; check that the worker is running"}}
}

func (e *writeEnv) do(t *testing.T, token, method, path, contentType, body string) reply {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s %s: non-JSON body: %v", method, path, err)
	}
	return reply{resp.StatusCode, resp.Header, out}
}

func (e *writeEnv) json(t *testing.T, token, method, path, body string) reply {
	t.Helper()
	return e.do(t, token, method, path, "application/json", body)
}

func expectAck(t *testing.T, r reply, status int, resource string, replayed bool) {
	t.Helper()
	if r.status != status || r.body["resourceId"] != resource || r.body["replayed"] != replayed || len(r.body) != 2 {
		t.Fatalf("got %d %v, want %d ack %s replayed=%v", r.status, r.body, status, resource, replayed)
	}
}

// auditEvents returns the newest audit events through the API as an administrator.
func (e *writeEnv) auditEvents(t *testing.T, n int) []map[string]any {
	t.Helper()
	r := e.do(t, "admin", http.MethodGet, "/v1/audit?limit="+strconv.Itoa(n), "", "")
	if r.status != http.StatusOK {
		t.Fatalf("audit list: %d %v", r.status, r.body)
	}
	items := r.body["items"].([]any)
	out := make([]map[string]any, len(items))
	for i, it := range items {
		out[i] = it.(map[string]any)
	}
	return out
}

const (
	newAsset  = "aaaaaaaa-0000-4000-8000-0000000000a1"
	assetBody = `{"kind":"host","namespace":"site","externalIdentity":"h-a1","displayHandle":"h-a1"}`
)

func TestOperatorWritesRequireOperatorRoleAndAuditDenials(t *testing.T) {
	e := newWriteEnv(t)
	for _, token := range []string{"viewer", "analyst"} {
		expectError(t, e.json(t, token, http.MethodPut, "/v1/assets/"+newAsset, assetBody), http.StatusForbidden, "forbidden")
	}
	expectError(t, e.do(t, "viewer", http.MethodGet, "/v1/collectors", "", ""), http.StatusForbidden, "forbidden")
	expectError(t, e.do(t, "analyst", http.MethodGet, "/v1/assets", "", ""), http.StatusForbidden, "forbidden")
	expectError(t, e.do(t, "operator", http.MethodGet, "/v1/audit", "", ""), http.StatusForbidden, "forbidden")
	expectError(t, e.do(t, "operator", http.MethodGet, "/v1/system/health", "", ""), http.StatusForbidden, "forbidden")
	// A denied write never reaches the store.
	if r := e.do(t, "viewer", http.MethodGet, "/v1/coverage", "", ""); r.status != http.StatusOK || r.body["expected"] != 0.0 {
		t.Fatalf("asset registered by a denied write: %v", r.body)
	}
	// A denied plain read is not audited.
	expectError(t, e.do(t, "nobody", http.MethodGet, "/v1/coverage", "", ""), http.StatusUnauthorized, "unauthenticated")

	events := e.auditEvents(t, 10)
	want := []string{
		"operator:oidc:operator-1 health.read none denied",
		"operator:oidc:operator-1 audit.list none denied",
		"operator:oidc:analyst-1 asset.list none denied",
		"operator:oidc:viewer-1 collector.list none denied",
		"operator:oidc:analyst-1 asset.register " + newAsset + " denied",
		"operator:oidc:viewer-1 asset.register " + newAsset + " denied",
	}
	if len(events) != len(want) {
		t.Fatalf("audit events %v", events)
	}
	for i, ev := range events {
		if got := ev["principalId"].(string) + " " + ev["action"].(string) + " " + ev["targetId"].(string) + " " + ev["outcome"].(string); got != want[i] {
			t.Fatalf("event %d: %q, want %q", i, got, want[i])
		}
	}
}

func TestOperatorAssetAndScopeWrites(t *testing.T) {
	e := newWriteEnv(t)
	expectAck(t, e.json(t, "operator", http.MethodPut, "/v1/assets/"+newAsset, assetBody), http.StatusOK, newAsset, false)
	expectAck(t, e.json(t, "operator", http.MethodPut, "/v1/assets/"+newAsset, assetBody), http.StatusOK, newAsset, true)

	conflict := e.json(t, "operator", http.MethodPut, "/v1/assets/"+newAsset, strings.Replace(assetBody, `"h-a1"}`, `"other"}`, 1))
	expectError(t, conflict, http.StatusConflict, "asset_identity_conflict")
	// The failed write is audited under the request ID the caller received.
	ev := e.auditEvents(t, 1)[0]
	if ev["outcome"] != "failed" || ev["action"] != "asset.register" || ev["requestId"] != conflict.body["requestId"] {
		t.Fatalf("failed write audit: %v (response %v)", ev, conflict.body)
	}

	for _, body := range []string{
		`{"kind":"host","namespace":"site","externalIdentity":"h","displayHandle":"h","extra":1}`,
		`{"kind":"host","namespace":"site","externalIdentity":"h","displayHandle":"h","displayHandle":"x"}`,
		`{"kind":"host","namespace":"site","externalIdentity":"h"}`,
		`{"kind":"host","namespace":"two words","externalIdentity":"h","displayHandle":"h"}`,
		`[]`,
	} {
		expectError(t, e.json(t, "operator", http.MethodPut, "/v1/assets/aaaaaaaa-0000-4000-8000-0000000000a2", body), http.StatusBadRequest, "invalid_request")
	}
	expectError(t, e.do(t, "operator", http.MethodPut, "/v1/assets/"+newAsset, "text/plain", assetBody), http.StatusBadRequest, "unsupported_media_type")
	big := `{"kind":"host","namespace":"` + strings.Repeat("a", httpapi.MaxOperatorBodyBytes) + `"}`
	expectError(t, e.json(t, "operator", http.MethodPut, "/v1/assets/"+newAsset, big), http.StatusRequestEntityTooLarge, "payload_too_large")
	expectError(t, e.json(t, "operator", http.MethodPut, "/v1/assets/not-a-uuid", assetBody), http.StatusBadRequest, "invalid_request")

	scope := `{"revision":1,"selectorHandles":["root"],"detectors":["x509"],"freshnessHours":24}`
	scopePath := "/v1/assets/" + newAsset + "/scopes/" + scopeID
	expectAck(t, e.json(t, "operator", http.MethodPut, scopePath, scope), http.StatusOK, scopeID, false)
	expectAck(t, e.json(t, "operator", http.MethodPut, scopePath, scope), http.StatusOK, scopeID, true)
	expectError(t, e.json(t, "operator", http.MethodPut, "/v1/assets/aaaaaaaa-0000-4000-8000-00000000ffff/scopes/"+scopeID, scope),
		http.StatusNotFound, "asset_not_found")
	expectError(t, e.json(t, "operator", http.MethodPut, scopePath, `{"revision":1.5,"selectorHandles":[],"detectors":[],"freshnessHours":1}`),
		http.StatusBadRequest, "invalid_request")
	expectError(t, e.json(t, "operator", http.MethodPut, scopePath, `{"revision":2,"selectorHandles":[],"detectors":[],"freshnessHours":8761}`),
		http.StatusBadRequest, "invalid_request")
	daily := `{"revision":2,"selectorHandles":["root"],"detectors":["x509"],"freshnessHours":30,"scanHours":24,"dailyUTC":"00:00"}`
	invalid := strings.Replace(daily, "00:00", "24:00", 1)
	expectError(t, e.json(t, "operator", http.MethodPut, scopePath, invalid), http.StatusBadRequest, "invalid_request")
	expectAck(t, e.json(t, "operator", http.MethodPut, scopePath, daily), http.StatusOK, scopeID, false)
	expectAck(t, e.json(t, "operator", http.MethodPut, scopePath, daily), http.StatusOK, scopeID, true)
	changed := strings.Replace(daily, "00:00", "23:59", 1)
	expectError(t, e.json(t, "operator", http.MethodPut, scopePath, changed), http.StatusConflict, "scope_revision_conflict")
	manual := scopePath + "/scan"
	badID := strings.Replace(manual, scopeID, "not-a-uuid", 1)
	expectError(t, e.do(t, "operator", http.MethodPost, badID, "", ""), http.StatusBadRequest, "invalid_request")
	missing := strings.Replace(manual, scopeID, "aaaaaaaa-0000-4000-8000-00000000ffff", 1)
	expectError(t, e.do(t, "operator", http.MethodPost, missing, "", ""), http.StatusNotFound, "asset_not_found")
	expectError(t, e.do(t, "analyst", http.MethodPost, manual, "", ""), http.StatusForbidden, "forbidden")
	expectError(t, e.do(t, "viewer", http.MethodPost, manual, "", ""), http.StatusForbidden, "forbidden")
	expectError(t, e.json(t, "operator", http.MethodPost, manual, "{}"), http.StatusBadRequest, "unexpected_body")
	expectAck(t, e.do(t, "operator", http.MethodPost, manual, "", ""), http.StatusAccepted, scopeID, false)
	if r := e.do(t, "viewer", http.MethodGet, "/v1/coverage", "", ""); r.body["expected"] != 1.0 || r.body["unknown"] != 1.0 {
		t.Fatalf("coverage after API registration: %v", r.body)
	}
}

func TestOperatorEnrollmentAndFleetWrites(t *testing.T) {
	e := newWriteEnv(t)
	expectAck(t, e.json(t, "operator", http.MethodPut, "/v1/assets/"+newAsset, assetBody), http.StatusOK, newAsset, false)
	enrollPath := "/v1/assets/" + newAsset + "/enrollments"

	expectError(t, e.json(t, "operator", http.MethodPost, enrollPath, `{}`), http.StatusBadRequest, "unexpected_body")
	grant := e.do(t, "operator", http.MethodPost, enrollPath, "", "")
	if grant.status != http.StatusCreated || len(grant.body) != 3 || grant.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("grant: %d %v %v", grant.status, grant.body, grant.header)
	}
	if _, err := time.Parse(time.RFC3339, grant.body["expiresAt"].(string)); err != nil {
		t.Fatal(err)
	}
	enrollmentID := grant.body["enrollmentId"].(string)
	status := e.do(t, "operator", http.MethodGet, enrollPath+"/"+enrollmentID, "", "")
	if status.status != http.StatusOK || status.body["state"] != "waiting" || status.body["expiresAt"] != grant.body["expiresAt"] ||
		status.body["collectorId"] != nil || status.body["enrollmentId"] != enrollmentID || status.body["authorization"] != nil {
		t.Fatalf("enrollment status: %d %v", status.status, status.body)
	}
	expectError(t, e.do(t, "viewer", http.MethodGet, enrollPath+"/"+enrollmentID, "", ""), http.StatusForbidden, "forbidden")
	expectError(t, e.do(t, "operator", http.MethodGet, enrollPath+"/"+enrollmentID+"?x=1", "", ""), http.StatusBadRequest, "invalid_query")
	expectError(t, e.do(t, "operator", http.MethodGet, "/v1/assets/aaaaaaaa-0000-4000-8000-00000000ffff/enrollments/"+enrollmentID, "", ""),
		http.StatusNotFound, "enrollment_not_found")
	expectAck(t, e.do(t, "operator", http.MethodDelete, enrollPath+"/"+enrollmentID, "", ""), http.StatusOK, enrollmentID, false)
	if r := e.do(t, "operator", http.MethodGet, enrollPath+"/"+enrollmentID, "", ""); r.body["state"] != "revoked" {
		t.Fatalf("revoked status: %v", r.body)
	}
	expectAck(t, e.do(t, "operator", http.MethodDelete, enrollPath+"/"+enrollmentID, "", ""), http.StatusOK, enrollmentID, true)
	expectError(t, e.do(t, "operator", http.MethodPost, "/v1/assets/aaaaaaaa-0000-4000-8000-00000000ffff/enrollments", "", ""),
		http.StatusNotFound, "asset_not_found")

	// Enroll a collector through the store and manage it through the API.
	g, err := e.store.CreateEnrollment(context.Background(), inventory.Principal{Kind: "local_admin", ID: "test"}, newAsset)
	if err != nil {
		t.Fatal(err)
	}
	_, csr := identitytest.CSR(t, nil)
	cert, err := e.store.Enroll(context.Background(), []byte(`{"authorization":"`+g.Authorization+`","csr":`+jsonString(csr)+`,"version":"0.1.0"}`))
	if err != nil {
		t.Fatal(err)
	}
	c := cert.CollectorID
	if r := e.do(t, "operator", http.MethodGet, enrollPath+"/"+g.EnrollmentID, "", ""); r.body["state"] != "enrolled" || r.body["collectorId"] != c {
		t.Fatalf("used enrollment status: %v", r.body)
	}
	list := e.do(t, "operator", http.MethodGet, "/v1/collectors?limit=10", "", "")
	if items, _ := list.body["items"].([]any); list.status != http.StatusOK || len(items) != 1 || items[0].(map[string]any)["id"] != c {
		t.Fatalf("collectors: %d %v", list.status, list.body)
	}
	assets := e.do(t, "operator", http.MethodGet, "/v1/assets?limit=10", "", "")
	if items, _ := assets.body["items"].([]any); assets.status != http.StatusOK || len(items) != 1 {
		t.Fatalf("assets: %d %v", assets.status, assets.body)
	} else if a := items[0].(map[string]any); a["id"] != newAsset || a["externalIdentity"] != "h-a1" || a["scopesTruncated"] != false ||
		len(a["collectors"].([]any)) != 1 || a["collectors"].([]any)[0].(map[string]any)["collectorId"] != c {
		t.Fatalf("asset: %v", a)
	}
	expectError(t, e.do(t, "operator", http.MethodGet, "/v1/assets?limit=0", "", ""), http.StatusBadRequest, "invalid_limit")
	expectError(t, e.do(t, "operator", http.MethodGet, "/v1/assets?cursor=x", "", ""), http.StatusBadRequest, "invalid_cursor")

	statusPath := "/v1/collectors/" + c + "/status"
	expectAck(t, e.json(t, "operator", http.MethodPut, statusPath, `{"status":"suspended","reasonCode":"maintenance"}`), http.StatusOK, c, false)
	expectAck(t, e.json(t, "operator", http.MethodPut, statusPath, `{"status":"suspended","reasonCode":"maintenance"}`), http.StatusOK, c, true)
	expectError(t, e.json(t, "operator", http.MethodPut, statusPath, `{"status":"paused","reasonCode":"x"}`), http.StatusBadRequest, "invalid_request")
	expectError(t, e.json(t, "operator", http.MethodPut, statusPath, `{"status":"active"}`), http.StatusBadRequest, "invalid_request")

	assignPath := "/v1/collectors/" + c + "/assignments/" + newAsset
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	expectAck(t, e.json(t, "operator", http.MethodPut, assignPath, `{"expiresAt":"`+future+`"}`), http.StatusOK, newAsset, false)
	expectAck(t, e.json(t, "operator", http.MethodPut, assignPath, `{"expiresAt":"`+future+`"}`), http.StatusOK, newAsset, true)
	expectAck(t, e.json(t, "operator", http.MethodPut, assignPath, `{"expiresAt":null}`), http.StatusOK, newAsset, false)
	expectError(t, e.json(t, "operator", http.MethodPut, assignPath, `{}`), http.StatusBadRequest, "invalid_request")
	expectError(t, e.json(t, "operator", http.MethodPut, assignPath, `{"expiresAt":"2020-01-01T00:00:00Z"}`), http.StatusUnprocessableEntity, "assignment_expiry_past")
	expectError(t, e.json(t, "operator", http.MethodPut, assignPath, `{"expiresAt":"tomorrow"}`), http.StatusBadRequest, "invalid_request")
	expectAck(t, e.do(t, "operator", http.MethodDelete, assignPath, "", ""), http.StatusOK, newAsset, false)
	expectAck(t, e.do(t, "operator", http.MethodDelete, assignPath, "", ""), http.StatusOK, newAsset, true)
	expectAck(t, e.json(t, "operator", http.MethodPut, statusPath, `{"status":"revoked","reasonCode":"retired"}`), http.StatusOK, c, false)
	expectError(t, e.json(t, "operator", http.MethodPut, assignPath, `{"expiresAt":null}`), http.StatusConflict, "collector_revoked")

	// A subject outside the token alphabet is recorded by digest.
	expectAck(t, e.json(t, "odd", http.MethodPut, "/v1/assets/aaaaaaaa-0000-4000-8000-0000000000a3",
		strings.Replace(assetBody, "h-a1", "h-a3", 2)), http.StatusOK, "aaaaaaaa-0000-4000-8000-0000000000a3", false)
	ev := e.auditEvents(t, 1)[0]
	if p := ev["principalId"].(string); !strings.HasPrefix(p, "operator:oidc-sha256:") || len(p) != len("operator:oidc-sha256:")+32 {
		t.Fatalf("principal %q", p)
	}
	expectAck(t, e.json(t, "long", http.MethodPut, "/v1/assets/aaaaaaaa-0000-4000-8000-0000000000a3",
		strings.Replace(assetBody, "h-a1", "h-a3", 2)), http.StatusOK, "aaaaaaaa-0000-4000-8000-0000000000a3", true)
	if p := e.auditEvents(t, 1)[0]["principalId"].(string); len(p) > 96 {
		t.Fatalf("listed principal exceeds 96 characters: %d", len(p))
	}
	for _, ev := range e.auditEvents(t, 100) {
		for _, k := range []string{"id", "at", "principalId", "action", "targetId", "outcome", "requestId"} {
			if s, _ := ev[k].(string); s == "" || bytes.ContainsAny([]byte(s), " /") {
				t.Fatalf("audit field %s malformed in %v", k, ev)
			}
		}
	}
}

func jsonString(s string) string { b, _ := json.Marshal(s); return string(b) }

func TestOperatorRetriesFailedProjection(t *testing.T) {
	e := newWriteEnv(t)
	const failed, done = "cccccccc-0000-4000-8000-0000000000f1", "cccccccc-0000-4000-8000-0000000000f2"
	for _, job := range []struct{ key, state string }{{failed, "failed"}, {done, "done"}} {
		if _, err := e.pool.Exec(context.Background(), `INSERT INTO job (id, kind, dedupe_key, state, attempts, next_attempt_at, created_at)
			VALUES (gen_random_uuid(), $1, $2, $3, 8, now(), now())`, inventory.ProjectJob, job.key, job.state); err != nil {
			t.Fatal(err)
		}
	}
	path := func(scan string) string { return "/v1/scans/" + scan + "/projection/retry" }

	expectError(t, e.do(t, "viewer", http.MethodPost, path(failed), "", ""), http.StatusForbidden, "forbidden")
	expectError(t, e.do(t, "analyst", http.MethodPost, path(failed), "", ""), http.StatusForbidden, "forbidden")
	expectError(t, e.json(t, "operator", http.MethodPost, path(failed), "{}"), http.StatusBadRequest, "unexpected_body")
	expectError(t, e.do(t, "operator", http.MethodPost, path(done), "", ""), http.StatusNotFound, "projection_not_failed")
	expectError(t, e.do(t, "operator", http.MethodPost, path("not-a-uuid"), "", ""), http.StatusNotFound, "projection_not_failed")
	expectAck(t, e.do(t, "operator", http.MethodPost, path(failed), "", ""), http.StatusAccepted, failed, false)
	// A second retry finds nothing failed: the first already queued it.
	expectError(t, e.do(t, "operator", http.MethodPost, path(failed), "", ""), http.StatusNotFound, "projection_not_failed")

	var state string
	var attempts int
	if err := e.pool.QueryRow(context.Background(), `SELECT state, attempts FROM job WHERE dedupe_key = $1`, failed).Scan(&state, &attempts); err != nil {
		t.Fatal(err)
	}
	if state != "pending" || attempts != 0 {
		t.Fatalf("retried job %s after %d attempts", state, attempts)
	}

	var got []string
	for _, ev := range e.auditEvents(t, 10) {
		got = append(got, ev["principalId"].(string)+" "+ev["action"].(string)+" "+ev["targetId"].(string)+" "+ev["outcome"].(string))
	}
	want := []string{
		"operator:oidc:operator-1 projection.retry " + failed + " failed",
		"operator:oidc:operator-1 projection.retry " + failed + " allowed",
		"operator:oidc:operator-1 projection.retry invalid failed",
		"operator:oidc:operator-1 projection.retry " + done + " failed",
		"operator:oidc:analyst-1 projection.retry " + failed + " denied",
		"operator:oidc:viewer-1 projection.retry " + failed + " denied",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// System health is for administrators: the overall status is the worst
// check's, and a stray query parameter is refused.
func TestSystemHealthForAdministrators(t *testing.T) {
	e := newWriteEnv(t)
	r := e.do(t, "admin", http.MethodGet, "/v1/system/health", "", "")
	checks, _ := r.body["checks"].([]any)
	if r.status != http.StatusOK || r.body["status"] != "warn" || len(checks) != 2 || len(r.body) != 3 {
		t.Fatalf("%d %v", r.status, r.body)
	}
	if c := checks[1].(map[string]any); c["area"] != "worker" || c["status"] != "warn" || !strings.HasPrefix(c["message"].(string), "1 job waiting") {
		t.Fatalf("%v", c)
	}
	if _, err := time.Parse(time.RFC3339, r.body["asOf"].(string)); err != nil {
		t.Fatal(err)
	}
	expectError(t, e.do(t, "admin", http.MethodGet, "/v1/system/health?verbose=1", "", ""), http.StatusBadRequest, "invalid_query")
}

func TestOperatorSetsHostContext(t *testing.T) {
	e := newWriteEnv(t)
	expectAck(t, e.json(t, "operator", http.MethodPut, "/v1/assets/"+newAsset, assetBody), http.StatusOK, newAsset, false)
	path := "/v1/assets/" + newAsset + "/context"
	body := `{"revision":1,"sensitivity":"high","confidentialityYears":10,"exposure":"internet","criticality":"high"}`

	expectError(t, e.json(t, "viewer", http.MethodPut, path, body), http.StatusForbidden, "forbidden")
	expectError(t, e.json(t, "analyst", http.MethodPut, path, body), http.StatusForbidden, "forbidden")
	expectAck(t, e.json(t, "operator", http.MethodPut, path, body), http.StatusOK, newAsset, false)
	expectAck(t, e.json(t, "operator", http.MethodPut, path, body), http.StatusOK, newAsset, true)

	stale := e.json(t, "operator", http.MethodPut, path, strings.Replace(body, `"criticality":"high"`, `"criticality":"low"`, 1))
	expectError(t, stale, http.StatusConflict, "context_revision_stale")
	ev := e.auditEvents(t, 1)[0]
	if ev["outcome"] != "failed" || ev["action"] != "asset.context" || ev["targetId"] != newAsset || ev["requestId"] != stale.body["requestId"] {
		t.Fatalf("failed write audit: %v", ev)
	}
	expectError(t, e.json(t, "operator", http.MethodPut, path, strings.Replace(body, `"revision":1`, `"revision":3`, 1)),
		http.StatusConflict, "context_revision_conflict")
	expectError(t, e.json(t, "operator", http.MethodPut, "/v1/assets/aaaaaaaa-0000-4000-8000-00000000ffff/context", body),
		http.StatusNotFound, "asset_not_found")
	for _, bad := range []string{
		strings.Replace(body, `"internet"`, `"public"`, 1),
		strings.Replace(body, `"confidentialityYears":10,`, ``, 1),
		strings.Replace(body, `{`, `{"x":1,`, 1),
		`[]`,
	} {
		expectError(t, e.json(t, "operator", http.MethodPut, path, bad), http.StatusBadRequest, "invalid_request")
	}
	expectError(t, e.json(t, "operator", http.MethodPut, "/v1/assets/not-a-uuid/context", body), http.StatusBadRequest, "invalid_request")
	expectError(t, e.do(t, "operator", http.MethodPut, path, "text/plain", body), http.StatusBadRequest, "unsupported_media_type")

	// Null years is "unknown"; the next revision may say so.
	next := `{"revision":2,"sensitivity":"unknown","confidentialityYears":null,"exposure":"unknown","criticality":"unknown"}`
	expectAck(t, e.json(t, "operator", http.MethodPut, path, next), http.StatusOK, newAsset, false)

	r := e.do(t, "operator", http.MethodGet, "/v1/assets", "", "")
	items, _ := r.body["items"].([]any)
	if r.status != http.StatusOK || len(items) != 1 {
		t.Fatalf("assets: %d %v", r.status, r.body)
	}
	c := items[0].(map[string]any)["context"].(map[string]any)
	if c["revision"] != 2.0 || c["confidentialityYears"] != nil || c["exposure"] != "unknown" || len(c) != 5 {
		t.Fatalf("context: %v", c)
	}

	var trail []string
	for _, ev := range e.auditEvents(t, 20) {
		if ev["action"] == "asset.context" {
			trail = append(trail, ev["principalId"].(string)+" "+ev["outcome"].(string))
		}
	}
	// Newest first: the second revision, then each refusal and failure, the
	// replay, the first revision and the two denials.
	if len(trail) < 10 || trail[len(trail)-1] != "operator:oidc:viewer-1 denied" || trail[len(trail)-2] != "operator:oidc:analyst-1 denied" {
		t.Fatalf("audit: %q", trail)
	}
}
