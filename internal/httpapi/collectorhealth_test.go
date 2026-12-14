package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCollectorHealthReadsNeedTheOperatorRole(t *testing.T) {
	e := newWriteEnv(t)
	for _, token := range []string{"viewer", "analyst"} {
		expectError(t, e.do(t, token, http.MethodGet, "/v1/collectors/summary", "", ""), http.StatusForbidden, "forbidden")
		expectError(t, e.do(t, token, http.MethodGet, "/v1/collectors?state=attention", "", ""), http.StatusForbidden, "forbidden")
	}
	for _, token := range []string{"operator", "admin"} {
		r := e.do(t, token, http.MethodGet, "/v1/collectors/summary", "", "")
		by, _ := r.body["byState"].(map[string]any)
		if r.status != http.StatusOK || r.body["total"] != 0.0 || r.body["attention"] != 0.0 || len(by) != 7 || by["healthy"] != 0.0 {
			t.Fatalf("%s summary: %d %v", token, r.status, r.body)
		}
	}
	events := e.auditEvents(t, 10)
	var denied []string
	for _, ev := range events {
		denied = append(denied, ev["principalId"].(string)+" "+ev["action"].(string)+" "+ev["outcome"].(string))
	}
	want := "operator:oidc:analyst-1 collector.list denied,operator:oidc:analyst-1 collector.summary denied," +
		"operator:oidc:viewer-1 collector.list denied,operator:oidc:viewer-1 collector.summary denied"
	if strings.Join(denied, ",") != want {
		t.Fatalf("audit %v", denied)
	}
}

func TestCollectorListFilterAndFields(t *testing.T) {
	e := newWriteEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := e.pool.Exec(ctx, `INSERT INTO collector (id, status, version, created_at, last_heartbeat, spool_bytes, scans_waiting, oldest_waiting_at, last_error)
		VALUES ('00000000-0000-4000-8000-000000000001', 'active', '1', $1, $1, 4096, 3, $2, 'unavailable'),
		       ('00000000-0000-4000-8000-000000000002', 'active', '1', $1, $1, 0, 0, NULL, NULL)`, now, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	r := e.do(t, "operator", http.MethodGet, "/v1/collectors?state=behind", "", "")
	items, _ := r.body["items"].([]any)
	if r.status != http.StatusOK || len(items) != 1 {
		t.Fatalf("behind: %d %v", r.status, r.body)
	}
	c := items[0].(map[string]any)
	dropped, _ := c["scansDropped"].(map[string]any)
	if c["state"] != "behind" || c["scansWaiting"] != 3.0 || c["spoolBytes"] != 4096.0 || c["lastError"] != "unavailable" ||
		c["oldestWaitingAt"] == nil || dropped["dropped"] != 0.0 || len(dropped) != 4 {
		t.Fatalf("collector %v", c)
	}
	r = e.do(t, "operator", http.MethodGet, "/v1/collectors?state=healthy,refused&limit=1", "", "")
	if items, _ = r.body["items"].([]any); r.status != http.StatusOK || len(items) != 1 || r.body["nextCursor"] != nil {
		t.Fatalf("healthy: %d %v", r.status, r.body)
	}
	for _, q := range []string{"state=", "state=online", "state=behind,", "state=" + strings.Repeat("behind,", 30) + "behind"} {
		expectError(t, e.do(t, "operator", http.MethodGet, "/v1/collectors?"+q, "", ""), http.StatusBadRequest, "invalid_filter")
	}
	expectError(t, e.do(t, "operator", http.MethodGet, "/v1/collectors?state=behind&state=late", "", ""), http.StatusBadRequest, "invalid_query")
	expectError(t, e.do(t, "operator", http.MethodGet, "/v1/collectors?status=behind", "", ""), http.StatusBadRequest, "invalid_query")
	expectError(t, e.do(t, "operator", http.MethodGet, "/v1/collectors/summary?state=behind", "", ""), http.StatusBadRequest, "invalid_query")
}

func TestHeartbeatBacklogOverMutualTLS(t *testing.T) {
	e := newEnv(t)
	client, _ := e.enrollOverHTTP(t)
	url := e.collector.URL + "/v1/collector/heartbeat"
	hb := `{"version":"0.1.0","capabilities":[],"spoolBytes":0,"lastScanId":null`
	if r := do(t, client, "POST", url, hb+`,"scansWaiting":2,"oldestWaitingAt":"2026-12-01T00:00:00Z","scansDropped":{"count":1,"reasons":["expired"]},"lastError":"unavailable"}`); r.status != 200 {
		t.Fatalf("new form: %d %s", r.status, r.body)
	}
	if r := do(t, client, "POST", url, hb+`}`); r.status != 200 {
		t.Fatalf("old form: %d %s", r.status, r.body)
	}
	for _, f := range []string{`"scansWaiting":1000001`, `"scansWaiting":-1`, `"oldestWaitingAt":"2026-12-01T00:00:00Z"`,
		`"scansDropped":{"count":30,"reasons":["expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired","expired"]}`,
		`"scansDropped":{"count":1,"reasons":["/var/lib/quantumradar/spool"]}`, `"lastError":"server said no"`} {
		r := do(t, client, "POST", url, hb+","+f+"}")
		if r.status != 400 || errorCode(t, r) != "invalid_request" || strings.Contains(string(r.body), "quantumradar/spool") {
			t.Errorf("%s: %d %s", f, r.status, r.body)
		}
	}
}
