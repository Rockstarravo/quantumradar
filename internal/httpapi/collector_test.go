package httpapi_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	assetID = "aaaaaaaa-0000-4000-8000-000000000001"
	scopeID = "bbbbbbbb-0000-4000-8000-000000000001"
	scanID  = "cccccccc-0000-4000-8000-000000000001"
)

// skewClock is a wall clock the test can move forward; the store and the
// collector listener's certificate verification both read it.
type skewClock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *skewClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *skewClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

type env struct {
	clock     *skewClock
	store     *inventory.Store
	pool      *pgxpool.Pool
	pki       *identitytest.PKI
	enroll    *httptest.Server
	collector *httptest.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWithLimits(t, httpapi.DefaultLimits)
}

func newEnvWithLimits(t *testing.T, limitsFor func(now func() time.Time) httpapi.Limits) *env {
	t.Helper()
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	clock := &skewClock{}
	store := inventory.New(pool, issuer, clock.now)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	limits := limitsFor(clock.now)
	enroll := httptest.NewUnstartedServer(httpapi.EnrollmentHandler(store, logger, limits))
	enroll.TLS = httpapi.EnrollmentTLS(pki.ServerCert)
	enroll.StartTLS()
	t.Cleanup(enroll.Close)
	collector := httptest.NewUnstartedServer(httpapi.CollectorHandler(store, logger, limits))
	collector.TLS = httpapi.CollectorTLS(pki.ServerCert, pki.RootPool)
	collector.TLS.Time = clock.now
	collector.StartTLS()
	t.Cleanup(collector.Close)

	ctx := context.Background()
	admin := inventory.Principal{Kind: "local_admin", ID: "test"}
	if err := store.PutAsset(ctx, admin, assetID, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "h1", DisplayHandle: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutScope(ctx, admin, assetID, scopeID, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	return &env{clock: clock, store: store, pool: pool, pki: pki, enroll: enroll, collector: collector}
}

func (e *env) client(certs ...tls.Certificate) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: e.pki.RootPool, Certificates: certs, MinVersion: tls.VersionTLS13,
	}}}
}

type response struct {
	status int
	body   []byte
}

func do(t *testing.T, c *http.Client, method, url string, body string, headers ...string) response {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return response{resp.StatusCode, out}
}

func errorCode(t *testing.T, r response) string {
	t.Helper()
	var e contracts.Error
	if err := json.Unmarshal(r.body, &e); err != nil || !contracts.ValidUUID(e.RequestID) {
		t.Fatalf("bad error envelope %s: %v", r.body, err)
	}
	return e.Code
}

// enrollOverHTTP performs a real enrollment and returns an mTLS client.
func (e *env) enrollOverHTTP(t *testing.T) (*http.Client, string) {
	t.Helper()
	grant, err := e.store.CreateEnrollment(context.Background(), inventory.Principal{Kind: "local_admin", ID: "test"}, assetID)
	if err != nil {
		t.Fatal(err)
	}
	key, csr := identitytest.CSR(t, nil)
	body, _ := json.Marshal(contracts.EnrollmentRequest{Authorization: grant.Authorization, CSR: csr, Version: "0.1.0"})
	r := do(t, e.client(), "POST", e.enroll.URL+"/v1/collectors/enroll", string(body))
	if r.status != http.StatusCreated {
		t.Fatalf("enroll: %d %s", r.status, r.body)
	}
	var cert contracts.Certificate
	if err := json.Unmarshal(r.body, &cert); err != nil {
		t.Fatal(err)
	}
	if again := do(t, e.client(), "POST", e.enroll.URL+"/v1/collectors/enroll", string(body)); again.status != http.StatusUnauthorized || errorCode(t, again) != "enrollment_rejected" {
		t.Fatalf("reused authorization: %d %s", again.status, again.body)
	}
	return e.client(identitytest.ClientCertificate(t, key, cert.CertificateChain)), cert.CollectorID
}

const observation = `{"detector":"x509","detectorVersion":"1","artifactKind":"certificate","source":"host","locator":"loc-1","line":null,"observedAt":"2026-12-07T00:00:00Z","evidenceType":"public_metadata","confidence":"high","algorithm":"ECDSA","purpose":null,"keyBits":256,"curve":"P-256","library":null,"libraryVersion":null}`

// scanNote is the note of a complete scan of the test scope.
const scanNote = `{"folders":[{"name":"root","state":"read","sameAs":null}],"detectors":[{"detector":"x509","reads":[".crt"],"files":1}],"notLookedFor":["proc-maps"],"skipped":[],"passedOver":7}`

func TestEndToEndEnrollAndIngestOverMutualTLS(t *testing.T) {
	e := newEnv(t)
	client, collectorID := e.enrollOverHTTP(t)
	base := e.collector.URL + "/v1/collector"
	start := fmt.Sprintf(`{"assetId":%q,"scopeId":%q,"revision":1,"contractVersion":1,"mode":"full","source":"host","commit":null,"startedAt":"2026-12-07T00:00:00Z"}`, assetID, scopeID)

	steps := []struct {
		method, path, body string
		status             int
		replayed           bool
	}{
		{"POST", "/heartbeat", `{"version":"0.1.0","capabilities":["x509:1"],"spoolBytes":0,"lastScanId":null}`, 200, false},
		{"PUT", "/scans/" + scanID, start, 200, false},
		{"PUT", "/scans/" + scanID, start, 200, true},
		{"PUT", "/scans/" + scanID + "/batches/0", `{"observations":[` + observation + `]}`, 200, false},
		{"PUT", "/scans/" + scanID + "/batches/0", `{"observations":[` + observation + `]}`, 200, true},
		{"PUT", "/scans/" + scanID + "/finalization", `{"batchCount":1,"outcome":"complete","finishedAt":"2026-12-07T00:01:00Z","coverage":[{"detector":"x509","detectorVersion":"1","eligible":1,"visited":1,"skipped":0,"inaccessible":0,"unsupported":0,"budgetExceeded":0}],"omissions":[],"note":` + scanNote + `}`, 200, false},
	}
	for _, s := range steps {
		r := do(t, client, s.method, base+s.path, s.body)
		if r.status != s.status {
			t.Fatalf("%s %s: %d %s", s.method, s.path, r.status, r.body)
		}
		var ack contracts.Ack
		if err := json.Unmarshal(r.body, &ack); err != nil || ack.Replayed != s.replayed {
			t.Fatalf("%s %s: ack %s", s.method, s.path, r.body)
		}
		if s.path == "/heartbeat" && ack.ResourceID != collectorID {
			t.Fatalf("heartbeat resource %s", ack.ResourceID)
		}
	}
	// Operators read the note as the collector sent it.
	st, err := e.store.GetScan(context.Background(), scanID)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(st.Note); string(got) != scanNote {
		t.Fatalf("note %s", got)
	}
	conflict := do(t, client, "PUT", base+"/scans/"+scanID+"/batches/0", `{"observations":[]}`)
	if conflict.status != http.StatusConflict || errorCode(t, conflict) != "operation_identity_reused" {
		t.Fatalf("changed replay: %d %s", conflict.status, conflict.body)
	}
	sealed := do(t, client, "PUT", base+"/scans/"+scanID+"/batches/1", `{"observations":[]}`)
	if sealed.status != http.StatusConflict || errorCode(t, sealed) != "scan_sealed" {
		t.Fatalf("batch after seal: %d %s", sealed.status, sealed.body)
	}

	// Revocation takes effect on the next request over the same certificate.
	if err := e.store.SetCollectorStatus(context.Background(), inventory.Principal{Kind: "local_admin", ID: "test"}, collectorID, "revoked"); err != nil {
		t.Fatal(err)
	}
	revoked := do(t, client, "POST", base+"/heartbeat", `{"version":"0.1.0","capabilities":[],"spoolBytes":0,"lastScanId":null}`)
	if revoked.status != http.StatusUnauthorized || errorCode(t, revoked) != "unauthenticated" {
		t.Fatalf("revoked collector: %d %s", revoked.status, revoked.body)
	}
}

func TestCollectorListenerRejectsUntrustedClients(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest(http.MethodPost, e.collector.URL+"/v1/collector/heartbeat", strings.NewReader("{}"))
	if _, err := e.client().Do(req); err == nil {
		t.Fatal("collector listener accepted a connection without a client certificate")
	}
	// A certificate from a different CA fails the TLS handshake.
	other := identitytest.New(t)
	otherIssuer, err := identity.NewIssuer(other.IntermediatePEM, other.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, csrPEM := identitytest.CSR(t, nil)
	csr, _ := identity.ParseCSR(csrPEM)
	issued, err := otherIssuer.Issue(csr, "33333333-3333-4333-8333-333333333333", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	foreign := e.client(identitytest.ClientCertificate(t, key, issued.Chain))
	req, _ = http.NewRequest(http.MethodPost, e.collector.URL+"/v1/collector/heartbeat", strings.NewReader("{}"))
	if _, err := foreign.Do(req); err == nil {
		t.Fatal("collector listener accepted a certificate from an untrusted CA")
	}
}

func TestCollectorRequestHygiene(t *testing.T) {
	e := newEnv(t)
	client, _ := e.enrollOverHTTP(t)
	base := e.collector.URL + "/v1/collector"
	hb := `{"version":"0.1.0","capabilities":[],"spoolBytes":0,"lastScanId":null}`
	cases := []struct {
		name, method, path, body string
		headers                  []string
		status                   int
		code                     string
	}{
		{"unknown field", "POST", "/heartbeat", strings.Replace(hb, `"version"`, `"extra":1,"version"`, 1), nil, 400, "invalid_request"},
		{"duplicate key", "POST", "/heartbeat", strings.Replace(hb, `"spoolBytes":0`, `"spoolBytes":0,"spoolBytes":1`, 1), nil, 400, "invalid_request"},
		{"media type", "POST", "/heartbeat", hb, []string{"Content-Type", "text/plain"}, 400, "unsupported_media_type"},
		{"encoding", "POST", "/heartbeat", hb, []string{"Content-Encoding", "gzip"}, 400, "unsupported_encoding"},
		{"oversized", "POST", "/heartbeat", `{"pad":"` + strings.Repeat("a", httpapi.MaxBodyBytes) + `"}`, nil, 413, "payload_too_large"},
		{"sequence form", "PUT", "/scans/" + scanID + "/batches/01", `{"observations":[]}`, nil, 400, "invalid_request"},
		{"bad scan id", "PUT", "/scans/not-a-uuid", `{}`, nil, 400, "invalid_request"},
		{"unknown scan", "PUT", "/scans/" + scanID + "/batches/0", `{"observations":[]}`, nil, 404, "scan_not_found"},
	}
	for _, c := range cases {
		r := do(t, client, c.method, base+c.path, c.body, c.headers...)
		if r.status != c.status || errorCode(t, r) != c.code {
			t.Errorf("%s: %d %s", c.name, r.status, r.body)
		}
	}
	// Errors never echo request content.
	marker := "synthetic-secret-marker"
	r := do(t, client, "POST", base+"/heartbeat", `{"version":"`+marker+`!","capabilities":[],"spoolBytes":0,"lastScanId":null}`)
	if r.status != 400 || bytes.Contains(r.body, []byte(marker)) {
		t.Fatalf("error leaked request content: %d %s", r.status, r.body)
	}
	if r := do(t, e.client(), "POST", e.enroll.URL+"/v1/collectors/enroll", `{"authorization":"x","csr":"y","version":"1"}`); r.status != 422 || errorCode(t, r) != "csr_rejected" {
		t.Fatalf("bad CSR: %d %s", r.status, r.body)
	}
}

func TestCertificateRenewalOverMutualTLS(t *testing.T) {
	e := newEnv(t)
	old, collectorID := e.enrollOverHTTP(t)
	url := e.collector.URL + "/v1/collector/certificate"
	heartbeat := e.collector.URL + "/v1/collector/heartbeat"
	const beat = `{"version":"0.1.0","capabilities":[],"spoolBytes":0,"lastScanId":null}`
	key, csr := identitytest.CSR(t, nil)
	body, _ := json.Marshal(map[string]string{"csr": csr})

	if r := do(t, old, "POST", url, string(body)); r.status != http.StatusConflict || errorCode(t, r) != "renewal_too_early" {
		t.Fatalf("early renewal: %d %s", r.status, r.body)
	}
	if r := do(t, old, "POST", url, `{"csr":"x","extra":1}`); r.status != http.StatusBadRequest || errorCode(t, r) != "invalid_request" {
		t.Fatalf("malformed renewal: %d %s", r.status, r.body)
	}
	if r := do(t, e.client(), "POST", e.enroll.URL+"/v1/collector/certificate", string(body)); r.status != http.StatusNotFound {
		t.Fatalf("renewal on the enrollment listener: %d %s", r.status, r.body)
	}

	e.clock.advance(identity.CertificateValidity / 2)
	r := do(t, old, "POST", url, string(body))
	if r.status != http.StatusCreated {
		t.Fatalf("renewal: %d %s", r.status, r.body)
	}
	var cert contracts.Certificate
	if err := json.Unmarshal(r.body, &cert); err != nil || cert.CollectorID != collectorID {
		t.Fatalf("renewed certificate %s: %v", r.body, err)
	}
	if again := do(t, old, "POST", url, string(body)); again.status != http.StatusCreated || !bytes.Equal(again.body, r.body) {
		t.Fatalf("renewal retry: %d %s", again.status, again.body)
	}

	// The old certificate keeps working until the successor is used.
	if r := do(t, old, "POST", heartbeat, beat); r.status != http.StatusOK {
		t.Fatalf("old certificate during overlap: %d %s", r.status, r.body)
	}
	next := e.client(identitytest.ClientCertificate(t, key, cert.CertificateChain))
	if r := do(t, next, "POST", heartbeat, beat); r.status != http.StatusOK {
		t.Fatalf("successor: %d %s", r.status, r.body)
	}
	// Identity is checked per request, so the old client's open connection
	// is refused too.
	if r := do(t, old, "POST", heartbeat, beat); r.status != http.StatusUnauthorized || errorCode(t, r) != "unauthenticated" {
		t.Fatalf("old certificate after successor use: %d %s", r.status, r.body)
	}
}

func TestPlansOverMutualTLS(t *testing.T) {
	e := newEnv(t)
	client, _ := e.enrollOverHTTP(t)
	url := e.collector.URL + "/v1/collector/plans"

	r := do(t, client, "GET", url, "")
	if r.status != http.StatusOK {
		t.Fatalf("plans: %d %s", r.status, r.body)
	}
	plans, err := contracts.DecodePlans(r.body)
	if err != nil || len(plans) != 1 || plans[0].AssetID != assetID || plans[0].ScopeID != scopeID {
		t.Fatalf("plans %s: %v", r.body, err)
	}
	if r := do(t, client, "GET", url, `{"x":1}`); r.status != http.StatusBadRequest {
		t.Fatalf("body on GET: %d", r.status)
	}
	if r := do(t, client, "GET", url+"?asset="+assetID, ""); r.status != http.StatusBadRequest {
		t.Fatalf("query on GET: %d", r.status)
	}
	// Without a client certificate the TLS handshake itself fails.
	if _, err := e.client().Get(url); err == nil {
		t.Fatal("plans served without a client certificate")
	}
}
