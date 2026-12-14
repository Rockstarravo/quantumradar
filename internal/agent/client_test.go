package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

const (
	assetID = "11111111-1111-4111-8111-111111111111"
	scopeID = "22222222-2222-4222-8222-222222222222"
)

var admin = inventory.Principal{Kind: "local_admin", ID: "test"}

type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

// fault lets a test make the server commit a request and then lose the
// answer (drop), or refuse it before the handler runs (status).
type fault struct {
	mu    sync.Mutex
	rules map[string][]string // path suffix -> queued actions
	seen  []string
}

func (f *fault) queue(suffix string, actions ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rules == nil {
		f.rules = map[string][]string{}
	}
	f.rules[suffix] = append(f.rules[suffix], actions...)
}

func (f *fault) next(path string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, path)
	for suffix, actions := range f.rules {
		if strings.HasSuffix(path, suffix) && len(actions) > 0 {
			f.rules[suffix] = actions[1:]
			return actions[0]
		}
	}
	return ""
}

func (f *fault) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch action := f.next(r.URL.Path); action {
		case "drop":
			// Commit on the server, then lose the answer.
			next.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		case "429":
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
		case "503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "400":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"invalid_request","requestId":"r"}`))
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
		case "huge":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat(" ", maxResponse+1)))
		case "redirect":
			http.Redirect(w, r, "https://example.invalid/elsewhere", http.StatusFound)
		case "":
			next.ServeHTTP(w, r)
		default:
			panic("unknown fault " + action)
		}
	})
}

type env struct {
	pool      *pgxpool.Pool
	clock     *clock
	store     *inventory.Store
	pki       *identitytest.PKI
	enroll    *httptest.Server
	collector *httptest.Server
	faults    *fault
	sleeps    *[]time.Duration
	retry     Retry
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{}
	store := inventory.New(pool, issuer, c.now)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	limits := httpapi.DefaultLimits(c.now)
	faults := &fault{}
	enroll := httptest.NewUnstartedServer(faults.wrap(httpapi.EnrollmentHandler(store, logger, limits)))
	enroll.TLS = httpapi.EnrollmentTLS(pki.ServerCert)
	enroll.StartTLS()
	t.Cleanup(enroll.Close)
	collector := httptest.NewUnstartedServer(faults.wrap(httpapi.CollectorHandler(store, logger, limits)))
	collector.TLS = httpapi.CollectorTLS(pki.ServerCert, pki.RootPool)
	collector.TLS.Time = c.now
	collector.StartTLS()
	t.Cleanup(collector.Close)

	ctx := context.Background()
	if err := store.PutAsset(ctx, admin, assetID, inventory.AssetInput{Kind: "host", Namespace: "site", ExternalIdentity: "h1", DisplayHandle: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutScope(ctx, admin, assetID, scopeID, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"root"}, Detectors: []string{"x509"}, FreshnessHours: 24, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	var sleeps []time.Duration
	retry := Retry{
		Sleep:  func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil },
		Jitter: func(d time.Duration) time.Duration { return d },
	}
	return &env{pool: pool, clock: c, store: store, pki: pki, enroll: enroll, collector: collector, faults: faults, sleeps: &sleeps, retry: retry}
}

func newState(t *testing.T) *State {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *env) grant(t *testing.T) string {
	t.Helper()
	g, err := e.store.CreateEnrollment(context.Background(), admin, assetID)
	if err != nil {
		t.Fatal(err)
	}
	return g.Authorization
}

func (e *env) enrolled(t *testing.T) (*State, *Client) {
	t.Helper()
	state := newState(t)
	if _, err := Enroll(context.Background(), state, e.enroll.URL, e.pki.RootPool, e.grant(t), "0.1.0", e.retry); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(state, e.collector.URL, e.pki.RootPool, "0.1.0", e.retry, e.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	return state, c
}

func observation(locator string) contracts.Observation {
	alg, curve, bits := "ECDSA", "P-256", int64(256)
	return contracts.Observation{Detector: "x509", DetectorVersion: "1", ArtifactKind: "certificate", Source: "host",
		Locator: locator, ObservedAt: "2026-12-07T00:00:00Z", EvidenceType: "public_metadata", Confidence: "high",
		Algorithm: &alg, Curve: &curve, KeyBits: &bits}
}

func scanOf(t *testing.T, observations []contracts.Observation) Scan {
	t.Helper()
	id, err := NewScanID()
	if err != nil {
		t.Fatal(err)
	}
	eligible := int64(len(observations))
	return Scan{
		ID: id,
		Start: contracts.ScanStart{AssetID: assetID, ScopeID: scopeID, Revision: 1, ContractVersion: 1, Mode: "full",
			Source: "host", StartedAt: "2026-12-07T00:00:00Z"},
		Observations: observations,
		Finalize: contracts.Finalize{Outcome: "complete", FinishedAt: "2026-12-07T00:01:00Z", Omissions: []string{},
			Coverage: []contracts.CoverageUnit{{Detector: "x509", DetectorVersion: "1", Eligible: &eligible, Visited: eligible}}},
	}
}

func TestEnrollStoresPrivateCredentialsAndRefusesReplacement(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	if !contracts.ValidUUID(c.CollectorID()) {
		t.Fatalf("collector ID %q", c.CollectorID())
	}
	for _, name := range []string{credentialsFile, locatorFile} {
		info, err := os.Stat(state.path(name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info.Mode(), err)
		}
	}
	creds, err := state.Credentials()
	if err != nil || creds.CollectorID != c.CollectorID() {
		t.Fatalf("reload: %v", err)
	}
	if _, err := Enroll(context.Background(), state, e.enroll.URL, e.pki.RootPool, e.grant(t), "0.1.0", e.retry); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("second enrollment: %v", err)
	}
	// A used authorization is refused for good, not retried.
	other := newState(t)
	g := e.grant(t)
	if _, err := Enroll(context.Background(), other, e.enroll.URL, e.pki.RootPool, g, "0.1.0", e.retry); err != nil {
		t.Fatal(err)
	}
	third := newState(t)
	before := len(e.faults.seen)
	if _, err := Enroll(context.Background(), third, e.enroll.URL, e.pki.RootPool, g, "0.1.0", e.retry); !errors.Is(err, ErrRejected) {
		t.Fatalf("reused authorization: %v", err)
	}
	if n := len(e.faults.seen) - before; n != 1 {
		t.Fatalf("rejected enrollment sent %d requests", n)
	}
	if _, err := third.Credentials(); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("rejected enrollment left credentials: %v", err)
	}
}

func TestEnrollRefusesAnUntrustedServer(t *testing.T) {
	e := newEnv(t)
	other := identitytest.New(t)
	state := newState(t)
	before := len(e.faults.seen)
	_, err := Enroll(context.Background(), state, e.enroll.URL, other.RootPool, e.grant(t), "0.1.0", e.retry)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != "server_certificate_rejected" {
		t.Fatalf("untrusted server: %v", err)
	}
	if len(e.faults.seen) != before || len(*e.sleeps) != 0 {
		t.Fatal("authorization must not reach an untrusted server, and must not be retried")
	}
}

func TestUploadSurvivesLostAnswersAndThrottling(t *testing.T) {
	e := newEnv(t)
	_, c := e.enrolled(t)
	var observations []contracts.Observation
	for i := range contracts.MaxBatchObservations + 3 {
		observations = append(observations, observation("loc-"+string(rune('a'+i%26))+"-"+time.Duration(i).String()))
	}
	scan := scanOf(t, observations)
	e.faults.queue("/scans/"+scan.ID, "drop")
	e.faults.queue("/batches/0", "429")
	e.faults.queue("/batches/1", "drop", "503")
	e.faults.queue("/finalization", "drop")
	var attempts []string
	c.Observe(func(method, path string, status int, elapsed time.Duration) {
		if method != http.MethodPut || elapsed < 0 {
			t.Errorf("observed %s %s after %v", method, path, elapsed)
		}
		attempts = append(attempts, fmt.Sprintf("%s %d", path[strings.LastIndex(path, "/")+1:], status))
	})
	if err := c.Upload(context.Background(), scan); err != nil {
		t.Fatal(err)
	}
	// Every attempt is observed; a lost answer has status 0.
	want := []string{scan.ID + " 0", scan.ID + " 200", "0 429", "0 200", "1 0", "1 503", "1 200", "finalization 0", "finalization 200"}
	if !slices.Equal(attempts, want) {
		t.Fatalf("observed %v, want %v", attempts, want)
	}
	st, err := e.store.GetScan(context.Background(), scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "sealed" || st.Outcome == nil || *st.Outcome != "complete" {
		t.Fatalf("scan %+v", st)
	}
	var honored bool
	for _, d := range *e.sleeps {
		honored = honored || d == 7*time.Second
	}
	if !honored {
		t.Fatalf("Retry-After not honored: %v", *e.sleeps)
	}
	// Resending a finished scan is acknowledged as a replay, not duplicated.
	if err := c.Upload(context.Background(), scan); err != nil {
		t.Fatalf("replayed upload: %v", err)
	}
	// The same scan ID with different content is a conflict, not a retry.
	changed := scan
	changed.Observations = observations[:1]
	var se *StatusError
	if err := c.Upload(context.Background(), changed); !errors.As(err, &se) || se.Status != http.StatusConflict {
		t.Fatalf("changed content: %v", err)
	}
}

func TestUploadHaltsWhenTheCollectorIsRevoked(t *testing.T) {
	e := newEnv(t)
	_, c := e.enrolled(t)
	if err := e.store.SetCollectorStatus(context.Background(), admin, c.CollectorID(), "revoked"); err != nil {
		t.Fatal(err)
	}
	before := len(e.faults.seen)
	if err := c.Upload(context.Background(), scanOf(t, nil)); !errors.Is(err, ErrRejected) {
		t.Fatalf("revoked collector: %v", err)
	}
	if n := len(e.faults.seen) - before; n != 1 || len(*e.sleeps) != 0 {
		t.Fatalf("revoked collector sent %d requests, slept %v", n, *e.sleeps)
	}
}

func TestRetriesAreBounded(t *testing.T) {
	e := newEnv(t)
	_, c := e.enrolled(t)
	c.t.retry.Attempts = 3
	e.faults.queue("/heartbeat", "503", "503", "503", "503")
	_, err := c.Heartbeat(context.Background(), Health{}, false)
	if err == nil || !strings.Contains(err.Error(), "gave up after 3 attempts") {
		t.Fatalf("bounded retry: %v", err)
	}
	if len(*e.sleeps) != 2 || (*e.sleeps)[0] != time.Second || (*e.sleeps)[1] != 2*time.Second {
		t.Fatalf("backoff %v", *e.sleeps)
	}
}

func TestRenewalAtHalfLifeRecoversALostAnswer(t *testing.T) {
	e := newEnv(t)
	state, c := e.enrolled(t)
	first := c.current()
	if renewed, err := c.RenewIfDue(context.Background()); err != nil || renewed {
		t.Fatalf("early renewal: %v %v", renewed, err)
	}
	lifetime := first.Leaf().NotAfter.Sub(first.Leaf().NotBefore)
	e.clock.advance(lifetime/2 + time.Minute)
	// The server issues the successor but the answer is lost: the next
	// attempt must present the same key and receive the same certificate.
	e.faults.queue("/certificate", "drop")
	renewed, err := c.RenewIfDue(context.Background())
	if err != nil || !renewed {
		t.Fatalf("renewal: %v %v", renewed, err)
	}
	next := c.current()
	if next.Leaf().SerialNumber.Cmp(first.Leaf().SerialNumber) == 0 || next.Key.PublicKey.Equal(&first.Key.PublicKey) {
		t.Fatal("renewal kept the old certificate or key")
	}
	if _, err := os.Stat(state.path(pendingKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending key left behind: %v", err)
	}
	reloaded, err := state.Credentials()
	if err != nil || reloaded.Leaf().SerialNumber.Cmp(next.Leaf().SerialNumber) != 0 {
		t.Fatalf("renewed credentials not persisted: %v", err)
	}
	// After the overlap the old certificate is dead; the client must be
	// using the new one.
	e.clock.advance(inventory.RenewalOverlap + time.Minute)
	if _, err := c.Heartbeat(context.Background(), Health{Capabilities: []string{"x509:1"}, SpoolBytes: 4096}, false); err != nil {
		t.Fatalf("heartbeat on renewed certificate: %v", err)
	}
	var spoolBytes int64
	if err := e.pool.QueryRow(context.Background(), `SELECT spool_bytes FROM collector WHERE id = $1`, c.CollectorID()).Scan(&spoolBytes); err != nil || spoolBytes != 4096 {
		t.Fatalf("heartbeat spool bytes %d: %v", spoolBytes, err)
	}
}

func TestBatchesRespectCountAndSize(t *testing.T) {
	var many []contracts.Observation
	for range 2*contracts.MaxBatchObservations + 1 {
		many = append(many, observation("l"))
	}
	b, err := Batches(many)
	if err != nil || len(b) != 3 || len(b[0].Observations) != contracts.MaxBatchObservations || len(b[2].Observations) != 1 {
		t.Fatalf("count split: %d %v", len(b), err)
	}
	if b, err := Batches(nil); err != nil || len(b) != 0 {
		t.Fatalf("empty: %v %v", b, err)
	}
	big := observation(strings.Repeat("x", 90))
	lib := strings.Repeat("y", 4000)
	big.Library = &lib
	var heavy []contracts.Observation
	for range 400 {
		heavy = append(heavy, big)
	}
	b, err = Batches(heavy)
	if err != nil || len(b) < 2 {
		t.Fatalf("size split: %d %v", len(b), err)
	}
	total := 0
	for _, page := range b {
		data, _ := json.Marshal(page)
		if len(data) > MaxBatchBytes {
			t.Fatalf("batch of %d bytes", len(data))
		}
		total += len(page.Observations)
	}
	if total != len(heavy) {
		t.Fatalf("lost observations: %d", total)
	}
}

func TestRetryAfterParsing(t *testing.T) {
	for in, want := range map[string]time.Duration{"0": 0, "7": 7 * time.Second, " 3 ": 3 * time.Second, "100000": maxRetryAfter} { //nolint:gocritic // the spaces are the case under test.
		if got, ok := retryAfter(in); !ok || got != want {
			t.Fatalf("%q: %v %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "-1", "soon", "Wed, 21 Oct 2015 07:28:00 GMT"} {
		if _, ok := retryAfter(in); ok {
			t.Fatalf("%q accepted", in)
		}
	}
}

func TestServerURLMustBeBareHTTPS(t *testing.T) {
	for _, u := range []string{"http://h:1", "https://u:p@h", "https://h/x", "https://h?q=1", "h:1", "https://"} {
		if _, err := checkBaseURL(u); err == nil {
			t.Fatalf("%q accepted", u)
		}
	}
	if _, err := checkBaseURL("https://h:9443/"); err != nil {
		t.Fatal(err)
	}
}

func TestPlansAreFetchedAndRetried(t *testing.T) {
	e := newEnv(t)
	_, c := e.enrolled(t)
	e.faults.queue("/plans", "503")
	plans, err := c.Plans(context.Background())
	if err != nil || len(plans) != 1 || plans[0].ScopeID != scopeID || plans[0].SelectorHandles[0] != "root" {
		t.Fatalf("plans %+v %v", plans, err)
	}
	if err := e.store.SetCollectorStatus(context.Background(), admin, c.CollectorID(), "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Plans(context.Background()); !errors.Is(err, ErrRejected) {
		t.Fatalf("suspended collector: %v", err)
	}
}
