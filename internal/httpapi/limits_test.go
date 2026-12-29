package httpapi_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
	"github.com/Rockstarravo/quantumradar/internal/ratelimit"
)

// frozenClock only moves when told, so Retry-After values are exact.
type frozenClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *frozenClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *frozenClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func tight(now func() time.Time, burst int) *ratelimit.Limiter {
	return ratelimit.New(ratelimit.Limit{Rate: 0.5, Burst: burst}, 100, now)
}

func expectLimited(t *testing.T, r reply) {
	t.Helper()
	expectError(t, r, http.StatusTooManyRequests, "rate_limited")
	if r.header.Get("Retry-After") != "2" || r.header.Get("WWW-Authenticate") != "" {
		t.Fatalf("429 headers: %v", r.header)
	}
}

type countingVerifier struct {
	fakeVerifier
	calls atomic.Int32
}

func (c *countingVerifier) Verify(ctx context.Context, raw string) (oidc.Principal, error) {
	c.calls.Add(1)
	return c.fakeVerifier.Verify(ctx, raw)
}

func TestOperatorRateLimits(t *testing.T) {
	c := &frozenClock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	v := &countingVerifier{fakeVerifier: fakeVerifier{
		"alice":  {Subject: "alice", Role: oidc.RoleViewer},
		"alice2": {Subject: "alice", Role: oidc.RoleViewer}, // a second token, same subject
		"bob":    {Subject: "bob", Role: oidc.RoleViewer},
	}}
	limits := httpapi.Limits{OperatorSource: tight(c.now, 6), OperatorSubject: tight(c.now, 2)}
	svc := &fakeOperatorService{}
	srv := httptest.NewServer(httpapi.OperatorHandler(svc, v, slog.New(slog.NewTextHandler(io.Discard, nil)), limits, nil))
	t.Cleanup(srv.Close)

	// The subject budget spans that subject's tokens.
	for _, tok := range []string{"alice", "alice2"} {
		if r := call(t, srv, http.MethodGet, "/v1/coverage", "Bearer "+tok); r.status != http.StatusOK {
			t.Fatalf("%s: %d %v", tok, r.status, r.body)
		}
	}
	expectLimited(t, call(t, srv, http.MethodGet, "/v1/coverage", "Bearer alice2"))
	if r := call(t, srv, http.MethodGet, "/v1/coverage", "Bearer bob"); r.status != http.StatusOK {
		t.Fatalf("another subject: %d %v", r.status, r.body)
	}
	if svc.calls != 3 {
		t.Fatalf("service called %d times, want 3", svc.calls)
	}

	// Unauthenticated requests spend the source budget, and once it is gone
	// tokens are no longer verified at all.
	expectError(t, call(t, srv, http.MethodGet, "/v1/coverage", "Bearer forged"), http.StatusUnauthorized, "unauthenticated")
	expectError(t, call(t, srv, http.MethodGet, "/v1/coverage"), http.StatusUnauthorized, "unauthenticated")
	verified := v.calls.Load()
	expectLimited(t, call(t, srv, http.MethodGet, "/v1/coverage", "Bearer bob"))
	expectLimited(t, call(t, srv, http.MethodGet, "/v1/unknown"))
	if v.calls.Load() != verified || svc.calls != 3 {
		t.Fatal("a source over budget still reached verification or the service")
	}

	c.advance(2 * time.Second)
	if r := call(t, srv, http.MethodGet, "/v1/coverage", "Bearer alice"); r.status != http.StatusOK {
		t.Fatalf("after refill: %d %v", r.status, r.body)
	}
}

// fakeEnrollService counts enrollment calls; any other call panics.
type fakeEnrollService struct {
	httpapi.Service
	calls atomic.Int32
}

func (f *fakeEnrollService) Enroll(context.Context, []byte) (contracts.Certificate, error) {
	f.calls.Add(1)
	return contracts.Certificate{}, nil
}

func TestEnrollmentRateLimitPrecedesWork(t *testing.T) {
	c := &frozenClock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	svc := &fakeEnrollService{}
	srv := httptest.NewServer(httpapi.EnrollmentHandler(svc, slog.New(slog.NewTextHandler(io.Discard, nil)),
		httpapi.Limits{Enrollment: tight(c.now, 2)}))
	t.Cleanup(srv.Close)
	post := func() *http.Response {
		resp, err := srv.Client().Post(srv.URL+"/v1/collectors/enroll", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	for range 2 {
		if resp := post(); resp.StatusCode != http.StatusCreated {
			t.Fatalf("within budget: %d", resp.StatusCode)
		}
	}
	resp := post()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "2" || svc.calls.Load() != 2 {
		t.Fatalf("over budget: %d %v (service calls %d)", resp.StatusCode, resp.Header, svc.calls.Load())
	}
}

func TestCollectorRateLimitIsPerCertificate(t *testing.T) {
	e := newEnvWithLimits(t, func(now func() time.Time) httpapi.Limits {
		return httpapi.Limits{Enrollment: tight(now, 10), Collector: tight(now, 3)}
	})
	first, _ := e.enrollOverHTTP(t)
	second, _ := e.enrollOverHTTP(t)
	url := e.collector.URL + "/v1/collector/heartbeat"
	const beat = `{"version":"0.1.0","capabilities":[],"spoolBytes":0,"lastScanId":null}`
	for range 3 {
		if r := do(t, first, "POST", url, beat); r.status != http.StatusOK {
			t.Fatalf("within budget: %d %s", r.status, r.body)
		}
	}
	if r := do(t, first, "POST", url, beat); r.status != http.StatusTooManyRequests || errorCode(t, r) != "rate_limited" {
		t.Fatalf("over budget: %d %s", r.status, r.body)
	}
	if r := do(t, second, "POST", url, beat); r.status != http.StatusOK {
		t.Fatalf("another collector: %d %s", r.status, r.body)
	}
	e.clock.advance(2 * time.Second)
	if r := do(t, first, "POST", url, beat); r.status != http.StatusOK {
		t.Fatalf("after refill: %d %s", r.status, r.body)
	}
}

func TestHandlersRequireTheirLimiters(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	full := httpapi.DefaultLimits(nil)
	for name, build := range map[string]func(){
		"enrollment": func() { httpapi.EnrollmentHandler(&fakeEnrollService{}, logger, httpapi.Limits{}) },
		"collector": func() {
			httpapi.CollectorHandler(&fakeEnrollService{}, logger, httpapi.Limits{Enrollment: full.Enrollment})
		},
		"operator source": func() {
			httpapi.OperatorHandler(&fakeOperatorService{}, fakeVerifier{}, logger, httpapi.Limits{OperatorSubject: full.OperatorSubject}, nil)
		},
		"operator subject": func() {
			httpapi.OperatorHandler(&fakeOperatorService{}, fakeVerifier{}, logger, httpapi.Limits{OperatorSource: full.OperatorSource}, nil)
		},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s handler built without its limiter", name)
				}
			}()
			build()
		}()
	}
}

// sessionCounter counts session lookups, the database work a request with
// a session cookie costs. It knows no session.
type sessionCounter struct {
	fakeOperatorService
	lookups atomic.Int32
}

func (s *sessionCounter) LookupSession(context.Context, []byte, bool) (inventory.Session, error) {
	s.lookups.Add(1)
	return inventory.Session{}, &inventory.Error{Kind: inventory.KindUnauthenticated, Code: "unauthenticated"}
}

func TestConsoleFilesSpendNoRequestBudget(t *testing.T) {
	c := &frozenClock{t: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)}
	assets := fstest.MapFS{
		"index.html":            {Data: []byte("<!doctype html>")},
		"assets/app-1a2b.js":    {Data: []byte("1")},
		"assets/app-1a2b.css":   {Data: []byte("body{}")},
		"assets/font-1a.woff2":  {Data: []byte("font")},
		"assets/not-served.txt": {Data: []byte("text")},
	}
	limits := httpapi.Limits{OperatorSource: tight(c.now, 2), OperatorSubject: tight(c.now, 2)}
	srv := httptest.NewTLSServer(httpapi.OperatorHandler(&fakeOperatorService{}, fakeVerifier{}, slog.New(slog.DiscardHandler), limits,
		&httpapi.BrowserLogin{Flow: &fakeFlow{}, Origin: uiOrigin, Assets: assets}))
	t.Cleanup(srv.Close)
	files := func(when string) {
		t.Helper()
		for _, path := range []string{"/", "/index.html", "/assets/app-1a2b.js", "/assets/app-1a2b.css", "/assets/font-1a.woff2"} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				if resp, _ := get(t, srv, method, path); resp.StatusCode != http.StatusOK {
					t.Fatalf("%s, %s %s: %d", when, method, path, resp.StatusCode)
				}
			}
		}
	}
	files("with the budget unspent")
	// The files left the whole budget: two requests, then no more. A path
	// that only looks like a file's, or writes to one, is counted too.
	for _, req := range [][2]string{{http.MethodGet, "/v1/coverage"}, {http.MethodPost, "/assets/app-1a2b.js"}} {
		if resp, _ := get(t, srv, req[0], req[1]); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%v: %d", req, resp.StatusCode)
		}
	}
	for _, req := range [][2]string{
		{http.MethodGet, "/v1/coverage"}, {http.MethodGet, "/auth/session"}, {http.MethodGet, "/auth/login"},
		{http.MethodPost, "/assets/app-1a2b.js"}, {http.MethodGet, "/assetsx/app-1a2b.js"},
	} {
		if resp, _ := get(t, srv, req[0], req[1]); resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("over budget, %v: %d", req, resp.StatusCode)
		}
	}
	files("with the budget spent")
}

// Each signed-in person has a budget of their own: 200 requests at once,
// then 20 a second. One who spends it is refused, and does not lock out
// someone else behind the same address.
func TestSignedInUsersOnOneAddressKeepTheirOwnBudgets(t *testing.T) {
	c := &frozenClock{t: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)}
	v := fakeVerifier{}
	people := []string{"p0", "p1"}
	for _, p := range people {
		v[p] = oidc.Principal{Subject: p, Role: oidc.RoleViewer}
	}
	svc := &fakeOperatorService{}
	srv := httptest.NewServer(httpapi.OperatorHandler(svc, v, slog.New(slog.DiscardHandler), httpapi.DefaultLimits(c.now), nil))
	t.Cleanup(srv.Close)
	const budget = 200
	for _, p := range people {
		for i := range budget {
			if r := call(t, srv, http.MethodGet, "/v1/coverage", "Bearer "+p); r.status != http.StatusOK {
				t.Fatalf("%s, request %d: %d %v", p, i+1, r.status, r.body)
			}
		}
		r := call(t, srv, http.MethodGet, "/v1/coverage", "Bearer "+p)
		expectError(t, r, http.StatusTooManyRequests, "rate_limited")
		if r.header.Get("Retry-After") != "1" {
			t.Fatalf("Retry-After: %q", r.header.Get("Retry-After"))
		}
	}
	if svc.calls != budget*len(people) {
		t.Fatalf("service called %d times, want %d: a refused request got through", svc.calls, budget*len(people))
	}
	// It refills at 20 a second.
	c.advance(50 * time.Millisecond)
	for _, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		if r := call(t, srv, http.MethodGet, "/v1/coverage", "Bearer p0"); r.status != want {
			t.Fatalf("after 50 ms: %d, want %d", r.status, want)
		}
	}
}

// Without a sign-in, the address budget is the only one: past it nothing
// reaches the session store or the token verifier, whatever is presented.
func TestRequestsWithoutASignInStopAtTheAddressBudget(t *testing.T) {
	c := &frozenClock{t: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)}
	svc, v := &sessionCounter{}, &countingVerifier{fakeVerifier: fakeVerifier{}}
	srv := httptest.NewTLSServer(httpapi.OperatorHandler(svc, v, slog.New(slog.DiscardHandler), httpapi.DefaultLimits(c.now),
		&httpapi.BrowserLogin{Flow: &fakeFlow{}, Origin: uiOrigin}))
	t.Cleanup(srv.Close)
	credentials := [][]string{
		{"Cookie", "__Host-qr_session=" + strings.Repeat("A", 43)},
		{"Authorization", "Bearer forged"},
	}
	const budget = 500
	for i := range budget {
		if resp, body := get(t, srv, http.MethodGet, "/v1/coverage", credentials[i%2]...); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("request %d: %d %s", i+1, resp.StatusCode, body)
		}
	}
	if svc.lookups.Load() != budget/2 || v.calls.Load() != budget/2 {
		t.Fatalf("within the budget: %d lookups, %d verifications", svc.lookups.Load(), v.calls.Load())
	}
	for i := range 20 {
		if resp, body := get(t, srv, http.MethodGet, "/v1/coverage", credentials[i%2]...); resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("past the budget: %d %s", resp.StatusCode, body)
		}
	}
	if svc.lookups.Load() != budget/2 || v.calls.Load() != budget/2 {
		t.Fatal("a request past the address budget reached the session store or the verifier")
	}
	// It refills at 100 a second.
	c.advance(10 * time.Millisecond)
	for _, want := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		if resp, _ := get(t, srv, http.MethodGet, "/v1/coverage", credentials[0]...); resp.StatusCode != want {
			t.Fatalf("after 10 ms: %d, want %d", resp.StatusCode, want)
		}
	}
}
