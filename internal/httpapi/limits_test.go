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
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/httpapi"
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
