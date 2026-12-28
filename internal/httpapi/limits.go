package httpapi

import (
	"net/http"
	"strconv"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/ratelimit"
)

// Limits holds the request budgets for the three listeners. Every limiter a
// handler uses is required: a missing one panics at construction, so a
// listener can never start unlimited by accident.
type Limits struct {
	// Enrollment is keyed by source address (IPv6 by /64).
	Enrollment *ratelimit.Limiter
	// Collector is keyed by the presenting certificate and is checked
	// before any database work.
	Collector *ratelimit.Limiter
	// OperatorSource is keyed by source address and is checked before the
	// bearer token is verified or the session looked up, bounding
	// unauthenticated traffic. The console's own files do not spend it.
	OperatorSource *ratelimit.Limiter
	// OperatorSubject is keyed by the verified token subject.
	OperatorSubject *ratelimit.Limiter
}

// MaxLimiterKeys bounds each limiter's key table.
const MaxLimiterKeys = 10_000

// DefaultLimits returns the production budgets. Enrollment is rare and
// one-time; collectors upload in bursts of batches; operators page through
// lists, and opening one console page can take 15 requests. One address may
// be a whole office, so it gets more than one operator does: two and a half
// times as much at once, and five times as much a second. now may be nil.
func DefaultLimits(now func() time.Time) Limits {
	return Limits{
		Enrollment:      ratelimit.New(ratelimit.Limit{Rate: 0.2, Burst: 10}, MaxLimiterKeys, now),
		Collector:       ratelimit.New(ratelimit.Limit{Rate: 10, Burst: 50}, MaxLimiterKeys, now),
		OperatorSource:  ratelimit.New(ratelimit.Limit{Rate: 100, Burst: 500}, MaxLimiterKeys, now),
		OperatorSubject: ratelimit.New(ratelimit.Limit{Rate: 20, Burst: 200}, MaxLimiterKeys, now),
	}
}

func mustLimiter(l *ratelimit.Limiter, name string) *ratelimit.Limiter {
	if l == nil {
		panic("httpapi: missing " + name + " rate limiter")
	}
	return l
}

// allow spends one token for key and writes 429 with Retry-After when the
// budget is spent. Rate-limited requests are not audited, so a flood
// cannot be turned into audit writes.
func allow(w http.ResponseWriter, l *ratelimit.Limiter, key, id string) bool {
	ok, wait := l.Allow(key)
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)))
		writeError(w, http.StatusTooManyRequests, "rate_limited", id)
	}
	return ok
}

// allowSource limits by the connection's remote address. An address that
// does not parse shares one key, so it cannot escape the limit.
func allowSource(w http.ResponseWriter, r *http.Request, l *ratelimit.Limiter, id string) bool {
	key, ok := ratelimit.SourceKey(r.RemoteAddr)
	if !ok {
		key = "unparsed"
	}
	return allow(w, l, key, id)
}
