// Package ratelimit provides bounded per-key token buckets.
//
// Memory is capped: a limiter tracks at most MaxKeys keys. When it is full,
// idle keys (buckets that have refilled completely, so forgetting them
// changes nothing) are swept at most once per second; keys that still do
// not fit share one overflow bucket. A flood of fresh keys therefore cannot
// grow memory, and it cannot exhaust the budget of keys already tracked.
package ratelimit

import (
	"math"
	"net/netip"
	"sync"
	"time"
)

// Limit is a sustained rate per second and a burst size.
type Limit struct {
	Rate  float64
	Burst int
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter holds one token bucket per key.
type Limiter struct {
	limit     Limit
	maxKeys   int
	now       func() time.Time
	mu        sync.Mutex
	buckets   map[string]*bucket
	overflow  bucket
	lastSweep time.Time
}

// New returns a limiter tracking at most maxKeys keys. now may be nil.
func New(limit Limit, maxKeys int, now func() time.Time) *Limiter {
	if limit.Rate <= 0 || limit.Burst < 1 || maxKeys < 1 {
		panic("ratelimit: rate, burst and maxKeys must be positive")
	}
	if now == nil {
		now = time.Now
	}
	return &Limiter{limit: limit, maxKeys: maxKeys, now: now, buckets: make(map[string]*bucket),
		overflow: bucket{tokens: float64(limit.Burst), last: now()}}
}

// Allow spends one token for key. When none is left it returns false and
// the wait until one is available, rounded up to whole seconds (at least 1).
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			l.sweep(now)
		}
		if len(l.buckets) >= l.maxKeys {
			b = &l.overflow
		} else {
			b = &bucket{tokens: float64(l.limit.Burst), last: now}
			l.buckets[key] = b
		}
	}
	l.refill(b, now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	// tokens < 1 here, so the wait is positive and rounds up to >= 1s.
	return false, time.Duration(math.Ceil((1-b.tokens)/l.limit.Rate)) * time.Second
}

func (l *Limiter) refill(b *bucket, now time.Time) {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(float64(l.limit.Burst), b.tokens+elapsed*l.limit.Rate)
		b.last = now
	}
}

// sweep forgets buckets that have refilled to the burst size; tracking them
// again later starts from the same state. It runs at most once a second so
// a full table of busy keys does not cost a scan per request.
func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < time.Second {
		return
	}
	l.lastSweep = now
	for k, b := range l.buckets {
		l.refill(b, now)
		if b.tokens >= float64(l.limit.Burst) {
			delete(l.buckets, k)
		}
	}
}

// Len reports how many keys are tracked.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// SourceKey derives a limiter key from a connection's remote address
// (host:port). IPv4 and IPv4-mapped addresses key on the address; IPv6
// keys on the /64, since one host commonly controls a whole /64. Forwarded
// headers are never consulted. ok is false for an unparseable address.
func SourceKey(remoteAddr string) (key string, ok bool) {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return "", false
	}
	addr := ap.Addr().Unmap()
	if addr.Is4() {
		return addr.String(), true
	}
	prefix, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return "", false
	}
	return prefix.String(), true
}
