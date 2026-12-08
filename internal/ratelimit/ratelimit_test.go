package ratelimit_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/ratelimit"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() *clock { return &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)} }

func expect(t *testing.T, l *ratelimit.Limiter, key string, ok bool, wait time.Duration) {
	t.Helper()
	gotOK, gotWait := l.Allow(key)
	if gotOK != ok || gotWait != wait {
		t.Fatalf("Allow(%q) = %v, %v; want %v, %v", key, gotOK, gotWait, ok, wait)
	}
}

func TestBurstRefillAndRetryAfter(t *testing.T) {
	c := newClock()
	l := ratelimit.New(ratelimit.Limit{Rate: 0.5, Burst: 3}, 10, c.now)
	for range 3 {
		expect(t, l, "a", true, 0)
	}
	expect(t, l, "a", false, 2*time.Second) // one token takes 2s at 0.5/s
	expect(t, l, "b", true, 0)              // keys are independent
	c.advance(1500 * time.Millisecond)
	expect(t, l, "a", false, time.Second) // 0.75 token: 0.5s left, rounded up
	c.advance(500 * time.Millisecond)
	expect(t, l, "a", true, 0)
	expect(t, l, "a", false, 2*time.Second)
	// Refill caps at the burst size.
	c.advance(time.Hour)
	for range 3 {
		expect(t, l, "a", true, 0)
	}
	expect(t, l, "a", false, 2*time.Second)
}

func TestRetryAfterIsAtLeastOneSecond(t *testing.T) {
	c := newClock()
	l := ratelimit.New(ratelimit.Limit{Rate: 100, Burst: 1}, 10, c.now)
	expect(t, l, "a", true, 0)
	expect(t, l, "a", false, time.Second)
}

func TestKeyTableIsBounded(t *testing.T) {
	c := newClock()
	l := ratelimit.New(ratelimit.Limit{Rate: 1, Burst: 2}, 3, c.now)
	for _, k := range []string{"a", "b", "c"} {
		expect(t, l, k, true, 0)
	}
	// Full of non-idle keys: new keys share one overflow bucket.
	expect(t, l, "d", true, 0)
	expect(t, l, "e", true, 0)
	expect(t, l, "f", false, time.Second)
	if l.Len() != 3 {
		t.Fatalf("tracking %d keys, want 3", l.Len())
	}
	// Tracked keys keep their own budget regardless of the flood.
	expect(t, l, "a", true, 0)
	expect(t, l, "a", false, time.Second)

	// Once keys are idle (refilled), the sweep makes room again.
	c.advance(2 * time.Second)
	expect(t, l, "g", true, 0)
	expect(t, l, "g", true, 0)
	expect(t, l, "g", false, time.Second)
	if l.Len() != 1 {
		t.Fatalf("tracking %d keys after sweep, want 1", l.Len())
	}
}

func TestSweepIsThrottled(t *testing.T) {
	c := newClock()
	l := ratelimit.New(ratelimit.Limit{Rate: 10, Burst: 1}, 1, c.now)
	expect(t, l, "a", true, 0)
	expect(t, l, "b", true, 0) // table full: sweep runs, "a" is busy, "b" spends the overflow
	c.advance(500 * time.Millisecond)
	// "a" has refilled, but the next sweep is not due: "c" spends the
	// (refilled) overflow and "d" finds it empty. An unthrottled sweep would
	// have evicted "a" and tracked "c", leaving the overflow for "d".
	expect(t, l, "c", true, 0)
	expect(t, l, "d", false, time.Second)
	c.advance(500 * time.Millisecond)
	expect(t, l, "e", true, 0) // sweep due: "a" is evicted and "e" tracked
	expect(t, l, "e", false, time.Second)
	if l.Len() != 1 {
		t.Fatalf("tracking %d keys, want 1", l.Len())
	}
}

func TestConcurrentUseSpendsEachTokenOnce(t *testing.T) {
	l := ratelimit.New(ratelimit.Limit{Rate: 1e-9, Burst: 50}, 100, nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := l.Allow(fmt.Sprint(i % 2)); ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != 100 {
		t.Fatalf("allowed %d requests, want 100 (two keys of burst 50)", allowed)
	}
}

func TestNewRejectsNonPositiveSettings(t *testing.T) {
	for _, tc := range []struct {
		limit ratelimit.Limit
		keys  int
	}{{ratelimit.Limit{Rate: 0, Burst: 1}, 1}, {ratelimit.Limit{Rate: 1, Burst: 0}, 1}, {ratelimit.Limit{Rate: 1, Burst: 1}, 0}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("New(%+v, %d) did not panic", tc.limit, tc.keys)
				}
			}()
			ratelimit.New(tc.limit, tc.keys, nil)
		}()
	}
}

func TestSourceKey(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.7:443":              "192.0.2.7",
		"[::ffff:192.0.2.7]:443":     "192.0.2.7",
		"[2001:db8:1:2:aaaa::1]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb::9]:1":   "2001:db8:1:2::/64",
		"[fe80::1%eth0]:443":         "fe80::/64",
		"[2001:db8:1:3::1]:443":      "2001:db8:1:3::/64",
	} {
		got, ok := ratelimit.SourceKey(addr)
		if !ok || got != want {
			t.Fatalf("SourceKey(%q) = %q, %v; want %q", addr, got, ok, want)
		}
	}
	for _, addr := range []string{"", "192.0.2.7", "example.com:443", "@"} {
		if _, ok := ratelimit.SourceKey(addr); ok {
			t.Fatalf("SourceKey(%q) accepted", addr)
		}
	}
}
