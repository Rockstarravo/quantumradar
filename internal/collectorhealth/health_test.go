package collectorhealth

import (
	"testing"
	"time"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) *time.Time {
	t := now.Add(-d)
	return &t
}

func n(v int64) *int64 { return &v }

func s(v string) *string { return &v }

func TestStateRule(t *testing.T) {
	cases := []struct {
		name string
		f    Facts
		want State
	}{
		{"healthy", Facts{Status: "active", Heartbeat: ago(time.Minute), Waiting: n(0)}, Healthy},
		{"healthy, old collector without a backlog", Facts{Status: "active", Heartbeat: ago(time.Minute)}, Healthy},
		{"suspended", Facts{Status: "suspended", Heartbeat: ago(time.Minute)}, Refused},
		{"revoked, never connected", Facts{Status: "revoked"}, Refused},
		{"the server refused it", Facts{Status: "active", Heartbeat: ago(time.Minute), LastError: s("rejected")}, Refused},
		{"another error is not a refusal", Facts{Status: "active", Heartbeat: ago(time.Minute), LastError: s("unavailable")}, Healthy},
		{"refused over dropping", Facts{Status: "suspended", DroppedRecent: 1}, Refused},
		{"dropping", Facts{Status: "active", Heartbeat: ago(time.Minute), DroppedRecent: 1}, Dropping},
		{"dropping over offline", Facts{Status: "active", Heartbeat: ago(48 * time.Hour), DroppedRecent: 2}, Dropping},
		{"dropping over behind", Facts{Status: "active", Heartbeat: ago(time.Minute), Waiting: n(3), DroppedRecent: 2}, Dropping},
		{"never connected", Facts{Status: "active"}, NeverConnected},
		{"behind", Facts{Status: "active", Heartbeat: ago(time.Minute), Waiting: n(3)}, Behind},
		{"late over behind", Facts{Status: "active", Heartbeat: ago(time.Hour), Waiting: n(3)}, Late},
		{"offline over behind", Facts{Status: "active", Heartbeat: ago(25 * time.Hour), Waiting: n(3)}, Offline},
		// The boundaries: exactly at a threshold is still the better state.
		{"30 minutes is not late", Facts{Status: "active", Heartbeat: ago(LateAfter)}, Healthy},
		{"30 minutes and a nanosecond is late", Facts{Status: "active", Heartbeat: ago(LateAfter + 1)}, Late},
		{"24 hours is late, not offline", Facts{Status: "active", Heartbeat: ago(OfflineAfter)}, Late},
		{"24 hours and a nanosecond is offline", Facts{Status: "active", Heartbeat: ago(OfflineAfter + 1)}, Offline},
		{"a heartbeat from the future is fresh", Facts{Status: "active", Heartbeat: ago(-time.Hour)}, Healthy},
	}
	for _, c := range cases {
		if got := Of(c.f, now); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestThresholds(t *testing.T) {
	if LateAfter != 30*time.Minute || OfflineAfter != 24*time.Hour || DropWindow != 7*24*time.Hour {
		t.Fatalf("thresholds %v %v %v", LateAfter, OfflineAfter, DropWindow)
	}
}

func TestStatesAreListedWorstFirst(t *testing.T) {
	if len(States) != 7 || States[0] != Refused || States[len(States)-1] != Healthy {
		t.Fatalf("states %v", States)
	}
	for _, st := range States {
		if !Valid(string(st)) {
			t.Errorf("%s not valid", st)
		}
		if NeedsAttention(st) != (st != Healthy) {
			t.Errorf("%s attention", st)
		}
	}
	for _, bad := range []string{"", "HEALTHY", "online", "unknown"} {
		if Valid(bad) {
			t.Errorf("%q valid", bad)
		}
	}
}
