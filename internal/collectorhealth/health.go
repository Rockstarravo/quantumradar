// Package collectorhealth is the one rule for a collector's state: the
// collectors API, `quantumradar doctor` and System health all call it, so
// they agree on when a collector is late, offline or stuck.
//
// It is a pure function of what the server stores about a collector and
// the time; it reads nothing. It does not import the collector's own
// package, which the server's tests of it import in turn; the doctor's
// warnings about the spool take their limits from there.
package collectorhealth

import "time"

const (
	// RunInterval is how often an installed collector runs by default
	// (install.sh --interval).
	RunInterval = 15 * time.Minute
	// LateAfter is two missed runs at the default interval.
	LateAfter = 2 * RunInterval
	// OfflineAfter is a day without a heartbeat.
	OfflineAfter = 24 * time.Hour
	// DropWindow is how long a dropped scan keeps a collector flagged.
	DropWindow = 7 * 24 * time.Hour
)

// State is a collector's condition, as the API reports it.
type State string

// The states, worst first. A collector is in the first one that holds.
const (
	// Refused: the server refuses the collector, so it cannot send scans.
	Refused State = "refused"
	// Dropping: the host removed scans unsent in the last DropWindow.
	Dropping State = "dropping"
	// Offline: not heard from for OfflineAfter.
	Offline State = "offline"
	// Late: not heard from for LateAfter.
	Late State = "late"
	// Behind: heard from lately, with scans waiting to be sent.
	Behind State = "behind"
	// NeverConnected: enrolled, but no heartbeat has arrived.
	NeverConnected State = "never_connected"
	// Healthy: none of the above.
	Healthy State = "healthy"
)

// States lists every state, worst first.
var States = []State{Refused, Dropping, Offline, Late, Behind, NeverConnected, Healthy}

// Valid reports whether s is a state this server reports.
func Valid(s string) bool {
	for _, v := range States {
		if string(v) == s {
			return true
		}
	}
	return false
}

// NeedsAttention is every state but Healthy.
func NeedsAttention(s State) bool { return s != Healthy }

// Facts are what the server stores about a collector.
type Facts struct {
	// Status is active, suspended or revoked.
	Status string
	// Heartbeat is the last heartbeat, nil before the first.
	Heartbeat *time.Time
	// Waiting is the scans the last heartbeat said wait on the host; nil
	// when a collector too old to report it sent that heartbeat.
	Waiting *int64
	// LastError is the last heartbeat's delivery failure, or nil.
	LastError *string
	// DroppedRecent is the scans reported dropped within DropWindow.
	DroppedRecent int64
}

// Of is the collector's state at now.
func Of(f Facts, now time.Time) State {
	switch {
	case f.Status != "active" || (f.LastError != nil && *f.LastError == "rejected"):
		return Refused
	case f.DroppedRecent > 0:
		return Dropping
	case f.Heartbeat == nil:
		return NeverConnected
	case now.Sub(*f.Heartbeat) > OfflineAfter:
		return Offline
	case now.Sub(*f.Heartbeat) > LateAfter:
		return Late
	case f.Waiting != nil && *f.Waiting > 0:
		return Behind
	default:
		return Healthy
	}
}
