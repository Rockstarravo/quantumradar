package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

const (
	dropFile     = "dropped.json"
	dropLockFile = ".dropped.lock"
	// maxDropsKept bounds the reasons kept on disk; past it, drops are
	// still counted but their reasons are not listed.
	maxDropsKept = 1000
	legacyFile   = "heartbeat-legacy"
)

// dropLog is the scans removed unsent that no accepted heartbeat has
// reported yet, oldest first.
type dropLog struct {
	Count   int64    `json:"count"`
	Reasons []string `json:"reasons"`
}

// DropReport is what one heartbeat carries about dropped scans: the count
// and the first reasons, and how many kept reasons it covers, so that
// acknowledging it removes exactly those.
type DropReport struct {
	Count   int64
	Reasons []string
	kept    int
}

// DropReason is the heartbeat's reason for a discarded scan: expired and
// damaged as the spool says, and refused for any answer of the server's.
func DropReason(d Discard) string {
	switch d.Reason {
	case contracts.DropExpired, contracts.DropDamaged:
		return d.Reason
	default:
		return contracts.DropRefused
	}
}

// withDropLock runs fn holding an exclusive lock on the drop log, so a
// check run beside a scheduled run neither loses nor repeats a drop.
func (s *State) withDropLock(fn func() error) error {
	f, err := os.OpenFile(s.path(dropLockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck // closing the file releases it too.
	return fn()
}

// readDrops reads the log. A missing log is empty; a damaged one is
// started over, since it only feeds a report.
func (s *State) readDrops() dropLog {
	var l dropLog
	data, err := s.readPrivate(dropFile)
	if err != nil || json.Unmarshal(data, &l) != nil || l.Count < 0 || len(l.Reasons) > maxDropsKept || int64(len(l.Reasons)) > l.Count {
		return dropLog{Reasons: []string{}}
	}
	for _, r := range l.Reasons {
		if !slices.Contains(contracts.DropReasons, r) {
			return dropLog{Reasons: []string{}}
		}
	}
	return l
}

func (s *State) writeDrops(l dropLog) error {
	if l.Count == 0 {
		return s.remove(dropFile)
	}
	data, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return s.writePrivate(dropFile, data)
}

// RecordDrops adds discarded scans to the log the next heartbeat reports.
func (s *State) RecordDrops(discards []Discard) error {
	if len(discards) == 0 {
		return nil
	}
	return s.withDropLock(func() error {
		l := s.readDrops()
		for _, d := range discards {
			l.Count = min(l.Count+1, contracts.MaxScansDropped)
			if len(l.Reasons) < maxDropsKept && int64(len(l.Reasons)) < l.Count {
				l.Reasons = append(l.Reasons, DropReason(d))
			}
		}
		return s.writeDrops(l)
	})
}

// PendingDrops is the report for the next heartbeat: every drop not yet
// acknowledged, with the reasons of the first MaxDroppedListed.
func (s *State) PendingDrops() (DropReport, error) {
	var r DropReport
	err := s.withDropLock(func() error {
		l := s.readDrops()
		r = DropReport{Count: l.Count, Reasons: slices.Clone(l.Reasons[:min(len(l.Reasons), contracts.MaxDroppedListed)]), kept: len(l.Reasons)}
		return nil
	})
	return r, err
}

// AcknowledgeDrops removes what an accepted heartbeat reported. Drops
// recorded since the report was read stay for the next heartbeat.
func (s *State) AcknowledgeDrops(r DropReport) error {
	if r.Count == 0 {
		return nil
	}
	return s.withDropLock(func() error {
		l := s.readDrops()
		l.Count = max(l.Count-r.Count, 0)
		l.Reasons = l.Reasons[min(r.kept, len(l.Reasons)):]
		if int64(len(l.Reasons)) > l.Count {
			l.Reasons = l.Reasons[:l.Count]
		}
		return s.writeDrops(l)
	})
}

// Backlog is how many scans wait in the spool and when the oldest of them
// was saved; zero when none waits or none has a readable time.
func (sp *Spool) Backlog() (int64, time.Time, error) {
	entries, err := sp.Entries()
	if err != nil {
		return 0, time.Time{}, err
	}
	var oldest time.Time
	for _, e := range entries {
		if !e.SpooledAt.IsZero() && (oldest.IsZero() || e.SpooledAt.Before(oldest)) {
			oldest = e.SpooledAt
		}
	}
	return int64(len(entries)), oldest, nil
}

// Health is what a heartbeat reports.
type Health struct {
	Capabilities []string
	SpoolBytes   int64
	LastScanID   *string
	// Waiting and OldestWaiting describe the spool; Dropped what it
	// removed unsent; LastError, one of contracts.HeartbeatErrors, why
	// this run could not deliver, or "".
	Waiting       int64
	OldestWaiting time.Time
	Dropped       DropReport
	LastError     string
}

func (h Health) wire(version string, backlog bool) contracts.Heartbeat {
	hb := contracts.Heartbeat{Version: version, Capabilities: h.Capabilities, SpoolBytes: h.SpoolBytes, LastScanID: h.LastScanID}
	if hb.Capabilities == nil {
		hb.Capabilities = []string{}
	}
	if !backlog {
		return hb
	}
	waiting := min(max(h.Waiting, 0), contracts.MaxScansWaiting)
	hb.ScansWaiting = &waiting
	if waiting > 0 && !h.OldestWaiting.IsZero() {
		oldest := h.OldestWaiting.UTC().Format(time.RFC3339)
		hb.OldestWaitingAt = &oldest
	}
	reasons := h.Dropped.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	hb.ScansDropped = &contracts.DroppedScans{Count: h.Dropped.Count, Reasons: reasons}
	if h.LastError != "" {
		code := h.LastError
		hb.LastError = &code
	}
	return hb
}

// Heartbeat reports health; it never implies scan success. With once, it
// is tried a single time: a run that could not deliver says so without
// waiting out the retries again.
//
// A server older than the backlog fields refuses them as an invalid
// request; the heartbeat is then sent again in the older form, and legacy
// reports that, so that the drops it could not carry are kept.
func (c *Client) Heartbeat(ctx context.Context, h Health, once bool) (legacy bool, err error) {
	t := c.t
	if once {
		single := *c.t
		single.retry.Attempts = 1
		t = &single
	}
	var ack contracts.Ack
	err = t.send(ctx, "/v1/collector/heartbeat", h.wire(c.version, true), http.StatusOK, &ack)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusBadRequest || se.Code != "invalid_request" {
		return false, err
	}
	if err := t.send(ctx, "/v1/collector/heartbeat", h.wire(c.version, false), http.StatusOK, &ack); err != nil {
		return false, err
	}
	return true, nil
}

// NoteLegacy records whether the server took only the older heartbeat. It
// reports true the first time it does, so that it is logged once rather
// than every run, and forgets it once the server takes the new form.
func (s *State) NoteLegacy(legacy bool) bool {
	_, err := os.Lstat(s.path(legacyFile))
	known := err == nil
	switch {
	case legacy && !known:
		return s.writePrivate(legacyFile, nil) == nil
	case !legacy && known:
		_ = s.remove(legacyFile)
	}
	return false
}
