package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

const (
	spoolDir = "spool"
	// DefaultSpoolLimit bounds the bytes a collector keeps for delivery.
	DefaultSpoolLimit = contracts.DefaultSpoolLimit
	// SpoolRetention is how long an undelivered scan is kept. The server
	// expires open scans after the same time, so older ones cannot land.
	SpoolRetention = contracts.SpoolRetention
	metaFile       = "meta.json"
	progressFile   = "next"
	maxStepFile    = 1 << 20 // the server's request body limit
	// The metadata holds one hex SHA-256 per step.
	maxMetaFile = 1<<10 + (contracts.MaxBatchSequence+3)*(sha256.Size*2+3)
)

// ErrSpoolFull reports that a scan does not fit within the spool limit.
// New managed scans pause until the spool drains.
var ErrSpoolFull = errors.New("agent: spool is full")

// Spool keeps finished scans on disk until the server acknowledges them.
// Each scan is a directory of the exact request bodies to send, so a
// resend after a restart carries the same bytes and the server treats it
// as a replay. Scans are delivered oldest first, each step in order.
type Spool struct {
	dir   string
	limit int64
	now   func() time.Time
	// state keeps the log of scans removed unsent for the next heartbeat.
	state *State
}

// SpoolEntry describes one undelivered scan.
type SpoolEntry struct {
	ScanID    string
	AssetID   string
	ScopeID   string
	Revision  int64
	SpooledAt time.Time
	Bytes     int64
}

type spoolMeta struct {
	SpooledAt string `json:"spooledAt"`
	Steps     int    `json:"steps"`
	AssetID   string `json:"assetId"`
	ScopeID   string `json:"scopeId"`
	Revision  int64  `json:"revision"`
	// Digests holds each step's SHA-256. A step can be altered and still
	// parse, and a changed locator would make an artifact look removed.
	Digests []string `json:"digests"`
}

// Spool opens the state directory's spool, creating it if needed, and
// removes scans left half-written by an interrupted Put.
func (s *State) Spool(limit int64, now func() time.Time) (*Spool, error) {
	if limit <= 0 {
		return nil, errors.New("agent: spool limit must be positive")
	}
	dir := s.path(spoolDir)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := checkPrivateDir(dir); err != nil {
		return nil, err
	}
	names, err := readDirNames(dir)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if strings.HasPrefix(name, ".tmp-") {
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				return nil, err
			}
		}
	}
	return &Spool{dir: dir, limit: limit, now: now, state: s}, nil
}

// ExistingSpool opens the spool to read it, without creating it or
// clearing anything an interrupted run left: nil when there is none. The
// collector's check uses it, since it changes nothing on the host.
func (s *State) ExistingSpool(now func() time.Time) (*Spool, error) {
	dir := s.path(spoolDir)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := checkPrivateDir(dir); err != nil {
		return nil, err
	}
	return &Spool{dir: dir, limit: DefaultSpoolLimit, now: now, state: s}, nil
}

func checkPrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("agent: %s must be a private directory", filepath.Base(dir))
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("agent: %s must belong to the collector's user", filepath.Base(dir))
	}
	return nil
}

func readDirNames(dir string) ([]string, error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Readdirnames(-1)
}

// readSpoolFile reads a private regular file of at most limit bytes,
// refusing links.
func readSpoolFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > limit {
		return nil, fmt.Errorf("agent: %s must be a private regular file", filepath.Base(path))
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func stepName(i int) string { return fmt.Sprintf("%06d.json", i) }

// encodeSteps renders a scan as its request bodies: start, batches 0..n-1,
// then finalization with the batch count.
func encodeSteps(scan Scan) ([][]byte, error) {
	if !contracts.ValidUUID(scan.ID) {
		return nil, errors.New("agent: scan ID must be a UUID")
	}
	batches, err := Batches(scan.Observations)
	if err != nil {
		return nil, err
	}
	if len(batches) > contracts.MaxBatchSequence+1 {
		return nil, errors.New("agent: scan has more batches than the protocol allows")
	}
	steps := make([][]byte, 0, len(batches)+2)
	start, err := json.Marshal(scan.Start)
	if err != nil {
		return nil, err
	}
	steps = append(steps, start)
	for _, b := range batches {
		data, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		steps = append(steps, data)
	}
	fin := scan.Finalize
	fin.BatchCount = int64(len(batches))
	data, err := json.Marshal(fin)
	if err != nil {
		return nil, err
	}
	return append(steps, data), nil
}

// stepPath is the request path of step i of a scan with n steps.
func stepPath(scanID string, i, n int) string {
	base := "/v1/collector/scans/" + scanID
	switch i {
	case 0:
		return base
	case n - 1:
		return base + "/finalization"
	default:
		return base + "/batches/" + strconv.Itoa(i-1)
	}
}

// Put stores a finished scan durably. It returns ErrSpoolFull, storing
// nothing, if the scan would take the spool past its limit.
func (sp *Spool) Put(scan Scan) error {
	steps, err := encodeSteps(scan)
	if err != nil {
		return err
	}
	digests := make([]string, len(steps))
	for i, s := range steps {
		digests[i] = stepDigest(s)
	}
	meta, err := json.Marshal(spoolMeta{SpooledAt: sp.now().UTC().Format(time.RFC3339Nano), Steps: len(steps),
		AssetID: scan.Start.AssetID, ScopeID: scan.Start.ScopeID, Revision: scan.Start.Revision, Digests: digests})
	if err != nil {
		return err
	}
	size := int64(len(meta))
	for _, s := range steps {
		size += int64(len(s))
	}
	used, err := sp.Bytes()
	if err != nil {
		return err
	}
	if used+size > sp.limit {
		return ErrSpoolFull
	}
	final := filepath.Join(sp.dir, scan.ID)
	tmp, err := os.MkdirTemp(sp.dir, ".tmp-"+scan.ID+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for i, s := range steps {
		if err := writeSynced(filepath.Join(tmp, stepName(i)), s); err != nil {
			return err
		}
	}
	// The metadata is written last: an entry without it is incomplete.
	if err := writeSynced(filepath.Join(tmp, metaFile), meta); err != nil {
		return err
	}
	if err := syncDir(tmp); err != nil {
		return err
	}
	// Renaming onto an existing entry fails: a scan is spooled at most once.
	if err := os.Rename(tmp, final); err != nil {
		return err
	}
	return syncDir(sp.dir)
}

// Bytes is the space the spool's entries take.
func (sp *Spool) Bytes() (int64, error) {
	names, err := readDirNames(sp.dir)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, name := range names {
		err := filepath.WalkDir(filepath.Join(sp.dir, name), func(_ string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type().IsRegular() {
				info, err := d.Info()
				if err != nil {
					return err
				}
				total += info.Size()
			}
			return nil
		})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
	}
	return total, nil
}

// Full reports whether the spool has reached its limit.
func (sp *Spool) Full() (bool, error) {
	used, err := sp.Bytes()
	return used >= sp.limit, err
}

// errCorrupt marks an entry that cannot be delivered as stored.
var errCorrupt = errors.New("agent: spooled scan is damaged")

func (sp *Spool) readMeta(scanID string) (spoolMeta, error) {
	dir := filepath.Join(sp.dir, scanID)
	if err := checkPrivateDir(dir); err != nil {
		return spoolMeta{}, errCorrupt
	}
	data, err := readSpoolFile(filepath.Join(dir, metaFile), maxMetaFile)
	if err != nil {
		return spoolMeta{}, errCorrupt
	}
	var m spoolMeta
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || dec.Decode(new(any)) != io.EOF || m.Steps < 2 || m.Steps > contracts.MaxBatchSequence+3 ||
		len(m.Digests) != m.Steps {
		return spoolMeta{}, errCorrupt
	}
	return m, nil
}

func stepDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// Entries lists undelivered scans, oldest first. Damaged entries are
// listed with a zero SpooledAt so that delivery reports and removes them.
func (sp *Spool) Entries() ([]SpoolEntry, error) {
	names, err := readDirNames(sp.dir)
	if err != nil {
		return nil, err
	}
	var out []SpoolEntry
	for _, name := range names {
		if strings.HasPrefix(name, ".") {
			continue
		}
		e := SpoolEntry{ScanID: name}
		if m, err := sp.readMeta(name); err == nil {
			if t, err := time.Parse(time.RFC3339Nano, m.SpooledAt); err == nil {
				e.SpooledAt = t
			}
			e.AssetID, e.ScopeID, e.Revision = m.AssetID, m.ScopeID, m.Revision
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b SpoolEntry) int {
		if c := a.SpooledAt.Compare(b.SpooledAt); c != 0 {
			return c
		}
		return strings.Compare(a.ScanID, b.ScanID)
	})
	return out, nil
}

// Holds reports whether an undelivered scan of this scope revision is
// waiting, so that the same scope is not scanned again meanwhile.
func (sp *Spool) Holds(assetID, scopeID string, revision int64) (bool, error) {
	entries, err := sp.Entries()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(entries, func(e SpoolEntry) bool {
		return e.AssetID == assetID && e.ScopeID == scopeID && e.Revision == revision
	}), nil
}

func (sp *Spool) remove(scanID string) error {
	// Rename first so that a crash mid-removal leaves a hidden leftover,
	// which the next Spool call clears, rather than a damaged entry.
	gone := filepath.Join(sp.dir, ".tmp-removed-"+scanID)
	if err := os.Rename(filepath.Join(sp.dir, scanID), gone); err != nil {
		return err
	}
	if err := syncDir(sp.dir); err != nil {
		return err
	}
	return os.RemoveAll(gone)
}

// loadStep reads step i of an entry, checks it against its recorded
// digest and validates it strictly.
func (sp *Spool) loadStep(scanID string, i int, m spoolMeta) ([]byte, error) {
	n := m.Steps
	data, err := readSpoolFile(filepath.Join(sp.dir, scanID, stepName(i)), maxStepFile)
	if err != nil || len(data) > maxStepFile || stepDigest(data) != m.Digests[i] {
		return nil, errCorrupt
	}
	switch i {
	case 0:
		_, _, err = contracts.DecodeScanStart(data)
	case n - 1:
		var fin contracts.Finalize
		fin, _, err = contracts.DecodeFinalize(data)
		if err == nil && fin.BatchCount != int64(n-2) {
			err = errCorrupt
		}
	default:
		_, _, err = contracts.DecodeBatch(data)
	}
	if err != nil {
		return nil, errCorrupt
	}
	return data, nil
}

func (sp *Spool) progress(scanID string, n int) int {
	data, err := readSpoolFile(filepath.Join(sp.dir, scanID, progressFile), 16)
	if err != nil {
		return 0
	}
	i, err := strconv.Atoi(string(data))
	if err != nil || i < 0 || i >= n {
		// Starting over is always safe: every step is a replay.
		return 0
	}
	return i
}

func (sp *Spool) setProgress(scanID string, next int) error {
	dir := filepath.Join(sp.dir, scanID)
	tmp, err := os.CreateTemp(dir, ".next-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(strconv.Itoa(next)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, progressFile))
}

// Discard is a spooled scan removed without delivery, and why.
type Discard struct {
	ScanID string `json:"scanId"`
	Reason string `json:"reason"`
}

// DrainResult reports what one delivery pass did.
type DrainResult struct {
	Delivered []string  `json:"delivered"`
	Discarded []Discard `json:"discarded"`
}

// terminal reports whether err means the server will never accept this
// scan, so that keeping it would only block the scans behind it. It
// returns the reason to report.
func terminal(err error) (string, bool) {
	var se *StatusError
	if errors.As(err, &se) {
		if se.Status >= 400 && se.Status < 500 {
			// An empty reason would read as delivered.
			return cmp.Or(se.Code, "unknown"), true
		}
		return "", false
	}
	// The assignment ended: this scan's asset is no longer the
	// collector's to report on. Other refusals concern the collector
	// itself and stop delivery.
	var re *RejectedError
	if errors.As(err, &re) && re.Status == http.StatusForbidden && re.Code == "asset_not_assigned" {
		return re.Code, true
	}
	return "", false
}

// Drain delivers spooled scans oldest first. A scan the server can never
// accept, or one older than the retention period, is removed and reported,
// and recorded for the next heartbeat before it is removed. Any other
// failure stops delivery and keeps every remaining scan.
func (c *Client) Drain(ctx context.Context, sp *Spool) (DrainResult, error) {
	res := DrainResult{Delivered: []string{}, Discarded: []Discard{}}
	entries, err := sp.Entries()
	if err != nil {
		return res, err
	}
	for _, e := range entries {
		reason, err := c.deliver(ctx, sp, e)
		switch {
		case err == nil && reason == "":
			res.Delivered = append(res.Delivered, e.ScanID)
		case reason != "":
			d := Discard{ScanID: e.ScanID, Reason: reason}
			if err := sp.state.RecordDrops([]Discard{d}); err != nil {
				return res, err
			}
			res.Discarded = append(res.Discarded, d)
		default:
			return res, fmt.Errorf("scan %s: %w", e.ScanID, err)
		}
		if err := sp.remove(e.ScanID); err != nil {
			return res, err
		}
	}
	return res, nil
}

// deliver sends one entry's remaining steps. It returns a non-empty reason
// when the entry must be discarded.
func (c *Client) deliver(ctx context.Context, sp *Spool, e SpoolEntry) (string, error) {
	m, err := sp.readMeta(e.ScanID)
	if err != nil || !contracts.ValidUUID(e.ScanID) {
		return "damaged", nil //nolint:nilerr // a damaged entry is reported by reason and discarded.
	}
	if e.SpooledAt.IsZero() || sp.now().Sub(e.SpooledAt) > SpoolRetention {
		return "expired", nil
	}
	first := sp.progress(e.ScanID, m.Steps)
	// Check every remaining step first, so that a damaged entry sends
	// nothing rather than leaving a half-sent scan on the server.
	for i := first; i < m.Steps; i++ {
		if _, err := sp.loadStep(e.ScanID, i, m); err != nil {
			return "damaged", nil //nolint:nilerr // as above.
		}
	}
	for i := first; i < m.Steps; i++ {
		body, err := sp.loadStep(e.ScanID, i, m)
		if err != nil {
			return "damaged", nil //nolint:nilerr // as above.
		}
		var ack contracts.Ack
		err = c.t.exchange(ctx, http.MethodPut, stepPath(e.ScanID, i, m.Steps), body, http.StatusOK, func(data []byte) error {
			return json.Unmarshal(data, &ack)
		})
		if err != nil {
			if reason, ok := terminal(err); ok {
				return reason, nil
			}
			return "", err
		}
		// Progress only saves resending; losing it is harmless.
		_ = sp.setProgress(e.ScanID, i+1)
	}
	return "", nil
}
