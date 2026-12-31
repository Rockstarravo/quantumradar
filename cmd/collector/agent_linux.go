//go:build linux

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

// collectorVersion is reported at enrollment and in heartbeats, and by the
// version command. Release builds set it to the release's version with
// -ldflags "-X main.collectorVersion=..." (see .goreleaser.yaml).
var collectorVersion = "dev"

const (
	maxAuthorizationBytes = 512
	maxCABundleBytes      = 1 << 20
	uploadTimeout         = 10 * time.Minute
)

// scanTimeout is how long one scan may run before it stops and is kept as
// partial, with "time" as the reason. A variable only so that tests can
// reach it quickly.
var scanTimeout = 5 * time.Minute

// maxSpoolMiB keeps the spool, with its small progress files, below the
// 2 GiB a heartbeat can report.
const maxSpoolMiB = 2047

// retryPolicy bounds the retries of every request; tests shorten it.
var retryPolicy = agent.Retry{}

// Exit statuses for managed commands.
const (
	exitOK       = 0
	exitPartial  = 1 // the scan was not complete, is still spooled, or a transient failure
	exitUsage    = 2
	exitRejected = 3 // the server refused this collector; an operator must act
)

func usage(diagnostics io.Writer, line string) int {
	fmt.Fprintln(diagnostics, "Usage: "+line)
	return exitUsage
}

func readCABundle(path string) (*x509.CertPool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read server CA bundle")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCABundleBytes+1))
	if err != nil || len(data) > maxCABundleBytes {
		return nil, errors.New("cannot read server CA bundle")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("server CA bundle holds no certificate")
	}
	return pool, nil
}

// readAuthorization reads a one-use enrollment authorization from a file
// only its owner can read, so it never appears in argv or the environment.
func readAuthorization(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return "", errors.New("cannot read authorization file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("cannot read authorization file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("authorization file must not be readable by group or others")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAuthorizationBytes+1))
	if err != nil || len(raw) > maxAuthorizationBytes {
		return "", errors.New("cannot read authorization file")
	}
	value := strings.TrimRight(string(raw), "\r\n")
	if value == "" || strings.ContainsAny(value, " \t\r\n") {
		return "", errors.New("authorization file must hold one authorization")
	}
	return value, nil
}

// failureCode is the heartbeat's word for why a step failed: one of
// contracts.HeartbeatErrors, matching the cases failure reports.
func failureCode(err error) string {
	var se *agent.StatusError
	switch {
	case errors.Is(err, agent.ErrRejected):
		return "rejected"
	case errors.As(err, &se) && se.Code == "server_certificate_rejected":
		return "server_untrusted"
	case errors.As(err, &se):
		return "server_refused"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		return "stopped"
	case errors.Is(err, agent.ErrSpoolFull):
		return "spool_full"
	case errors.Is(err, agent.ErrGaveUp):
		return "unavailable"
	default:
		return "failed"
	}
}

// failure turns an agent error into an exit status and a diagnostic that
// names no path, secret or server-provided text beyond a short code.
func failure(diagnostics io.Writer, step string, err error) int {
	var se *agent.StatusError
	switch {
	case errors.Is(err, agent.ErrRejected):
		fmt.Fprintf(diagnostics, "%s: the server rejected this collector; an operator must re-authorize it\n", step)
		return exitRejected
	case errors.As(err, &se) && se.Code == "server_certificate_rejected":
		fmt.Fprintf(diagnostics, "%s: the server's certificate is not trusted by the CA bundle\n", step)
		return exitRejected
	case errors.As(err, &se):
		fmt.Fprintf(diagnostics, "%s: server answered %d %s\n", step, se.Status, se.Code)
		return exitPartial
	case errors.Is(err, agent.ErrAlreadyEnrolled):
		fmt.Fprintf(diagnostics, "%s: the state directory already holds credentials\n", step)
		return exitUsage
	case errors.Is(err, agent.ErrNotEnrolled):
		fmt.Fprintf(diagnostics, "%s: the collector is not enrolled\n", step)
		return exitUsage
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		fmt.Fprintf(diagnostics, "%s: stopped before the server confirmed\n", step)
		return exitPartial
	case errors.Is(err, agent.ErrSpoolFull):
		fmt.Fprintf(diagnostics, "%s: the scan does not fit within the spool limit and was not kept\n", step)
		return exitPartial
	case errors.Is(err, agent.ErrGaveUp):
		fmt.Fprintf(diagnostics, "%s: the server stayed unavailable; try again later\n", step)
		return exitPartial
	default:
		fmt.Fprintf(diagnostics, "%s: failed\n", step)
		return exitPartial
	}
}

func runEnroll(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	const line = "collector enroll -state DIR -server https://HOST:8443 -ca FILE -authorization-file FILE"
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state", "", "")
	server := flags.String("server", "", "")
	caFile := flags.String("ca", "", "")
	authFile := flags.String("authorization-file", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *stateDir == "" || *server == "" || *caFile == "" || *authFile == "" {
		return usage(diagnostics, line)
	}
	state, err := agent.OpenState(*stateDir)
	if err != nil {
		fmt.Fprintln(diagnostics, "enroll: the state directory must exist with mode 0700 and belong to this user")
		return exitUsage
	}
	roots, err := readCABundle(*caFile)
	if err != nil {
		fmt.Fprintln(diagnostics, "enroll: "+err.Error())
		return exitUsage
	}
	authorization, err := readAuthorization(*authFile)
	if err != nil {
		fmt.Fprintln(diagnostics, "enroll: "+err.Error())
		return exitUsage
	}
	ctx, cancel := context.WithTimeout(ctx, uploadTimeout)
	defer cancel()
	creds, err := agent.Enroll(ctx, state, *server, roots, authorization, collectorVersion, retryPolicy)
	if err != nil {
		return failure(diagnostics, "enroll", err)
	}
	return writeResult(output, diagnostics, map[string]string{"collectorId": creds.CollectorID,
		"expiresAt": creds.Leaf().NotAfter.UTC().Format(time.RFC3339)})
}

func writeResult(output, diagnostics io.Writer, v any) int {
	if err := json.NewEncoder(output).Encode(v); err != nil {
		fmt.Fprintln(diagnostics, "Could not write result")
		return exitPartial
	}
	return exitOK
}

// capabilities names the detectors this build runs, as protocol tokens.
func capabilities() []string {
	out := make([]string, 0, len(host.FileDetectors))
	for _, d := range host.FileDetectors {
		out = append(out, strings.ReplaceAll(d, "@", ":"))
	}
	return out
}

type managedResult struct {
	ScanID       string `json:"scanId"`
	Outcome      string `json:"outcome"`
	Observations int    `json:"observations"`
	Dropped      int    `json:"dropped"`
	// NotOpened names the selected folders the scan could not open.
	NotOpened []string `json:"-"`
	Renewed   bool     `json:"renewed"`
	// Pending is set when the scan is safely spooled but not yet delivered.
	Pending bool `json:"pending"`
}

// spoolSummary is the last output line of a managed command.
type spoolSummary struct {
	Spool struct {
		Delivered []string        `json:"delivered"`
		Discarded []agent.Discard `json:"discarded"`
		Pending   int             `json:"pending"`
		Bytes     int64           `json:"bytes"`
	} `json:"spool"`
	// deferred is set once delivery fails. The rest of the run then
	// leaves the server alone: a rejected collector must stop, and an
	// unreachable server would only make each attempt wait out its
	// retries. The spool keeps everything for the next run.
	deferred bool
	// lastError is the run's first delivery failure, as the heartbeat
	// reports it, or "".
	lastError string
}

// failed notes the run's first failure for the heartbeat.
func (s *spoolSummary) failed(code string) {
	if s.lastError == "" {
		s.lastError = code
	}
}

// openSpool opens the state directory's spool with a limit in MiB.
func openSpool(state *agent.State, mib int64) (*agent.Spool, error) {
	return state.Spool(mib<<20, time.Now)
}

// drain delivers spooled scans and folds the outcome into the summary. It
// returns the exit status a delivery failure calls for, or exitOK.
func drain(ctx context.Context, client *agent.Client, sp *agent.Spool, sum *spoolSummary, diagnostics io.Writer) int {
	if sum.deferred {
		return exitPartial
	}
	dctx, cancel := context.WithTimeout(ctx, uploadTimeout)
	defer cancel()
	res, err := client.Drain(dctx, sp)
	sum.Spool.Delivered = append(sum.Spool.Delivered, res.Delivered...)
	sum.Spool.Discarded = append(sum.Spool.Discarded, res.Discarded...)
	for _, d := range res.Discarded {
		fmt.Fprintf(diagnostics, "Discarded spooled scan %s: %s\n", d.ScanID, d.Reason)
	}
	if err != nil {
		sum.deferred = true
		sum.failed(failureCode(err))
		return failure(diagnostics, "upload", err)
	}
	return exitOK
}

// finish writes the spool summary and returns the final exit status.
func finish(output, diagnostics io.Writer, sp *agent.Spool, sum *spoolSummary, code int) int {
	if entries, err := sp.Entries(); err == nil {
		sum.Spool.Pending = len(entries)
	}
	sum.Spool.Bytes, _ = sp.Bytes()
	if sum.Spool.Delivered == nil {
		sum.Spool.Delivered = []string{}
	}
	if sum.Spool.Discarded == nil {
		sum.Spool.Discarded = []agent.Discard{}
	}
	if c := writeResult(output, diagnostics, sum); c != exitOK && code == exitOK {
		code = c
	}
	if code == exitOK && (sum.Spool.Pending > 0 || len(sum.Spool.Discarded) > 0) {
		code = exitPartial
	}
	return code
}

// uploadArgs are the connection arguments of a one-scan upload command.
type uploadArgs struct {
	server, ca string
	spoolMiB   int64
}

// deliverTarget spools one scan of t, made by produce, and delivers it
// after any older scans: it renews the certificate when due, drains the
// spool, refuses a scope whose earlier scan still waits or a full spool,
// produces the scan, drains again and reports health.
func deliverTarget(ctx context.Context, step string, state *agent.State, a uploadArgs, t target,
	produce func(*agent.State, *agent.Spool) (managedResult, error), output, diagnostics io.Writer) int {
	roots, err := readCABundle(a.ca)
	if err != nil {
		fmt.Fprintln(diagnostics, step+": "+err.Error())
		return exitUsage
	}
	client, err := agent.NewClient(state, a.server, roots, collectorVersion, retryPolicy, time.Now)
	if err != nil {
		return failure(diagnostics, step, err)
	}
	renewCtx, cancelRenew := context.WithTimeout(ctx, uploadTimeout)
	renewed, err := client.RenewIfDue(renewCtx)
	cancelRenew()
	if err != nil {
		return failure(diagnostics, "renew", err)
	}
	sp, err := openSpool(state, a.spoolMiB)
	if err != nil {
		return failure(diagnostics, "spool", err)
	}
	var sum spoolSummary
	// Older scans go first, so that the new scan lands after them.
	if code := drain(ctx, client, sp, &sum, diagnostics); code == exitRejected || ctx.Err() != nil {
		heartbeat(ctx, client, state, sp, &sum, diagnostics)
		return finish(output, diagnostics, sp, &sum, code)
	}
	if reason := spoolRefusal(sp, t); reason != "" {
		fmt.Fprintln(diagnostics, step+": not scanning: "+reason)
		sum.noteRefusal(reason)
		heartbeat(ctx, client, state, sp, &sum, diagnostics)
		return finish(output, diagnostics, sp, &sum, exitPartial)
	}
	result, err := produce(state, sp)
	if err != nil {
		code := failure(diagnostics, "spool", err)
		sum.failed(failureCode(err))
		heartbeat(ctx, client, state, sp, &sum, diagnostics)
		return finish(output, diagnostics, sp, &sum, code)
	}
	result.Renewed = renewed
	code := drain(ctx, client, sp, &sum, diagnostics)
	result.Pending = !slices.Contains(sum.Spool.Delivered, result.ScanID)
	heartbeat(ctx, client, state, sp, &sum, diagnostics)
	if c := writeResult(output, diagnostics, result); c != exitOK && code == exitOK {
		code = c
	}
	if code == exitOK && result.Outcome != "complete" {
		code = exitPartial
	}
	return finish(output, diagnostics, sp, &sum, code)
}

// lastDelivered is the scan to name in a heartbeat. The server knows only
// delivered scans, so a spooled one is never named.
func (s *spoolSummary) lastDelivered() string {
	if len(s.Spool.Delivered) == 0 {
		return ""
	}
	return s.Spool.Delivered[len(s.Spool.Delivered)-1]
}

// spoolRefusal says why a target must not be scanned now, or "".
func spoolRefusal(sp *agent.Spool, t target) string {
	held, err := sp.Holds(t.asset, t.scope, t.revision)
	if err != nil {
		return "spool_unreadable"
	}
	if held {
		// An earlier scan of this scope is still waiting for delivery.
		return agent.SkipSpooled
	}
	full, err := sp.Full()
	if err != nil {
		return "spool_unreadable"
	}
	if full {
		return agent.SkipSpoolFull
	}
	return ""
}

// target is one asset scope revision to scan at its permitted roots.
type target struct {
	asset, scope string
	revision     int64
	roots        []agent.Root
	// detectors, when set, limits what is uploaded to what was asked for.
	detectors []string
}

// noteRefusal notes a full spool, which stops new scans, for the heartbeat.
func (s *spoolSummary) noteRefusal(reason string) {
	if reason == agent.SkipSpoolFull {
		s.failed("spool_full")
	}
}

// Heartbeat time limits: a normal one rides out the usual retries; one
// sent after delivery failed is tried once, briefly, so an unreachable
// server is not waited on twice.
const (
	heartbeatTimeout         = time.Minute
	deferredHeartbeatTimeout = 15 * time.Second
)

// health is what this run's heartbeat reports: the spool's size and what
// waits in it, the scans removed unsent that no heartbeat has reported
// yet, the last scan delivered and why delivery failed, if it did. A nil
// spool is one the collector has not made yet: nothing waits.
func health(state *agent.State, sp *agent.Spool, sum *spoolSummary) agent.Health {
	h := agent.Health{Capabilities: capabilities(), LastError: sum.lastError}
	if id := sum.lastDelivered(); id != "" {
		h.LastScanID = &id
	}
	if sp != nil {
		h.SpoolBytes, _ = sp.Bytes()
		h.Waiting, h.OldestWaiting, _ = sp.Backlog()
	}
	h.Dropped, _ = state.PendingDrops()
	return h
}

// heartbeat reports health. After a delivery failure it is tried once,
// quietly, so that the console learns what is stuck and why when only
// scans cannot get through. The dropped scans it carries are forgotten only once the
// server has taken them.
func heartbeat(ctx context.Context, client *agent.Client, state *agent.State, sp *agent.Spool, sum *spoolSummary, diagnostics io.Writer) {
	if ctx.Err() != nil || sum.lastError == "rejected" || sum.lastError == "server_untrusted" {
		// A stopped run ends without asking the server more; a refused
		// collector stays silent, and one that cannot trust the server
		// sends it nothing.
		return
	}
	timeout := heartbeatTimeout
	if sum.deferred {
		timeout = deferredHeartbeatTimeout
	}
	hbCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	h := health(state, sp, sum)
	// Health only; a failed heartbeat does not undo a sealed upload.
	legacy, err := client.Heartbeat(hbCtx, h, sum.deferred)
	if err != nil {
		if !sum.deferred {
			// After a failed delivery, the reason is already reported.
			failure(diagnostics, "heartbeat", err)
		}
		return
	}
	if state.NoteLegacy(legacy) {
		fmt.Fprintln(diagnostics, "heartbeat: the server is older than this collector and took the heartbeat without the scan backlog; upgrade the server to see waiting and dropped scans in the console")
	}
	if !legacy {
		if err := state.AcknowledgeDrops(h.Dropped); err != nil {
			fmt.Fprintln(diagnostics, "heartbeat: could not clear the reported dropped scans; the next heartbeat reports them again")
		}
	}
}

// errScanStopped is a scan that the run's stop cut off. Nothing of it was kept.
var errScanStopped = errors.New("scan stopped")

// scanToSpool scans a target and stores the result durably for delivery.
func scanToSpool(ctx context.Context, state *agent.State, sp *agent.Spool, t target, parsers host.CryptoParsers) (managedResult, error) {
	key, err := state.LocatorKey(t.asset, t.scope)
	if err != nil {
		return managedResult{}, err
	}
	scanID, err := agent.NewScanID()
	if err != nil {
		return managedResult{}, err
	}
	startedAt := time.Now().UTC()
	wire, folders := scanRoots(ctx, t, key, parsers, standardLimits)
	// A scan cut off by a stop of the run, as when the service is stopped
	// or the host restarts, is not kept. Kept, it would count as a partial
	// scan and the scope would wait for its next slot with only part of
	// its files read; not kept, the next run scans again. The run's own
	// context ends only on a stop: a scan that reaches its time limit ends
	// by scanRoots' deadline instead, and is kept as partial.
	if err := ctx.Err(); err != nil {
		return managedResult{}, fmt.Errorf("%w: %w", errScanStopped, err)
	}
	note := scanNote(t, folders, wire)
	finishedAt := time.Now().UTC()
	scan := agent.Scan{
		ID: scanID,
		Start: contracts.ScanStart{AssetID: t.asset, ScopeID: t.scope, Revision: t.revision, ContractVersion: 1,
			Mode: "full", Source: "host", StartedAt: startedAt.Format(time.RFC3339)},
		Observations: wire.Observations,
		Finalize: contracts.Finalize{Outcome: wire.Outcome, FinishedAt: finishedAt.Format(time.RFC3339),
			Coverage: wire.Coverage, Omissions: wire.Omissions, Note: note},
	}
	if err := sp.Put(scan); err != nil {
		return managedResult{}, err
	}
	return managedResult{ScanID: scanID, Outcome: wire.Outcome, Observations: len(wire.Observations), Dropped: wire.Dropped, NotOpened: notOpened(note)}, nil
}

// Limits of one scan. The results are shared by all of a target's folders;
// the entries, the levels and the amount read are for each folder.
const (
	maxScanObservations = 10_000
	maxFolderEntries    = 200_000
	maxFolderDepth      = 32
	maxFolderBytes      = 1 << 30
)

type scanLimits struct {
	results, entries, depth int
	bytes                   int64
}

var standardLimits = scanLimits{results: maxScanObservations, entries: maxFolderEntries, depth: maxFolderDepth, bytes: maxFolderBytes}

// scanRoots scans each of the target's roots, merges the results into one
// scan of the scope and says how far it got in each folder. The roots share
// the scan's deadline and its observation budget. A root left without
// either is reported as an unknown, limited part, so the scope as a whole
// cannot read as complete. A default folder this host does not have, or
// that is a link into another root, is reported and not read.
//
// With one root, locators are keyed exactly as before, so the findings of
// existing single-selector scopes keep their identity. With several,
// each root's locators are keyed by its handle as well: the same relative
// path under two roots is two different files.
func scanRoots(ctx context.Context, t target, key [32]byte, parsers host.CryptoParsers, limit scanLimits) (host.WireScan, []contracts.NoteFolder) {
	scanCtx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	parts := make([]host.WireScan, 0, len(t.roots))
	folders := make([]contracts.NoteFolder, 0, len(t.roots))
	remaining := limit.results
	for _, root := range t.roots {
		folder := contracts.NoteFolder{Name: root.Handle}
		switch {
		case root.Absent:
			folder.State = contracts.FolderAbsent
		case root.SameAs != "":
			folder.State, folder.SameAs = contracts.FolderSame, &root.SameAs
		case remaining <= 0:
			folder.State = contracts.FolderNotReached
			parts = append(parts, exhaustedPart(t.detectors))
		default:
			ended := scanCtx.Err() != nil
			rootKey := key
			if len(t.roots) > 1 {
				rootKey = selectorKey(key, root.Handle)
			}
			limits := host.Limits{MaxEntries: limit.entries, MaxDepth: limit.depth, Detectors: t.detectors, Exclude: func(path string) bool {
				return slices.Contains(root.Exclude, path)
			}}
			report, err := host.ScanWithKey(scanCtx, root.Root, limits, limit.bytes, remaining, parsers, rootKey)
			remaining -= len(report.Observations)
			part := report.Wire(time.Now().UTC())
			parts = append(parts, part)
			switch {
			case ended:
				folder.State = contracts.FolderNotReached
			case errors.Is(err, host.ErrRoot):
				folder.State = contracts.FolderFailed
			case len(part.Skips) == 0:
				folder.State = contracts.FolderRead
			default:
				folder.State = contracts.FolderPartial
			}
		}
		folders = append(folders, folder)
	}
	if len(parts) == 0 {
		// Every folder is a default one this host does not have.
		parts = append(parts, host.ScanReport{Outcome: "partial", Asked: t.detectors}.Wire(time.Now().UTC()))
	}
	return host.MergeWire(parts...), folders
}

// exhaustedPart stands for a root that was not scanned because the scan's
// observation budget ran out: every file detector's coverage is unknown.
func exhaustedPart(detectors []string) host.WireScan {
	report := host.ScanReport{Outcome: "partial", OverBudget: 1, OutOfResults: 1, Detectors: map[string]*host.DetectorCoverage{}, Asked: detectors}
	report.Traversal.BudgetExhausted = true
	return report.Wire(time.Now().UTC())
}

// selectorKey derives a root's locator key from the scope's key and the
// root's handle.
func selectorKey(key [32]byte, handle string) [32]byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("qr-selector-locator-v1\x00" + handle))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// supportedDetectors names the detectors this build runs, as scopes name them.
func supportedDetectors() []string {
	out := make([]string, 0, len(host.FileDetectors))
	for _, d := range host.FileDetectors {
		name, _, _ := strings.Cut(d, "@")
		out = append(out, name)
	}
	return out
}

type runResult struct {
	PlanID       string `json:"planId"`
	Skipped      string `json:"skipped,omitempty"`
	Failed       bool   `json:"failed,omitempty"`
	ScanID       string `json:"scanId,omitempty"`
	Outcome      string `json:"outcome,omitempty"`
	Observations int    `json:"observations"`
	Dropped      int    `json:"dropped"`
	Pending      bool   `json:"pending,omitempty"`
}

// runManaged fetches the server's plans and runs each one that is due and
// that the local policy permits. Each plan's result is one JSON line.
func runManaged(ctx context.Context, args []string, output, diagnostics io.Writer, parsers host.CryptoParsers) int {
	const line = "collector managed-run -state DIR -server https://HOST:9443 -ca FILE -policy FILE [-spool-mib N]"
	flags := flag.NewFlagSet("managed-run", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state", "", "")
	server := flags.String("server", "", "")
	caFile := flags.String("ca", "", "")
	policyFile := flags.String("policy", "", "")
	spoolMiB := flags.Int64("spool-mib", agent.DefaultSpoolLimit>>20, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *stateDir == "" || *server == "" || *caFile == "" || *policyFile == "" ||
		*spoolMiB < 1 || *spoolMiB > maxSpoolMiB {
		return usage(diagnostics, line)
	}
	state, err := agent.OpenState(*stateDir)
	if err != nil {
		fmt.Fprintln(diagnostics, "managed-run: the state directory must exist with mode 0700 and belong to this user")
		return exitUsage
	}
	roots, err := readCABundle(*caFile)
	if err != nil {
		fmt.Fprintln(diagnostics, "managed-run: "+err.Error())
		return exitUsage
	}
	policy, err := agent.LoadPolicy(*policyFile)
	if err != nil {
		fmt.Fprintln(diagnostics, "managed-run: "+strings.TrimPrefix(err.Error(), "agent: "))
		return exitUsage
	}
	client, err := agent.NewClient(state, *server, roots, collectorVersion, retryPolicy, time.Now)
	if err != nil {
		return failure(diagnostics, "managed-run", err)
	}
	sp, err := openSpool(state, *spoolMiB)
	if err != nil {
		return failure(diagnostics, "spool", err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, uploadTimeout)
	defer cancel()
	if _, err := client.RenewIfDue(reqCtx); err != nil {
		return failure(diagnostics, "renew", err)
	}
	var sum spoolSummary
	// Deliver what earlier runs left before scanning anything new. Once
	// delivery has found the server unavailable, the run does not ask it
	// for plans as well: it reports the outage once and keeps the backlog.
	if code := drain(ctx, client, sp, &sum, diagnostics); code == exitRejected || ctx.Err() != nil || sum.deferred {
		heartbeat(ctx, client, state, sp, &sum, diagnostics)
		return finish(output, diagnostics, sp, &sum, code)
	}
	plans, err := client.Plans(reqCtx)
	if err != nil {
		code := failure(diagnostics, "plans", err)
		sum.deferred = true
		sum.failed(failureCode(err))
		heartbeat(ctx, client, state, sp, &sum, diagnostics)
		return finish(output, diagnostics, sp, &sum, code)
	}
	return finish(output, diagnostics, sp, &sum, runPlans(ctx, client, state, sp, &sum, policy, plans, output, diagnostics, parsers))
}

//nolint:gocognit // the command's steps, in the order it runs them; each step reports its own error.
func runPlans(ctx context.Context, client *agent.Client, state *agent.State, sp *agent.Spool, sum *spoolSummary, policy *agent.Policy,
	plans []contracts.Plan, output, diagnostics io.Writer, parsers host.CryptoParsers) int {
	code := exitOK
	enc := json.NewEncoder(output)
	for _, plan := range plans {
		roots, skip := policy.Resolve(plan, supportedDetectors(), time.Now())
		t := target{asset: plan.AssetID, scope: plan.ScopeID, revision: plan.Revision, roots: roots, detectors: plan.Detectors}
		if skip == "" {
			skip = spoolRefusal(sp, t)
			sum.noteRefusal(skip)
		}
		result := runResult{PlanID: plan.PlanID, Skipped: skip}
		if skip == "" {
			r, err := scanToSpool(ctx, state, sp, t, parsers)
			if errors.Is(err, errScanStopped) {
				fmt.Fprintln(diagnostics, "managed-run: stopped during the scan; nothing of it was kept, and the next run scans again")
				sum.failed(failureCode(err))
				result.Failed = true
				_ = enc.Encode(result)
				heartbeat(ctx, client, state, sp, sum, diagnostics)
				return exitPartial
			}
			if err != nil {
				failure(diagnostics, "spool", err)
				sum.failed(failureCode(err))
				code, result.Failed = exitPartial, true
			} else {
				for _, folder := range r.NotOpened {
					fmt.Fprintf(diagnostics, "managed-run: the folder %s could not be opened, so the scan failed; run install.sh --check on this host\n", folder)
				}
				result.ScanID, result.Outcome, result.Observations, result.Dropped = r.ScanID, r.Outcome, r.Observations, r.Dropped
				c := drain(ctx, client, sp, sum, diagnostics)
				result.Pending = !slices.Contains(sum.Spool.Delivered, r.ScanID)
				if c == exitRejected || ctx.Err() != nil {
					_ = enc.Encode(result)
					heartbeat(ctx, client, state, sp, sum, diagnostics)
					return c
				}
				if c != exitOK {
					code = exitPartial
				}
			}
		}
		if skip != "" && skip != agent.SkipNotDue || result.Outcome != "" && result.Outcome != "complete" {
			code = exitPartial
		}
		if err := enc.Encode(result); err != nil {
			fmt.Fprintln(diagnostics, "Could not write result")
			return exitPartial
		}
	}
	heartbeat(ctx, client, state, sp, sum, diagnostics)
	return code
}
