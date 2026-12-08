//go:build linux

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

// collectorVersion is reported at enrollment and in heartbeats.
const collectorVersion = "0.3.0"

const (
	maxAuthorizationBytes = 512
	maxCABundleBytes      = 1 << 20
	uploadTimeout         = 10 * time.Minute
	scanTimeout           = 5 * time.Minute
)

// Exit statuses for managed commands.
const (
	exitOK       = 0
	exitPartial  = 1 // uploaded, but the scan was not complete; or a transient failure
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
	creds, err := agent.Enroll(ctx, state, *server, roots, authorization, collectorVersion, agent.Retry{})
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
	Renewed      bool   `json:"renewed"`
}

// runManagedScan scans one authorized root for one assigned asset scope
// and uploads the result. Process targets are not offered: a process ID
// is not a stable identity across restarts, so its locator would change
// and the server could not tell a restart from a removal.
func runManagedScan(ctx context.Context, args []string, output, diagnostics io.Writer, parsers host.CryptoParsers) int {
	const line = "collector managed-scan -state DIR -server https://HOST:9443 -ca FILE -asset UUID -scope UUID -revision N -root /absolute/dir [-exclude relative/path]"
	flags := flag.NewFlagSet("managed-scan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state", "", "")
	server := flags.String("server", "", "")
	caFile := flags.String("ca", "", "")
	assetID := flags.String("asset", "", "")
	scopeID := flags.String("scope", "", "")
	revision := flags.Int64("revision", 0, "")
	root := flags.String("root", "", "")
	excluded := make(map[string]struct{})
	flags.Func("exclude", "", func(path string) error {
		if !fs.ValidPath(path) || path == "." {
			return errors.New("invalid exclusion")
		}
		excluded[path] = struct{}{}
		return nil
	})
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *stateDir == "" || *server == "" || *caFile == "" ||
		!contracts.ValidUUID(*assetID) || !contracts.ValidUUID(*scopeID) || *revision < 1 ||
		!filepath.IsAbs(*root) || filepath.Clean(*root) == "/" {
		return usage(diagnostics, line)
	}
	state, err := agent.OpenState(*stateDir)
	if err != nil {
		fmt.Fprintln(diagnostics, "managed-scan: the state directory must exist with mode 0700 and belong to this user")
		return exitUsage
	}
	roots, err := readCABundle(*caFile)
	if err != nil {
		fmt.Fprintln(diagnostics, "managed-scan: "+err.Error())
		return exitUsage
	}
	client, err := agent.NewClient(state, *server, roots, collectorVersion, agent.Retry{}, time.Now)
	if err != nil {
		return failure(diagnostics, "managed-scan", err)
	}
	key, err := state.LocatorKey(*assetID, *scopeID)
	if err != nil {
		return failure(diagnostics, "managed-scan", err)
	}

	renewCtx, cancelRenew := context.WithTimeout(ctx, uploadTimeout)
	renewed, err := client.RenewIfDue(renewCtx)
	cancelRenew()
	if err != nil {
		return failure(diagnostics, "renew", err)
	}

	scanID, err := agent.NewScanID()
	if err != nil {
		return failure(diagnostics, "managed-scan", err)
	}
	startedAt := time.Now().UTC()
	scanCtx, cancelScan := context.WithTimeout(ctx, scanTimeout)
	limits := host.Limits{MaxEntries: 10000, MaxDepth: 32, Exclude: func(path string) bool {
		_, skip := excluded[path]
		return skip
	}}
	report, _ := host.ScanWithKey(scanCtx, *root, limits, 1<<30, 10000, parsers, key)
	cancelScan()
	finishedAt := time.Now().UTC()
	wire := report.Wire(finishedAt)
	uploadCtx, cancelUpload := context.WithTimeout(ctx, uploadTimeout)
	defer cancelUpload()

	scan := agent.Scan{
		ID: scanID,
		Start: contracts.ScanStart{AssetID: *assetID, ScopeID: *scopeID, Revision: *revision, ContractVersion: 1,
			Mode: "full", Source: "host", StartedAt: startedAt.Format(time.RFC3339)},
		Observations: wire.Observations,
		Finalize: contracts.Finalize{Outcome: wire.Outcome, FinishedAt: finishedAt.Format(time.RFC3339),
			Coverage: wire.Coverage, Omissions: wire.Omissions},
	}
	if err := client.Upload(uploadCtx, scan); err != nil {
		return failure(diagnostics, "upload", err)
	}
	// Health only; a failed heartbeat does not undo a sealed upload.
	if err := client.Heartbeat(uploadCtx, capabilities(), &scanID); err != nil {
		failure(diagnostics, "heartbeat", err)
	}
	result := managedResult{ScanID: scanID, Outcome: wire.Outcome, Observations: len(wire.Observations), Dropped: wire.Dropped, Renewed: renewed}
	if code := writeResult(output, diagnostics, result); code != exitOK {
		return code
	}
	if wire.Outcome != "complete" {
		return exitPartial
	}
	return exitOK
}
