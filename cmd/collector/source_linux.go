//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/source"
)

// maxReportBytes bounds a scanner report. The scanner keeps at most 20000
// findings, which fit well within it.
const maxReportBytes = 32 << 20

// sourceKey is the scanner's locator key for one asset scope. It is
// derived from the scope's locator key with its own label, so the scanner,
// which reads untrusted repositories, never holds a key that also blinds
// host paths.
func sourceKey(state *agent.State, asset, scope string) ([32]byte, error) {
	key, err := state.LocatorKey(asset, scope)
	if err != nil {
		return [32]byte{}, err
	}
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("qr-source-locator-v1"))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out, nil
}

// runSourceKey writes the scanner's locator key for one asset scope to a
// new private file, so that every scan of the scope gives a file the same
// locator and the server can tell an unchanged file from a removed one.
func runSourceKey(args []string, output, diagnostics io.Writer) int {
	const line = "collector source-key -state DIR -asset UUID -scope UUID -out FILE"
	flags := flag.NewFlagSet("source-key", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state", "", "")
	assetID := flags.String("asset", "", "")
	scopeID := flags.String("scope", "", "")
	out := flags.String("out", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *stateDir == "" || *out == "" ||
		!contracts.ValidUUID(*assetID) || !contracts.ValidUUID(*scopeID) {
		return usage(diagnostics, line)
	}
	state, err := agent.OpenState(*stateDir)
	if err != nil {
		fmt.Fprintln(diagnostics, "source-key: the state directory must exist with mode 0700 and belong to this user")
		return exitUsage
	}
	key, err := sourceKey(state, *assetID, *scopeID)
	if err != nil {
		return failure(diagnostics, "source-key", err)
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(diagnostics, "source-key: could not create the key file; it must not exist yet")
		return exitUsage
	}
	_, werr := f.WriteString(hex.EncodeToString(key[:]) + "\n")
	if cerr := f.Close(); werr != nil || cerr != nil {
		_ = os.Remove(*out)
		fmt.Fprintln(diagnostics, "source-key: could not write the key file")
		return exitPartial
	}
	return writeResult(output, diagnostics, struct {
		LocatorKeyID string `json:"locatorKeyId"`
	}{source.LocatorKeyID(key)})
}

// runSourceUpload uploads one scanner report for an assigned repository
// asset scope. The report must have been made with the scope's source key:
// a report with random or foreign locators would make every finding look
// removed and re-added.
func runSourceUpload(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	const line = "collector source-upload -state DIR -server https://HOST:9443 -ca FILE -asset UUID -scope UUID -revision N -report FILE [-spool-mib N]"
	flags := flag.NewFlagSet("source-upload", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state", "", "")
	server := flags.String("server", "", "")
	caFile := flags.String("ca", "", "")
	assetID := flags.String("asset", "", "")
	scopeID := flags.String("scope", "", "")
	revision := flags.Int64("revision", 0, "")
	reportFile := flags.String("report", "", "")
	spoolMiB := flags.Int64("spool-mib", agent.DefaultSpoolLimit>>20, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *stateDir == "" || *server == "" || *caFile == "" ||
		!contracts.ValidUUID(*assetID) || !contracts.ValidUUID(*scopeID) || *revision < 1 || *reportFile == "" ||
		*spoolMiB < 1 || *spoolMiB > maxSpoolMiB {
		return usage(diagnostics, line)
	}
	state, err := agent.OpenState(*stateDir)
	if err != nil {
		fmt.Fprintln(diagnostics, "source-upload: the state directory must exist with mode 0700 and belong to this user")
		return exitUsage
	}
	key, err := sourceKey(state, *assetID, *scopeID)
	if err != nil {
		return failure(diagnostics, "source-upload", err)
	}
	data, err := readReport(*reportFile)
	if err != nil {
		fmt.Fprintln(diagnostics, "source-upload: "+err.Error())
		return exitUsage
	}
	t := target{asset: *assetID, scope: *scopeID, revision: *revision}
	scan, wire, err := sourceScan(data, key, t, time.Now())
	if err != nil {
		fmt.Fprintln(diagnostics, "source-upload: "+err.Error())
		return exitUsage
	}
	return deliverTarget(ctx, "source-upload", uploadArgs{state: *stateDir, server: *server, ca: *caFile, spoolMiB: *spoolMiB}, t,
		func(_ *agent.State, sp *agent.Spool) (managedResult, error) {
			if err := sp.Put(scan); err != nil {
				return managedResult{}, err
			}
			return managedResult{ScanID: scan.ID, Outcome: wire.Outcome, Observations: len(wire.Observations), Dropped: wire.Dropped}, nil
		}, output, diagnostics)
}

func readReport(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open the report")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	if err != nil {
		return nil, errors.New("could not read the report")
	}
	if len(data) > maxReportBytes {
		return nil, errors.New("the report is too large")
	}
	return data, nil
}

// maxClockSkew is how far in the future a report's times may lie.
const maxClockSkew = 5 * time.Minute

// sourceScan checks a scanner report and builds the scan to upload. The
// scan's identifier is derived from the scope key, the revision and the
// report, so uploading the same report again repeats the same scan, which
// the server acknowledges as a replay instead of counting it twice.
func sourceScan(data []byte, key [32]byte, t target, now time.Time) (agent.Scan, source.WireScan, error) {
	var r source.Report
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil || dec.More() {
		return agent.Scan{}, source.WireScan{}, errors.New("the report is not a scanner report")
	}
	if r.SchemaVersion != source.ReportSchemaVersion {
		return agent.Scan{}, source.WireScan{}, errors.New("the report's schema version is not supported")
	}
	if r.LocatorKeyID != source.LocatorKeyID(key) {
		return agent.Scan{}, source.WireScan{}, errors.New("the report was not made with this scope's source key")
	}
	started, err1 := time.Parse(time.RFC3339, r.StartedAt)
	finished, err2 := time.Parse(time.RFC3339, r.FinishedAt)
	if err1 != nil || err2 != nil || finished.Before(started) || finished.After(now.Add(maxClockSkew)) {
		return agent.Scan{}, source.WireScan{}, errors.New("the report's times are not plausible")
	}
	wire := r.Wire()
	commit := r.Commit
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("qr-source-scan-v1\x00" + t.asset + "\x00" + t.scope + "\x00" + strconv.FormatInt(t.revision, 10) + "\x00"))
	mac.Write(data)
	scan := agent.Scan{
		ID: uuidFrom(mac.Sum(nil)),
		Start: contracts.ScanStart{AssetID: t.asset, ScopeID: t.scope, Revision: t.revision, ContractVersion: 1,
			Mode: "full", Source: "git", Commit: &commit, StartedAt: r.StartedAt},
		Observations: wire.Observations,
		Finalize: contracts.Finalize{Outcome: wire.Outcome, FinishedAt: r.FinishedAt,
			Coverage: wire.Coverage, Omissions: wire.Omissions},
	}
	// Check here what the server would refuse, before anything is spooled.
	start, _ := json.Marshal(scan.Start)
	fin := scan.Finalize
	fin.BatchCount = 0
	finalize, _ := json.Marshal(fin)
	if _, _, err := contracts.DecodeScanStart(start); err != nil {
		return agent.Scan{}, source.WireScan{}, errors.New("the report does not make a valid scan start")
	}
	if _, _, err := contracts.DecodeFinalize(finalize); err != nil {
		return agent.Scan{}, source.WireScan{}, errors.New("the report does not make a valid finalization")
	}
	return scan, wire, nil
}

// uuidFrom shapes the first 16 bytes of a digest as a version 4 UUID.
func uuidFrom(sum []byte) string {
	var b [16]byte
	copy(b[:], sum)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
