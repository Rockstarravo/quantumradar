// Command loadgen drives the M3 load exit gate against a running server and
// worker: it writes a lab PKI, enrolls a fleet of collectors, and uploads
// scans at a fixed rate while measuring acknowledgement latency,
// projection lag and duplicate observations. It is a lab tool and is not
// part of any image.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/loadgen"
)

const usage = `usage:
  loadgen pki -dir DIR
  loadgen prepare -database-url URL -enroll-url https://HOST:8443 -server-ca FILE -state DIR -collectors N
  loadgen run -database-url URL -collector-url https://HOST:9443 -server-ca FILE -state DIR -collectors N
              [-rate OBS_PER_S] [-duration D] [-scan-size N] [-churn F] [-seed N] [-drain-timeout D] [-report FILE]

pki writes a throwaway lab root, collector issuer and localhost server
identity. prepare registers one host asset and scope per collector and
enrolls the collectors; it may be run again. run seeds the database up to
-seed observations, waits for projection to catch up, then drives -rate
observations per second for -duration and judges the window against the
gate: p95 acknowledgement under 500 ms, p95 projection lag under 60 s, at
least 99% of the target rate, no failed uploads and no duplicates. It
prints the report as JSON, also to -report, and exits 1 if the gate fails.
The database URL may also come from QR_DATABASE_URL.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

//nolint:gocognit // the command's steps, in the order it runs them; each step reports its own error.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "")
	dbURL := fs.String("database-url", os.Getenv("QR_DATABASE_URL"), "")
	enrollURL := fs.String("enroll-url", "", "")
	collectorURL := fs.String("collector-url", "", "")
	serverCA := fs.String("server-ca", "", "")
	state := fs.String("state", "", "")
	collectors := fs.Int("collectors", 100, "")
	rate := fs.Float64("rate", 1000, "")
	duration := fs.Duration("duration", 30*time.Minute, "")
	scanSize := fs.Int("scan-size", 500, "")
	churn := fs.Float64("churn", 0.02, "")
	seedTo := fs.Int64("seed", 1000000, "")
	drain := fs.Duration("drain-timeout", 5*time.Minute, "")
	reportFile := fs.String("report", "", "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "pki":
		if *dir == "" {
			fmt.Fprint(stderr, usage)
			return 2
		}
		err = loadgen.WriteLabPKI(*dir, time.Now())
	case "prepare", "run":
		if *dbURL == "" || *serverCA == "" || *state == "" || (args[0] == "prepare" && *enrollURL == "") || (args[0] == "run" && *collectorURL == "") {
			fmt.Fprint(stderr, usage)
			return 2
		}
		var roots *x509.CertPool
		var pool *pgxpool.Pool
		if roots, err = readRoots(*serverCA); err != nil {
			break
		}
		if pool, err = pgxpool.New(ctx, *dbURL); err != nil {
			err = errors.New("invalid database URL")
			break
		}
		defer pool.Close()
		if args[0] == "prepare" {
			err = loadgen.Prepare(ctx, pool, *enrollURL, roots, *state, *collectors, stderr)
			break
		}
		var report *loadgen.Report
		report, err = loadgen.Run(ctx, pool, loadgen.Config{CollectorURL: *collectorURL, Roots: roots, Dir: *state, Collectors: *collectors,
			Rate: *rate, Duration: *duration, ScanSize: *scanSize, Churn: *churn, Seed: *seedTo, DrainTimeout: *drain,
			Interval: 10 * time.Second, RandomSeed: uint64(time.Now().UnixNano())}, stderr)
		if err != nil {
			break
		}
		data, _ := json.MarshalIndent(report, "", "  ")
		data = append(data, '\n')
		_, _ = stdout.Write(data)
		if *reportFile != "" {
			if err = os.WriteFile(*reportFile, data, 0o600); err != nil {
				break
			}
		}
		if !report.Pass {
			fmt.Fprintln(stderr, "gate failed:")
			for _, f := range report.Failures {
				fmt.Fprintln(stderr, " -", f)
			}
			return 1
		}
		fmt.Fprintln(stderr, "gate passed")
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func readRoots(file string) (*x509.CertPool, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, errors.New("cannot read server CA bundle")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("server CA bundle holds no certificates")
	}
	return roots, nil
}
