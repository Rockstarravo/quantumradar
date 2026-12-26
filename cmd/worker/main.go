// Command worker leases durable jobs: it projects sealed scans into
// findings, expires abandoned scans and marks unseen findings stale.
// Run one or more workers next to the server; leases keep them safe to scale.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/Rockstarravo/quantumradar/internal/postgres"
	"github.com/Rockstarravo/quantumradar/internal/worker"
)

const usage = `usage: worker -database-url URL [-poll DURATION] [-maintenance DURATION]

The database URL may also come from QR_DATABASE_URL, or from the file named
by QR_DATABASE_URL_FILE, which group and others must not be able to read.
`

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stderr))
}

func run(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbURL := fs.String("database-url", "", "")
	poll := fs.Duration("poll", worker.DefaultPoll, "")
	maintenance := fs.Duration("maintenance", worker.DefaultMaintenance, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *poll <= 0 || *maintenance <= 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if *dbURL == "" {
		u, err := postgres.URLFromEnv()
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		*dbURL = u
	}
	if *dbURL == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return worker.Run(ctx, *dbURL, *poll, *maintenance, stderr)
}
