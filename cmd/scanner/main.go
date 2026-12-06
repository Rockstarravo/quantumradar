package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/discovery/source"
)

func run(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	flags := flag.NewFlagSet("scanner", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	repo := flags.String("repo", "", "authorized local Git repository")
	commit := flags.String("commit", "", "full Git commit hash")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *repo == "" || *commit == "" {
		fmt.Fprintln(diagnostics, "Usage: scanner -repo /path/to/repository -commit <full-commit-hash>")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	report, err := source.ScanSnapshot(ctx, *repo, *commit)
	if json.NewEncoder(output).Encode(report) != nil {
		fmt.Fprintln(diagnostics, "Could not write scan report")
		return 1
	}
	if err != nil || report.Outcome != "complete" {
		return 1
	}
	return 0
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
