package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/discovery/source"
)

func run(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	flags := flag.NewFlagSet("scanner", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	repo := flags.String("repo", "", "authorized local Git repository")
	commit := flags.String("commit", "", "full Git commit hash")
	keyFile := flags.String("locator-key", "", "private file holding the scope's source key, from collector source-key")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *repo == "" || *commit == "" {
		fmt.Fprintln(diagnostics, "Usage: scanner -repo /path/to/repository -commit <full-commit-hash> [-locator-key FILE]")
		return 2
	}
	var opts source.Options
	if *keyFile != "" {
		key, err := readLocatorKey(*keyFile)
		if err != nil {
			fmt.Fprintln(diagnostics, "scanner: "+err.Error())
			return 2
		}
		opts.LocatorKey = &key
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	report, err := source.ScanSnapshot(ctx, *repo, *commit, opts)
	if json.NewEncoder(output).Encode(report) != nil {
		fmt.Fprintln(diagnostics, "Could not write scan report")
		return 1
	}
	if err != nil || report.Outcome != "complete" {
		return 1
	}
	return 0
}

// readLocatorKey reads a hex-encoded 32-byte key from a regular file that
// only its owner can read. Errors never echo the path or the content.
func readLocatorKey(path string) ([32]byte, error) {
	var key [32]byte
	f, err := os.Open(path)
	if err != nil {
		return key, errors.New("could not open the locator key file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return key, errors.New("the locator key file must be a regular file readable only by its owner")
	}
	data, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil {
		return key, errors.New("could not read the locator key file")
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(raw) != len(key) {
		return key, errors.New("the locator key file does not hold a locator key")
	}
	copy(key[:], raw)
	return key, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
