//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

func run(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	return runWithParsers(ctx, args, output, diagnostics, host.CryptoParsers{})
}

func runWithParsers(ctx context.Context, args []string, output, diagnostics io.Writer, parsers host.CryptoParsers) int {
	if len(args) > 0 {
		switch args[0] {
		case "enroll":
			return runEnroll(ctx, args[1:], output, diagnostics)
		case "managed-scan":
			return runManagedScan(ctx, args[1:], output, diagnostics, parsers)
		case "managed-run":
			return runManaged(ctx, args[1:], output, diagnostics, parsers)
		case "check":
			return runCheck(ctx, args[1:], output, diagnostics)
		case "version":
			if len(args) != 1 {
				return usage(diagnostics, "collector version")
			}
			fmt.Fprintln(output, collectorVersion)
			return exitOK
		case "source-key":
			return runSourceKey(args[1:], output, diagnostics)
		case "source-upload":
			return runSourceUpload(ctx, args[1:], output, diagnostics)
		}
	}
	flags := flag.NewFlagSet("collector", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "absolute authorized root")
	excluded := make(map[string]struct{})
	flags.Func("exclude", "root-relative file or directory to skip; repeatable", func(path string) error {
		if !fs.ValidPath(path) || path == "." {
			return errors.New("invalid exclusion")
		}
		excluded[path] = struct{}{}
		return nil
	})
	var processIDs []int
	flags.Func("pid", "authorized process ID to inspect; repeatable", func(value string) error {
		pid, err := strconv.ParseInt(value, 10, 32)
		if err != nil || pid <= 0 || len(processIDs) >= host.MaxProcessTargets {
			return errors.New("invalid process target")
		}
		processIDs = append(processIDs, int(pid))
		return nil
	})
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !filepath.IsAbs(*root) || filepath.Clean(*root) == "/" {
		fmt.Fprintln(diagnostics, "Usage: collector -root /absolute/authorized/directory [-exclude relative/path] [-pid process-id]")
		return 2
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	limits := host.Limits{MaxEntries: 10000, MaxDepth: 32, Exclude: func(path string) bool {
		_, skip := excluded[path]
		return skip
	}}
	report, err := host.ScanWithCryptoParsers(ctx, *root, limits, 1<<30, 10000, parsers, processIDs...)
	if err := json.NewEncoder(output).Encode(report); err != nil {
		fmt.Fprintln(diagnostics, "Could not write scan report")
		return 1
	}
	if err != nil || report.Outcome != "complete" {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--internal-certificate-batch" {
		os.Exit(serveCertificateBatch(os.Stdin, os.Stdout))
	}
	if len(os.Args) == 3 && os.Args[1] == "--internal-parser" {
		os.Exit(parseInWorker(os.Args[2], os.Stdin, os.Stdout))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	batch := certificateBatch{executable: "/proc/self/exe"}
	parsers := workerParsers(batch.executable)
	parsers.Certificates = cachedCertificateParser(batch.parse)
	code := runWithParsers(ctx, os.Args[1:], os.Stdout, os.Stderr, parsers)
	batch.close()
	stop()
	os.Exit(code)
}
