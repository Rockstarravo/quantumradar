// Command quantumradar is the administrator's tool: it checks that a
// server is healthy. The server
// command only runs the service.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/doctor"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage:
  quantumradar doctor [serve flags]       check a server's configuration and health; changes nothing
  quantumradar version                    print this tool's version

doctor takes the flags serve is started with. Beside a server running as
process 1, as in its container, it needs none:
  docker compose exec server quantumradar doctor
It prints one line per check, "ok", "warn" or "FAIL", and exits 1 if any
check failed.
`

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "doctor":
		err = doctor.Run(ctx, args[1:], stdout, time.Now())
	case "version":
		if len(args) != 1 {
			err = doctor.UsageError("version takes no arguments")
			break
		}
		fmt.Fprintln(stdout, version)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
	default:
		err = doctor.UsageError(fmt.Sprintf("unknown command %q", args[0]))
	}
	var usageErr doctor.UsageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &usageErr):
		fmt.Fprintf(stderr, "%s\n\n%s", usageErr, usage)
		return 2
	case errors.Is(err, doctor.ErrFailed):
		return 1
	default:
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
}
