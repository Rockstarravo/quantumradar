package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func runCmd(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionAndUsage(t *testing.T) {
	if code, out, errOut := runCmd("version"); code != 0 || out != "dev\n" || errOut != "" {
		t.Fatalf("version: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := runCmd("version", "extra"); code != 2 || !strings.HasPrefix(errOut, "version takes no arguments\n\nusage:") {
		t.Fatalf("version with arguments: %d %q", code, errOut)
	}
	if code, _, errOut := runCmd(); code != 2 || !strings.HasPrefix(errOut, "usage:") {
		t.Fatalf("no command: %d %q", code, errOut)
	}
	if code, _, errOut := runCmd("serve"); code != 2 || !strings.HasPrefix(errOut, `unknown command "serve"`) {
		t.Fatalf("unknown command: %d %q", code, errOut)
	}
	if code, out, _ := runCmd("help"); code != 0 || !strings.Contains(out, "quantumradar doctor [serve flags]") {
		t.Fatalf("help: %d %q", code, out)
	}
}

// The checks themselves are tested in internal/doctor; here, that a
// failed check exits 1 with only the report, and bad flags exit 2.
func TestDoctorExitStatus(t *testing.T) {
	code, out, errOut := runCmd("doctor", "-database-url", "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if code != 1 || errOut != "" || !strings.Contains(out, "FAIL  collector issuer: -issuer-chain and -issuer-key are required") ||
		!strings.Contains(out, "FAIL  database: cannot connect") {
		t.Fatalf("failing: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := runCmd("doctor", "-nonsense"); code != 2 || !strings.Contains(errOut, "invalid doctor arguments") {
		t.Fatalf("usage: %d %q", code, errOut)
	}
}
