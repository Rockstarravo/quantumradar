package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/discovery/source"
)

func TestRunEmitsSanitizedPinnedEvidence(t *testing.T) {
	root := t.TempDir()
	git := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "core.hooksPath=/dev/null",
			"-c", "commit.gpgsign=false", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("fixture setup failed: %v: %s", err, out)
		}
		return bytes.TrimSpace(out)
	}
	git("init", "-q")
	file := filepath.Join(root, "synthetic-private-path.go")
	if err := os.WriteFile(file, []byte("package sample\nimport \"crypto/aes\"\nfunc f(){ aes.NewCipher([]byte(\"synthetic-private-value\")) }"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-qm", "fixture")
	commit := string(git("rev-parse", "HEAD"))
	if err := os.WriteFile(file, []byte("uncommitted and invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run(context.Background(), []string{"-repo", root, "-commit", commit}, &out, io.Discard); code != 0 {
		t.Fatalf("unexpected exit code %d: %s", code, out.Bytes())
	}
	var report source.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Commit != commit ||
		report.Outcome != "complete" || report.Eligible != 1 || report.Inspected != 1 || len(report.Observations) != 2 {
		t.Fatalf("unexpected report: %s, %v", out.Bytes(), err)
	}
	if bytes.Contains(out.Bytes(), []byte("synthetic-private")) || report.Observations[0].Kind != "import" ||
		report.Observations[1].Kind != "static_call" || len(report.Observations[1].Locator) != 64 ||
		report.Observations[0].Locator != report.Observations[1].Locator {
		t.Fatalf("unexpected evidence: %s", out.Bytes())
	}
}

func TestMutableRevisionAndUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"-repo", "synthetic-private", "-commit", "HEAD"}, 1},
		{[]string{"-synthetic-private"}, 2},
	} {
		var out, diagnostics bytes.Buffer
		if code := run(context.Background(), tc.args, &out, &diagnostics); code != tc.code ||
			bytes.Contains(out.Bytes(), []byte("synthetic-private")) ||
			bytes.Contains(diagnostics.Bytes(), []byte("synthetic-private")) {
			t.Fatalf("unexpected scan result: %d, %s, %s", code, out.Bytes(), diagnostics.Bytes())
		}
	}
}
