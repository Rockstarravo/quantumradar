//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

func TestRunRedactsInvalidArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"-synthetic-token"}, {"-root", "synthetic-secret"}, {"-root", "/"}} {
		var out, diagnostic bytes.Buffer
		if code := run(context.Background(), args, &out, &diagnostic); code != 2 || out.Len() != 0 || strings.Contains(diagnostic.String(), "synthetic") {
			t.Fatalf("unexpected result %d, %q, %q", code, out.String(), diagnostic.String())
		}
	}
}

func TestRunReportsOutcome(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		root, outcome string
		code          int
	}{
		{root, "complete", 0},
		{filepath.Join(root, "synthetic-secret"), "failed", 1},
	} {
		var out bytes.Buffer
		if code := run(context.Background(), []string{"-root", tc.root}, &out, io.Discard); code != tc.code {
			t.Fatalf("unexpected exit status %d", code)
		}
		var report host.ScanReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Outcome != tc.outcome || strings.Contains(out.String(), "synthetic") {
			t.Fatalf("unexpected report %q, %v", out.String(), err)
		}
	}
}

func TestRunExcludesDirectoryBeforeInspection(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "synthetic-secret")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(child, "invalid.pem"), []byte("synthetic-token"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run(context.Background(), []string{"-root", root, "-exclude", "synthetic-secret"}, &out, io.Discard); code != 0 {
		t.Fatalf("unexpected exit status %d", code)
	}
	var report host.ScanReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Outcome != "complete" ||
		report.Traversal.Excluded != 1 || report.Candidates != 0 || strings.Contains(out.String(), "synthetic") {
		t.Fatalf("unexpected report %q, %v", out.String(), err)
	}
}

func TestRunProcessSelection(t *testing.T) {
	root := t.TempDir()
	var out, diagnostic bytes.Buffer
	for _, pid := range []string{"synthetic-secret", "0", "-1", "2147483648"} {
		code := run(context.Background(), []string{"-root", root, "-pid", pid}, &out, &diagnostic)
		if code != 2 || out.Len() != 0 || strings.Contains(diagnostic.String(), "synthetic") {
			t.Fatalf("unexpected invalid process target result: %d, %q, %q", code, out.String(), diagnostic.String())
		}
		diagnostic.Reset()
	}
	pid := strconv.Itoa(os.Getpid())
	code := run(context.Background(), []string{"-root", root, "-pid", pid, "-pid", pid}, &out, &diagnostic)
	var report host.ScanReport
	if err := json.Unmarshal(out.Bytes(), &report); code != 0 || err != nil ||
		report.Processes != (host.ProcessCoverage{Requested: 1, Inspected: 1}) || strings.Contains(out.String(), "\"pid\"") {
		t.Fatalf("unexpected process selection result: %d, %q, %v", code, out.String(), err)
	}
}

func TestRunLimitsProcessTargets(t *testing.T) {
	args := []string{"-root", t.TempDir()}
	for i := 1; i <= host.MaxProcessTargets+1; i++ {
		args = append(args, "-pid", strconv.Itoa(i))
	}
	if code := run(context.Background(), args, io.Discard, io.Discard); code != 2 {
		t.Fatalf("unexpected exit status %d", code)
	}
}
