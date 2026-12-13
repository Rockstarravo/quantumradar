package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestRunReportsAnUnwritableReport(t *testing.T) {
	var diagnostics bytes.Buffer
	code := run(context.Background(), []string{"-repo", t.TempDir(), "-commit", strings.Repeat("a", 40)}, brokenWriter{}, &diagnostics)
	if code != 1 || !strings.Contains(diagnostics.String(), "Could not write scan report") {
		t.Fatalf("code %d, diagnostics %q", code, diagnostics.String())
	}
}
