package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUsage(t *testing.T) {
	t.Setenv("QR_DATABASE_URL", "")
	for _, args := range [][]string{nil, {"-poll", "0"}, {"extra"}} {
		var out bytes.Buffer
		if code := run(t.Context(), args, &out); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestRunReportsAnUnusableDatabase(t *testing.T) {
	var logs bytes.Buffer
	if code := run(context.Background(), []string{"-database-url", "::not a url::"}, &logs); code != 1 || !strings.Contains(logs.String(), "invalid database URL") {
		t.Fatalf("bad URL: %d %q", code, logs.String())
	}
	logs.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if code := run(ctx, []string{"-database-url", "postgres://nobody@127.0.0.1:1/none?connect_timeout=1"}, &logs); code != 1 {
		t.Fatalf("unreachable database: %d %q", code, logs.String())
	}
}

func TestRunReadsTheDatabaseURLFile(t *testing.T) {
	t.Setenv("QR_DATABASE_URL", "")
	dir := t.TempDir()
	open := filepath.Join(dir, "open")
	if err := os.WriteFile(open, []byte("postgres://x/qr\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QR_DATABASE_URL_FILE", open)
	var logs bytes.Buffer
	if code := run(context.Background(), nil, &logs); code != 1 || !strings.Contains(logs.String(), "group or others") {
		t.Fatalf("readable URL file: %d %q", code, logs.String())
	}
	// A private file's URL is used: this one names a database that is not
	// there, so the run fails after reading it.
	private := filepath.Join(dir, "private")
	if err := os.WriteFile(private, []byte("postgres://nobody@127.0.0.1:1/none?connect_timeout=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QR_DATABASE_URL_FILE", private)
	logs.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if code := run(ctx, nil, &logs); code != 1 || strings.Contains(logs.String(), "usage") {
		t.Fatalf("private URL file: %d %q", code, logs.String())
	}
}
