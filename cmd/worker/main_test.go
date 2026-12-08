package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

func TestUsage(t *testing.T) {
	t.Setenv("QR_DATABASE_URL", "")
	for _, args := range [][]string{nil, {"-poll", "0"}, {"extra"}} {
		var out bytes.Buffer
		if code := run(context.Background(), args, &out); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestWorkerStopsOnCancelAndRunsMaintenance(t *testing.T) {
	pool := pgtest.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		work(ctx, inventory.New(pool, nil, nil), jobs.New(pool, nil), config{poll: 10 * time.Millisecond, maintenance: time.Hour},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop after cancellation")
	}
}

func TestLogProjectionNamesPermanentFailures(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logProjection(logger, &inventory.ProjectionFailedError{ScanID: "cccccccc-0000-4000-8000-000000000001", Cause: errors.New("secret detail")})
	logProjection(logger, errors.New("transient"))
	logProjection(logger, context.Canceled)
	logProjection(logger, nil)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"scan":"cccccccc-0000-4000-8000-000000000001"`) ||
		!strings.Contains(lines[0], "permanently") || !strings.Contains(lines[1], "scheduled for retry") {
		t.Fatalf("log %q", buf.String())
	}
	// Causes are not logged: they may carry stored data.
	if strings.Contains(buf.String(), "secret detail") {
		t.Fatalf("log leaks the cause: %q", buf.String())
	}
}
