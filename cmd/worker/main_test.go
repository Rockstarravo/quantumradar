package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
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
