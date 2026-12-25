package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
	"github.com/Rockstarravo/quantumradar/internal/worker"
	"github.com/Rockstarravo/quantumradar/internal/workertest"
)

func TestServeWorker(t *testing.T) {
	for _, mode := range []string{"embedded", "both", "external"} {
		t.Run(mode, func(t *testing.T) {
			pool := pgtest.New(t)
			pki := identitytest.New(t)
			issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
			if err != nil {
				t.Fatal(err)
			}
			url := pool.Config().ConnString()
			args := append(serveFiles(t, pki), "-database-url", url, "-enroll-addr", freeAddr(t), "-collector-addr", freeAddr(t))
			if mode == "external" {
				args = append(args, "-worker=false")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			var logs lockedBuffer
			done := make(chan error, 1)
			go func() { done <- serve(ctx, args, &logs) }()
			for !strings.Contains(logs.String(), `"msg":"listening"`) {
				select {
				case err := <-done:
					t.Fatalf("serve: %v", err)
				case <-ctx.Done():
					t.Fatal(logs.String())
				case <-time.After(20 * time.Millisecond):
				}
			}
			var active bool
			if err := pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM assessment_basis)").Scan(&active); err != nil || active != (mode != "external") {
				t.Fatalf("basis %v: %v", active, err)
			}
			standalone := make(chan int, 1)
			if mode != "embedded" {
				go func() { standalone <- worker.Run(ctx, url, 100*time.Millisecond, time.Minute, &logs) }()
			}
			workertest.SealedScan(t, inventory.New(pool, issuer, nil))
			for {
				var ranked bool
				if err := pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM finding_assessment)").Scan(&ranked); err != nil {
					t.Fatalf("%v %s", err, logs.String())
				}
				if ranked {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if mode != "embedded" && <-standalone != 0 {
				t.Fatal(logs.String())
			}
			var single bool
			if err := pool.QueryRow(t.Context(), "SELECT count(*)=1 AND bool_and(state='done' AND fencing=1) FROM job").Scan(&single); err != nil || !single {
				t.Fatalf("expected a single lease: %v", err)
			}
		})
	}
}
