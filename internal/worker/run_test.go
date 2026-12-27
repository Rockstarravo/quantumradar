package worker

import (
	"bytes"
	"context"

	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
	"github.com/Rockstarravo/quantumradar/internal/workertest"
)

func TestRunMigratesAndProjectsSealedScans(t *testing.T) {
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	store := inventory.New(pool, issuer, nil)
	workertest.SealedScan(t, store)

	ctx, cancel := context.WithCancel(context.Background())
	var logs bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, pool.Config().ConnString(), 20*time.Millisecond, time.Minute, &logs)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, err := store.GetScan(context.Background(), workertest.ScanID)
		if err == nil && st.ProjectedAt != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker never projected the sealed scan: %+v %v", st, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	page, err := store.ListFindings(context.Background(), inventory.FindingQuery{Limit: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("findings after projection: %+v %v", page, err)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("worker exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("worker did not stop after cancellation")
	}
}
