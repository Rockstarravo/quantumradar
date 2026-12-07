package postgres_test

import (
	"context"
	"sync"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/postgres"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

func TestMigrateIsIdempotentUnderConcurrentLeaders(t *testing.T) {
	pool := pgtest.New(t) // already migrated once
	ctx := context.Background()
	var wg sync.WaitGroup
	versions := make([]int, 4)
	errs := make([]error, 4)
	for i := range versions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			versions[i], errs[i] = postgres.Migrate(ctx, pool)
		}()
	}
	wg.Wait()
	for i := range versions {
		if errs[i] != nil || versions[i] != versions[0] || versions[0] < 1 {
			t.Fatalf("leader %d: version %d err %v", i, versions[i], errs[i])
		}
	}
	var applied int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM schema_migration").Scan(&applied); err != nil || applied != versions[0] {
		t.Fatalf("schema_migration rows %d, err %v", applied, err)
	}
}

func TestMigrateRefusesNewerSchema(t *testing.T) {
	pool := pgtest.New(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, "INSERT INTO schema_migration (version, name) VALUES (9999, 'future')"); err != nil {
		t.Fatal(err)
	}
	if _, err := postgres.Migrate(ctx, pool); err == nil {
		t.Fatal("migrated a database whose schema is newer than the binary")
	}
}
