package postgres_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/postgres"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

func TestMigrateToRefusesAnUnknownTarget(t *testing.T) {
	pool := pgtest.Empty(t)
	_, latest, err := postgres.SchemaVersions(context.Background(), pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []int{-1, latest + 1} {
		if _, err := postgres.MigrateTo(context.Background(), pool, target); err == nil {
			t.Errorf("target %d accepted", target)
		}
	}
}

// A migration that fails rolls back alone: the version stays where it was
// and no schema_migration row claims the failed step.
func TestFailedMigrationLeavesTheVersionUnchanged(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Empty(t)
	if _, err := pool.Exec(ctx, "CREATE TABLE asset (blocker integer)"); err != nil {
		t.Fatal(err)
	}
	v, err := postgres.Migrate(ctx, pool)
	if err == nil || v != 0 || !strings.Contains(err.Error(), "0001_m3_core.sql") {
		t.Fatalf("version %d, err %v", v, err)
	}
	if current, _, err := postgres.SchemaVersions(ctx, pool); err != nil || current != 0 {
		t.Fatalf("version after failure %d %v", current, err)
	}
}

func TestMigrationCallsStopWithTheirContext(t *testing.T) {
	pool := pgtest.Empty(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := postgres.Migrate(ctx, pool); err == nil {
		t.Error("migrated with a cancelled context")
	}
	if _, _, err := postgres.SchemaVersions(ctx, pool); err == nil {
		t.Error("read versions with a cancelled context")
	}
}
