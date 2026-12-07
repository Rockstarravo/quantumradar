// Package pgtest gives each test an isolated, migrated PostgreSQL database.
//
// Set QR_TEST_DATABASE_URL to a server URL whose role may create databases.
// Tests skip without it unless QR_REQUIRE_DATABASE=1, which turns the skip
// into a failure so CI cannot silently pass without a database.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/postgres"
)

// New creates a database, migrates it and drops it when the test ends.
func New(t testing.TB) *pgxpool.Pool {
	t.Helper()
	pool := Empty(t)
	if _, err := postgres.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return pool
}

// Empty creates an unmigrated database and drops it when the test ends.
func Empty(t testing.TB) *pgxpool.Pool {
	t.Helper()
	base := os.Getenv("QR_TEST_DATABASE_URL")
	if base == "" {
		if os.Getenv("QR_REQUIRE_DATABASE") == "1" {
			t.Fatal("QR_REQUIRE_DATABASE=1 but QR_TEST_DATABASE_URL is not set")
		}
		t.Skip("QR_TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := "qr_test_" + hex.EncodeToString(suffix[:])
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect to test server: %v", err)
	}
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create test database: %v", err)
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		conn, err := pgx.Connect(context.Background(), base)
		if err == nil {
			conn.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			conn.Close(context.Background())
		}
	})
	return pool
}
