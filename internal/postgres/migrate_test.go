package postgres_test

import (
	"context"
	"fmt"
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

// TestAuditMigrationNormalizesLegacyEvents seeds audit rows as the M3
// slice 1-3 code wrote them and checks migration 0003 rewrites them.
func TestAuditMigrationNormalizesLegacyEvents(t *testing.T) {
	pool := pgtest.Empty(t)
	ctx := context.Background()
	if v, err := postgres.MigrateTo(ctx, pool, 2); err != nil || v != 2 {
		t.Fatalf("migrate to 2: %d %v", v, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_event (id, at, principal_kind, principal_id, action, target_id, outcome) VALUES
		('10000000-0000-4000-8000-000000000001', now(), 'local_admin', 'cli', 'asset.register', 'a', 'success'),
		('10000000-0000-4000-8000-000000000002', now(), 'local_admin', 'cli', 'scope.revise', 'a/s', 'success'),
		('10000000-0000-4000-8000-000000000003', now(), 'collector', 'c', 'scan.seal', 'x', 'partial'),
		('10000000-0000-4000-8000-000000000004', now(), 'collector', 'c', 'scan.seal', 'y', 'failed')`); err != nil {
		t.Fatal(err)
	}
	if _, err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, `SELECT action, target_id, outcome, request_id IS NOT NULL FROM audit_event ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var action, target, outcome string
		var hasID bool
		if err := rows.Scan(&action, &target, &outcome, &hasID); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s %s %s %v", action, target, outcome, hasID))
	}
	want := []string{
		"asset.register a allowed true",
		"scope.revise a:s allowed true",
		"scan.seal.partial x allowed true",
		"scan.seal.failed y allowed true",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_event (id, at, principal_kind, principal_id, action, target_id, outcome, request_id)
		VALUES (gen_random_uuid(), now(), 'x', 'x', 'x', 'x', 'success', gen_random_uuid())`); err == nil {
		t.Fatal("legacy outcome accepted after migration")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_event (id, at, principal_kind, principal_id, action, target_id, outcome)
		VALUES (gen_random_uuid(), now(), 'x', 'x', 'x', 'x', 'allowed')`); err == nil {
		t.Fatal("event without request ID accepted after migration")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_event (id, at, principal_kind, principal_id, action, target_id, outcome, request_id)
		VALUES (gen_random_uuid(), now(), 'operator', 'oidc:Some User', 'x', 'x', 'allowed', gen_random_uuid())`); err == nil {
		t.Fatal("principal outside the token pattern accepted")
	}
}

func TestSchemaVersionsReadsWithoutMigrating(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Empty(t)
	current, latest, err := postgres.SchemaVersions(ctx, pool)
	if err != nil || current != 0 || latest < 6 {
		t.Fatalf("empty database: %d %d %v", current, latest, err)
	}
	var exists bool
	if err := pool.QueryRow(ctx, "SELECT to_regclass('schema_migration') IS NOT NULL").Scan(&exists); err != nil || exists {
		t.Fatalf("reading the version created the table: %v %v", exists, err)
	}
	if _, err := postgres.MigrateTo(ctx, pool, 2); err != nil {
		t.Fatal(err)
	}
	if current, l, err := postgres.SchemaVersions(ctx, pool); err != nil || current != 2 || l != latest {
		t.Fatalf("version 2: %d %d %v", current, l, err)
	}
	if _, err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if current, _, err := postgres.SchemaVersions(ctx, pool); err != nil || current != latest {
		t.Fatalf("latest: %d %v", current, err)
	}
}

func TestUpgradeKeepsAssessmentBasis(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Empty(t)
	if _, err := postgres.MigrateTo(ctx, pool, 7); err != nil {
		t.Fatal(err)
	}
	const digest = "sha256:e120752a412b8aea53c1d35fde9f5071fbd8cbb4824e291c9856ded3081615a9"
	if _, err := pool.Exec(ctx, `INSERT INTO assessment_basis (ruleset_digest, policy_version) VALUES ($1, '1')`, digest); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if v, err := postgres.Migrate(ctx, pool); err != nil || v < 9 {
			t.Fatalf("upgrade: %d, %v", v, err)
		}
		var got, policy string
		if err := pool.QueryRow(ctx, `SELECT ruleset_digest, policy_version FROM assessment_basis`).Scan(&got, &policy); err != nil {
			t.Fatal(err)
		}
		if got != digest || policy != "1" {
			t.Fatalf("lost assessment basis: %s, %s", got, policy)
		}
	}
}

func TestUpgradeRevokesAnalystSessions(t *testing.T) {
	pool := pgtest.Empty(t)
	ctx := t.Context()
	if _, err := postgres.MigrateTo(ctx, pool, 12); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO operator_session(token_hash,csrf_hash,subject,role,created_at,last_seen_at,expires_at)
 SELECT sha256(r::bytea),sha256(r::bytea),r,r,now(),now(),now()+interval '1 hour'
 FROM unnest(ARRAY['viewer','analyst','operator','administrator']) r`); err != nil {
		t.Fatal(err)
	}
	if _, err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var roles string
	if err := pool.QueryRow(ctx, `SELECT string_agg(role,',' ORDER BY role) FROM operator_session WHERE subject=role`).Scan(&roles); err != nil || roles != "administrator,operator,viewer" {
		t.Fatalf("%s %v", roles, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE operator_session SET role='analyst'"); err == nil {
		t.Fatal("retired role accepted")
	}
}
