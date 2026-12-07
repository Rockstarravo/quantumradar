package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

func TestAdminCommandsRegisterScopeAndEnroll(t *testing.T) {
	pool := pgtest.New(t)
	url := pool.Config().ConnString()
	ctx := context.Background()
	asset := "aaaaaaaa-0000-4000-8000-000000000001"
	steps := [][]string{
		{"admin", "register-asset", "-database-url", url, "-id", asset, "-kind", "host", "-namespace", "site", "-external-id", "h1", "-display", "h1"},
		{"admin", "put-scope", "-database-url", url, "-asset", asset, "-scope", "bbbbbbbb-0000-4000-8000-000000000001", "-revision", "1", "-detectors", "x509,dpkg", "-selectors", "root"},
	}
	for _, args := range steps {
		var out, errOut bytes.Buffer
		if code := run(ctx, args, &out, &errOut); code != 0 {
			t.Fatalf("%v: exit %d: %s", args[:2], code, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run(ctx, []string{"admin", "create-enrollment", "-database-url", url, "-asset", asset}, &out, &errOut); code != 0 {
		t.Fatalf("create-enrollment: %d %s", code, errOut.String())
	}
	var grant map[string]string
	if err := json.Unmarshal(out.Bytes(), &grant); err != nil || len(grant["authorization"]) < 40 || grant["enrollmentId"] == "" {
		t.Fatalf("grant output %q: %v", out.String(), err)
	}
	var stored int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_event WHERE principal_kind = 'local_admin'`).Scan(&stored); err != nil || stored != 3 {
		t.Fatalf("audit events %d: %v", stored, err)
	}
	errOut.Reset()
	if code := run(ctx, []string{"admin", "collector-status", "-database-url", url, "-collector", "cccccccc-0000-4000-8000-000000000001", "-status", "revoked"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "collector_not_found") {
		t.Fatalf("unknown collector: %d %s", code, errOut.String())
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"admin"}, {"serve", "-tls-cert", "x"}, {"serve", "-oidc-issuer", "https://idp.test/realms/qr"}, {"admin", "register-asset", "-nope"}} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}
