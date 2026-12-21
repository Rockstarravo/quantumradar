package inventory_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

func hashOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

var (
	alice    = inventory.Principal{Kind: "operator", ID: "oidc:alice"}
	verifier = strings.Repeat("v", 43)
)

func TestLoginIsRedeemedOnceAndExpires(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	must(t, f.store.BeginLogin(ctx, hashOf("state-1"), verifier))
	got, err := f.store.ConsumeLogin(ctx, hashOf("state-1"))
	if err != nil || got != verifier {
		t.Fatalf("consume: %q, %v", got, err)
	}
	_, err = f.store.ConsumeLogin(ctx, hashOf("state-1"))
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
	_, err = f.store.ConsumeLogin(ctx, hashOf("never-issued"))
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")

	must(t, f.store.BeginLogin(ctx, hashOf("state-2"), verifier))
	f.clock.advance(inventory.LoginTTL)
	_, err = f.store.ConsumeLogin(ctx, hashOf("state-2"))
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")

	wantCode(t, f.store.BeginLogin(ctx, []byte("short"), verifier), inventory.KindInvalid, "invalid_request")
	// The database refuses a verifier outside RFC 7636's alphabet and length.
	if err := f.store.BeginLogin(ctx, hashOf("state-3"), "too-short"); err == nil {
		t.Fatal("stored a malformed PKCE verifier")
	}
}

func TestSessionIdleAndAbsoluteExpiry(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	token, csrf := hashOf("token"), hashOf("csrf")
	expires, err := f.store.CreateSession(ctx, alice, token, csrf, "alice", "operator", "Alice Example")
	must(t, err)
	if !expires.Equal(f.clock.now().Add(inventory.SessionLifetime)) {
		t.Fatalf("expires %v", expires)
	}
	s, err := f.store.LookupSession(ctx, token, true)
	must(t, err)
	if s.Subject != "alice" || s.Name != "Alice Example" || s.Role != "operator" || !bytes.Equal(s.CSRFHash, csrf) {
		t.Fatalf("session %+v", s)
	}
	_, err = f.store.LookupSession(ctx, hashOf("other"), true)
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")

	// Each use extends the idle window...
	for elapsed := time.Duration(0); elapsed < inventory.SessionLifetime-inventory.SessionIdle; elapsed += inventory.SessionIdle - time.Minute {
		f.clock.advance(inventory.SessionIdle - time.Minute)
		if _, err := f.store.LookupSession(ctx, token, true); err != nil {
			t.Fatalf("active session refused after %v: %v", elapsed, err)
		}
	}
	// ...but never past the absolute lifetime.
	f.clock.advance(inventory.SessionIdle - time.Minute)
	_, err = f.store.LookupSession(ctx, token, true)
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")

	// An unused session ends exactly at the idle limit; a used one does not.
	used, unused := hashOf("used"), hashOf("unused")
	for _, h := range [][]byte{used, unused} {
		_, err = f.store.CreateSession(ctx, alice, h, csrf, "alice", "viewer", "")
		must(t, err)
	}
	f.clock.advance(inventory.SessionIdle - time.Second)
	_, err = f.store.LookupSession(ctx, used, true)
	must(t, err)
	f.clock.advance(time.Second)
	_, err = f.store.LookupSession(ctx, unused, true)
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
	_, err = f.store.LookupSession(ctx, used, true)
	must(t, err)
}

func TestSessionTouchIsThrottled(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	token := hashOf("token")
	_, err := f.store.CreateSession(ctx, alice, token, hashOf("csrf"), "alice", "viewer", "")
	must(t, err)
	created := f.clock.now()
	lastSeen := func() time.Time {
		var at time.Time
		must(t, f.pool.QueryRow(ctx, `SELECT last_seen_at FROM operator_session WHERE token_hash = $1`, token).Scan(&at))
		return at
	}
	f.clock.advance(30 * time.Second)
	_, err = f.store.LookupSession(ctx, token, true)
	must(t, err)
	if !lastSeen().Equal(created.Truncate(time.Microsecond)) {
		t.Fatal("a lookup within a minute wrote last_seen_at")
	}
	f.clock.advance(30 * time.Second)
	_, err = f.store.LookupSession(ctx, token, true)
	must(t, err)
	if want := f.clock.now().Truncate(time.Microsecond); !lastSeen().Equal(want) {
		t.Fatalf("last_seen_at %v, want %v", lastSeen(), want)
	}
}

func TestBackgroundLookupNeverExtendsASession(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	token := hashOf("token")
	_, err := f.store.CreateSession(ctx, alice, token, hashOf("csrf"), "alice", "viewer", "")
	must(t, err)
	created := f.clock.now().Truncate(time.Microsecond)
	// Background reads succeed while the session lives but never move
	// last_seen_at, so an unattended page cannot keep it open.
	for i := 0; i < 3; i++ {
		f.clock.advance(inventory.SessionIdle/3 - time.Second)
		_, err = f.store.LookupSession(ctx, token, false)
		must(t, err)
	}
	var at time.Time
	must(t, f.pool.QueryRow(ctx, `SELECT last_seen_at FROM operator_session WHERE token_hash = $1`, token).Scan(&at))
	if !at.Equal(created) {
		t.Fatalf("a background lookup moved last_seen_at to %v", at)
	}
	f.clock.advance(3 * time.Second)
	_, err = f.store.LookupSession(ctx, token, false)
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
	_, err = f.store.LookupSession(ctx, token, true)
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
}

func TestSessionEndAndAudit(t *testing.T) {
	f := setup(t)
	ctx := inventory.WithRequestID(context.Background(), "5d1e0b3c-5a70-4c3e-9a51-6f0f6d0c1a2b")
	token := hashOf("token")
	_, err := f.store.CreateSession(ctx, alice, token, hashOf("csrf"), "alice", "viewer", "")
	must(t, err)
	ended, err := f.store.EndSession(ctx, alice, token)
	if err != nil || !ended {
		t.Fatalf("end: %v, %v", ended, err)
	}
	_, err = f.store.LookupSession(ctx, token, true)
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
	if ended, err := f.store.EndSession(ctx, alice, token); err != nil || ended {
		t.Fatalf("second end: %v, %v", ended, err)
	}
	rows, err := f.pool.Query(ctx, `SELECT action, principal_id, target_id, outcome, request_id::text FROM audit_event
		WHERE action LIKE 'session.%' ORDER BY at, action`)
	must(t, err)
	var got []string
	for rows.Next() {
		var action, principal, target, outcome, request string
		must(t, rows.Scan(&action, &principal, &target, &outcome, &request))
		got = append(got, strings.Join([]string{action, principal, target, outcome, request}, " "))
	}
	must(t, rows.Err())
	want := []string{
		"session.login oidc:alice session allowed 5d1e0b3c-5a70-4c3e-9a51-6f0f6d0c1a2b",
		"session.logout oidc:alice session allowed 5d1e0b3c-5a70-4c3e-9a51-6f0f6d0c1a2b",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSessionStorageRefusesMalformedValues(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	_, err := f.store.CreateSession(ctx, alice, []byte("short"), hashOf("csrf"), "alice", "viewer", "")
	wantCode(t, err, inventory.KindInvalid, "invalid_request")
	_, err = f.store.CreateSession(ctx, alice, hashOf("t"), nil, "alice", "viewer", "")
	wantCode(t, err, inventory.KindInvalid, "invalid_request")
	for _, tc := range []struct{ subject, role string }{{"alice", "none"}, {"alice", ""}, {"", "viewer"}, {strings.Repeat("s", 256), "viewer"}, {"name", "viewer"}} {
		name := ""
		if tc.subject == "name" {
			name = strings.Repeat("n", 129)
		}
		if _, err := f.store.CreateSession(ctx, alice, hashOf(tc.subject+tc.role), hashOf("csrf"), tc.subject, tc.role, name); err == nil {
			t.Fatalf("stored session for subject %q role %q name of %d", tc.subject, tc.role, len(name))
		}
	}
	var n int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event WHERE action = 'session.login'`).Scan(&n))
	if n != 0 {
		t.Fatalf("%d logins audited for refused sessions", n)
	}
}

func TestPurgeSessions(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	must(t, f.store.BeginLogin(ctx, hashOf("old-state"), verifier))
	_, err := f.store.CreateSession(ctx, alice, hashOf("idle"), hashOf("c"), "alice", "viewer", "")
	must(t, err)
	f.clock.advance(inventory.SessionIdle)
	must(t, f.store.BeginLogin(ctx, hashOf("new-state"), verifier))
	_, err = f.store.CreateSession(ctx, alice, hashOf("fresh"), hashOf("c"), "bob", "viewer", "")
	must(t, err)
	n, err := f.store.PurgeSessions(ctx)
	if err != nil || n != 2 {
		t.Fatalf("purged %d, %v; want the old login and the idle session", n, err)
	}
	if _, err := f.store.LookupSession(ctx, hashOf("fresh"), true); err != nil {
		t.Fatalf("fresh session purged: %v", err)
	}
	if _, err := f.store.ConsumeLogin(ctx, hashOf("new-state")); err != nil {
		t.Fatalf("fresh login purged: %v", err)
	}
}
