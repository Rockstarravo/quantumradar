package inventory

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Browser session limits.
const (
	// LoginTTL bounds how long an authorization redirect stays redeemable.
	LoginTTL = 10 * time.Minute
	// SessionIdle ends a session that has not been used for this long.
	SessionIdle = 30 * time.Minute
	// SessionLifetime ends every session this long after login, so role
	// changes and disabled accounts take effect by then at the latest.
	SessionLifetime = 8 * time.Hour
	// touchEvery limits last-seen writes to one per session per minute.
	touchEvery = time.Minute
)

// Session is an authenticated browser session.
type Session struct {
	Subject string
	// Name is what to call the person on screen; empty when the sign-in
	// gave none.
	Name      string
	Role      string
	CSRFHash  []byte
	ExpiresAt time.Time
}

func validHash(h []byte) bool { return len(h) == 32 }

// BeginLogin records a pending authorization redirect under the hash of
// its state value.
func (s *Store) BeginLogin(ctx context.Context, stateHash []byte, codeVerifier string) error {
	if !validHash(stateHash) {
		return fail(KindInvalid, "invalid_request")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO operator_login (state_hash, code_verifier, expires_at) VALUES ($1, $2, $3)`,
		stateHash, codeVerifier, s.now().Add(LoginTTL))
	return err
}

// ConsumeLogin redeems a pending login exactly once and returns its PKCE
// verifier. Unknown, used and expired states are all unauthenticated.
func (s *Store) ConsumeLogin(ctx context.Context, stateHash []byte) (string, error) {
	var verifier string
	err := s.pool.QueryRow(ctx, `DELETE FROM operator_login WHERE state_hash = $1 AND expires_at > $2 RETURNING code_verifier`,
		stateHash, s.now()).Scan(&verifier)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fail(KindUnauthenticated, "unauthenticated")
	}
	return verifier, err
}

// CreateSession stores a new session and audits the login as p.
func (s *Store) CreateSession(ctx context.Context, p Principal, tokenHash, csrfHash []byte, subject, role, name string) (time.Time, error) {
	if !validHash(tokenHash) || !validHash(csrfHash) {
		return time.Time{}, fail(KindInvalid, "invalid_request")
	}
	now := s.now()
	expires := now.Add(SessionLifetime)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO operator_session (token_hash, csrf_hash, subject, role, display_name, created_at, last_seen_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $6, $7)`, tokenHash, csrfHash, subject, role, name, now, expires); err != nil {
			return err
		}
		return audit(ctx, tx, now, p, "session.login", "session", OutcomeAllowed)
	})
	return expires, err
}

// LookupSession returns a live session and, with touch set, records its
// use. Sessions idle for SessionIdle or older than SessionLifetime are
// unauthenticated. Callers leave touch unset for requests the user did
// not make, such as background refreshes, so those never keep an
// unattended session alive.
func (s *Store) LookupSession(ctx context.Context, tokenHash []byte, touch bool) (Session, error) {
	now := s.now()
	var out Session
	var lastSeen time.Time
	err := s.pool.QueryRow(ctx, `SELECT subject, display_name, role, csrf_hash, expires_at, last_seen_at FROM operator_session
		WHERE token_hash = $1 AND expires_at > $2 AND last_seen_at > $3`, tokenHash, now, now.Add(-SessionIdle)).
		Scan(&out.Subject, &out.Name, &out.Role, &out.CSRFHash, &out.ExpiresAt, &lastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, fail(KindUnauthenticated, "unauthenticated")
	}
	if err != nil {
		return Session{}, err
	}
	if touch && now.Sub(lastSeen) >= touchEvery {
		if _, err := s.pool.Exec(ctx, `UPDATE operator_session SET last_seen_at = $2
			WHERE token_hash = $1 AND last_seen_at < $2 AND expires_at > $2`, tokenHash, now); err != nil {
			return Session{}, err
		}
	}
	return out, nil
}

// EndSession deletes a session and audits the logout. It reports whether
// a session existed; ending a missing session is not an error.
func (s *Store) EndSession(ctx context.Context, p Principal, tokenHash []byte) (bool, error) {
	ended := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM operator_session WHERE token_hash = $1`, tokenHash)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		ended = true
		return audit(ctx, tx, s.now(), p, "session.logout", "session", OutcomeAllowed)
	})
	return ended, err
}

// PurgeSessions deletes expired login attempts and sessions.
func (s *Store) PurgeSessions(ctx context.Context) (int64, error) {
	now := s.now()
	var n int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		a, err := tx.Exec(ctx, `DELETE FROM operator_login WHERE expires_at <= $1`, now)
		if err != nil {
			return err
		}
		b, err := tx.Exec(ctx, `DELETE FROM operator_session WHERE expires_at <= $1 OR last_seen_at <= $2`, now, now.Add(-SessionIdle))
		n = a.RowsAffected() + b.RowsAffected()
		return err
	})
	return n, err
}
