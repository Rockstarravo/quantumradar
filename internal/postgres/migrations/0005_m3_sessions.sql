-- Browser login (M3). Login attempts and sessions are keyed by the SHA-256
-- of a random secret; the secrets themselves are never stored.

CREATE TABLE operator_login (
    state_hash    bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    code_verifier text NOT NULL CHECK (code_verifier ~ '^[A-Za-z0-9._~-]{43,128}$'),
    expires_at    timestamptz NOT NULL
);
CREATE INDEX operator_login_expiry ON operator_login (expires_at);

CREATE TABLE operator_session (
    token_hash   bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    csrf_hash    bytea NOT NULL CHECK (octet_length(csrf_hash) = 32),
    subject      text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 255),
    role         text NOT NULL CHECK (role IN ('viewer', 'analyst', 'operator', 'administrator')),
    created_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    CHECK (created_at <= last_seen_at AND last_seen_at < expires_at)
);
CREATE INDEX operator_session_expiry ON operator_session (expires_at);
