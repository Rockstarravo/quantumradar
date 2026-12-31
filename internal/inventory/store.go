// Package inventory implements authenticated, idempotent collector ingestion
// and the expected-asset registry on PostgreSQL.
package inventory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/collectorhealth"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

const (
	// EnrollmentTTL bounds how long a one-use authorization stays usable.
	EnrollmentTTL = 10 * time.Minute
	// OpenScanTTL is how long an unsealed scan may stay open.
	OpenScanTTL = 7 * 24 * time.Hour
)

// Store is the inventory service backed by PostgreSQL.
type Store struct {
	pool   *pgxpool.Pool
	issuer *identity.Issuer
	now    func() time.Time
	// rules gives the text of the quotes an assessment names; nil gives
	// none.
	rules *knowledge.Ruleset
}

// UseRules sets the ruleset whose quotes findings are shown with. Only
// assessments made with this ruleset (the same digest) get its text.
func (s *Store) UseRules(r *knowledge.Ruleset) { s.rules = r }

// New returns a store. now may be nil to use the wall clock.
func New(pool *pgxpool.Pool, issuer *identity.Issuer, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{pool: pool, issuer: issuer, now: func() time.Time { return now().UTC() }}
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// Principal identifies who performed an audited action.
type Principal struct {
	Kind string // collector, operator, local_admin
	ID   string
}

// Audit outcomes.
const (
	OutcomeAllowed = "allowed"
	OutcomeDenied  = "denied"
	OutcomeFailed  = "failed"
)

type requestIDKey struct{}

// WithRequestID tags ctx with the transport request ID, which audit events
// written under ctx then carry. Without one, each event gets a fresh ID.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

func requestIDFrom(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDKey{}).(string); ok && contracts.ValidUUID(id) {
		return id
	}
	return newUUID()
}

func audit(ctx context.Context, tx pgx.Tx, at time.Time, p Principal, action, target, outcome string) error {
	return auditReason(ctx, tx, at, p, action, target, outcome, nil)
}

func auditReason(ctx context.Context, tx pgx.Tx, at time.Time, p Principal, action, target, outcome string, reason *string) error {
	_, err := tx.Exec(ctx, `INSERT INTO audit_event (id, at, principal_kind, principal_id, action, target_id, outcome, request_id, reason_code)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, newUUID(), at, p.Kind, p.ID, action, target, outcome, requestIDFrom(ctx), reason)
	return err
}

// RecordAudit writes one standalone event, for decisions made outside a
// store transaction: an authorization denial, or a write that failed and
// rolled back its own transaction.
func (s *Store) RecordAudit(ctx context.Context, p Principal, action, target, outcome string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return audit(ctx, tx, s.now(), p, action, target, outcome)
	})
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// ---------------------------------------------------------------------------
// Expected asset registry (exposed through the operator API in a later slice)

// AssetInput registers an expected asset.
type AssetInput struct {
	Kind             string
	Namespace        string
	ExternalIdentity string
	DisplayHandle    string
}

// PutAsset is RegisterAsset without the replay flag.
func (s *Store) PutAsset(ctx context.Context, p Principal, id string, in AssetInput) error {
	_, err := s.RegisterAsset(ctx, p, id, in)
	return err
}

// RegisterAsset registers an asset under a caller-chosen ID. Repeating
// identical content is a no-op reported as replayed; different content
// under the same ID conflicts.
func (s *Store) RegisterAsset(ctx context.Context, p Principal, id string, in AssetInput) (replayed bool, err error) {
	if !contracts.ValidUUID(id) || (in.Kind != "host" && in.Kind != "repository") ||
		!validCode(in.Namespace) || !validCode(in.ExternalIdentity) || !contracts.ValidDisplayName(in.DisplayHandle) {
		return false, fail(KindInvalid, "invalid_request")
	}
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO asset (id, kind, namespace, external_identity, display_handle, created_at)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`, id, in.Kind, in.Namespace, in.ExternalIdentity, in.DisplayHandle, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var same bool
			err := tx.QueryRow(ctx, `SELECT kind = $2 AND namespace = $3 AND external_identity = $4 AND display_handle = $5
				FROM asset WHERE id = $1`, id, in.Kind, in.Namespace, in.ExternalIdentity, in.DisplayHandle).Scan(&same)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && !same) {
				return fail(KindConflict, "asset_identity_conflict")
			}
			replayed = err == nil
			return err
		}
		return audit(ctx, tx, now, p, "asset.register", id, OutcomeAllowed)
	})
	return replayed, err
}

// ScopeInput is one immutable revision of an asset's expected scope.
type ScopeInput struct {
	Revision        int64
	SelectorHandles []string
	Detectors       []string
	FreshnessHours  int
	ScanHours       int
	DailyUTC        string
	Origin          string // csv, api, manual
}

// PutScope is ReviseScope without the replay flag.
func (s *Store) PutScope(ctx context.Context, p Principal, assetID, scopeID string, in ScopeInput) error {
	_, err := s.ReviseScope(ctx, p, assetID, scopeID, in)
	return err
}

// ReviseScope records a scope revision. A newer revision becomes the single
// active revision; repeating the active revision with identical content is a
// no-op reported as replayed; anything else conflicts.
//
//nolint:gocognit // one transaction whose checks must run in this order under its locks.
func (s *Store) ReviseScope(ctx context.Context, p Principal, assetID, scopeID string, in ScopeInput) (replayed bool, err error) {
	if !contracts.ValidUUID(assetID) || !contracts.ValidUUID(scopeID) || in.Revision < 0 || in.Revision > 100000000 ||
		!validCodes(in.SelectorHandles) || !validCodes(in.Detectors) || in.FreshnessHours < 0 || in.FreshnessHours > 8760 ||
		!contracts.ValidSchedule(in.ScanHours, in.FreshnessHours, in.DailyUTC) ||
		(in.Origin != "csv" && in.Origin != "api" && in.Origin != "manual") {
		return false, fail(KindInvalid, "invalid_request")
	}
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM asset WHERE id = $1 FOR UPDATE)`, assetID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return fail(KindNotFound, "asset_not_found")
		}
		var active int64
		var handles, detectors []string
		var freshness, hours int
		var daily string
		err := tx.QueryRow(ctx, `SELECT revision, selector_handles, detectors, freshness_hours, scan_hours, daily_utc FROM expected_scope
			WHERE asset_id = $1 AND scope_id = $2 AND active`, assetID, scopeID).Scan(&active, &handles, &detectors, &freshness, &hours, &daily)
		switch {
		case err == nil && in.Revision == active:
			if slices.Equal(handles, in.SelectorHandles) && slices.Equal(detectors, in.Detectors) && freshness == in.FreshnessHours &&
				hours == in.ScanHours && daily == in.DailyUTC {
				replayed = true
				return nil
			}
			return fail(KindConflict, "scope_revision_conflict")
		case err == nil && in.Revision < active:
			return fail(KindConflict, "scope_revision_stale")
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE expected_scope SET active = false WHERE asset_id = $1 AND scope_id = $2 AND active`, assetID, scopeID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO expected_scope (asset_id, scope_id, revision, selector_handles, detectors, freshness_hours, origin, active, created_at, scan_hours, daily_utc)
			VALUES ($1, $2, $3, $4, $5, $6, $7, true, $8, $9, $10)`, assetID, scopeID, in.Revision, in.SelectorHandles, in.Detectors, in.FreshnessHours, in.Origin, now, in.ScanHours, in.DailyUTC); err != nil {
			if isUniqueViolation(err) {
				return fail(KindConflict, "scope_revision_conflict")
			}
			return err
		}
		return audit(ctx, tx, now, p, "scope.revise", assetID+":"+scopeID, OutcomeAllowed)
	})
	return replayed, err
}

// Grant is a newly created one-use enrollment authorization. The secret is
// returned once and only its digest is stored.
type Grant struct {
	EnrollmentID  string
	Authorization string
	ExpiresAt     time.Time
}

// CreateEnrollment issues a one-use authorization for one expected asset.
func (s *Store) CreateEnrollment(ctx context.Context, p Principal, assetID string) (Grant, error) {
	if !contracts.ValidUUID(assetID) {
		return Grant{}, fail(KindInvalid, "invalid_request")
	}
	secret, digest, err := identity.NewAuthorization()
	if err != nil {
		return Grant{}, err
	}
	now := s.now()
	grant := Grant{EnrollmentID: newUUID(), Authorization: secret, ExpiresAt: now.Add(EnrollmentTTL)}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO enrollment (id, authorization_digest, asset_id, created_at, expires_at)
			SELECT $1, $2, id, $4, $5 FROM asset WHERE id = $3 AND status = 'expected'`, grant.EnrollmentID, digest[:], assetID, now, grant.ExpiresAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fail(KindNotFound, "asset_not_found")
		}
		return audit(ctx, tx, now, p, "enrollment.create", grant.EnrollmentID, OutcomeAllowed)
	})
	return grant, err
}

// ---------------------------------------------------------------------------
// Collector identity

// Enroll consumes a one-use authorization and issues the collector's first
// certificate. All authorization failures look alike to the caller.
func (s *Store) Enroll(ctx context.Context, body []byte) (contracts.Certificate, error) {
	req, _, err := contracts.DecodeEnrollment(body)
	if err != nil {
		return contracts.Certificate{}, err
	}
	csr, err := identity.ParseCSR(req.CSR)
	if err != nil {
		return contracts.Certificate{}, fail(KindUnprocessable, "csr_rejected")
	}
	digest := identity.AuthorizationDigest(req.Authorization)
	now := s.now()
	collectorID := newUUID()
	var out contracts.Certificate
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var enrollmentID, assetID string
		var expiresAt time.Time
		var consumed, revoked *time.Time
		var assetStatus string
		err := tx.QueryRow(ctx, `SELECT e.id, e.asset_id, e.expires_at, e.consumed_at, e.revoked_at, a.status
			FROM enrollment e JOIN asset a ON a.id = e.asset_id
			WHERE e.authorization_digest = $1 FOR UPDATE OF e`, digest[:]).Scan(&enrollmentID, &assetID, &expiresAt, &consumed, &revoked, &assetStatus)
		if errors.Is(err, pgx.ErrNoRows) {
			return fail(KindUnauthenticated, "enrollment_rejected")
		}
		if err != nil {
			return err
		}
		if consumed != nil || revoked != nil || !now.Before(expiresAt) || assetStatus != "expected" {
			return fail(KindUnauthenticated, "enrollment_rejected")
		}
		issued, err := s.issuer.Issue(csr, collectorID, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO collector (id, status, version, created_at) VALUES ($1, 'active', $2, $3)`,
			collectorID, req.Version, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO collector_certificate (issuer_id, serial, collector_id, public_key_digest, not_before, not_after)
			VALUES ($1, $2, $3, $4, $5, $6)`, issued.IssuerID, issued.Serial, collectorID, issued.PublicKeyDigest[:], issued.NotBefore, issued.NotAfter); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO collector_assignment (collector_id, asset_id, valid_from) VALUES ($1, $2, $3)`,
			collectorID, assetID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE enrollment SET consumed_at = $2, collector_id = $3 WHERE id = $1`, enrollmentID, now, collectorID); err != nil {
			return err
		}
		out = contracts.Certificate{CollectorID: collectorID, CertificateChain: issued.Chain, ExpiresAt: issued.NotAfter.Format(time.RFC3339)}
		return audit(ctx, tx, now, Principal{Kind: "collector", ID: collectorID}, "collector.enroll", enrollmentID, OutcomeAllowed)
	})
	return out, err
}

// Authenticate maps a TLS-verified certificate to an active collector. It is
// checked on every call, so revocation and suspension apply immediately.
func (s *Store) Authenticate(ctx context.Context, peer identity.Peer) (string, error) {
	var collectorID, status string
	var notBefore, notAfter time.Time
	var revoked, superseded *time.Time
	var predecessorActive bool
	var predecessor *string
	err := s.pool.QueryRow(ctx, `SELECT c.id, c.status, k.not_before, k.not_after, k.revoked_at, k.superseded_at, k.predecessor_serial,
			coalesce(p.revoked_at IS NULL, false)
		FROM collector_certificate k JOIN collector c ON c.id = k.collector_id
		LEFT JOIN collector_certificate p ON p.issuer_id = k.issuer_id AND p.serial = k.predecessor_serial
		WHERE k.issuer_id = $1 AND k.serial = $2`, peer.IssuerID, peer.Serial).
		Scan(&collectorID, &status, &notBefore, &notAfter, &revoked, &superseded, &predecessor, &predecessorActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fail(KindUnauthenticated, "unauthenticated")
	}
	if err != nil {
		return "", err
	}
	now := s.now()
	if !certificateUsable(now, notBefore, notAfter, revoked, superseded) {
		return "", fail(KindUnauthenticated, "unauthenticated")
	}
	if status != "active" {
		return "", fail(KindForbidden, "collector_inactive")
	}
	if predecessor != nil && predecessorActive {
		// The successor works, so the renewal overlap ends now.
		if _, err := s.pool.Exec(ctx, `UPDATE collector_certificate SET revoked_at = $3
			WHERE issuer_id = $1 AND serial = $2 AND revoked_at IS NULL`, peer.IssuerID, *predecessor, now); err != nil {
			return "", err
		}
	}
	return collectorID, nil
}

// SetCollectorStatus is ChangeCollectorStatus without a reason or replay flag.
func (s *Store) SetCollectorStatus(ctx context.Context, p Principal, collectorID, status string) error {
	_, err := s.ChangeCollectorStatus(ctx, p, collectorID, status, "operator_request")
	return err
}

// ChangeCollectorStatus suspends, reactivates or revokes a collector with a
// bounded reason code. Revoke is terminal and revokes every certificate.
// Requesting the current status is a no-op reported as replayed.
func (s *Store) ChangeCollectorStatus(ctx context.Context, p Principal, collectorID, status, reason string) (replayed bool, err error) {
	if !contracts.ValidUUID(collectorID) || (status != "active" && status != "suspended" && status != "revoked") || !validCode(reason) {
		return false, fail(KindInvalid, "invalid_request")
	}
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var current string
		err := tx.QueryRow(ctx, `SELECT status FROM collector WHERE id = $1 FOR UPDATE`, collectorID).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return fail(KindNotFound, "collector_not_found")
		}
		if err != nil {
			return err
		}
		if current == status {
			replayed = true
			return nil
		}
		if current == "revoked" {
			return fail(KindConflict, "collector_revoked")
		}
		if _, err := tx.Exec(ctx, `UPDATE collector SET status = $2 WHERE id = $1`, collectorID, status); err != nil {
			return err
		}
		if status == "revoked" {
			if _, err := tx.Exec(ctx, `UPDATE collector_certificate SET revoked_at = $2 WHERE collector_id = $1 AND revoked_at IS NULL`, collectorID, now); err != nil {
				return err
			}
		}
		return auditReason(ctx, tx, now, p, "collector.status."+status, collectorID, OutcomeAllowed, &reason)
	})
	return replayed, err
}

// Heartbeat records collector health. It never implies scan success.
func (s *Store) Heartbeat(ctx context.Context, collectorID string, body []byte) (contracts.Ack, error) {
	hb, _, err := contracts.DecodeHeartbeat(body)
	if err != nil {
		return contracts.Ack{}, err
	}
	if hb.LastScanID != nil {
		var owned bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scan WHERE id = $1 AND collector_id = $2)`, *hb.LastScanID, collectorID).Scan(&owned); err != nil {
			return contracts.Ack{}, err
		}
		if !owned {
			return contracts.Ack{}, fail(KindUnprocessable, "scan_not_owned")
		}
	}
	now := s.now()
	oldest := oldestWaiting(hb, now)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// A heartbeat without the backlog fields, from an older collector,
		// leaves them unknown rather than keeping an earlier report.
		// A heartbeat names a scan only when its run delivered one; one
		// that names none keeps the last scan known.
		if _, err := tx.Exec(ctx, `UPDATE collector SET version = $2, capabilities = $3, spool_bytes = $4, last_heartbeat = $5,
			last_scan_id = coalesce($6, last_scan_id), scans_waiting = $7, oldest_waiting_at = $8, last_error = $9
			WHERE id = $1`, collectorID, hb.Version, hb.Capabilities, hb.SpoolBytes, now, hb.LastScanID,
			hb.ScansWaiting, oldest, hb.LastError); err != nil {
			return err
		}
		return recordDrops(ctx, tx, collectorID, hb.ScansDropped, now)
	})
	return contracts.Ack{ResourceID: collectorID}, err
}

// oldestWaiting is when the host's oldest waiting scan was saved. A time
// ahead of the server's, from a host whose clock runs fast, is taken as
// now, so the scan never reads as waiting for a negative time.
func oldestWaiting(hb contracts.Heartbeat, now time.Time) *time.Time {
	if hb.OldestWaitingAt == nil {
		return nil
	}
	// DecodeHeartbeat has parsed it the same way.
	t, _ := time.Parse(time.RFC3339Nano, *hb.OldestWaitingAt)
	if t.After(now) {
		t = now
	}
	return &t
}

// recordDrops keeps the scans a heartbeat reports dropped, by reason, and
// forgets the collector's reports older than the window they are shown for.
func recordDrops(ctx context.Context, tx pgx.Tx, collectorID string, dr *contracts.DroppedScans, now time.Time) error {
	if dr == nil || dr.Count == 0 {
		return nil
	}
	by := map[string]int{}
	for _, r := range dr.Reasons {
		by[r]++
	}
	if _, err := tx.Exec(ctx, `INSERT INTO collector_drop (collector_id, reported_at, dropped, expired, damaged, refused)
		VALUES ($1, $2, $3, $4, $5, $6)`, collectorID, now, dr.Count, by[contracts.DropExpired], by[contracts.DropDamaged],
		by[contracts.DropRefused]); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM collector_drop WHERE collector_id = $1 AND reported_at <= $2`,
		collectorID, now.Add(-collectorhealth.DropWindow))
	return err
}

// ---------------------------------------------------------------------------
// Scan ingestion

// replay looks up a prior receipt for the same operation identity. A match
// with the same canonical digest is replayed; different content conflicts.
func replay(ctx context.Context, tx pgx.Tx, collectorID, operation, key string, digest [32]byte) (*contracts.Ack, error) {
	var stored []byte
	var resourceID string
	err := tx.QueryRow(ctx, `SELECT request_digest, resource_id FROM ingest_receipt
		WHERE collector_id = $1 AND operation = $2 AND resource_key = $3`, collectorID, operation, key).Scan(&stored, &resourceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if string(stored) != string(digest[:]) {
		return nil, fail(KindConflict, "operation_identity_reused")
	}
	return &contracts.Ack{ResourceID: resourceID, Replayed: true}, nil
}

func record(ctx context.Context, tx pgx.Tx, collectorID, operation, key string, digest [32]byte, resourceID string, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO ingest_receipt (collector_id, operation, resource_key, request_digest, resource_id, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, collectorID, operation, key, digest[:], resourceID, now)
	return err
}

// StartScan opens a scan for an assigned asset's active scope revision and
// assigns the next generation for that asset and scope.
//
//nolint:gocognit // one transaction whose checks must run in this order under its locks.
func (s *Store) StartScan(ctx context.Context, collectorID, scanID string, body []byte) (contracts.Ack, error) {
	if !contracts.ValidUUID(scanID) {
		return contracts.Ack{}, fail(KindInvalid, "invalid_request")
	}
	start, decoded, err := contracts.DecodeScanStart(body)
	if err != nil {
		return contracts.Ack{}, err
	}
	startedAt, _ := time.Parse(time.RFC3339Nano, start.StartedAt)
	now := s.now()
	var ack contracts.Ack
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, scanID); err != nil {
			return err
		}
		if prior, err := replay(ctx, tx, collectorID, "scan.start", scanID, decoded.Digest); err != nil || prior != nil {
			if prior != nil {
				ack = *prior
			}
			return err
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scan WHERE id = $1)`, scanID).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return fail(KindConflict, "scan_id_in_use")
		}
		var kind string
		err := tx.QueryRow(ctx, `SELECT a.kind FROM collector_assignment g JOIN asset a ON a.id = g.asset_id
			WHERE g.collector_id = $1 AND g.asset_id = $2 AND a.status = 'expected'
			  AND g.valid_from <= $3 AND (g.valid_until IS NULL OR g.valid_until > $3)
			FOR SHARE OF g, a`, collectorID, start.AssetID, now).Scan(&kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return fail(KindForbidden, "asset_not_assigned")
		}
		if err != nil {
			return err
		}
		if (kind == "host") != (start.Source == "host") {
			return fail(KindUnprocessable, "source_mismatch")
		}
		var active bool
		err = tx.QueryRow(ctx, `SELECT active FROM expected_scope WHERE asset_id = $1 AND scope_id = $2 AND revision = $3`,
			start.AssetID, start.ScopeID, start.Revision).Scan(&active)
		if errors.Is(err, pgx.ErrNoRows) {
			return fail(KindNotFound, "scope_not_found")
		}
		if err != nil {
			return err
		}
		if !active {
			return fail(KindConflict, "scope_revision_inactive")
		}
		var generation int64
		if err := tx.QueryRow(ctx, `INSERT INTO scope_generation (asset_id, scope_id, last_generation) VALUES ($1, $2, 1)
			ON CONFLICT (asset_id, scope_id) DO UPDATE SET last_generation = scope_generation.last_generation + 1
			RETURNING last_generation`, start.AssetID, start.ScopeID).Scan(&generation); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO scan (id, collector_id, asset_id, scope_id, revision, generation, mode, source,
			contract_version, commit_id, started_at, received_at, state)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'open')`,
			scanID, collectorID, start.AssetID, start.ScopeID, start.Revision, generation, start.Mode, start.Source,
			start.ContractVersion, start.Commit, startedAt, now); err != nil {
			return err
		}
		ack = contracts.Ack{ResourceID: scanID}
		return record(ctx, tx, collectorID, "scan.start", scanID, decoded.Digest, scanID, now)
	})
	return ack, err
}

type openScan struct {
	assetID, scopeID, source, state string
	revision                        int64
	receivedAt                      time.Time
}

// lockScan locks a scan owned by the collector. Scans owned by others are
// reported as not found.
func lockScan(ctx context.Context, tx pgx.Tx, collectorID, scanID string) (openScan, error) {
	var sc openScan
	var owner string
	err := tx.QueryRow(ctx, `SELECT collector_id, asset_id, scope_id, revision, source, state, received_at FROM scan WHERE id = $1 FOR UPDATE`,
		scanID).Scan(&owner, &sc.assetID, &sc.scopeID, &sc.revision, &sc.source, &sc.state, &sc.receivedAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && owner != collectorID) {
		return sc, fail(KindNotFound, "scan_not_found")
	}
	return sc, err
}

// checkAssigned allows a write to an open scan only while one continuous
// assignment has covered it since it was opened: a scan keeps no right to
// write once that assignment expires or ends, or the asset is retired, and
// a later assignment does not revive it. The share locks make a concurrent
// unassignment or retirement wait for this transaction, or this one see it.
func checkAssigned(ctx context.Context, tx pgx.Tx, collectorID string, sc openScan, now time.Time) error {
	var assigned bool
	err := tx.QueryRow(ctx, `SELECT true FROM collector_assignment g JOIN asset a ON a.id = g.asset_id
		WHERE g.collector_id = $1 AND g.asset_id = $2 AND a.status = 'expected'
		  AND g.valid_from <= $3 AND (g.valid_until IS NULL OR g.valid_until > $4)
		FOR SHARE OF g, a`, collectorID, sc.assetID, sc.receivedAt, now).Scan(&assigned)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(KindForbidden, "asset_not_assigned")
	}
	return err
}

func checkOpen(state string) error {
	switch state {
	case "sealed":
		return fail(KindConflict, "scan_sealed")
	case "expired":
		return fail(KindGone, "scan_expired")
	}
	return nil
}

// PutBatch stages one numbered batch of immutable observations.
//
//nolint:gocognit // one transaction whose checks must run in this order under its locks.
func (s *Store) PutBatch(ctx context.Context, collectorID, scanID string, sequence int, body []byte) (contracts.Ack, error) {
	if !contracts.ValidUUID(scanID) || sequence < 0 || sequence > contracts.MaxBatchSequence {
		return contracts.Ack{}, fail(KindInvalid, "invalid_request")
	}
	batch, decoded, err := contracts.DecodeBatch(body)
	if err != nil {
		return contracts.Ack{}, err
	}
	now := s.now()
	key := fmt.Sprintf("%s/%d", scanID, sequence)
	var ack contracts.Ack
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		sc, err := lockScan(ctx, tx, collectorID, scanID)
		if err != nil {
			return err
		}
		if prior, err := replay(ctx, tx, collectorID, "scan.batch", key, decoded.Digest); err != nil || prior != nil {
			if prior != nil {
				ack = *prior
			}
			return err
		}
		if err := checkOpen(sc.state); err != nil {
			return err
		}
		if err := checkAssigned(ctx, tx, collectorID, sc, now); err != nil {
			return err
		}
		n := len(batch.Observations)
		var (
			ordinals                                                       = make([]int32, n)
			kinds, locators, detectors, versions, sources, evidence, confs = make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
			lines, keyBits                                                 = make([]*int64, n), make([]*int64, n)
			algorithms, purposes, curves, libraries, libraryVersions       = make([]*string, n), make([]*string, n), make([]*string, n), make([]*string, n), make([]*string, n)
			observedAt                                                     = make([]time.Time, n)
		)
		for i, o := range batch.Observations {
			if o.Source != sc.source {
				return fail(KindUnprocessable, "source_mismatch")
			}
			observedAt[i], _ = time.Parse(time.RFC3339Nano, o.ObservedAt)
			ordinals[i] = int32(i)
			kinds[i], locators[i], detectors[i], versions[i] = o.ArtifactKind, o.Locator, o.Detector, o.DetectorVersion
			sources[i], evidence[i], confs[i] = o.Source, o.EvidenceType, o.Confidence
			lines[i], keyBits[i] = o.Line, o.KeyBits
			algorithms[i], purposes[i], curves[i], libraries[i], libraryVersions[i] = o.Algorithm, o.Purpose, o.Curve, o.Library, o.LibraryVersion
		}
		if _, err := tx.Exec(ctx, `INSERT INTO scan_batch (scan_id, sequence, digest, observation_count, accepted_at) VALUES ($1, $2, $3, $4, $5)`,
			scanID, sequence, decoded.Digest[:], n, now); err != nil {
			return err
		}
		if n > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO artifact (id, asset_id, kind, stable_locator, created_at)
				SELECT gen_random_uuid(), $1, k, l, $4 FROM (SELECT DISTINCT k, l FROM unnest($2::text[], $3::text[]) AS u(k, l)) d
				ON CONFLICT (asset_id, kind, stable_locator) DO NOTHING`, sc.assetID, kinds, locators, now); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO observation (id, scan_id, asset_id, sequence, item_ordinal, artifact_id, detector, detector_version,
				source, evidence_type, confidence, line, algorithm, purpose, key_bits, curve, library, library_version, observed_at)
				SELECT gen_random_uuid(), $1, $2, $3, u.ord, a.id, u.det, u.ver, u.src, u.ev, u.conf, u.line, u.alg, u.purp, u.bits, u.curve, u.lib, u.libver, u.obs
				FROM unnest($4::int[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[],
				            $12::bigint[], $13::text[], $14::text[], $15::bigint[], $16::text[], $17::text[], $18::text[], $19::timestamptz[])
				     AS u(ord, kind, loc, det, ver, src, ev, conf, line, alg, purp, bits, curve, lib, libver, obs)
				JOIN artifact a ON a.asset_id = $2 AND a.kind = u.kind AND a.stable_locator = u.loc`,
				scanID, sc.assetID, sequence, ordinals, kinds, locators, detectors, versions, sources, evidence, confs,
				lines, algorithms, purposes, keyBits, curves, libraries, libraryVersions, observedAt); err != nil {
				return err
			}
		}
		ack = contracts.Ack{ResourceID: scanID}
		return record(ctx, tx, collectorID, "scan.batch", key, decoded.Digest, scanID, now)
	})
	return ack, err
}

// FinalizeScan checks batch contiguity and coverage against the expected
// scope, seals the scan and schedules projection in one transaction.
//
//nolint:gocognit // one transaction whose checks must run in this order under its locks.
func (s *Store) FinalizeScan(ctx context.Context, collectorID, scanID string, body []byte) (contracts.Ack, error) {
	if !contracts.ValidUUID(scanID) {
		return contracts.Ack{}, fail(KindInvalid, "invalid_request")
	}
	fin, decoded, err := contracts.DecodeFinalize(body)
	if err != nil {
		return contracts.Ack{}, err
	}
	finishedAt, _ := time.Parse(time.RFC3339Nano, fin.FinishedAt)
	coverage, err := json.Marshal(fin.Coverage)
	if err != nil {
		return contracts.Ack{}, err
	}
	var note []byte // null unless the collector sent one
	if fin.Note != nil {
		if note, err = json.Marshal(fin.Note); err != nil {
			return contracts.Ack{}, err
		}
	}
	now := s.now()
	var ack contracts.Ack
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		sc, err := lockScan(ctx, tx, collectorID, scanID)
		if err != nil {
			return err
		}
		if prior, err := replay(ctx, tx, collectorID, "scan.finalize", scanID, decoded.Digest); err != nil || prior != nil {
			if prior != nil {
				ack = *prior
			}
			return err
		}
		if err := checkOpen(sc.state); err != nil {
			return err
		}
		if err := checkAssigned(ctx, tx, collectorID, sc, now); err != nil {
			return err
		}
		var count, maxSequence int64
		if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(max(sequence), -1) FROM scan_batch WHERE scan_id = $1`, scanID).Scan(&count, &maxSequence); err != nil {
			return err
		}
		if count != fin.BatchCount || maxSequence != fin.BatchCount-1 {
			return fail(KindConflict, "batch_sequence_incomplete")
		}
		if fin.Outcome == "complete" {
			var expected, folders []string
			if err := tx.QueryRow(ctx, `SELECT detectors, selector_handles FROM expected_scope WHERE asset_id = $1 AND scope_id = $2 AND revision = $3`,
				sc.assetID, sc.scopeID, sc.revision).Scan(&expected, &folders); err != nil {
				return err
			}
			if fin.Note != nil && !noteCovers(fin.Note, expected, folders) {
				return fail(KindUnprocessable, "coverage_incomplete")
			}
			for _, detector := range expected {
				if !slices.ContainsFunc(fin.Coverage, func(u contracts.CoverageUnit) bool { return u.Detector == detector }) {
					return fail(KindUnprocessable, "coverage_incomplete")
				}
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE scan SET state = 'sealed', outcome = $2, batch_count = $3, finished_at = $4, sealed_at = $5,
			coverage = $6, omissions = $7, note = $8 WHERE id = $1`, scanID, fin.Outcome, fin.BatchCount, finishedAt, now, coverage, fin.Omissions, note); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO job (id, kind, dedupe_key, state, next_attempt_at, created_at)
			VALUES ($1, 'project_scan', $2, 'pending', $3, $3) ON CONFLICT (kind, dedupe_key) DO NOTHING`, newUUID(), scanID, now); err != nil {
			return err
		}
		if err := audit(ctx, tx, now, Principal{Kind: "collector", ID: collectorID}, "scan.seal."+fin.Outcome, scanID, OutcomeAllowed); err != nil {
			return err
		}
		ack = contracts.Ack{ResourceID: scanID}
		return record(ctx, tx, collectorID, "scan.finalize", scanID, decoded.Digest, scanID, now)
	})
	return ack, err
}

// noteCovers reports whether a note accounts for every folder and detector
// its scope asked for.
func noteCovers(n *contracts.ScanNote, detectors, folders []string) bool {
	for _, folder := range folders {
		if !slices.ContainsFunc(n.Folders, func(f contracts.NoteFolder) bool { return f.Name == folder }) {
			return false
		}
	}
	for _, detector := range detectors {
		if !slices.ContainsFunc(n.Detectors, func(d contracts.NoteDetector) bool { return d.Detector == detector }) {
			return false
		}
	}
	return true
}

// ExpireOpenScans marks scans left open beyond OpenScanTTL as expired. An
// expired scan cannot be sealed and never reconciles findings.
func (s *Store) ExpireOpenScans(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE scan SET state = 'expired' WHERE state = 'open' AND received_at <= $1`, s.now().Add(-OpenScanTTL))
	return tag.RowsAffected(), err
}

func validCode(s string) bool { return contracts.ValidToken(s) }

// validCodes accepts a non-nil list of at most 100 tokens.
func validCodes(list []string) bool {
	if list == nil || len(list) > 100 {
		return false
	}
	for _, s := range list {
		if !validCode(s) {
			return false
		}
	}
	return true
}
