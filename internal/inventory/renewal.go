package inventory

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/identity"
)

// RenewalOverlap bounds how long a superseded certificate keeps working
// after its successor is issued. First use of the successor ends it early.
const RenewalOverlap = time.Hour

// Renew issues a successor certificate to a collector that proves
// possession of its current certificate (the mTLS peer) and presents a CSR
// for a fresh key. Renewal opens at half the certificate's lifetime. A
// retry with the same key returns the same successor; a different key
// conflicts. Suspended, revoked and expired identities cannot renew.
//
//nolint:gocognit // one transaction whose checks must run in this order under its locks.
func (s *Store) Renew(ctx context.Context, peer identity.Peer, body []byte) (contracts.Certificate, error) {
	req, err := contracts.DecodeRenewal(body)
	if err != nil {
		return contracts.Certificate{}, err
	}
	csr, err := identity.ParseCSR(req.CSR)
	if err != nil {
		return contracts.Certificate{}, fail(KindUnprocessable, "csr_rejected")
	}
	keyDigest := identity.PublicKeyDigest(csr)
	now := s.now()
	var out contracts.Certificate
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			collectorID, status string
			notBefore, notAfter time.Time
			revoked, superseded *time.Time
			currentKey          []byte
		)
		err := tx.QueryRow(ctx, `SELECT k.collector_id, c.status, k.not_before, k.not_after, k.revoked_at, k.superseded_at, k.public_key_digest
			FROM collector_certificate k JOIN collector c ON c.id = k.collector_id
			WHERE k.issuer_id = $1 AND k.serial = $2 FOR UPDATE OF k`, peer.IssuerID, peer.Serial).
			Scan(&collectorID, &status, &notBefore, &notAfter, &revoked, &superseded, &currentKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return fail(KindUnauthenticated, "unauthenticated")
		}
		if err != nil {
			return err
		}
		if !certificateUsable(now, notBefore, notAfter, revoked, superseded) {
			return fail(KindUnauthenticated, "unauthenticated")
		}
		if status != "active" {
			return fail(KindForbidden, "collector_inactive")
		}
		if superseded != nil {
			// Already renewed: only an exact retry gets an answer.
			var successorKey []byte
			var chain []string
			var successorNotAfter time.Time
			if err := tx.QueryRow(ctx, `SELECT public_key_digest, chain, not_after FROM collector_certificate
				WHERE issuer_id = $1 AND predecessor_serial = $2`, peer.IssuerID, peer.Serial).
				Scan(&successorKey, &chain, &successorNotAfter); err != nil {
				return err
			}
			if string(successorKey) != string(keyDigest[:]) {
				return fail(KindConflict, "renewal_key_mismatch")
			}
			out = contracts.Certificate{CollectorID: collectorID, CertificateChain: chain, ExpiresAt: successorNotAfter.UTC().Format(time.RFC3339)}
			return nil
		}
		if now.Before(notBefore.Add(notAfter.Sub(notBefore) / 2)) {
			return fail(KindConflict, "renewal_too_early")
		}
		if string(currentKey) == string(keyDigest[:]) {
			return fail(KindUnprocessable, "renewal_key_reused")
		}
		issued, err := s.issuer.Issue(csr, collectorID, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO collector_certificate (issuer_id, serial, collector_id, public_key_digest, not_before, not_after, predecessor_serial, chain)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, issued.IssuerID, issued.Serial, collectorID, issued.PublicKeyDigest[:],
			issued.NotBefore, issued.NotAfter, peer.Serial, issued.Chain); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE collector_certificate SET superseded_at = $3 WHERE issuer_id = $1 AND serial = $2`,
			peer.IssuerID, peer.Serial, now); err != nil {
			return err
		}
		out = contracts.Certificate{CollectorID: collectorID, CertificateChain: issued.Chain, ExpiresAt: issued.NotAfter.Format(time.RFC3339)}
		return audit(ctx, tx, now, Principal{Kind: "collector", ID: collectorID}, "collector.renew", collectorID, OutcomeAllowed)
	})
	return out, err
}

// certificateUsable applies validity, revocation and the renewal overlap.
func certificateUsable(now, notBefore, notAfter time.Time, revoked, superseded *time.Time) bool {
	if revoked != nil || now.Before(notBefore) || !now.Before(notAfter) {
		return false
	}
	return superseded == nil || now.Before(superseded.Add(RenewalOverlap))
}
