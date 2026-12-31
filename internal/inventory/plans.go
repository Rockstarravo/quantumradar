package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

// PlanID names a plan for one scope revision. It is derived, not stored,
// so the same revision always has the same plan ID.
func PlanID(assetID, scopeID string, revision int64) string {
	sum := sha256.Sum256([]byte("qr-plan-v1\x00" + assetID + "\x00" + scopeID + "\x00" + strconv.FormatInt(revision, 10)))
	b := sum[:16]
	b[6] = b[6]&0x0f | 0x80 // version 8: application-defined
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// RequestScan makes an existing plan due on the next authenticated poll.
// Repeated clicks coalesce. The collector still enforces its local policy.
func (s *Store) RequestScan(ctx context.Context, p Principal, assetID, scopeID string) error {
	if !contracts.ValidUUID(assetID) || !contracts.ValidUUID(scopeID) {
		return fail(KindInvalid, "invalid_request")
	}
	now := s.now()
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE expected_scope e SET requested_at = $3
			FROM asset a WHERE a.id = e.asset_id AND a.kind = 'host' AND a.status = 'expected'
			AND e.asset_id = $1 AND e.scope_id = $2 AND e.active`, assetID, scopeID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fail(KindNotFound, "asset_not_found")
		}
		return audit(ctx, tx, now, p, "scan.request", assetID+":"+scopeID, OutcomeAllowed)
	})
}

// ListPlans derives the collector's plans: one full scan of each active
// scope revision of every host asset it is currently assigned to. A plan
// is due immediately on creation. Fixed intervals use the creation time
// or a UTC daily anchor so extra scans do not shift subsequent slots.
// Legacy scopes retain their rolling half-freshness rule. A complete or
// partial scan counts for the schedule; a failed or unfinished one does
// not. A partial scan still never confirms that something was removed.
func (s *Store) ListPlans(ctx context.Context, collectorID string) ([]contracts.Plan, error) {
	if !contracts.ValidUUID(collectorID) {
		return nil, fail(KindUnauthenticated, "unauthenticated")
	}
	rows, err := s.pool.Query(ctx, `
		SELECT p.asset_id::text, p.scope_id::text, p.revision, p.selector_handles, p.detectors, p.not_before
		FROM (
			SELECT e.asset_id, e.scope_id, e.revision, e.selector_handles, e.detectors,
			       CASE
			         WHEN last_scan.done IS NULL THEN e.created_at
			         WHEN e.requested_at > last_scan.done THEN e.requested_at
			         WHEN e.scan_hours = 0 THEN last_scan.done + e.freshness_hours * interval '30 minutes'
			         ELSE date_bin(make_interval(hours => e.scan_hours), last_scan.done,
			              CASE WHEN e.daily_utc = '' THEN e.created_at
			                   ELSE (date '2000-01-01' + e.daily_utc::time) AT TIME ZONE 'UTC' END)
			              + make_interval(hours => e.scan_hours)
			       END AS not_before
			FROM collector_assignment g
			JOIN asset a ON a.id = g.asset_id AND a.status = 'expected' AND a.kind = 'host'
			JOIN expected_scope e ON e.asset_id = g.asset_id AND e.active
			CROSS JOIN LATERAL (
				SELECT max(c.sealed_at) AS done FROM scan c
				WHERE c.asset_id = e.asset_id AND c.scope_id = e.scope_id AND c.revision = e.revision
				  AND c.state = 'sealed' AND c.outcome IN ('complete', 'partial') AND c.mode = 'full'
			) last_scan
			WHERE g.collector_id = $1 AND g.valid_from <= $2 AND (g.valid_until IS NULL OR g.valid_until > $2)
		) p
		ORDER BY p.not_before, p.asset_id, p.scope_id
		LIMIT $3`, collectorID, s.now(), contracts.MaxPlans)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	plans := []contracts.Plan{}
	for rows.Next() {
		var (
			p         contracts.Plan
			notBefore time.Time
		)
		if err := rows.Scan(&p.AssetID, &p.ScopeID, &p.Revision, &p.SelectorHandles, &p.Detectors, &notBefore); err != nil {
			return nil, err
		}
		p.PlanID = PlanID(p.AssetID, p.ScopeID, p.Revision)
		p.Mode = "full"
		p.NotBefore = timestamp(notBefore)
		plans = append(plans, p)
	}
	return plans, rows.Err()
}
