package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
)

const (
	// ProjectJob is the job kind enqueued when a scan is sealed.
	ProjectJob = "project_scan"
	// projectionLease bounds one projection transaction.
	projectionLease = 2 * time.Minute
	// Waiting on a sealed predecessor is short: its completion pulls the
	// successor forward. Waiting on an open predecessor may last until it
	// expires, so poll that slowly.
	waitSealed = 15 * time.Second
	waitOpen   = 5 * time.Minute
)

// ProjectNext claims and applies one due projection job. It reports whether
// a job was handled, so a worker can drain the queue before sleeping.
func (s *Store) ProjectNext(ctx context.Context, q *jobs.Queue) (bool, error) {
	lease, err := q.Claim(ctx, ProjectJob, projectionLease)
	if err != nil || lease == nil {
		return false, err
	}
	err = s.project(ctx, lease)
	switch {
	case errors.Is(err, jobs.ErrLeaseLost):
		return true, nil // another worker owns it now; nothing was committed
	case err != nil:
		if retryErr := q.Retry(ctx, lease, "projection_error"); retryErr != nil && !errors.Is(retryErr, jobs.ErrLeaseLost) {
			return true, retryErr
		}
		return true, err
	}
	return true, nil
}

// coveredDetectors lists the detectors, with their versions, whose coverage
// in a complete full scan lets an unseen finding be confirmed removed: the
// eligible count is known and every eligible unit was visited. A skipped,
// unsupported, inaccessible or over-budget unit could hold the finding.
func coveredDetectors(raw []byte) (detectors, versions []string, err error) {
	var units []contracts.CoverageUnit
	if err := json.Unmarshal(raw, &units); err != nil {
		return nil, nil, err
	}
	for _, u := range units {
		if u.Eligible != nil && u.Visited == *u.Eligible {
			detectors = append(detectors, u.Detector)
			versions = append(versions, u.DetectorVersion)
		}
	}
	return detectors, versions, nil
}

// project applies one sealed scan to its asset scope's findings in one
// transaction, in strict generation order, fenced by the job lease.
func (s *Store) project(ctx context.Context, lease *jobs.Lease) error {
	now := s.now()
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			assetID, scopeID, mode, state string
			outcome                       *string
			revision, generation          int64
			coverage                      []byte
			sealedAt, projectedAt         *time.Time
		)
		err := tx.QueryRow(ctx, `SELECT asset_id, scope_id, revision, generation, mode, state, outcome, coverage, sealed_at, projected_at
			FROM scan WHERE id = $1`, lease.Key).Scan(&assetID, &scopeID, &revision, &generation, &mode, &state, &outcome, &coverage, &sealedAt, &projectedAt)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (state != "sealed" || projectedAt != nil)) {
			return lease.Complete(ctx, tx)
		}
		if err != nil {
			return err
		}

		// Serialize projection per asset scope and enforce generation order.
		if _, err := tx.Exec(ctx, `INSERT INTO projection_cursor (asset_id, scope_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, assetID, scopeID); err != nil {
			return err
		}
		var cursor int64
		if err := tx.QueryRow(ctx, `SELECT last_generation FROM projection_cursor WHERE asset_id = $1 AND scope_id = $2 FOR UPDATE`,
			assetID, scopeID).Scan(&cursor); err != nil {
			return err
		}
		if generation <= cursor {
			// Late historical input: keep it as diagnostics, never rewrite newer state.
			if _, err := tx.Exec(ctx, `UPDATE scan SET projected_at = $2 WHERE id = $1`, lease.Key, now); err != nil {
				return err
			}
			return lease.Complete(ctx, tx)
		}
		var openBefore, sealedBefore bool
		if err := tx.QueryRow(ctx, `SELECT
				coalesce(bool_or(state = 'open'), false),
				coalesce(bool_or(state = 'sealed' AND projected_at IS NULL), false)
			FROM scan WHERE asset_id = $1 AND scope_id = $2 AND generation > $3 AND generation < $4`,
			assetID, scopeID, cursor, generation).Scan(&openBefore, &sealedBefore); err != nil {
			return err
		}
		// Defer under the cursor lock: a predecessor that commits after us is
		// then guaranteed to see this job pending and pull it forward.
		if sealedBefore {
			return lease.DeferTx(ctx, tx, now.Add(waitSealed), "awaiting_predecessor")
		}
		if openBefore {
			return lease.DeferTx(ctx, tx, now.Add(waitOpen), "awaiting_open_predecessor")
		}

		// Positive evidence: every sealed outcome contributes its sightings.
		if _, err := tx.Exec(ctx, `
			WITH sighting AS (
				SELECT DISTINCT ON (h.fp) h.fp, h.fd, o.id AS observation_id, o.artifact_id, o.detector, o.evidence_type, x.identity
				FROM observation o
				JOIN artifact a ON a.id = o.artifact_id
				CROSS JOIN LATERAL (SELECT CASE
					WHEN a.kind IN ('package', 'library', 'manifest') THEN o.library
					WHEN a.kind IN ('config', 'source') THEN coalesce(o.algorithm, o.library)
				END AS identity) x
				CROSS JOIN LATERAL (SELECT
					sha256(convert_to(jsonb_build_array('qr-finding-v1', o.detector, a.kind, a.stable_locator, o.evidence_type, x.identity)::text, 'UTF8')) AS fp,
					sha256(convert_to(jsonb_build_array(o.algorithm, o.purpose, o.key_bits, o.curve, o.library, o.library_version)::text, 'UTF8')) AS fd) h
				WHERE o.scan_id = $1
				ORDER BY h.fp, o.sequence DESC, o.item_ordinal DESC
			)
			INSERT INTO finding AS f (asset_id, scope_id, fingerprint, artifact_id, detector, evidence_type, identity, fact_digest, status,
				first_seen, last_seen, first_observation_id, last_observation_id, last_generation, last_revision, updated_generation)
			SELECT $2, $3, fp, artifact_id, detector, evidence_type, identity, fd, 'new', $4, $4, observation_id, observation_id, $5, $6, $5
			FROM sighting
			ON CONFLICT (asset_id, scope_id, fingerprint) DO UPDATE SET
				status = CASE
					WHEN f.status = 'confirmed_removed' THEN 'new'
					WHEN f.fact_digest <> EXCLUDED.fact_digest THEN 'changed'
					ELSE 'present' END,
				fact_digest = EXCLUDED.fact_digest,
				last_seen = EXCLUDED.last_seen,
				last_observation_id = EXCLUDED.last_observation_id,
				last_generation = EXCLUDED.last_generation,
				last_revision = EXCLUDED.last_revision,
				updated_generation = EXCLUDED.updated_generation`,
			lease.Key, assetID, scopeID, *sealedAt, generation, revision); err != nil {
			return err
		}

		// Removal is confirmed only by a complete full run of the same scope
		// revision whose coverage for the finding's detector was complete,
		// from the detector version that last saw the finding: another
		// version may identify the same artifact differently.
		if outcome != nil && *outcome == "complete" && mode == "full" {
			detectors, versions, err := coveredDetectors(coverage)
			if err != nil {
				return err
			}
			if len(detectors) > 0 {
				if _, err := tx.Exec(ctx, `UPDATE finding f SET status = 'confirmed_removed', updated_generation = $3
					FROM observation o
					WHERE o.id = f.last_observation_id
					  AND f.asset_id = $1 AND f.scope_id = $2 AND f.status <> 'confirmed_removed'
					  AND f.last_generation < $3 AND f.last_revision = $4
					  AND (o.detector, o.detector_version) IN (SELECT * FROM unnest($5::text[], $6::text[]))`,
					assetID, scopeID, generation, revision, detectors, versions); err != nil {
					return err
				}
			}
		}

		if _, err := tx.Exec(ctx, `UPDATE scan SET projected_at = $2 WHERE id = $1`, lease.Key, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE projection_cursor SET last_generation = $3 WHERE asset_id = $1 AND scope_id = $2`,
			assetID, scopeID, generation); err != nil {
			return err
		}
		// Pull the next sealed successor forward instead of waiting out its deferral.
		if _, err := tx.Exec(ctx, `UPDATE job SET next_attempt_at = $4
			WHERE kind = 'project_scan' AND state = 'pending' AND next_attempt_at > $4 AND dedupe_key = (
				SELECT id::text FROM scan WHERE asset_id = $1 AND scope_id = $2 AND generation > $3
				  AND state = 'sealed' AND projected_at IS NULL ORDER BY generation LIMIT 1)`,
			assetID, scopeID, generation, now); err != nil {
			return err
		}
		return lease.Complete(ctx, tx)
	})
}

// MarkStaleFindings marks active findings stale once they have not been
// seen within their scope's freshness window. A freshness of 0 disables it.
// Staleness is time based, so it also covers scopes that stopped scanning.
func (s *Store) MarkStaleFindings(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE finding f SET status = 'stale'
		FROM expected_scope e
		WHERE e.asset_id = f.asset_id AND e.scope_id = f.scope_id AND e.active AND e.freshness_hours > 0
		  AND f.status IN ('new', 'changed', 'present')
		  AND f.last_seen < $1::timestamptz - make_interval(hours => e.freshness_hours)`, s.now())
	return tag.RowsAffected(), err
}
