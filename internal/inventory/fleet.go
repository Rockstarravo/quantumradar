package inventory

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

// RevokeEnrollment withdraws an unused enrollment authorization of an asset.
// Revoking an already revoked one is a no-op reported as replayed; a consumed
// one cannot be revoked (revoke the collector instead).
func (s *Store) RevokeEnrollment(ctx context.Context, p Principal, assetID, enrollmentID string) (replayed bool, err error) {
	if !contracts.ValidUUID(assetID) || !contracts.ValidUUID(enrollmentID) {
		return false, fail(KindNotFound, "enrollment_not_found")
	}
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var consumed, revoked *time.Time
		err := tx.QueryRow(ctx, `SELECT consumed_at, revoked_at FROM enrollment WHERE id = $1 AND asset_id = $2 FOR UPDATE`,
			enrollmentID, assetID).Scan(&consumed, &revoked)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return fail(KindNotFound, "enrollment_not_found")
		case err != nil:
			return err
		case revoked != nil:
			replayed = true
			return nil
		case consumed != nil:
			return fail(KindConflict, "enrollment_consumed")
		}
		if _, err := tx.Exec(ctx, `UPDATE enrollment SET revoked_at = $2 WHERE id = $1`, enrollmentID, now); err != nil {
			return err
		}
		return audit(ctx, tx, now, p, "enrollment.revoke", enrollmentID, OutcomeAllowed)
	})
	return replayed, err
}

// AssignCollector lets a collector scan an asset until expiresAt, or
// indefinitely when it is nil. The expiry must be in the future. Repeating
// the current active assignment is a no-op reported as replayed.
func (s *Store) AssignCollector(ctx context.Context, p Principal, collectorID, assetID string, expiresAt *time.Time) (replayed bool, err error) {
	if !contracts.ValidUUID(collectorID) || !contracts.ValidUUID(assetID) {
		return false, fail(KindNotFound, "assignment_target_not_found")
	}
	now := s.now()
	if expiresAt != nil {
		// Stored timestamps have microsecond precision; compare like with like.
		t := expiresAt.Truncate(time.Microsecond)
		expiresAt = &t
	}
	if expiresAt != nil && !expiresAt.After(now) {
		return false, fail(KindUnprocessable, "assignment_expiry_past")
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var collectorStatus, assetStatus string
		err := tx.QueryRow(ctx, `SELECT c.status, a.status FROM collector c, asset a WHERE c.id = $1 AND a.id = $2 FOR UPDATE OF c`,
			collectorID, assetID).Scan(&collectorStatus, &assetStatus)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return fail(KindNotFound, "assignment_target_not_found")
		case err != nil:
			return err
		case collectorStatus == "revoked":
			return fail(KindConflict, "collector_revoked")
		case assetStatus != "expected":
			return fail(KindConflict, "asset_retired")
		}
		var validUntil *time.Time
		err = tx.QueryRow(ctx, `SELECT valid_until FROM collector_assignment WHERE collector_id = $1 AND asset_id = $2 FOR UPDATE`,
			collectorID, assetID).Scan(&validUntil)
		active := err == nil && (validUntil == nil || validUntil.After(now))
		switch {
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		case active && sameExpiry(validUntil, expiresAt):
			replayed = true
			return nil
		case active:
			_, err = tx.Exec(ctx, `UPDATE collector_assignment SET valid_until = $3 WHERE collector_id = $1 AND asset_id = $2`,
				collectorID, assetID, expiresAt)
		default: // none, or ended: start a new validity period
			_, err = tx.Exec(ctx, `INSERT INTO collector_assignment (collector_id, asset_id, valid_from, valid_until) VALUES ($1, $2, $3, $4)
				ON CONFLICT (collector_id, asset_id) DO UPDATE SET valid_from = EXCLUDED.valid_from, valid_until = EXCLUDED.valid_until`,
				collectorID, assetID, now, expiresAt)
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, now, p, "assignment.set", collectorID+":"+assetID, OutcomeAllowed)
	})
	return replayed, err
}

func sameExpiry(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// UnassignCollector ends an active assignment now. Ending one that has
// already ended is a no-op reported as replayed.
func (s *Store) UnassignCollector(ctx context.Context, p Principal, collectorID, assetID string) (replayed bool, err error) {
	if !contracts.ValidUUID(collectorID) || !contracts.ValidUUID(assetID) {
		return false, fail(KindNotFound, "assignment_not_found")
	}
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var validUntil *time.Time
		err := tx.QueryRow(ctx, `SELECT valid_until FROM collector_assignment WHERE collector_id = $1 AND asset_id = $2 FOR UPDATE`,
			collectorID, assetID).Scan(&validUntil)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return fail(KindNotFound, "assignment_not_found")
		case err != nil:
			return err
		case validUntil != nil && !validUntil.After(now):
			replayed = true
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE collector_assignment SET valid_until = $3 WHERE collector_id = $1 AND asset_id = $2`,
			collectorID, assetID, now); err != nil {
			return err
		}
		return audit(ctx, tx, now, p, "assignment.end", collectorID+":"+assetID, OutcomeAllowed)
	})
	return replayed, err
}

// Collector is one collector as reported to operators.
type Collector struct {
	ID           string   `json:"id"`
	Status       string   `json:"status"`
	Heartbeat    *string  `json:"heartbeat"`
	Version      string   `json:"version"`
	Capabilities []string `json:"capabilities"`
	LastScanID   *string  `json:"lastScanId"`
}

// CollectorPage is one keyset page of collectors in ID order.
type CollectorPage struct {
	Items      []Collector `json:"items"`
	NextCursor *string     `json:"nextCursor"`
}

// ListCollectors returns collectors in ID order, starting after cursor.
func (s *Store) ListCollectors(ctx context.Context, cursor string, limit int) (CollectorPage, error) {
	if limit < 1 || limit > MaxPageSize {
		return CollectorPage{}, fail(KindInvalid, "invalid_limit")
	}
	const cols = `SELECT id::text, status, last_heartbeat, version, capabilities, last_scan_id::text FROM collector`
	query := cols + ` ORDER BY id LIMIT $1`
	args := []any{limit + 1}
	if cursor != "" {
		b, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		if err != nil || len(b) != 16 {
			return CollectorPage{}, fail(KindInvalid, "invalid_cursor")
		}
		query = cols + ` WHERE id > $2::uuid ORDER BY id LIMIT $1`
		args = append(args, uuidString(b))
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return CollectorPage{}, err
	}
	defer rows.Close()
	page := CollectorPage{Items: []Collector{}}
	for rows.Next() {
		var c Collector
		var heartbeat *time.Time
		if err := rows.Scan(&c.ID, &c.Status, &heartbeat, &c.Version, &c.Capabilities, &c.LastScanID); err != nil {
			return CollectorPage{}, err
		}
		if len(page.Items) == limit {
			next := base64.RawURLEncoding.EncodeToString(uuidBytes(page.Items[limit-1].ID))
			page.NextCursor = &next
			break
		}
		if heartbeat != nil {
			h := timestamp(*heartbeat)
			c.Heartbeat = &h
		}
		if c.Capabilities == nil {
			c.Capabilities = []string{}
		}
		page.Items = append(page.Items, c)
	}
	return page, rows.Err()
}
