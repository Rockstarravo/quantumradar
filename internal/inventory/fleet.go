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

// EnrollmentStatus is where one enrollment stands, for a console that waits
// for its collector. It never carries the authorization.
type EnrollmentStatus struct {
	ID string `json:"enrollmentId"`
	// State is waiting, enrolled, expired or revoked.
	State     string `json:"state"`
	ExpiresAt string `json:"expiresAt"`
	// CollectorID is the collector that used it, once enrolled. Enrolling
	// also assigns that collector to the asset.
	CollectorID *string `json:"collectorId"`
}

// GetEnrollment reports one enrollment of an asset.
func (s *Store) GetEnrollment(ctx context.Context, assetID, enrollmentID string) (EnrollmentStatus, error) {
	if !contracts.ValidUUID(assetID) || !contracts.ValidUUID(enrollmentID) {
		return EnrollmentStatus{}, fail(KindNotFound, "enrollment_not_found")
	}
	var expires time.Time
	var consumed, revoked *time.Time
	out := EnrollmentStatus{ID: enrollmentID}
	err := s.pool.QueryRow(ctx, `SELECT expires_at, consumed_at, revoked_at, collector_id::text FROM enrollment WHERE id = $1 AND asset_id = $2`,
		enrollmentID, assetID).Scan(&expires, &consumed, &revoked, &out.CollectorID)
	if errors.Is(err, pgx.ErrNoRows) {
		return EnrollmentStatus{}, fail(KindNotFound, "enrollment_not_found")
	}
	if err != nil {
		return EnrollmentStatus{}, err
	}
	out.ExpiresAt = expires.UTC().Format(time.RFC3339)
	switch {
	case revoked != nil:
		out.State = "revoked"
	case consumed != nil:
		out.State = "enrolled"
	case !s.now().Before(expires):
		out.State = "expired"
	default:
		out.State = "waiting"
	}
	return out, nil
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
	// Assets are the hosts and repositories the collector is assigned to
	// now, by name, at most MaxAssetChildren of them.
	Assets          []CollectorAsset `json:"assets"`
	AssetsTruncated bool             `json:"assetsTruncated"`
}

// CollectorAsset is an asset a collector is assigned to, until ExpiresAt or
// with no end when it is nil.
type CollectorAsset struct {
	AssetID   string  `json:"assetId"`
	Name      string  `json:"name"`
	ExpiresAt *string `json:"expiresAt"`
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
		b, err := cursorBytes(cursor)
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
		c.Assets = []CollectorAsset{}
		page.Items = append(page.Items, c)
	}
	if err := rows.Err(); err != nil {
		return CollectorPage{}, err
	}
	rows.Close()
	if err := s.collectorAssets(ctx, page.Items); err != nil {
		return CollectorPage{}, err
	}
	return page, nil
}

// collectorAssets adds each collector's assignments in force, by asset
// name, reading one more than the bound to tell whether any were left out.
func (s *Store) collectorAssets(ctx context.Context, items []Collector) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, len(items))
	byID := make(map[string]*Collector, len(items))
	for i := range items {
		ids[i] = items[i].ID
		byID[items[i].ID] = &items[i]
	}
	// The bound keeps the first assets by name, the order they are shown in.
	rows, err := s.pool.Query(ctx, `SELECT collector_id::text, asset_id::text, name, valid_until
		FROM (SELECT c.collector_id, c.asset_id, h.display_handle AS name, c.valid_until,
		             row_number() OVER (PARTITION BY c.collector_id ORDER BY h.display_handle, c.asset_id) AS n
		      FROM collector_assignment c JOIN asset h ON h.id = c.asset_id
		      WHERE c.collector_id = ANY($1::uuid[]) AND (c.valid_until IS NULL OR c.valid_until > $3)) x
		WHERE n <= $2 ORDER BY collector_id, name, asset_id`, ids, MaxAssetChildren+1, s.now())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var collectorID string
		var as CollectorAsset
		var until *time.Time
		if err := rows.Scan(&collectorID, &as.AssetID, &as.Name, &until); err != nil {
			return err
		}
		c := byID[collectorID]
		if len(c.Assets) == MaxAssetChildren {
			c.AssetsTruncated = true
			continue
		}
		if until != nil {
			u := timestamp(*until)
			as.ExpiresAt = &u
		}
		c.Assets = append(c.Assets, as)
	}
	return rows.Err()
}

// MaxAssetChildren bounds how many active scopes and assignments one listed
// asset carries; the rest are reported only as truncated.
const MaxAssetChildren = 100

// Asset is one registered asset as reported to operators, with its active
// scope revisions and its collectors whose assignment is in force.
type Asset struct {
	ID                  string            `json:"id"`
	Kind                string            `json:"kind"`
	Namespace           string            `json:"namespace"`
	ExternalIdentity    string            `json:"externalIdentity"`
	DisplayHandle       string            `json:"displayHandle"`
	Status              string            `json:"status"`
	CreatedAt           string            `json:"createdAt"`
	RetiredAt           *string           `json:"retiredAt"`
	Scopes              []AssetScope      `json:"scopes"`
	ScopesTruncated     bool              `json:"scopesTruncated"`
	Collectors          []AssetAssignment `json:"collectors"`
	CollectorsTruncated bool              `json:"collectorsTruncated"`
	// Context is what operators have said about the host, for ranking its
	// findings. Revision 0 means nobody has set it.
	Context HostContext `json:"context"`
}

// AssetScope is the active revision of one of an asset's scopes.
type AssetScope struct {
	ScopeID         string   `json:"scopeId"`
	Revision        int64    `json:"revision"`
	SelectorHandles []string `json:"selectorHandles"`
	Detectors       []string `json:"detectors"`
	FreshnessHours  int      `json:"freshnessHours"`
	Origin          string   `json:"origin"`
}

// AssetAssignment is a collector assigned to an asset, until ExpiresAt or
// with no end when it is nil.
type AssetAssignment struct {
	CollectorID string  `json:"collectorId"`
	ExpiresAt   *string `json:"expiresAt"`
}

// AssetPage is one keyset page of assets in ID order.
type AssetPage struct {
	Items      []Asset `json:"items"`
	NextCursor *string `json:"nextCursor"`
}

// ListAssets returns assets in ID order, starting after cursor. Each carries
// at most MaxAssetChildren active scopes, in scope ID order, and as many
// assignments in force, in collector ID order.
//
//nolint:gocognit // builds one keyset-paginated query; each filter adds one clause.
func (s *Store) ListAssets(ctx context.Context, cursor string, limit int) (AssetPage, error) {
	if limit < 1 || limit > MaxPageSize {
		return AssetPage{}, fail(KindInvalid, "invalid_limit")
	}
	const cols = `SELECT id::text, kind, namespace, external_identity, display_handle, status, created_at, retired_at,
		context_sensitivity, context_confidentiality_years, context_exposure, context_criticality, context_revision FROM asset`
	query := cols + ` ORDER BY id LIMIT $1`
	args := []any{limit + 1}
	if cursor != "" {
		b, err := cursorBytes(cursor)
		if err != nil || len(b) != 16 {
			return AssetPage{}, fail(KindInvalid, "invalid_cursor")
		}
		query = cols + ` WHERE id > $2::uuid ORDER BY id LIMIT $1`
		args = append(args, uuidString(b))
	}
	page := AssetPage{Items: []Asset{}}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var a Asset
			var created time.Time
			var retired *time.Time
			if err := rows.Scan(&a.ID, &a.Kind, &a.Namespace, &a.ExternalIdentity, &a.DisplayHandle, &a.Status, &created, &retired,
				&a.Context.Sensitivity, &a.Context.ConfidentialityYears, &a.Context.Exposure, &a.Context.Criticality, &a.Context.Revision); err != nil {
				rows.Close()
				return err
			}
			if len(page.Items) == limit {
				next := base64.RawURLEncoding.EncodeToString(uuidBytes(page.Items[limit-1].ID))
				page.NextCursor = &next
				break
			}
			a.CreatedAt = timestamp(created)
			if retired != nil {
				r := timestamp(*retired)
				a.RetiredAt = &r
			}
			a.Scopes, a.Collectors = []AssetScope{}, []AssetAssignment{}
			page.Items = append(page.Items, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil || len(page.Items) == 0 {
			return err
		}
		byID := make(map[string]*Asset, len(page.Items))
		ids := make([]string, len(page.Items))
		for i := range page.Items {
			byID[page.Items[i].ID] = &page.Items[i]
			ids[i] = page.Items[i].ID
		}
		if err := s.assetScopes(ctx, tx, ids, byID); err != nil {
			return err
		}
		return s.assetAssignments(ctx, tx, ids, byID)
	})
	if err != nil {
		return AssetPage{}, err
	}
	return page, nil
}

// assetScopes adds each asset's active scopes, reading one more than the
// bound to tell whether any were left out.
func (s *Store) assetScopes(ctx context.Context, tx pgx.Tx, ids []string, byID map[string]*Asset) error {
	rows, err := tx.Query(ctx, `SELECT asset_id::text, scope_id::text, revision, selector_handles, detectors, freshness_hours, origin
		FROM (SELECT *, row_number() OVER (PARTITION BY asset_id ORDER BY scope_id) AS n
		      FROM expected_scope WHERE active AND asset_id = ANY($1::uuid[])) s
		WHERE n <= $2 ORDER BY asset_id, scope_id`, ids, MaxAssetChildren+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var assetID string
		var sc AssetScope
		if err := rows.Scan(&assetID, &sc.ScopeID, &sc.Revision, &sc.SelectorHandles, &sc.Detectors, &sc.FreshnessHours, &sc.Origin); err != nil {
			return err
		}
		a := byID[assetID]
		if len(a.Scopes) == MaxAssetChildren {
			a.ScopesTruncated = true
			continue
		}
		a.Scopes = append(a.Scopes, sc)
	}
	return rows.Err()
}

// assetAssignments adds each asset's assignments in force, reading one
// more than the bound to tell whether any were left out.
func (s *Store) assetAssignments(ctx context.Context, tx pgx.Tx, ids []string, byID map[string]*Asset) error {
	rows, err := tx.Query(ctx, `SELECT asset_id::text, collector_id::text, valid_until
		FROM (SELECT *, row_number() OVER (PARTITION BY asset_id ORDER BY collector_id) AS n
		      FROM collector_assignment WHERE asset_id = ANY($1::uuid[]) AND (valid_until IS NULL OR valid_until > $3)) c
		WHERE n <= $2 ORDER BY asset_id, collector_id`, ids, MaxAssetChildren+1, s.now())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var assetID string
		var as AssetAssignment
		var until *time.Time
		if err := rows.Scan(&assetID, &as.CollectorID, &until); err != nil {
			return err
		}
		a := byID[assetID]
		if len(a.Collectors) == MaxAssetChildren {
			a.CollectorsTruncated = true
			continue
		}
		if until != nil {
			u := timestamp(*until)
			as.ExpiresAt = &u
		}
		a.Collectors = append(a.Collectors, as)
	}
	return rows.Err()
}
