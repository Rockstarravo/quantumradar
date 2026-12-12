package inventory

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

// MaxPageSize bounds one page of a listing.
const MaxPageSize = 100

// Finding is one finding as reported to operators.
type Finding struct {
	AssetID       string  `json:"assetId"`
	ScopeID       string  `json:"scopeId"`
	Fingerprint   string  `json:"fingerprint"`
	State         string  `json:"state"`
	LastSeen      string  `json:"lastSeen"`
	ObservationID *string `json:"observationId"`
	// The finding's identity: what was found, by which detector, in what
	// kind of artifact. Identity is the algorithm or library that tells
	// apart several findings in one artifact, or null.
	Detector     string  `json:"detector"`
	EvidenceType string  `json:"evidenceType"`
	ArtifactKind string  `json:"artifactKind"`
	Identity     *string `json:"identity"`
	FirstSeen    string  `json:"firstSeen"`
	// Evidence is the finding's most recent observation, or null once
	// retention has removed it.
	Evidence *FindingEvidence `json:"evidence"`
}

// FindingEvidence holds the sanitized facts of one observation. Unknown
// facts are null; the locator stays opaque and is not repeated here.
type FindingEvidence struct {
	DetectorVersion string  `json:"detectorVersion"`
	Source          string  `json:"source"`
	Confidence      string  `json:"confidence"`
	Line            *int64  `json:"line"`
	Algorithm       *string `json:"algorithm"`
	Purpose         *string `json:"purpose"`
	KeyBits         *int64  `json:"keyBits"`
	Curve           *string `json:"curve"`
	Library         *string `json:"library"`
	LibraryVersion  *string `json:"libraryVersion"`
	ObservedAt      string  `json:"observedAt"`
}

// FindingPage is one keyset page of findings.
type FindingPage struct {
	Items      []Finding `json:"items"`
	NextCursor *string   `json:"nextCursor"`
}

// cursorLen is asset UUID, scope UUID and fingerprint, as raw bytes.
const cursorLen = 16 + 16 + 32

func uuidBytes(s string) []byte {
	b, _ := hex.DecodeString(s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:])
	return b
}

func uuidString(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// The cursor is an opaque, fixed-length position. It carries no
// authorization: every page is re-authorized by the caller's role.
func encodeCursor(assetID, scopeID string, fingerprint []byte) string {
	b := make([]byte, 0, cursorLen)
	b = append(append(append(b, uuidBytes(assetID)...), uuidBytes(scopeID)...), fingerprint...)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(c string) (assetID, scopeID string, fingerprint []byte, err error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(c)
	if err != nil || len(b) != cursorLen {
		return "", "", nil, fail(KindInvalid, "invalid_cursor")
	}
	return uuidString(b[0:16]), uuidString(b[16:32]), b[32:], nil
}

func timestamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// ListFindings returns findings in (asset, scope, fingerprint) order,
// starting after cursor when it is non-empty.
func (s *Store) ListFindings(ctx context.Context, cursor string, limit int) (FindingPage, error) {
	if limit < 1 || limit > MaxPageSize {
		return FindingPage{}, fail(KindInvalid, "invalid_limit")
	}
	const columns = `SELECT f.asset_id::text, f.scope_id::text, f.fingerprint, f.status, f.last_seen, f.last_observation_id::text,
		f.detector, f.evidence_type, a.kind, f.identity, f.first_seen,
		o.id IS NOT NULL, coalesce(o.detector_version, ''), coalesce(o.source, ''), coalesce(o.confidence, ''), o.line,
		o.algorithm, o.purpose, o.key_bits, o.curve, o.library, o.library_version, o.observed_at
		FROM finding f JOIN artifact a ON a.id = f.artifact_id LEFT JOIN observation o ON o.id = f.last_observation_id`
	query := columns + ` ORDER BY f.asset_id, f.scope_id, f.fingerprint LIMIT $1`
	args := []any{limit + 1}
	if cursor != "" {
		a, sc, fp, err := decodeCursor(cursor)
		if err != nil {
			return FindingPage{}, err
		}
		query = columns + ` WHERE (f.asset_id, f.scope_id, f.fingerprint) > ($2::uuid, $3::uuid, $4::bytea)
			ORDER BY f.asset_id, f.scope_id, f.fingerprint LIMIT $1`
		args = append(args, a, sc, fp)
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return FindingPage{}, err
	}
	page := FindingPage{Items: []Finding{}}
	var lastFP []byte
	for rows.Next() {
		var (
			f                   Finding
			fp                  []byte
			lastSeen, firstSeen time.Time
			hasEvidence         bool
			e                   FindingEvidence
			keyBits             *int32
			observedAt          *time.Time
		)
		if err := rows.Scan(&f.AssetID, &f.ScopeID, &fp, &f.State, &lastSeen, &f.ObservationID,
			&f.Detector, &f.EvidenceType, &f.ArtifactKind, &f.Identity, &firstSeen,
			&hasEvidence, &e.DetectorVersion, &e.Source, &e.Confidence, &e.Line,
			&e.Algorithm, &e.Purpose, &keyBits, &e.Curve, &e.Library, &e.LibraryVersion, &observedAt); err != nil {
			rows.Close()
			return FindingPage{}, err
		}
		if len(page.Items) == limit {
			last := page.Items[limit-1]
			next := encodeCursor(last.AssetID, last.ScopeID, lastFP)
			page.NextCursor = &next
			break
		}
		f.Fingerprint = hex.EncodeToString(fp)
		f.LastSeen = timestamp(lastSeen)
		f.FirstSeen = timestamp(firstSeen)
		if hasEvidence && observedAt != nil {
			if keyBits != nil {
				bits := int64(*keyBits)
				e.KeyBits = &bits
			}
			e.ObservedAt = timestamp(*observedAt)
			f.Evidence = &e
		}
		page.Items = append(page.Items, f)
		lastFP = fp
	}
	rows.Close()
	return page, rows.Err()
}

// Coverage summarizes active expected scopes. Every scope is counted in
// exactly one of complete, partial, failed, stale and unknown, so those sum
// to expected. Registered counts scopes whose asset has a collector
// assignment valid now, independently of scan results.
type Coverage struct {
	Expected   int64 `json:"expected"`
	Registered int64 `json:"registered"`
	Complete   int64 `json:"complete"`
	Partial    int64 `json:"partial"`
	Failed     int64 `json:"failed"`
	Stale      int64 `json:"stale"`
	Unknown    int64 `json:"unknown"`
	// ProjectionFailed counts sealed scans whose projection failed
	// permanently and that wait for an operator retry.
	ProjectionFailed int64  `json:"projectionFailed"`
	AsOf             string `json:"asOf"`
}

// Coverage classifies each active scope of a non-retired asset by the most
// recent terminal scan of its current revision. Open scans do not count yet;
// a scope whose revision changed is unknown until a scan of the new
// revision ends; a scope whose last result is older than its freshness
// window is stale whatever that result was.
func (s *Store) Coverage(ctx context.Context) (Coverage, error) {
	now := s.now()
	c := Coverage{AsOf: timestamp(now)}
	err := s.pool.QueryRow(ctx, `
		WITH unit AS (
			SELECT e.asset_id, e.freshness_hours, l.state, l.outcome, l.ended_at,
				EXISTS (SELECT 1 FROM collector_assignment ca
					WHERE ca.asset_id = e.asset_id AND ca.valid_from <= $1
					  AND (ca.valid_until IS NULL OR ca.valid_until > $1)) AS registered
			FROM expected_scope e
			JOIN asset a ON a.id = e.asset_id AND a.status = 'expected'
			LEFT JOIN LATERAL (
				SELECT sc.state, sc.outcome, coalesce(sc.sealed_at, sc.received_at) AS ended_at
				FROM scan sc
				WHERE sc.asset_id = e.asset_id AND sc.scope_id = e.scope_id AND sc.revision = e.revision
				  AND sc.state IN ('sealed', 'expired')
				ORDER BY sc.generation DESC LIMIT 1) l ON true
			WHERE e.active
		), class AS (
			SELECT registered, CASE
				WHEN state IS NULL THEN 'unknown'
				WHEN freshness_hours > 0 AND ended_at < $1::timestamptz - make_interval(hours => freshness_hours) THEN 'stale'
				WHEN state = 'expired' OR outcome = 'failed' THEN 'failed'
				WHEN outcome = 'partial' THEN 'partial'
				WHEN outcome = 'complete' THEN 'complete'
				ELSE 'unknown' END AS class
			FROM unit
		)
		SELECT count(*), count(*) FILTER (WHERE registered),
			count(*) FILTER (WHERE class = 'complete'), count(*) FILTER (WHERE class = 'partial'),
			count(*) FILTER (WHERE class = 'failed'), count(*) FILTER (WHERE class = 'stale'),
			count(*) FILTER (WHERE class = 'unknown'),
			-- A projection job exists only for a sealed scan and completes in
			-- the transaction that applies it, so a failed one is unapplied.
			(SELECT count(*) FROM job WHERE kind = $2 AND state = 'failed')
		FROM class`, now, ProjectJob).Scan(&c.Expected, &c.Registered, &c.Complete, &c.Partial, &c.Failed, &c.Stale, &c.Unknown, &c.ProjectionFailed)
	return c, err
}

// ScanStatus is a scan's lifecycle state as reported to operators.
type ScanStatus struct {
	ID          string  `json:"id"`
	AssetID     string  `json:"assetId"`
	State       string  `json:"state"`
	Outcome     *string `json:"outcome"`
	ProjectedAt *string `json:"projectedAt"`
	// Projection is pending, projected or failed for a sealed scan, and
	// null for one that is open or expired.
	Projection *string                  `json:"projection"`
	Coverage   []contracts.CoverageUnit `json:"coverage"`
}

// GetScan returns one scan's status.
func (s *Store) GetScan(ctx context.Context, id string) (ScanStatus, error) {
	if !contracts.ValidUUID(id) {
		return ScanStatus{}, fail(KindNotFound, "scan_not_found")
	}
	var (
		st        ScanStatus
		coverage  []byte
		projected *time.Time
		jobFailed bool
	)
	err := s.pool.QueryRow(ctx, `SELECT id::text, asset_id::text, state, outcome, projected_at, coverage,
			EXISTS (SELECT 1 FROM job j WHERE j.kind = $2 AND j.dedupe_key = $1::text AND j.state = 'failed')
		FROM scan WHERE id = $1::uuid`, id, ProjectJob).
		Scan(&st.ID, &st.AssetID, &st.State, &st.Outcome, &projected, &coverage, &jobFailed)
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanStatus{}, fail(KindNotFound, "scan_not_found")
	}
	if err != nil {
		return ScanStatus{}, err
	}
	if projected != nil {
		p := timestamp(*projected)
		st.ProjectedAt = &p
	}
	if st.State == "sealed" {
		projection := "pending"
		switch {
		case projected != nil:
			projection = "projected"
		case jobFailed:
			projection = "failed"
		}
		st.Projection = &projection
	}
	st.Coverage = []contracts.CoverageUnit{}
	if coverage != nil {
		if err := json.Unmarshal(coverage, &st.Coverage); err != nil {
			return ScanStatus{}, err
		}
	}
	return st, nil
}

// AuditEvent is one audited decision as reported to administrators.
type AuditEvent struct {
	ID          string `json:"id"`
	At          string `json:"at"`
	PrincipalID string `json:"principalId"`
	Action      string `json:"action"`
	TargetID    string `json:"targetId"`
	Outcome     string `json:"outcome"`
	RequestID   string `json:"requestId"`
}

// AuditPage is one newest-first keyset page of audit events.
type AuditPage struct {
	Items      []AuditEvent `json:"items"`
	NextCursor *string      `json:"nextCursor"`
}

// auditCursorLen is the event time in Unix microseconds and the event ID.
const auditCursorLen = 8 + 16

// ListAudit returns audit events newest first, starting after cursor.
func (s *Store) ListAudit(ctx context.Context, cursor string, limit int) (AuditPage, error) {
	if limit < 1 || limit > MaxPageSize {
		return AuditPage{}, fail(KindInvalid, "invalid_limit")
	}
	const cols = `SELECT id::text, at, principal_kind || ':' || principal_id, action, target_id, outcome, request_id::text FROM audit_event`
	query := cols + ` ORDER BY at DESC, id DESC LIMIT $1`
	args := []any{limit + 1}
	if cursor != "" {
		b, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		if err != nil || len(b) != auditCursorLen || b[0]&0x80 != 0 {
			return AuditPage{}, fail(KindInvalid, "invalid_cursor")
		}
		at := time.UnixMicro(int64(binary.BigEndian.Uint64(b[:8]))).UTC() //nolint:gosec // the top bit is checked above.
		query = cols + ` WHERE (at, id) < ($2, $3::uuid) ORDER BY at DESC, id DESC LIMIT $1`
		args = append(args, at, uuidString(b[8:]))
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return AuditPage{}, err
	}
	defer rows.Close()
	page := AuditPage{Items: []AuditEvent{}}
	var lastAt time.Time
	for rows.Next() {
		var e AuditEvent
		var at time.Time
		if err := rows.Scan(&e.ID, &at, &e.PrincipalID, &e.Action, &e.TargetID, &e.Outcome, &e.RequestID); err != nil {
			return AuditPage{}, err
		}
		if len(page.Items) == limit {
			b := binary.BigEndian.AppendUint64(nil, uint64(lastAt.UnixMicro()))
			next := base64.RawURLEncoding.EncodeToString(append(b, uuidBytes(page.Items[limit-1].ID)...))
			page.NextCursor = &next
			break
		}
		e.At = timestamp(at)
		page.Items = append(page.Items, e)
		lastAt = at
	}
	return page, rows.Err()
}
