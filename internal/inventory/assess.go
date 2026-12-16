package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// The policy findings are ranked by. A change of policy or ruleset ranks
// every finding again (RefreshAssessmentBasis).
var rankingPolicy = assessment.PolicyV1()

// MaxAssessBatch bounds one AssessPending call.
const MaxAssessBatch = 1000

// HostContext is what an operator says about a host, as stored. Unset
// facts are unknown, or null for the years.
type HostContext struct {
	Sensitivity          string `json:"sensitivity"`
	ConfidentialityYears *int   `json:"confidentialityYears"`
	Exposure             string `json:"exposure"`
	Criticality          string `json:"criticality"`
	Revision             int64  `json:"revision"`
}

// assessmentContext converts a stored context for the engine.
func (c HostContext) assessmentContext() assessment.HostContext {
	return assessment.HostContext{
		Sensitivity: assessment.Sensitivity(c.Sensitivity), ConfidentialityYears: c.ConfidentialityYears,
		Exposure: assessment.Reach(c.Exposure), Criticality: assessment.Criticality(c.Criticality), Revision: c.Revision,
	}
}

// SetHostContext replaces a host's context, as revision in.Revision, and
// marks its findings for ranking again. The revision must be the next
// one; sending the current revision with the same values is a replay.
func (s *Store) SetHostContext(ctx context.Context, p Principal, assetID string, in HostContext) (replayed bool, err error) {
	// Stored values are explicit: "unknown", not empty.
	if !contracts.ValidUUID(assetID) || in.Revision < 1 || in.Revision > 100000000 ||
		in.Sensitivity == "" || in.Exposure == "" || in.Criticality == "" || in.assessmentContext().Validate() != nil {
		return false, fail(KindInvalid, "invalid_request")
	}
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var cur HostContext
		err := tx.QueryRow(ctx, `SELECT context_sensitivity, context_confidentiality_years, context_exposure, context_criticality, context_revision
			FROM asset WHERE id = $1 FOR UPDATE`, assetID).
			Scan(&cur.Sensitivity, &cur.ConfidentialityYears, &cur.Exposure, &cur.Criticality, &cur.Revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return fail(KindNotFound, "asset_not_found")
		}
		if err != nil {
			return err
		}
		switch {
		case in.Revision == cur.Revision && sameContext(in, cur):
			replayed = true
			return nil
		case in.Revision <= cur.Revision:
			return fail(KindConflict, "context_revision_stale")
		case in.Revision != cur.Revision+1:
			return fail(KindConflict, "context_revision_conflict")
		}
		if _, err := tx.Exec(ctx, `UPDATE asset SET context_sensitivity = $2, context_confidentiality_years = $3,
			context_exposure = $4, context_criticality = $5, context_revision = $6 WHERE id = $1`,
			assetID, in.Sensitivity, in.ConfidentialityYears, in.Exposure, in.Criticality, in.Revision); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE finding SET needs_assessment = true WHERE asset_id = $1 AND NOT needs_assessment`, assetID); err != nil {
			return err
		}
		return audit(ctx, tx, now, p, "asset.context", assetID, OutcomeAllowed)
	})
	return replayed, err
}

func sameContext(a, b HostContext) bool {
	sameYears := (a.ConfidentialityYears == nil) == (b.ConfidentialityYears == nil) &&
		(a.ConfidentialityYears == nil || *a.ConfidentialityYears == *b.ConfidentialityYears)
	return sameYears && a.Sensitivity == b.Sensitivity && a.Exposure == b.Exposure && a.Criticality == b.Criticality
}

// ErrInactiveBasis prevents an incompatible worker from writing stale decisions.
var ErrInactiveBasis = errors.New("worker rules or policy differ from the active assessment basis")

// StartAssessment initializes an empty installation or joins the active
// generation. A bundled upgrade can supersede only a reviewed predecessor.
func (s *Store) StartAssessment(ctx context.Context, rules *knowledge.Ruleset) (bool, error) {
	return s.refreshBasis(ctx, rules, true)
}

// RefreshAssessmentBasis records the rules and policy findings are ranked
// by. When they differ from the stored ones, every finding is marked for
// ranking again. It reports whether they differed.
func (s *Store) RefreshAssessmentBasis(ctx context.Context, rules *knowledge.Ruleset) (changed bool, err error) {
	return s.refreshBasis(ctx, rules, false)
}

func (s *Store) refreshBasis(ctx context.Context, rules *knowledge.Ruleset, startup bool) (changed bool, err error) {
	digest, version := rules.Digest(), rankingPolicy.Version()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// One worker at a time decides; the others then see the new basis.
		if _, err := tx.Exec(ctx, `LOCK TABLE assessment_basis IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		var storedDigest, storedVersion string
		err := tx.QueryRow(ctx, `SELECT ruleset_digest, policy_version FROM assessment_basis`).Scan(&storedDigest, &storedVersion)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil && storedDigest == digest && storedVersion == version {
			return nil
		}
		if startup && err == nil && !bundledUpgrade(storedDigest, storedVersion, digest, version) {
			return ErrInactiveBasis
		}
		changed = true
		if _, err := tx.Exec(ctx, `UPDATE finding SET needs_assessment = true WHERE NOT needs_assessment`); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO assessment_basis (id, ruleset_digest, policy_version) VALUES (true, $1, $2)
			ON CONFLICT (id) DO UPDATE SET ruleset_digest = EXCLUDED.ruleset_digest, policy_version = EXCLUDED.policy_version`,
			digest, version)
		return err
	})
	return changed, err
}

// Explicit transitions keep an older binary from treating a restart as
// authorization to roll back. Update this pair with each bundled release.
func bundledUpgrade(from, oldPolicy, to, newPolicy string) bool {
	const previous = "sha256:e120752a412b8aea53c1d35fde9f5071fbd8cbb4824e291c9856ded3081615a9"
	const current = "sha256:803f25ff53e1dc7c0669b5e47ec00005790a3d552dc351e46fbc49254b5e2587"
	return from == previous && to == current && oldPolicy == "1" && newPolicy == "1"
}

// checkBasis holds a shared lock through commit. Activation takes the
// exclusive lock first, before either operation locks any findings.
func checkBasis(ctx context.Context, tx pgx.Tx, rules *knowledge.Ruleset) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE assessment_basis IN SHARE MODE`); err != nil {
		return err
	}
	var matches bool
	err := tx.QueryRow(ctx, `SELECT NOT EXISTS (
		SELECT 1 FROM assessment_basis WHERE ruleset_digest <> $1 OR policy_version <> $2
	)`, rules.Digest(), rankingPolicy.Version()).Scan(&matches)
	if err != nil {
		return err
	}
	if !matches {
		return ErrInactiveBasis
	}
	return nil
}

// pending is one finding waiting to be ranked, with the facts to rank it by.
type pending struct {
	assetID, scopeID string
	fingerprint      []byte
	host             HostContext
	evidence         knowledge.Evidence
}

// AssessPending ranks up to limit findings marked for ranking, in one
// transaction, and reports how many it ranked. Several workers can run it
// at once: each takes findings the others have not locked.
//
// The facts come from the finding's latest observation. Once evidence
// retention has removed it, the facts kept with the last assessment are
// used, so a context change still applies.
func (s *Store) AssessPending(ctx context.Context, rules *knowledge.Ruleset, limit int) (int, error) {
	if limit < 1 || limit > MaxAssessBatch {
		return 0, fail(KindInvalid, "invalid_limit")
	}
	now := s.now()
	ranked := 0
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := checkBasis(ctx, tx, rules); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT f.asset_id::text, f.scope_id::text, f.fingerprint,
				h.context_sensitivity, h.context_confidentiality_years, h.context_exposure, h.context_criticality, h.context_revision,
				a.kind,
				CASE WHEN o.id IS NOT NULL THEN o.algorithm ELSE fa.algorithm END,
				CASE WHEN o.id IS NOT NULL THEN o.library ELSE fa.library END,
				CASE WHEN o.id IS NOT NULL THEN o.purpose ELSE fa.purpose END,
				CASE WHEN o.id IS NOT NULL THEN o.key_bits::bigint ELSE fa.key_bits END
			FROM finding f
			JOIN asset h ON h.id = f.asset_id
			JOIN artifact a ON a.id = f.artifact_id
			LEFT JOIN observation o ON o.id = f.last_observation_id
			LEFT JOIN finding_assessment fa ON (fa.asset_id, fa.scope_id, fa.fingerprint) = (f.asset_id, f.scope_id, f.fingerprint)
			WHERE f.needs_assessment
			ORDER BY f.asset_id, f.scope_id, f.fingerprint
			LIMIT $1
			FOR UPDATE OF f SKIP LOCKED`, limit)
		if err != nil {
			return err
		}
		var batch []pending
		for rows.Next() {
			var p pending
			if err := rows.Scan(&p.assetID, &p.scopeID, &p.fingerprint,
				&p.host.Sensitivity, &p.host.ConfidentialityYears, &p.host.Exposure, &p.host.Criticality, &p.host.Revision,
				&p.evidence.ArtifactKind, &p.evidence.Algorithm, &p.evidence.Library, &p.evidence.Purpose, &p.evidence.KeyBits); err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, p := range batch {
			if err := storeAssessment(ctx, tx, rules, p, now); err != nil {
				return err
			}
		}
		ranked = len(batch)
		return nil
	})
	return ranked, err
}

// storeAssessment ranks one finding and stores the result. The database
// checks the context's vocabulary, so Assess cannot refuse a stored one.
func storeAssessment(ctx context.Context, tx pgx.Tx, rules *knowledge.Ruleset, p pending, now time.Time) error {
	a, err := assessment.Assess(rules.Lookup(p.evidence), rankingPolicy, p.host.assessmentContext())
	if err != nil {
		return err
	}
	doc, err := json.Marshal(a)
	if err != nil {
		return err
	}
	pos := a.SortKey(p.evidence.KeyBits, "", "").Positions()
	if _, err := tx.Exec(ctx, `INSERT INTO finding_assessment AS fa (asset_id, scope_id, fingerprint, priority,
			tier_position, reach_position, critical_position, purpose_position, key_bits, assumed, assessment,
			artifact_kind, algorithm, library, purpose, ruleset_digest, policy_version, context_revision, assessed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
		ON CONFLICT (asset_id, scope_id, fingerprint) DO UPDATE SET
			priority = EXCLUDED.priority, tier_position = EXCLUDED.tier_position, reach_position = EXCLUDED.reach_position,
			critical_position = EXCLUDED.critical_position, purpose_position = EXCLUDED.purpose_position,
			key_bits = EXCLUDED.key_bits, assumed = EXCLUDED.assumed, assessment = EXCLUDED.assessment,
			artifact_kind = EXCLUDED.artifact_kind, algorithm = EXCLUDED.algorithm, library = EXCLUDED.library,
			purpose = EXCLUDED.purpose, ruleset_digest = EXCLUDED.ruleset_digest, policy_version = EXCLUDED.policy_version,
			context_revision = EXCLUDED.context_revision, assessed_at = EXCLUDED.assessed_at`,
		p.assetID, p.scopeID, p.fingerprint, string(a.Priority), pos[0], pos[1], pos[2], pos[3], p.evidence.KeyBits, a.Assumed, doc,
		p.evidence.ArtifactKind, p.evidence.Algorithm, p.evidence.Library, p.evidence.Purpose,
		a.RulesetDigest, a.PolicyVersion, a.ContextRevision, now); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE finding SET needs_assessment = false WHERE asset_id = $1 AND scope_id = $2 AND fingerprint = $3`,
		p.assetID, p.scopeID, p.fingerprint)
	return err
}
