package inventory

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/Rockstarravo/quantumradar/internal/assessment"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/knowledge"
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
	// AssetName is the asset's display handle.
	AssetName string `json:"assetName"`
	// Concerns lists what the latest evidence raises: weak_key,
	// legacy_algorithm, or nothing.
	Concerns []string `json:"concerns"`
	// Evidence is the finding's most recent observation, or null once
	// retention has removed it.
	Evidence *FindingEvidence `json:"evidence"`
	// Assessment is the finding's priority and what it rests on, or null
	// until the finding is first ranked.
	Assessment *assessment.Assessment `json:"assessment"`
	// RankingPending is set while the finding waits to be ranked again,
	// after its evidence, its host's context or the rules changed.
	RankingPending bool `json:"rankingPending"`
	// Quotes give, by id, the text of every quote the assessment names,
	// from the ruleset it was made with. Empty when that ruleset is no
	// longer loaded: the finding is then waiting to be ranked again.
	Quotes map[string]QuoteText `json:"quotes"`
}

// QuoteText is one quoted sentence and the publication it comes from.
type QuoteText struct {
	Authority string `json:"authority"`
	// AuthorityLabel is the authority's name as shown, such as "UK NCSC".
	AuthorityLabel string `json:"authorityLabel"`
	Source         string `json:"source"`
	Title          string `json:"title"`
	URL            string `json:"url"`
	Status         string `json:"status"`
	Category       string `json:"category"`
	Note           string `json:"note,omitempty"`
	Section        string `json:"section"`
	Quote          string `json:"quote"`
}

// quotesFor joins the text of the quotes an assessment names, when rules
// is the ruleset it was made with.
func quotesFor(a *assessment.Assessment, rules *knowledge.Ruleset) map[string]QuoteText {
	out := map[string]QuoteText{}
	if a == nil || rules == nil || a.RulesetDigest != rules.Digest() {
		return out
	}
	ids := []string{a.ExposureBasis}
	for _, r := range a.Ratings {
		ids = append(ids, r.Basis)
		ids = append(ids, r.Support...)
		if r.Until != nil {
			ids = append(ids, r.Until.Quote)
		}
	}
	labels := map[string]string{}
	for _, au := range knowledge.Authorities() {
		labels[au.ID] = au.Label
	}
	for _, id := range ids {
		q, ok := rules.Quote(id)
		if !ok {
			continue
		}
		src, _ := rules.Source(q.Source)
		out[id] = QuoteText{Authority: src.Authority, AuthorityLabel: labels[src.Authority], Source: src.ID, Title: src.Title,
			URL: src.URL, Status: src.Status, Category: src.Category, Note: src.Note, Section: q.Section, Quote: q.Quote}
	}
	return out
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

// Finding sort orders. SortAsset lists by host name, then a stable order
// within each host; SortRecent by most recently seen first; SortOldest by
// first seen, oldest first; SortPriority by priority, High first, in the
// assessment's fixed order (assessment.Compare), with findings not yet
// ranked last; SortRating by headline rating, most severe first (broken,
// disallowed, deprecated, acceptable, unknown), then by priority, with
// findings not yet ranked last.
const (
	SortAsset    = "asset"
	SortRecent   = "recent"
	SortOldest   = "oldest"
	SortPriority = "priority"
	SortRating   = "rating"
)

// PriorityPending selects findings not yet ranked.
const PriorityPending = "pending"

var priorities = map[string]bool{"high": true, "medium": true, "low": true, "unknown": true, PriorityPending: true}

// ratings are the headline ratings to filter by, with the stored severity
// of each. PriorityPending also selects the findings not yet rated: rating
// and ranking are one step.
var ratings = map[string]int{
	string(knowledge.ClassicalBroken): 4, string(knowledge.ClassicalDisallowed): 3, string(knowledge.ClassicalDeprecated): 2,
	string(knowledge.ClassicalAcceptable): 1, string(knowledge.ClassicalUnknown): 0,
}

// Sort positions of a finding not yet ranked: after every ranked one.
const (
	unrankedPosition = 4
	unrankedPurpose  = 2
	unknownKeyBits   = int64(1<<63 - 1)
)

// prioritySQL is the priority sort key, in the order of findingPosition.
const prioritySQL = `coalesce(fa.tier_position, 4::smallint), coalesce(fa.reach_position, 4::smallint),
	coalesce(fa.critical_position, 4::smallint), coalesce(fa.purpose_position, 2::smallint),
	coalesce(fa.key_bits, 9223372036854775807::bigint), h.display_handle`

// headlineSQL is the headline rating's sort position: 0 for broken to 4
// for unknown, and 5 for a finding not yet ranked.
const headlineSQL = `(4 - coalesce(fa.headline_severity, -1::smallint))::smallint`

// unrankedHeadline is the headline position of a finding not yet ranked.
const unrankedHeadline = 5

// Concerns a finding raises. They are derived here, and only here, from
// the finding's stored assessment: the Concerns column, the concern filter
// and the summary counts all read these two predicates. A finding not yet
// ranked raises none, and the console says it is not known yet; one whose
// evidence retention removed keeps the concerns of its assessment.
const (
	// ConcernWeakKey: the rule's result names the key size as the reason
	// (reason code weak_key_size), as for RSA under 2048 bits.
	ConcernWeakKey = "weak_key"
	// ConcernLegacyAlgorithm: the headline rating is deprecated, disallowed
	// or broken, for a reason other than the key size, as for TLS 1.0,
	// MD5 or triple DES.
	ConcernLegacyAlgorithm = "legacy_algorithm"
)

const (
	keySizeReasonSQL   = `fa.assessment->'reasonCodes' @> '["weak_key_size"]'::jsonb`
	weakKeySQL         = `(` + keySizeReasonSQL + `)`
	legacyAlgorithmSQL = `(fa.headline_severity >= 2 AND NOT ` + keySizeReasonSQL + `)`
)

// Finding states. Current findings are new, changed or present.
var findingStates = map[string][]string{
	"current":           {"new", "changed", "present"},
	"new":               {"new"},
	"changed":           {"changed"},
	"present":           {"present"},
	"stale":             {"stale"},
	"confirmed_removed": {"confirmed_removed"},
}

// MaxSearch bounds a findings search string.
const MaxSearch = 100

// FindingQuery selects and orders findings. Zero values select everything
// in SortAsset order.
type FindingQuery struct {
	Cursor    string
	Limit     int
	Sort      string
	State     string // a key of findingStates, or empty for every state
	AssetID   string
	Algorithm string // matched without regard to case
	Concern   string // ConcernWeakKey or ConcernLegacyAlgorithm
	Priority  string // high, medium, low, unknown or pending
	Rating    string // the headline rating: a key of ratings, or pending
	Search    string // a substring of host name, algorithm, library, detector, identity or artifact kind
}

func (q *FindingQuery) validate() error {
	if q.Limit < 1 || q.Limit > MaxPageSize {
		return fail(KindInvalid, "invalid_limit")
	}
	if q.Sort == "" {
		q.Sort = SortAsset
	}
	_, stateOK := findingStates[q.State]
	_, ratingOK := ratings[q.Rating]
	switch {
	case q.Sort != SortAsset && q.Sort != SortRecent && q.Sort != SortOldest && q.Sort != SortPriority && q.Sort != SortRating:
		return fail(KindInvalid, "invalid_sort")
	case q.State != "" && !stateOK,
		q.AssetID != "" && !contracts.ValidUUID(q.AssetID),
		q.Algorithm != "" && !contracts.ValidToken(q.Algorithm),
		q.Concern != "" && q.Concern != ConcernWeakKey && q.Concern != ConcernLegacyAlgorithm,
		q.Priority != "" && !priorities[q.Priority],
		q.Rating != "" && q.Rating != PriorityPending && !ratingOK,
		len(q.Search) > MaxSearch || !utf8.ValidString(q.Search) || strings.ContainsFunc(q.Search, unicode.IsControl):
		return fail(KindInvalid, "invalid_filter")
	}
	return nil
}

// A cursor is the sort order, the last row's sort key and its identity
// (asset, scope, fingerprint), base64url-encoded. It carries no
// authorization: every page is re-authorized by the caller's role. A
// cursor from one sort order is refused by another.
const cursorIdentityLen = 16 + 16 + 32

var sortCodes = map[string]byte{SortAsset: 'a', SortRecent: 'r', SortOldest: 'o', SortPriority: 'p', SortRating: 'g'}

func uuidBytes(s string) []byte {
	b, _ := hex.DecodeString(s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:])
	return b
}

func uuidString(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

type findingPosition struct {
	assetID, scopeID string
	fingerprint      []byte
	name             string    // SortAsset, SortPriority and SortRating
	at               time.Time // SortRecent and SortOldest
	headline         byte      // SortRating
	positions        [4]byte   // SortPriority and SortRating: tier, reach, criticality, purpose
	keyBits          int64     // SortPriority and SortRating
}

// maxPositions bounds each priority sort position, unranked included.
var maxPositions = [4]byte{unrankedPosition, unrankedPosition, unrankedPosition, unrankedPurpose}

func encodeCursor(sort string, p findingPosition) string {
	b := []byte{sortCodes[sort]}
	b = append(append(append(b, uuidBytes(p.assetID)...), uuidBytes(p.scopeID)...), p.fingerprint...)
	switch sort {
	case SortAsset:
		b = append(b, p.name...)
	case SortPriority, SortRating:
		if sort == SortRating {
			b = append(b, p.headline)
		}
		b = append(b, p.positions[:]...)
		b = binary.BigEndian.AppendUint64(b, uint64(p.keyBits)) //nolint:gosec // key sizes are never negative.
		b = append(b, p.name...)
	default:
		b = binary.BigEndian.AppendUint64(b, uint64(p.at.UnixMicro()))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// cursorBytes decodes a page cursor. Go's base64 decoder skips line breaks
// even in strict mode, so they are refused first: a cursor has exactly one
// spelling, and one position has exactly one cursor.
func cursorBytes(c string) ([]byte, error) {
	if strings.ContainsAny(c, "\r\n") {
		return nil, errors.New("line break in cursor")
	}
	return base64.RawURLEncoding.Strict().DecodeString(c)
}

func decodeCursor(sort, c string) (findingPosition, error) {
	bad := fail(KindInvalid, "invalid_cursor")
	b, err := cursorBytes(c)
	if err != nil || len(b) < 1+cursorIdentityLen || b[0] != sortCodes[sort] {
		return findingPosition{}, bad
	}
	p := findingPosition{assetID: uuidString(b[1:17]), scopeID: uuidString(b[17:33]), fingerprint: b[33:65]}
	rest := b[65:]
	switch sort {
	case SortAsset:
		if !contracts.ValidDisplayName(string(rest)) {
			return findingPosition{}, bad
		}
		p.name = string(rest)
	case SortPriority, SortRating:
		if sort == SortRating {
			if len(rest) < 1 || rest[0] > unrankedHeadline {
				return findingPosition{}, bad
			}
			p.headline, rest = rest[0], rest[1:]
		}
		if !p.decodeRanked(rest) {
			return findingPosition{}, bad
		}
	default:
		if len(rest) != 8 || rest[0]&0x80 != 0 {
			return findingPosition{}, bad
		}
		p.at = time.UnixMicro(int64(binary.BigEndian.Uint64(rest))) //nolint:gosec // the top bit is checked above.
	}
	return p, nil
}

// decodeRanked reads a priority cursor's positions, key size and name,
// reporting false for any value a cursor this server wrote cannot hold.
func (p *findingPosition) decodeRanked(rest []byte) bool {
	if len(rest) < 12 || rest[4]&0x80 != 0 || !contracts.ValidDisplayName(string(rest[12:])) {
		return false
	}
	for i := range p.positions {
		if rest[i] > maxPositions[i] {
			return false
		}
		p.positions[i] = rest[i]
	}
	p.keyBits = int64(binary.BigEndian.Uint64(rest[4:12])) //nolint:gosec // the top bit is checked above.
	p.name = string(rest[12:])
	return true
}

func timestamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// ListFindings returns one page of the findings q selects, in its order.
//
//nolint:gocognit // builds one keyset-paginated query; each filter adds one clause.
func (s *Store) ListFindings(ctx context.Context, q FindingQuery) (FindingPage, error) {
	if err := q.validate(); err != nil {
		return FindingPage{}, err
	}
	args := []any{q.Limit + 1}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	var where []string
	if q.State != "" {
		where = append(where, "f.status = ANY("+arg(findingStates[q.State])+"::text[])")
	}
	if q.AssetID != "" {
		where = append(where, "f.asset_id = "+arg(q.AssetID)+"::uuid")
	}
	if q.Algorithm != "" {
		where = append(where, "upper(o.algorithm) = upper("+arg(q.Algorithm)+")")
	}
	switch q.Concern {
	case ConcernWeakKey:
		where = append(where, weakKeySQL)
	case ConcernLegacyAlgorithm:
		where = append(where, legacyAlgorithmSQL)
	}
	switch q.Priority {
	case "":
	case PriorityPending:
		where = append(where, "fa.priority IS NULL")
	default:
		where = append(where, "fa.priority = "+arg(q.Priority))
	}
	switch q.Rating {
	case "":
	case PriorityPending:
		where = append(where, "fa.headline_severity IS NULL")
	default:
		where = append(where, "fa.headline_severity = "+arg(ratings[q.Rating]))
	}
	if q.Search != "" {
		// strpos, not LIKE: the search is plain text, with no wildcards.
		where = append(where, `strpos(lower(concat_ws(' ', h.display_handle, o.algorithm, o.library, o.curve, f.detector, f.identity, a.kind)), lower(`+
			arg(q.Search)+`)) > 0`)
	}
	var order string
	switch q.Sort {
	case SortAsset:
		order = "h.display_handle, f.asset_id, f.scope_id, f.fingerprint"
	case SortRecent:
		order = "f.last_seen DESC, f.asset_id, f.scope_id, f.fingerprint"
	case SortOldest:
		order = "f.first_seen, f.asset_id, f.scope_id, f.fingerprint"
	case SortPriority:
		order = prioritySQL + ", f.asset_id, f.scope_id, f.fingerprint"
	case SortRating:
		order = headlineSQL + ", " + prioritySQL + ", f.asset_id, f.scope_id, f.fingerprint"
	}
	if q.Cursor != "" {
		p, err := decodeCursor(q.Sort, q.Cursor)
		if err != nil {
			return FindingPage{}, err
		}
		id := arg(p.assetID) + "::uuid, " + arg(p.scopeID) + "::uuid, " + arg(p.fingerprint) + "::bytea"
		switch q.Sort {
		case SortAsset:
			where = append(where, "(h.display_handle, f.asset_id, f.scope_id, f.fingerprint) > ("+arg(p.name)+", "+id+")")
		case SortRecent:
			// Descending time, ascending identity within one instant.
			at := arg(p.at)
			where = append(where, "(f.last_seen < "+at+" OR f.last_seen = "+at+" AND (f.asset_id, f.scope_id, f.fingerprint) > ("+id+"))")
		case SortOldest:
			where = append(where, "(f.first_seen, f.asset_id, f.scope_id, f.fingerprint) > ("+arg(p.at)+", "+id+")")
		case SortPriority, SortRating:
			key, head := prioritySQL, ""
			if q.Sort == SortRating {
				key, head = headlineSQL+", "+prioritySQL, arg(int16(p.headline))+"::smallint, "
			}
			where = append(where, "("+key+", f.asset_id, f.scope_id, f.fingerprint) > ("+head+
				arg(int16(p.positions[0]))+"::smallint, "+arg(int16(p.positions[1]))+"::smallint, "+
				arg(int16(p.positions[2]))+"::smallint, "+arg(int16(p.positions[3]))+"::smallint, "+
				arg(p.keyBits)+"::bigint, "+arg(p.name)+", "+id+")")
		}
	}
	query := `SELECT f.asset_id::text, f.scope_id::text, f.fingerprint, f.status, f.last_seen, f.last_observation_id::text,
		f.detector, f.evidence_type, a.kind, f.identity, f.first_seen, h.display_handle,
		o.id IS NOT NULL, coalesce(o.detector_version, ''), coalesce(o.source, ''), coalesce(o.confidence, ''), o.line,
		o.algorithm, o.purpose, o.key_bits, o.curve, o.library, o.library_version, o.observed_at,
		coalesce(` + weakKeySQL + `, false), coalesce(` + legacyAlgorithmSQL + `, false),
		fa.assessment, f.needs_assessment, ` + headlineSQL + `, ` + prioritySQL + `
		FROM finding f JOIN artifact a ON a.id = f.artifact_id JOIN asset h ON h.id = f.asset_id
		LEFT JOIN observation o ON o.id = f.last_observation_id
		LEFT JOIN finding_assessment fa ON (fa.asset_id, fa.scope_id, fa.fingerprint) = (f.asset_id, f.scope_id, f.fingerprint)`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY " + order + " LIMIT $1"
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return FindingPage{}, err
	}
	defer rows.Close()
	page := FindingPage{Items: []Finding{}}
	var last findingPosition
	for rows.Next() {
		var (
			f                   Finding
			fp                  []byte
			lastSeen, firstSeen time.Time
			hasEvidence         bool
			e                   FindingEvidence
			keyBits             *int32
			observedAt          *time.Time
			weak, legacy        bool
			assessed            []byte
			head                int16
			pos                 [4]int16
			bits                int64
		)
		if err := rows.Scan(&f.AssetID, &f.ScopeID, &fp, &f.State, &lastSeen, &f.ObservationID,
			&f.Detector, &f.EvidenceType, &f.ArtifactKind, &f.Identity, &firstSeen, &f.AssetName,
			&hasEvidence, &e.DetectorVersion, &e.Source, &e.Confidence, &e.Line,
			&e.Algorithm, &e.Purpose, &keyBits, &e.Curve, &e.Library, &e.LibraryVersion, &observedAt,
			&weak, &legacy, &assessed, &f.RankingPending, &head, &pos[0], &pos[1], &pos[2], &pos[3], &bits, &f.AssetName); err != nil {
			return FindingPage{}, err
		}
		if len(page.Items) == q.Limit {
			next := encodeCursor(q.Sort, last)
			page.NextCursor = &next
			break
		}
		f.Fingerprint = hex.EncodeToString(fp)
		f.LastSeen = timestamp(lastSeen)
		f.FirstSeen = timestamp(firstSeen)
		f.Concerns = []string{}
		if assessed != nil {
			f.Assessment = new(assessment.Assessment)
			if err := json.Unmarshal(assessed, f.Assessment); err != nil {
				return FindingPage{}, err
			}
			// An assessment from before ratings were kept has none.
			if f.Assessment.Ratings == nil {
				f.Assessment.Ratings = []knowledge.RatingRef{}
			}
		}
		if hasEvidence && observedAt != nil {
			if keyBits != nil {
				bits := int64(*keyBits)
				e.KeyBits = &bits
			}
			e.ObservedAt = timestamp(*observedAt)
			f.Evidence = &e
		}
		if weak {
			f.Concerns = append(f.Concerns, ConcernWeakKey)
		}
		if legacy {
			f.Concerns = append(f.Concerns, ConcernLegacyAlgorithm)
		}
		f.Quotes = quotesFor(f.Assessment, s.rules)
		page.Items = append(page.Items, f)
		last = findingPosition{assetID: f.AssetID, scopeID: f.ScopeID, fingerprint: fp, name: f.AssetName}
		switch q.Sort {
		case SortRecent:
			last.at = lastSeen
		case SortPriority, SortRating:
			last.headline = byte(head) //nolint:gosec // 0 to 5, from headlineSQL over a checked column.
			for i, v := range pos {
				last.positions[i] = byte(v) //nolint:gosec // positions are 0 to 4, checked by the database.
			}
			last.keyBits = bits
		default:
			last.at = firstSeen
		}
	}
	return page, rows.Err()
}

// Count is one bucket of a summary.
type Count struct {
	Key   string `json:"key"`
	Name  string `json:"name,omitempty"`
	Count int64  `json:"count"`
}

// FindingSummary counts current findings (new, changed or present).
type FindingSummary struct {
	Total            int64 `json:"total"`
	New              int64 `json:"new"`
	Changed          int64 `json:"changed"`
	Stale            int64 `json:"stale"`
	WeakKeys         int64 `json:"weakKeys"`
	LegacyAlgorithms int64 `json:"legacyAlgorithms"`
	// ByPriority counts current findings by priority, in order High,
	// Medium, Low, Unknown, then pending (not yet ranked). Every key is
	// always present.
	ByPriority []Count `json:"byPriority"`
	// ByHeadline counts current findings by headline rating, in order
	// broken, disallowed, deprecated, acceptable, unknown, then pending
	// (not yet ranked). Every key is always present.
	ByHeadline  []Count `json:"byHeadline"`
	ByAlgorithm []Count `json:"byAlgorithm"`
	ByAsset     []Count `json:"byAsset"`
	// Hosts counts the hosts these findings are on.
	Hosts HostCount `json:"hosts"`
	// RulesVersion is the release of the rules this server rates with, or
	// empty when it has none loaded.
	RulesVersion string `json:"rulesVersion"`
	AsOf         string `json:"asOf"`
}

// HostCount says how many hosts have at least one current finding whose
// headline rating is deprecated, disallowed or broken, out of all of them.
// Repositories and retired hosts are in neither number.
type HostCount struct {
	Affected int64 `json:"affected"`
	Total    int64 `json:"total"`
}

// currentSQL selects current findings: new, changed or present.
const currentSQL = `f.status IN ('new', 'changed', 'present')`

// priorityCounts are the buckets of a count by priority, all zero.
func priorityCounts() []Count {
	return []Count{{Key: "high"}, {Key: "medium"}, {Key: "low"}, {Key: "unknown"}, {Key: PriorityPending}}
}

// summaryTop bounds the algorithm and asset buckets.
const summaryTop = 8

// SummarizeFindings counts current findings in total, by concern, by
// algorithm and by host, largest first. Stale findings are counted apart:
// they are not current, but they may still be there.
func (s *Store) SummarizeFindings(ctx context.Context) (FindingSummary, error) {
	out := FindingSummary{AsOf: timestamp(s.now()), ByAlgorithm: []Count{}, ByAsset: []Count{},
		ByPriority: priorityCounts(),
		ByHeadline: []Count{{Key: "broken"}, {Key: "disallowed"}, {Key: "deprecated"}, {Key: "acceptable"}, {Key: "unknown"}, {Key: PriorityPending}}}
	if s.rules != nil {
		out.RulesVersion = s.rules.ReleaseVersion()
	}
	const current = currentSQL
	err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE `+current+`),
			count(*) FILTER (WHERE f.status = 'new'), count(*) FILTER (WHERE f.status = 'changed'),
			count(*) FILTER (WHERE f.status = 'stale'),
			count(*) FILTER (WHERE `+current+` AND `+weakKeySQL+`),
			count(*) FILTER (WHERE `+current+` AND `+legacyAlgorithmSQL+`),
			count(*) FILTER (WHERE `+current+` AND fa.priority = 'high'),
			count(*) FILTER (WHERE `+current+` AND fa.priority = 'medium'),
			count(*) FILTER (WHERE `+current+` AND fa.priority = 'low'),
			count(*) FILTER (WHERE `+current+` AND fa.priority = 'unknown'),
			count(*) FILTER (WHERE `+current+` AND fa.priority IS NULL),
			count(*) FILTER (WHERE `+current+` AND fa.headline_severity = 4),
			count(*) FILTER (WHERE `+current+` AND fa.headline_severity = 3),
			count(*) FILTER (WHERE `+current+` AND fa.headline_severity = 2),
			count(*) FILTER (WHERE `+current+` AND fa.headline_severity = 1),
			count(*) FILTER (WHERE `+current+` AND fa.headline_severity = 0)
		FROM finding f LEFT JOIN observation o ON o.id = f.last_observation_id
		LEFT JOIN finding_assessment fa ON (fa.asset_id, fa.scope_id, fa.fingerprint) = (f.asset_id, f.scope_id, f.fingerprint)`).
		Scan(&out.Total, &out.New, &out.Changed, &out.Stale, &out.WeakKeys, &out.LegacyAlgorithms,
			&out.ByPriority[0].Count, &out.ByPriority[1].Count, &out.ByPriority[2].Count, &out.ByPriority[3].Count, &out.ByPriority[4].Count,
			&out.ByHeadline[0].Count, &out.ByHeadline[1].Count, &out.ByHeadline[2].Count, &out.ByHeadline[3].Count, &out.ByHeadline[4].Count)
	out.ByHeadline[5].Count = out.ByPriority[4].Count
	if err != nil {
		return FindingSummary{}, err
	}
	if err := s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE EXISTS (
			SELECT 1 FROM finding f JOIN finding_assessment fa ON (fa.asset_id, fa.scope_id, fa.fingerprint) = (f.asset_id, f.scope_id, f.fingerprint)
			WHERE f.asset_id = h.id AND `+current+` AND fa.headline_severity >= 2))
		FROM asset h WHERE h.kind = 'host' AND h.status = 'expected'`).Scan(&out.Hosts.Total, &out.Hosts.Affected); err != nil {
		return FindingSummary{}, err
	}
	collect := func(query string, into *[]Count) error {
		rows, err := s.pool.Query(ctx, query, summaryTop)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Count
			if err := rows.Scan(&c.Key, &c.Name, &c.Count); err != nil {
				return err
			}
			*into = append(*into, c)
		}
		return rows.Err()
	}
	if err := collect(`SELECT upper(o.algorithm), mode() WITHIN GROUP (ORDER BY o.algorithm), count(*) FROM finding f JOIN observation o ON o.id = f.last_observation_id
		WHERE `+current+` AND o.algorithm IS NOT NULL GROUP BY 1 ORDER BY 3 DESC, 1 LIMIT $1`, &out.ByAlgorithm); err != nil {
		return FindingSummary{}, err
	}
	if err := collect(`SELECT f.asset_id::text, h.display_handle, count(*) FROM finding f JOIN asset h ON h.id = f.asset_id
		WHERE `+current+` GROUP BY 1, 2 ORDER BY 3 DESC, 2 LIMIT $1`, &out.ByAsset); err != nil {
		return FindingSummary{}, err
	}
	return out, nil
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
	ID          string `json:"id"`
	AssetID     string `json:"assetId"`
	AssetName   string `json:"assetName"`
	CollectorID string `json:"collectorId"`
	Mode        string `json:"mode"`
	Source      string `json:"source"`
	// StartedAt and FinishedAt are the collector's own clock; ReceivedAt
	// is when the server opened the scan.
	StartedAt   string  `json:"startedAt"`
	ReceivedAt  string  `json:"receivedAt"`
	FinishedAt  *string `json:"finishedAt"`
	State       string  `json:"state"`
	Outcome     *string `json:"outcome"`
	ProjectedAt *string `json:"projectedAt"`
	// Projection is pending, projected or failed for a sealed scan, and
	// null for one that is open or expired.
	Projection *string `json:"projection"`
	// Batches and Observations count what the server has accepted so far,
	// the only progress known while a scan is open.
	Batches      int64 `json:"batches"`
	Observations int64 `json:"observations"`
	// Visited sums the items the scan's detectors read; Eligible sums the
	// items they were to read, or is null when any detector did not know
	// its count. The rest of Eligible was skipped, inaccessible,
	// unsupported or over budget. Both come from the sealed coverage, so
	// they are zero and null while the scan is open.
	Visited  int64                    `json:"visited"`
	Eligible *int64                   `json:"eligible"`
	Coverage []contracts.CoverageUnit `json:"coverage"`
	// Omissions are the collector's reasons a scan did not cover all of
	// its scope (for example, unsupported for links and special files it
	// never follows, inaccessible for files it could not read). Empty
	// while the scan is open.
	Omissions []string `json:"omissions"`
	// Note says what a host scan covered and skipped, or is null for a scan
	// that recorded none: one still open, from an older collector, or of a
	// repository.
	Note *contracts.ScanNote `json:"note"`
}

// ScanPage is one newest-first keyset page of scans.
type ScanPage struct {
	Items      []ScanStatus `json:"items"`
	NextCursor *string      `json:"nextCursor"`
}

// ScanQuery selects one page of scans, newest received first. AssetID
// and State narrow it when set.
type ScanQuery struct {
	Cursor  string
	Limit   int
	AssetID string
	State   string
}

var scanStates = map[string]bool{"open": true, "sealed": true, "expired": true}

// scanCursorLen is the receipt time in Unix microseconds and the scan ID.
const scanCursorLen = 8 + 16

const scanColumns = `SELECT s.id::text, s.asset_id::text, h.display_handle, s.collector_id::text, s.mode, s.source,
		s.started_at, s.received_at, s.finished_at, s.state, s.outcome, s.projected_at, s.coverage, s.omissions, s.note,
		EXISTS (SELECT 1 FROM job j WHERE j.kind = $1 AND j.dedupe_key = s.id::text AND j.state = 'failed'),
		(SELECT count(*) FROM scan_batch b WHERE b.scan_id = s.id),
		(SELECT coalesce(sum(b.observation_count), 0) FROM scan_batch b WHERE b.scan_id = s.id)
	FROM scan s JOIN asset h ON h.id = s.asset_id`

func scanStatus(row pgx.Row) (ScanStatus, time.Time, error) {
	var (
		st                ScanStatus
		coverage, note    []byte
		started, received time.Time
		finished          *time.Time
		projected         *time.Time
		jobFailed         bool
	)
	if err := row.Scan(&st.ID, &st.AssetID, &st.AssetName, &st.CollectorID, &st.Mode, &st.Source, &started, &received,
		&finished, &st.State, &st.Outcome, &projected, &coverage, &st.Omissions, &note, &jobFailed, &st.Batches, &st.Observations); err != nil {
		return ScanStatus{}, time.Time{}, err
	}
	st.StartedAt, st.ReceivedAt = timestamp(started), timestamp(received)
	if finished != nil {
		f := timestamp(*finished)
		st.FinishedAt = &f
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
	if st.Omissions == nil {
		st.Omissions = []string{}
	}
	st.Coverage = []contracts.CoverageUnit{}
	if coverage != nil {
		if err := json.Unmarshal(coverage, &st.Coverage); err != nil {
			return ScanStatus{}, time.Time{}, err
		}
	}
	if note != nil {
		if err := json.Unmarshal(note, &st.Note); err != nil {
			return ScanStatus{}, time.Time{}, err
		}
	}
	var eligible int64
	known := len(st.Coverage) > 0
	for _, u := range st.Coverage {
		st.Visited += u.Visited
		if u.Eligible == nil {
			known = false
		} else {
			eligible += *u.Eligible
		}
	}
	if known {
		st.Eligible = &eligible
	}
	return st, received, nil
}

// GetScan returns one scan's status.
func (s *Store) GetScan(ctx context.Context, id string) (ScanStatus, error) {
	if !contracts.ValidUUID(id) {
		return ScanStatus{}, fail(KindNotFound, "scan_not_found")
	}
	st, _, err := scanStatus(s.pool.QueryRow(ctx, scanColumns+` WHERE s.id = $2::uuid`, ProjectJob, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanStatus{}, fail(KindNotFound, "scan_not_found")
	}
	return st, err
}

// ListScans returns one page of the scans q selects, newest received
// first.
func (s *Store) ListScans(ctx context.Context, q ScanQuery) (ScanPage, error) {
	if q.Limit < 1 || q.Limit > MaxPageSize {
		return ScanPage{}, fail(KindInvalid, "invalid_limit")
	}
	if q.AssetID != "" && !contracts.ValidUUID(q.AssetID) || q.State != "" && !scanStates[q.State] {
		return ScanPage{}, fail(KindInvalid, "invalid_filter")
	}
	args := []any{ProjectJob}
	var where []string
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if q.AssetID != "" {
		where = append(where, "s.asset_id = "+arg(q.AssetID)+"::uuid")
	}
	if q.State != "" {
		where = append(where, "s.state = "+arg(q.State))
	}
	if q.Cursor != "" {
		b, err := cursorBytes(q.Cursor)
		if err != nil || len(b) != scanCursorLen || b[0]&0x80 != 0 {
			return ScanPage{}, fail(KindInvalid, "invalid_cursor")
		}
		at := time.UnixMicro(int64(binary.BigEndian.Uint64(b[:8]))).UTC() //nolint:gosec // the top bit is checked above.
		where = append(where, "(s.received_at, s.id) < ("+arg(at)+", "+arg(uuidString(b[8:]))+"::uuid)")
	}
	query := scanColumns
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY s.received_at DESC, s.id DESC LIMIT " + arg(q.Limit+1)
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return ScanPage{}, err
	}
	defer rows.Close()
	page := ScanPage{Items: []ScanStatus{}}
	var lastAt time.Time
	for rows.Next() {
		st, at, err := scanStatus(rows)
		if err != nil {
			return ScanPage{}, err
		}
		if len(page.Items) == q.Limit {
			b := binary.BigEndian.AppendUint64(nil, uint64(lastAt.UnixMicro()))
			next := base64.RawURLEncoding.EncodeToString(append(b, uuidBytes(page.Items[q.Limit-1].ID)...))
			page.NextCursor = &next
			break
		}
		page.Items = append(page.Items, st)
		lastAt = at
	}
	return page, rows.Err()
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
		b, err := cursorBytes(cursor)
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
