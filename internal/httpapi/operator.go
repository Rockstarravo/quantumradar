package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/doctor"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
	"github.com/Rockstarravo/quantumradar/internal/ratelimit"
)

// OperatorService is the inventory behavior the operator API uses.
type OperatorService interface {
	ListFindings(ctx context.Context, q inventory.FindingQuery) (inventory.FindingPage, error)
	SummarizeFindings(ctx context.Context) (inventory.FindingSummary, error)
	Coverage(ctx context.Context) (inventory.Coverage, error)
	GetScan(ctx context.Context, id string) (inventory.ScanStatus, error)
	ListScans(ctx context.Context, q inventory.ScanQuery) (inventory.ScanPage, error)
	ListCollectors(ctx context.Context, cursor string, limit int, states map[string]bool) (inventory.CollectorPage, error)
	SummarizeCollectors(ctx context.Context) (inventory.CollectorSummary, error)
	ListAssets(ctx context.Context, cursor string, limit int) (inventory.AssetPage, error)
	ListAudit(ctx context.Context, cursor string, limit int) (inventory.AuditPage, error)
	// Health runs the server's own checks, as doctor would; it reads and
	// never writes, and says what to do without paths or secrets.
	Health(ctx context.Context) []doctor.Check

	RegisterAsset(ctx context.Context, p inventory.Principal, id string, in inventory.AssetInput) (bool, error)
	RequestScan(ctx context.Context, p inventory.Principal, assetID, scopeID string) error
	ReviseScope(ctx context.Context, p inventory.Principal, assetID, scopeID string, in inventory.ScopeInput) (bool, error)
	SetHostContext(ctx context.Context, p inventory.Principal, assetID string, in inventory.HostContext) (bool, error)
	CreateEnrollment(ctx context.Context, p inventory.Principal, assetID string) (inventory.Grant, error)
	RevokeEnrollment(ctx context.Context, p inventory.Principal, assetID, enrollmentID string) (bool, error)
	GetEnrollment(ctx context.Context, assetID, enrollmentID string) (inventory.EnrollmentStatus, error)
	ChangeCollectorStatus(ctx context.Context, p inventory.Principal, collectorID, status, reason string) (bool, error)
	AssignCollector(ctx context.Context, p inventory.Principal, collectorID, assetID string, expiresAt *time.Time) (bool, error)
	UnassignCollector(ctx context.Context, p inventory.Principal, collectorID, assetID string) (bool, error)
	RetryProjection(ctx context.Context, p inventory.Principal, scanID string) error
	RecordAudit(ctx context.Context, p inventory.Principal, action, target, outcome string) error

	SessionService
}

// TokenVerifier authenticates operator bearer tokens.
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (oidc.Principal, error)
}

type operatorAPI struct {
	svc      OperatorService
	verifier TokenVerifier
	logger   *slog.Logger
	source   *ratelimit.Limiter
	subject  *ratelimit.Limiter
	browser  *BrowserLogin // nil: bearer tokens only
	sessions SessionService
}

type operatorHandler func(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal)

// OperatorHandler serves the operator read API. Every request, including
// one for an unknown route, is authenticated before it is routed, so
// unauthenticated callers learn nothing about the route table.
//
// With browser set, the listener also serves interactive login under
// /auth/ and accepts session cookies; otherwise cookies are ignored.
func OperatorHandler(svc OperatorService, verifier TokenVerifier, logger *slog.Logger, limits Limits, browser *BrowserLogin) http.Handler {
	if browser != nil && (browser.Flow == nil || !validOrigin(browser.Origin)) {
		panic("httpapi: browser login needs a flow and an https origin")
	}
	a := &operatorAPI{svc: svc, verifier: verifier, logger: logger, browser: browser, sessions: svc,
		source: mustLimiter(limits.OperatorSource, "operator source"), subject: mustLimiter(limits.OperatorSubject, "operator subject")}
	routes := http.NewServeMux()
	routes.Handle("GET /auth/session", a.require(oidc.RoleViewer, "", a.whoami))
	routes.Handle("GET /v1/findings", a.require(oidc.RoleViewer, "", a.listFindings))
	routes.Handle("GET /v1/findings/summary", a.require(oidc.RoleViewer, "", a.summarizeFindings))
	routes.Handle("GET /v1/coverage", a.require(oidc.RoleViewer, "", a.coverage))
	routes.Handle("GET /v1/scans", a.require(oidc.RoleViewer, "", a.listScans))
	routes.Handle("GET /v1/scans/{scanId}", a.require(oidc.RoleViewer, "", a.getScan))
	routes.Handle("GET /v1/collectors", a.require(oidc.RoleOperator, "collector.list", a.listCollectors))
	routes.Handle("GET /v1/collectors/summary", a.require(oidc.RoleOperator, "collector.summary", a.summarizeCollectors))
	routes.Handle("GET /v1/assets", a.require(oidc.RoleOperator, "asset.list", a.listAssets))
	routes.Handle("GET /v1/install", a.require(oidc.RoleOperator, "install.read", a.installSettings))
	routes.Handle("GET /v1/assets/{assetId}/enrollments/{enrollmentId}", a.require(oidc.RoleOperator, "enrollment.read", a.getEnrollment))
	routes.Handle("GET /v1/audit", a.require(oidc.RoleAdministrator, "audit.list", a.listAudit))
	routes.Handle("GET /v1/system/health", a.require(oidc.RoleAdministrator, "health.read", a.systemHealth))
	routes.Handle("PUT /v1/assets/{assetId}", a.require(oidc.RoleOperator, "asset.register", a.registerAsset))
	routes.Handle("POST /v1/assets/{assetId}/scopes/{scopeId}/scan", a.require(oidc.RoleOperator, "scan.request", a.requestScan))
	routes.Handle("PUT /v1/assets/{assetId}/scopes/{scopeId}", a.require(oidc.RoleOperator, "scope.revise", a.reviseScope))
	routes.Handle("PUT /v1/assets/{assetId}/context", a.require(oidc.RoleOperator, "asset.context", a.setHostContext))
	routes.Handle("POST /v1/assets/{assetId}/enrollments", a.require(oidc.RoleOperator, "enrollment.create", a.createEnrollment))
	routes.Handle("DELETE /v1/assets/{assetId}/enrollments/{enrollmentId}", a.require(oidc.RoleOperator, "enrollment.revoke", a.revokeEnrollment))
	routes.Handle("PUT /v1/collectors/{collectorId}/status", a.require(oidc.RoleOperator, "collector.status", a.changeCollectorStatus))
	routes.Handle("PUT /v1/collectors/{collectorId}/assignments/{assetId}", a.require(oidc.RoleOperator, "assignment.set", a.assignCollector))
	routes.Handle("DELETE /v1/collectors/{collectorId}/assignments/{assetId}", a.require(oidc.RoleOperator, "assignment.end", a.unassignCollector))
	routes.Handle("POST /v1/scans/{scanId}/projection/retry", a.require(oidc.RoleOperator, "projection.retry", a.retryProjection))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := requestID()
		// The source budget bounds token verification work; the subject
		// budget follows the operator across addresses.
		// API responses are never framed, never run content, and never
		// leak the URL (the login callback carries a one-time code).
		h := w.Header()
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		// The listener is HTTPS only, so browsers may refuse plain HTTP
		// to it for a year. Subdomains are left alone: they may be other
		// services the operator does not run.
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Permissions-Policy", permissionsPolicy)
		// The console's own files hold no data and need no sign-in or
		// database work, so they spend no budget: one page is several
		// files, and people behind one address share its budget.
		if a.browser != nil && a.browser.Assets != nil && consolePath(r) {
			serveConsole(w, r, a.browser.Assets, id)
			return
		}
		if !allowSource(w, r, a.source, id) {
			return
		}
		if r.URL.Path == securityTxtPath {
			serveSecurityTxt(w, r, id)
			return
		}
		if a.browser != nil {
			switch route := r.Method + " " + r.URL.Path; route {
			case "GET /auth/login":
				a.login(w, r, id)
				return
			case "GET /auth/callback":
				a.callback(w, r, id)
				return
			case "POST /auth/logout":
				a.logout(w, r, id)
				return
			}
		}
		p, ok := a.authenticate(w, r, id)
		if !ok || !allow(w, a.subject, p.Subject, id) {
			return
		}
		// Handler only resolves the route; ServeHTTP below sets path values
		// and r.Pattern. Unknown routes and methods get the JSON envelope.
		if _, pattern := routes.Handler(r); pattern == "" {
			writeError(w, http.StatusNotFound, "not_found", id)
			return
		}
		ctx := inventory.WithRequestID(withOperator(r.Context(), id, p), id)
		routes.ServeHTTP(w, r.WithContext(ctx))
	})
}

type operatorKey struct{}

type operatorContext struct {
	id string
	p  oidc.Principal
}

func withOperator(ctx context.Context, id string, p oidc.Principal) context.Context {
	return context.WithValue(ctx, operatorKey{}, operatorContext{id: id, p: p})
}

// authenticate checks the single bearer credential. Failures never echo
// token content; an unreachable issuer key set is reported as 503.
func (a *operatorAPI) authenticate(w http.ResponseWriter, r *http.Request, id string) (oidc.Principal, bool) {
	values := r.Header.Values("Authorization")
	if a.browser != nil {
		if _, present, _ := cookieValue(r, sessionCookie); present {
			if len(values) != 0 {
				// One credential per request: a bearer token next to a
				// session cookie is ambiguous, so neither is used.
				writeError(w, http.StatusUnauthorized, "unauthenticated", id)
				return oidc.Principal{}, false
			}
			return a.sessionPrincipal(w, r, id)
		}
	}
	if len(values) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer`)
		writeError(w, http.StatusUnauthorized, "unauthenticated", id)
		return oidc.Principal{}, false
	}
	scheme, token, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t") {
		w.Header().Set("WWW-Authenticate", `Bearer`)
		writeError(w, http.StatusUnauthorized, "unauthenticated", id)
		return oidc.Principal{}, false
	}
	p, err := a.verifier.Verify(r.Context(), token)
	switch {
	case errors.Is(err, oidc.ErrUnavailable):
		a.logger.ErrorContext(r.Context(), "operator token keys unavailable", "requestId", id)
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "unavailable", id)
		return oidc.Principal{}, false
	case err != nil:
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeError(w, http.StatusUnauthorized, "unauthenticated", id)
		return oidc.Principal{}, false
	}
	return p, true
}

// require enforces the route's minimum role after authentication. Denials
// of audited actions (non-empty action) are themselves audited; denials of
// plain reads are not, so a viewer cannot fill the audit trail by reading.
func (a *operatorAPI) require(min oidc.Role, action string, next operatorHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oc, ok := r.Context().Value(operatorKey{}).(operatorContext)
		if !ok {
			// Unreachable through OperatorHandler; fail closed regardless.
			writeError(w, http.StatusUnauthorized, "unauthenticated", requestID())
			return
		}
		if oc.p.Role < min {
			if action != "" {
				a.record(r, oc.p, action, auditTarget(r), inventory.OutcomeDenied)
			}
			writeError(w, http.StatusForbidden, "forbidden", oc.id)
			return
		}
		next(w, r, oc.id, oc.p)
	})
}

func (a *operatorAPI) fail(w http.ResponseWriter, r *http.Request, id string, err error) {
	if e, ok := inventory.AsError(err); ok {
		writeError(w, statusForKind[e.Kind], e.Code, id)
		return
	}
	a.logger.ErrorContext(r.Context(), "operator request failed", "requestId", id, "route", r.Pattern)
	w.Header().Set("Retry-After", "5")
	writeError(w, http.StatusServiceUnavailable, "unavailable", id)
}

// query parses the query string strictly: only the named parameters, each
// at most once.
func query(r *http.Request, allowed ...string) (url.Values, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	for k, v := range q {
		if len(v) != 1 || !contains(allowed, k) {
			return nil, false
		}
	}
	return q, true
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// findingFilters are the query parameters that narrow and order findings,
// beyond the cursor and limit.
var findingFilters = []string{"sort", "state", "assetId", "algorithm", "concern", "priority", "rating", "q"}

func (a *operatorAPI) listFindings(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	cursor, limit, ok := page(w, r, id, findingFilters...)
	if !ok {
		return
	}
	q := r.URL.Query()
	out, err := a.svc.ListFindings(r.Context(), inventory.FindingQuery{Cursor: cursor, Limit: limit,
		Sort: q.Get("sort"), State: q.Get("state"), AssetID: q.Get("assetId"), Algorithm: q.Get("algorithm"),
		Concern: q.Get("concern"), Priority: q.Get("priority"), Rating: q.Get("rating"), Search: q.Get("q")})
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *operatorAPI) summarizeFindings(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	if _, ok := query(r); !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	out, err := a.svc.SummarizeFindings(r.Context())
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *operatorAPI) coverage(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	if _, ok := query(r); !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	c, err := a.svc.Coverage(r.Context())
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *operatorAPI) listScans(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	cursor, limit, ok := page(w, r, id, "assetId", "state")
	if !ok {
		return
	}
	q := r.URL.Query()
	out, err := a.svc.ListScans(r.Context(), inventory.ScanQuery{Cursor: cursor, Limit: limit, AssetID: q.Get("assetId"), State: q.Get("state")})
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *operatorAPI) getScan(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	if _, ok := query(r); !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	st, err := a.svc.GetScan(r.Context(), r.PathValue("scanId"))
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// principal maps an authenticated operator to the audited principal. A
// subject that is not a bounded token (Keycloak subjects are UUIDs) is
// recorded by digest, so audit identifiers stay within their pattern.
func principal(p oidc.Principal) inventory.Principal {
	id := "oidc:" + p.Subject
	// Listed as "operator:" + id, which must stay within 96 characters.
	if !contracts.ValidToken(id) || len(id) > 80 {
		sum := sha256.Sum256([]byte(p.Subject))
		id = "oidc-sha256:" + hex.EncodeToString(sum[:16])
	}
	return inventory.Principal{Kind: "operator", ID: id}
}

// auditTarget names the resource of a request from its path values only,
// joined like the store's targets; unknown or malformed values are replaced
// so the target stays a bounded token.
func auditTarget(r *http.Request) string {
	var parts []string
	for _, name := range []string{"collectorId", "assetId", "scopeId", "enrollmentId", "scanId"} {
		if v := r.PathValue(name); v != "" {
			if !contracts.ValidUUID(v) {
				v = "invalid"
			}
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ":")
}

// record writes a standalone audit event. A failure to record is logged by
// request ID; the response is unchanged, since the decision already stands.
func (a *operatorAPI) record(r *http.Request, p oidc.Principal, action, target, outcome string) {
	if err := a.svc.RecordAudit(r.Context(), principal(p), action, target, outcome); err != nil {
		oc, _ := r.Context().Value(operatorKey{}).(operatorContext)
		a.logger.ErrorContext(r.Context(), "audit record failed", "requestId", oc.id, "action", action)
	}
}

// MaxOperatorBodyBytes caps operator JSON request bodies.
const MaxOperatorBodyBytes = 64 << 10

func readOperatorBody(w http.ResponseWriter, r *http.Request, id string) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxOperatorBodyBytes)
	return readBody(w, r, id)
}

// write runs an audited mutation. Its own transaction audits success; a
// failure rolled that back, so the failure is recorded separately.
func (a *operatorAPI) write(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal, action string,
	status int, do func(inventory.Principal) (any, error)) {
	out, err := do(principal(p))
	if err != nil {
		a.record(r, p, action, auditTarget(r), inventory.OutcomeFailed)
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, status, out)
}

func ack(resourceID string, replayed bool) contracts.Ack {
	return contracts.Ack{ResourceID: resourceID, Replayed: replayed}
}

func (a *operatorAPI) registerAsset(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	body, ok := readOperatorBody(w, r, id)
	if !ok {
		return
	}
	a.write(w, r, id, p, "asset.register", http.StatusOK, func(pr inventory.Principal) (any, error) {
		in, err := contracts.DecodeAsset(body)
		if err != nil {
			return nil, err
		}
		assetID := r.PathValue("assetId")
		replayed, err := a.svc.RegisterAsset(r.Context(), pr, assetID, inventory.AssetInput{
			Kind: in.Kind, Namespace: in.Namespace, ExternalIdentity: in.ExternalIdentity, DisplayHandle: in.DisplayHandle})
		return ack(assetID, replayed), err
	})
}

func (a *operatorAPI) requestScan(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		writeError(w, http.StatusBadRequest, "unexpected_body", id)
		return
	}
	a.write(w, r, id, p, "scan.request", http.StatusAccepted, func(pr inventory.Principal) (any, error) {
		scopeID := r.PathValue("scopeId")
		return ack(scopeID, false), a.svc.RequestScan(r.Context(), pr, r.PathValue("assetId"), scopeID)
	})
}

func (a *operatorAPI) reviseScope(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	body, ok := readOperatorBody(w, r, id)
	if !ok {
		return
	}
	a.write(w, r, id, p, "scope.revise", http.StatusOK, func(pr inventory.Principal) (any, error) {
		in, err := contracts.DecodeScope(body)
		if err != nil {
			return nil, err
		}
		scopeID := r.PathValue("scopeId")
		replayed, err := a.svc.ReviseScope(r.Context(), pr, r.PathValue("assetId"), scopeID, inventory.ScopeInput{
			Revision: in.Revision, SelectorHandles: in.SelectorHandles, Detectors: in.Detectors,
			FreshnessHours: int(in.FreshnessHours), ScanHours: in.ScanHours, DailyUTC: in.DailyUTC, Origin: "api"})
		return ack(scopeID, replayed), err
	})
}

func (a *operatorAPI) setHostContext(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	body, ok := readOperatorBody(w, r, id)
	if !ok {
		return
	}
	a.write(w, r, id, p, "asset.context", http.StatusOK, func(pr inventory.Principal) (any, error) {
		in, err := contracts.DecodeHostContext(body)
		if err != nil {
			return nil, err
		}
		var years *int
		if in.ConfidentialityYears != nil {
			y := int(*in.ConfidentialityYears)
			years = &y
		}
		assetID := r.PathValue("assetId")
		replayed, err := a.svc.SetHostContext(r.Context(), pr, assetID, inventory.HostContext{
			Sensitivity: in.Sensitivity, ConfidentialityYears: years, Exposure: in.Exposure,
			Criticality: in.Criticality, Revision: in.Revision})
		return ack(assetID, replayed), err
	})
}

// EnrollmentGrant returns a one-use authorization exactly once.
type EnrollmentGrant struct {
	EnrollmentID  string `json:"enrollmentId"`
	Authorization string `json:"authorization"`
	ExpiresAt     string `json:"expiresAt"`
}

func (a *operatorAPI) createEnrollment(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	// The request has no body; anything sent is rejected rather than ignored.
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		writeError(w, http.StatusBadRequest, "unexpected_body", id)
		return
	}
	a.write(w, r, id, p, "enrollment.create", http.StatusCreated, func(pr inventory.Principal) (any, error) {
		g, err := a.svc.CreateEnrollment(r.Context(), pr, r.PathValue("assetId"))
		return EnrollmentGrant{EnrollmentID: g.EnrollmentID, Authorization: g.Authorization,
			ExpiresAt: g.ExpiresAt.UTC().Format(time.RFC3339)}, err
	})
}

func (a *operatorAPI) getEnrollment(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	if _, ok := query(r); !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	st, err := a.svc.GetEnrollment(r.Context(), r.PathValue("assetId"), r.PathValue("enrollmentId"))
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// installSettings fills in the console's collector install command. Unset
// fields are empty and the console asks for them.
func (a *operatorAPI) installSettings(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	if _, ok := query(r); !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	var out InstallSettings
	if a.browser != nil {
		out = a.browser.Install
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *operatorAPI) revokeEnrollment(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	a.write(w, r, id, p, "enrollment.revoke", http.StatusOK, func(pr inventory.Principal) (any, error) {
		enrollmentID := r.PathValue("enrollmentId")
		replayed, err := a.svc.RevokeEnrollment(r.Context(), pr, r.PathValue("assetId"), enrollmentID)
		return ack(enrollmentID, replayed), err
	})
}

func (a *operatorAPI) changeCollectorStatus(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	body, ok := readOperatorBody(w, r, id)
	if !ok {
		return
	}
	a.write(w, r, id, p, "collector.status", http.StatusOK, func(pr inventory.Principal) (any, error) {
		in, err := contracts.DecodeCollectorStatus(body)
		if err != nil {
			return nil, err
		}
		collectorID := r.PathValue("collectorId")
		replayed, err := a.svc.ChangeCollectorStatus(r.Context(), pr, collectorID, in.Status, in.ReasonCode)
		return ack(collectorID, replayed), err
	})
}

func (a *operatorAPI) assignCollector(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	body, ok := readOperatorBody(w, r, id)
	if !ok {
		return
	}
	a.write(w, r, id, p, "assignment.set", http.StatusOK, func(pr inventory.Principal) (any, error) {
		expiresAt, err := contracts.DecodeAssignment(body)
		if err != nil {
			return nil, err
		}
		assetID := r.PathValue("assetId")
		replayed, err := a.svc.AssignCollector(r.Context(), pr, r.PathValue("collectorId"), assetID, expiresAt)
		return ack(assetID, replayed), err
	})
}

func (a *operatorAPI) unassignCollector(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	a.write(w, r, id, p, "assignment.end", http.StatusOK, func(pr inventory.Principal) (any, error) {
		assetID := r.PathValue("assetId")
		replayed, err := a.svc.UnassignCollector(r.Context(), pr, r.PathValue("collectorId"), assetID)
		return ack(assetID, replayed), err
	})
}

// retryProjection queues a scan whose findings update used its last
// attempt again. Like enrollment, the request has no body.
func (a *operatorAPI) retryProjection(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		writeError(w, http.StatusBadRequest, "unexpected_body", id)
		return
	}
	a.write(w, r, id, p, "projection.retry", http.StatusAccepted, func(pr inventory.Principal) (any, error) {
		scanID := r.PathValue("scanId")
		return ack(scanID, false), a.svc.RetryProjection(r.Context(), pr, scanID)
	})
}

// page parses the shared cursor and limit query parameters.
func page(w http.ResponseWriter, r *http.Request, id string, extra ...string) (cursor string, limit int, ok bool) {
	q, ok := query(r, append([]string{"cursor", "limit"}, extra...)...)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return "", 0, false
	}
	limit = 50
	if raw, set := q["limit"]; set {
		n, err := strconv.Atoi(raw[0])
		if err != nil || strconv.Itoa(n) != raw[0] || n < 1 || n > inventory.MaxPageSize {
			writeError(w, http.StatusBadRequest, "invalid_limit", id)
			return "", 0, false
		}
		limit = n
	}
	cursor = q.Get("cursor")
	if _, set := q["cursor"]; set && (cursor == "" || len(cursor) > 512) {
		writeError(w, http.StatusBadRequest, "invalid_cursor", id)
		return "", 0, false
	}
	return cursor, limit, true
}

// listCollectors lists collectors, optionally only those in some states:
// state is a comma-separated list of states, or "attention".
func (a *operatorAPI) listCollectors(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	cursor, limit, ok := page(w, r, id, "state")
	if !ok {
		return
	}
	q := r.URL.Query()
	raw, set := q["state"]
	if set && raw[0] == "" {
		writeError(w, http.StatusBadRequest, "invalid_filter", id)
		return
	}
	states, err := inventory.ParseCollectorStates(q.Get("state"))
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	out, err := a.svc.ListCollectors(r.Context(), cursor, limit, states)
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *operatorAPI) summarizeCollectors(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	if _, ok := query(r); !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	out, err := a.svc.SummarizeCollectors(r.Context())
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *operatorAPI) listAssets(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	cursor, limit, ok := page(w, r, id)
	if !ok {
		return
	}
	out, err := a.svc.ListAssets(r.Context(), cursor, limit)
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *operatorAPI) listAudit(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	cursor, limit, ok := page(w, r, id)
	if !ok {
		return
	}
	out, err := a.svc.ListAudit(r.Context(), cursor, limit)
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// systemHealth reports the server's own checks for the System health page.
func (a *operatorAPI) systemHealth(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	if _, ok := query(r); !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	checks := a.svc.Health(r.Context())
	writeJSON(w, http.StatusOK, systemHealth{Status: doctor.Worst(checks), Checks: checks,
		AsOf: time.Now().UTC().Format(time.RFC3339)})
}

type systemHealth struct {
	Status doctor.Status  `json:"status"`
	Checks []doctor.Check `json:"checks"`
	AsOf   string         `json:"asOf"`
}

// whoami reports the caller's identity, for a UI deciding what to offer.
func (a *operatorAPI) whoami(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal) {
	if _, ok := query(r); !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	// name is for display only; empty when the sign-in gave none.
	writeJSON(w, http.StatusOK, map[string]string{"subject": p.Subject, "name": p.Name, "role": p.Role.String()})
}
