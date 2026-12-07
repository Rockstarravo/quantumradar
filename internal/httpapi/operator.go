package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
)

// OperatorService is the inventory behavior the operator API reads.
type OperatorService interface {
	ListFindings(ctx context.Context, cursor string, limit int) (inventory.FindingPage, error)
	Coverage(ctx context.Context) (inventory.Coverage, error)
	GetScan(ctx context.Context, id string) (inventory.ScanStatus, error)
}

// TokenVerifier authenticates operator bearer tokens.
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (oidc.Principal, error)
}

type operatorAPI struct {
	svc      OperatorService
	verifier TokenVerifier
	logger   *slog.Logger
}

type operatorHandler func(w http.ResponseWriter, r *http.Request, id string, p oidc.Principal)

// OperatorHandler serves the operator read API. Every request, including
// one for an unknown route, is authenticated before it is routed, so
// unauthenticated callers learn nothing about the route table.
func OperatorHandler(svc OperatorService, verifier TokenVerifier, logger *slog.Logger) http.Handler {
	a := &operatorAPI{svc: svc, verifier: verifier, logger: logger}
	routes := http.NewServeMux()
	routes.Handle("GET /v1/findings", a.require(oidc.RoleViewer, a.listFindings))
	routes.Handle("GET /v1/coverage", a.require(oidc.RoleViewer, a.coverage))
	routes.Handle("GET /v1/scans/{scanId}", a.require(oidc.RoleViewer, a.getScan))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := requestID()
		p, ok := a.authenticate(w, r, id)
		if !ok {
			return
		}
		// Handler only resolves the route; ServeHTTP below sets path values
		// and r.Pattern. Unknown routes and methods get the JSON envelope.
		if _, pattern := routes.Handler(r); pattern == "" {
			writeError(w, http.StatusNotFound, "not_found", id)
			return
		}
		routes.ServeHTTP(w, r.WithContext(withOperator(r.Context(), id, p)))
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

// require enforces the route's minimum role after authentication.
func (a *operatorAPI) require(min oidc.Role, next operatorHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oc, ok := r.Context().Value(operatorKey{}).(operatorContext)
		if !ok {
			// Unreachable through OperatorHandler; fail closed regardless.
			writeError(w, http.StatusUnauthorized, "unauthenticated", requestID())
			return
		}
		if oc.p.Role < min {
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

func (a *operatorAPI) listFindings(w http.ResponseWriter, r *http.Request, id string, _ oidc.Principal) {
	q, ok := query(r, "cursor", "limit")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	limit := 50
	if raw, set := q["limit"]; set {
		n, err := strconv.Atoi(raw[0])
		if err != nil || strconv.Itoa(n) != raw[0] || n < 1 || n > inventory.MaxPageSize {
			writeError(w, http.StatusBadRequest, "invalid_limit", id)
			return
		}
		limit = n
	}
	cursor := q.Get("cursor")
	if _, set := q["cursor"]; set && (cursor == "" || len(cursor) > 512) {
		writeError(w, http.StatusBadRequest, "invalid_cursor", id)
		return
	}
	page, err := a.svc.ListFindings(r.Context(), cursor, limit)
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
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
