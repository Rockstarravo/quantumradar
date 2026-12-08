// Package httpapi exposes the collector protocol over HTTPS. Enrollment is
// served on a server-authenticated TLS listener; every other collector
// route requires a verified client certificate and stored-state checks.
package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/ratelimit"
)

// MaxBodyBytes caps managed JSON request bodies.
const MaxBodyBytes = 1 << 20

// Service is the inventory behavior the collector API depends on.
type Service interface {
	Enroll(ctx context.Context, body []byte) (contracts.Certificate, error)
	Authenticate(ctx context.Context, peer identity.Peer) (string, error)
	Renew(ctx context.Context, peer identity.Peer, body []byte) (contracts.Certificate, error)
	Heartbeat(ctx context.Context, collectorID string, body []byte) (contracts.Ack, error)
	StartScan(ctx context.Context, collectorID, scanID string, body []byte) (contracts.Ack, error)
	PutBatch(ctx context.Context, collectorID, scanID string, sequence int, body []byte) (contracts.Ack, error)
	FinalizeScan(ctx context.Context, collectorID, scanID string, body []byte) (contracts.Ack, error)
	ListPlans(ctx context.Context, collectorID string) ([]contracts.Plan, error)
}

type api struct {
	svc     Service
	logger  *slog.Logger
	limiter *ratelimit.Limiter
}

func requestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

var statusForKind = map[inventory.Kind]int{
	inventory.KindInvalid:         http.StatusBadRequest,
	inventory.KindUnauthenticated: http.StatusUnauthorized,
	inventory.KindForbidden:       http.StatusForbidden,
	inventory.KindNotFound:        http.StatusNotFound,
	inventory.KindConflict:        http.StatusConflict,
	inventory.KindGone:            http.StatusGone,
	inventory.KindUnprocessable:   http.StatusUnprocessableEntity,
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, id string) {
	writeJSON(w, status, contracts.Error{Code: code, RequestID: id})
}

// fail maps an error to the bounded envelope. Unexpected errors are logged
// by request ID only and reported as temporarily unavailable.
func (a *api) fail(w http.ResponseWriter, r *http.Request, id string, err error) {
	if e, ok := inventory.AsError(err); ok {
		writeError(w, statusForKind[e.Kind], e.Code, id)
		return
	}
	a.logger.ErrorContext(r.Context(), "collector request failed", "requestId", id, "route", r.Pattern)
	w.Header().Set("Retry-After", "5")
	writeError(w, http.StatusServiceUnavailable, "unavailable", id)
}

// readBody enforces media type, identity encoding and the size cap.
func readBody(w http.ResponseWriter, r *http.Request, id string) ([]byte, bool) {
	if enc := r.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		writeError(w, http.StatusBadRequest, "unsupported_encoding", id)
		return nil, false
	}
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		writeError(w, http.StatusBadRequest, "unsupported_media_type", id)
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", id)
		} else {
			writeError(w, http.StatusBadRequest, "invalid_request", id)
		}
		return nil, false
	}
	return body, true
}

// EnrollmentHandler serves POST /v1/collectors/enroll.
func EnrollmentHandler(svc Service, logger *slog.Logger, limits Limits) http.Handler {
	a := &api{svc: svc, logger: logger}
	limiter := mustLimiter(limits.Enrollment, "enrollment")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/collectors/enroll", func(w http.ResponseWriter, r *http.Request) {
		id := requestID()
		if !allowSource(w, r, limiter, id) {
			return
		}
		body, ok := readBody(w, r, id)
		if !ok {
			return
		}
		cert, err := a.svc.Enroll(r.Context(), body)
		if err != nil {
			a.fail(w, r, id, err)
			return
		}
		writeJSON(w, http.StatusCreated, cert)
	})
	return mux
}

type collectorHandler func(w http.ResponseWriter, r *http.Request, id, collectorID string, body []byte)

// authenticated verifies the TLS client chain against stored identity state
// on every request. Forwarded identity headers are never consulted.
func (a *api) authenticated(next collectorHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := requestID()
		collectorID, ok := a.identify(w, r, id)
		if !ok {
			return
		}
		body, ok := readBody(w, r, id)
		if !ok {
			return
		}
		next(w, r, id, collectorID, body)
	}
}

// identify maps the request's chain-verified client certificate to an
// active collector, charging the certificate's rate budget first.
func (a *api) identify(w http.ResponseWriter, r *http.Request, id string) (string, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		writeError(w, http.StatusUnauthorized, "unauthenticated", id)
		return "", false
	}
	peer, ok := identity.PeerFromChain(r.TLS.VerifiedChains[0])
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", id)
		return "", false
	}
	// Keyed by the chain-verified certificate, before any database work.
	if !allow(w, a.limiter, peer.IssuerID+"/"+peer.Serial, id) {
		return "", false
	}
	collectorID, err := a.svc.Authenticate(r.Context(), peer)
	if err != nil {
		a.fail(w, r, id, err)
		return "", false
	}
	return collectorID, true
}

func (a *api) ack(w http.ResponseWriter, r *http.Request, id string, ack contracts.Ack, err error) {
	if err != nil {
		a.fail(w, r, id, err)
		return
	}
	writeJSON(w, http.StatusOK, ack)
}

// CollectorHandler serves the mTLS collector routes.
func CollectorHandler(svc Service, logger *slog.Logger, limits Limits) http.Handler {
	a := &api{svc: svc, logger: logger, limiter: mustLimiter(limits.Collector, "collector")}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/collector/certificate", a.authenticated(func(w http.ResponseWriter, r *http.Request, id, _ string, body []byte) {
		// authenticated already verified this chain; renewal is bound to
		// the presenting certificate itself, not just the collector.
		peer, _ := identity.PeerFromChain(r.TLS.VerifiedChains[0])
		cert, err := a.svc.Renew(r.Context(), peer, body)
		if err != nil {
			a.fail(w, r, id, err)
			return
		}
		writeJSON(w, http.StatusCreated, cert)
	}))
	mux.HandleFunc("POST /v1/collector/heartbeat", a.authenticated(func(w http.ResponseWriter, r *http.Request, id, collectorID string, body []byte) {
		ack, err := a.svc.Heartbeat(r.Context(), collectorID, body)
		a.ack(w, r, id, ack, err)
	}))
	mux.HandleFunc("PUT /v1/collector/scans/{scanId}", a.authenticated(func(w http.ResponseWriter, r *http.Request, id, collectorID string, body []byte) {
		ack, err := a.svc.StartScan(r.Context(), collectorID, r.PathValue("scanId"), body)
		a.ack(w, r, id, ack, err)
	}))
	mux.HandleFunc("PUT /v1/collector/scans/{scanId}/batches/{sequence}", a.authenticated(func(w http.ResponseWriter, r *http.Request, id, collectorID string, body []byte) {
		raw := r.PathValue("sequence")
		sequence, err := strconv.Atoi(raw)
		if err != nil || strconv.Itoa(sequence) != raw {
			writeError(w, http.StatusBadRequest, "invalid_request", id)
			return
		}
		ack, err := a.svc.PutBatch(r.Context(), collectorID, r.PathValue("scanId"), sequence, body)
		a.ack(w, r, id, ack, err)
	}))
	mux.HandleFunc("GET /v1/collector/plans", func(w http.ResponseWriter, r *http.Request) {
		id := requestID()
		collectorID, ok := a.identify(w, r, id)
		if !ok {
			return
		}
		if r.ContentLength != 0 || len(r.URL.RawQuery) != 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", id)
			return
		}
		plans, err := a.svc.ListPlans(r.Context(), collectorID)
		if err != nil {
			a.fail(w, r, id, err)
			return
		}
		writeJSON(w, http.StatusOK, plans)
	})
	mux.HandleFunc("PUT /v1/collector/scans/{scanId}/finalization", a.authenticated(func(w http.ResponseWriter, r *http.Request, id, collectorID string, body []byte) {
		ack, err := a.svc.FinalizeScan(r.Context(), collectorID, r.PathValue("scanId"), body)
		a.ack(w, r, id, ack, err)
	}))
	return mux
}

// EnrollmentTLS is the server-authenticated configuration for enrollment.
func EnrollmentTLS(server tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13}
}

// OperatorTLS is the server-authenticated configuration for the operator
// API. TLS 1.2 stays available for operator tooling; Go's defaults restrict
// it to AEAD, forward-secret suites.
func OperatorTLS(server tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS12}
}

// CollectorTLS requires a client certificate chaining to clientRoots with
// client-auth usage. Stored-state checks still run per request.
func CollectorTLS(server tls.Certificate, clientRoots *x509.CertPool) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{server},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientRoots,
	}
}
