package inventory

import (
	"errors"
	"fmt"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

// Kind classifies a domain failure for the transport layer.
type Kind int

const (
	KindInvalid         Kind = iota + 1 // malformed request (400)
	KindUnauthenticated                 // credential not recognized (401)
	KindForbidden                       // authenticated but not permitted (403)
	KindNotFound                        // unknown or not visible (404)
	KindConflict                        // identity reuse or incompatible state (409)
	KindGone                            // expired resource (410)
	KindUnprocessable                   // well-formed but incoherent (422)
)

// Error is a bounded domain failure. Code is safe to return to the caller;
// it never contains request content.
type Error struct {
	Kind Kind
	Code string
}

func (e *Error) Error() string { return fmt.Sprintf("%s (%d)", e.Code, e.Kind) }

func fail(kind Kind, code string) error { return &Error{Kind: kind, Code: code} }

// AsError extracts a domain error, mapping contract validation failures.
func AsError(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	if errors.Is(err, contracts.ErrInvalid) {
		return &Error{Kind: KindInvalid, Code: "invalid_request"}, true
	}
	return nil, false
}
