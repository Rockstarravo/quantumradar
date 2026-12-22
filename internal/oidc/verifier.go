// Package oidc verifies operator bearer access tokens issued by the site's
// Keycloak realm and maps them to QuantumRadar roles.
//
// Verification is deliberately narrow: an asymmetric algorithm allowlist,
// keys only from the configured JWKS endpoint, exact issuer, required
// audience, required expiry, Keycloak access tokens only (typ "Bearer"), and
// roles from one configured claim. Tokens are never logged or stored.
package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Role is an operator role. Higher roles include every lower one.
type Role int

const (
	RoleNone Role = iota
	RoleViewer
	RoleAnalyst
	RoleOperator
	RoleAdministrator
)

var roleNames = []string{"", "viewer", "analyst", "operator", "administrator"}

func (r Role) String() string {
	if r < RoleNone || int(r) >= len(roleNames) {
		return "invalid"
	}
	return roleNames[r]
}

// ParseRole maps a role name from String back to its Role. RoleNone and
// unknown names are not accepted.
func ParseRole(name string) (Role, bool) {
	for i := RoleViewer; int(i) < len(roleNames); i++ {
		if roleNames[i] == name {
			return i, true
		}
	}
	return RoleNone, false
}

// Principal is an authenticated operator.
type Principal struct {
	Subject string
	// Name is what to call the person on screen, from the token's
	// standard profile claims; empty when it carries none fit to show.
	// It is never used to decide anything.
	Name string
	Role Role
}

var (
	// ErrUnauthenticated reports a token that is missing, malformed,
	// untrusted or expired. Its text never contains token content.
	ErrUnauthenticated = errors.New("oidc: unauthenticated")
	// ErrUnavailable reports that the issuer's key set could not be fetched,
	// so the token could not be checked. Callers answer 503, not 401.
	ErrUnavailable = errors.New("oidc: key set unavailable")
)

const (
	// MaxTokenBytes bounds the bearer token accepted for parsing.
	MaxTokenBytes = 8 << 10
	// maxJWKSBytes bounds the key set response.
	maxJWKSBytes = 256 << 10
	// leeway tolerates small clock differences on exp, nbf and iat.
	leeway = 30 * time.Second
	// minRefresh rate-limits key set fetches, whether triggered by an
	// unknown key ID or by an earlier failure, so forged kids or an issuer
	// outage cannot turn the server into a request amplifier.
	minRefresh = 10 * time.Second
	// maxKeyAge bounds how long a fetched key set is trusted before the
	// issuer must confirm it again: a key removed at the issuer stops
	// verifying within this time.
	maxKeyAge = 5 * time.Minute
	// maxStaleAge bounds how long the last good key set keeps serving
	// while it cannot be confirmed. Past it, verification is unavailable
	// rather than trusting keys that may have been withdrawn.
	maxStaleAge = time.Hour
	maxSubject  = 255
)

// Algorithms are the accepted JWS algorithms. Symmetric and "none" are
// never accepted, which also rules out algorithm-confusion attacks.
var Algorithms = []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256, jose.ES384}

// Config describes the trusted token issuer.
type Config struct {
	Issuer     string // exact "iss", e.g. https://idp.example/realms/qr
	Audience   string // required "aud" entry for this API
	JWKSURL    string // https URL of the realm's certificate endpoint
	RolesClaim string // dot path to a string array; default realm_access.roles
	RolePrefix string // role names are <prefix>viewer etc.; default "quantumradar-"
	HTTPClient *http.Client
	Now        func() time.Time
}

// Verifier validates bearer tokens. It is safe for concurrent use.
type Verifier struct {
	cfg       Config
	rolesPath []string

	// mu guards keys and fetchedAt for lookups. refreshMu serializes
	// fetches and guards lastAttempt, so a slow fetch never blocks tokens
	// with known keys.
	mu          sync.RWMutex
	keys        map[string]jose.JSONWebKey
	fetchedAt   time.Time
	refreshMu   sync.Mutex
	lastAttempt time.Time
}

// cached is a key lookup in the current key set.
type cached struct {
	key    jose.JSONWebKey
	found  bool
	loaded bool          // a key set has been fetched at least once
	age    time.Duration // since that set was fetched
}

func (v *Verifier) lookup(kid string) cached {
	v.mu.RLock()
	defer v.mu.RUnlock()
	k, ok := v.keys[kid]
	return cached{key: k, found: ok, loaded: v.keys != nil, age: v.cfg.Now().Sub(v.fetchedAt)}
}

// usable reports whether a cached key may be used without fetching.
func (c cached) usable() bool { return c.found && c.age < maxKeyAge }

// fallback answers when no fetch could confirm the key set: the last good
// set serves until maxStaleAge, then verification is unavailable.
func (c cached) fallback(cause error) (jose.JSONWebKey, error) {
	switch {
	case !c.loaded || c.age >= maxStaleAge:
		if cause != nil {
			return jose.JSONWebKey{}, fmt.Errorf("%w: %w", ErrUnavailable, cause)
		}
		return jose.JSONWebKey{}, ErrUnavailable
	case c.found:
		return c.key, nil
	default:
		return jose.JSONWebKey{}, ErrUnauthenticated
	}
}

// New validates cfg and returns a verifier. Keys are fetched lazily.
func New(cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.JWKSURL == "" {
		return nil, errors.New("oidc: issuer, audience and JWKS URL are required")
	}
	u, err := url.Parse(cfg.JWKSURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("oidc: JWKS URL must be an https URL without credentials")
	}
	if cfg.RolesClaim == "" {
		cfg.RolesClaim = "realm_access.roles"
	}
	if cfg.RolePrefix == "" {
		cfg.RolePrefix = "quantumradar-"
	}
	path := strings.Split(cfg.RolesClaim, ".")
	for _, p := range path {
		if p == "" {
			return nil, errors.New("oidc: invalid roles claim path")
		}
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Verifier{cfg: cfg, rolesPath: path}, nil
}

// Verify authenticates a raw bearer token. It fails with
// ErrUnauthenticated, or ErrUnavailable when keys could not be fetched.
func (v *Verifier) Verify(ctx context.Context, raw string) (Principal, error) {
	if raw == "" || len(raw) > MaxTokenBytes {
		return Principal{}, ErrUnauthenticated
	}
	tok, err := jwt.ParseSigned(raw, Algorithms)
	if err != nil || len(tok.Headers) != 1 {
		return Principal{}, ErrUnauthenticated
	}
	h := tok.Headers[0]
	if h.KeyID == "" {
		return Principal{}, ErrUnauthenticated
	}
	key, err := v.key(ctx, h.KeyID, jose.SignatureAlgorithm(h.Algorithm))
	if err != nil {
		return Principal{}, err
	}

	var std jwt.Claims
	var extra map[string]any
	if err := tok.Claims(key.Key, &std, &extra); err != nil {
		return Principal{}, ErrUnauthenticated
	}
	now := v.cfg.Now()
	if std.Expiry == nil || std.Subject == "" || len(std.Subject) > maxSubject {
		return Principal{}, ErrUnauthenticated
	}
	if err := std.ValidateWithLeeway(jwt.Expected{
		Issuer:      v.cfg.Issuer,
		AnyAudience: jwt.Audience{v.cfg.Audience},
		Time:        now,
	}, leeway); err != nil {
		return Principal{}, ErrUnauthenticated
	}
	// Keycloak marks access tokens typ "Bearer"; ID and refresh tokens
	// carry other types and must never authorize API calls.
	if typ, _ := extra["typ"].(string); typ != "Bearer" {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{Subject: std.Subject, Name: displayName(extra), Role: v.role(extra)}, nil
}

// maxName bounds a display name, in characters.
const maxName = 128

// displayName picks the first of the standard claims name, email and
// preferred_username that is plain text of 1 to maxName characters, with
// no control or formatting characters that could disguise it on screen.
func displayName(claims map[string]any) string {
	for _, key := range []string{"name", "email", "preferred_username"} {
		s, _ := claims[key].(string)
		s = strings.TrimSpace(s)
		if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxName {
			continue
		}
		if strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
			continue
		}
		return s
	}
	return ""
}

// role returns the highest QuantumRadar role named in the roles claim.
func (v *Verifier) role(claims map[string]any) Role {
	var cur any = claims
	for _, p := range v.rolesPath {
		m, ok := cur.(map[string]any)
		if !ok {
			return RoleNone
		}
		cur = m[p]
	}
	list, ok := cur.([]any)
	if !ok {
		return RoleNone
	}
	best := RoleNone
	for _, item := range list {
		name, ok := item.(string)
		if !ok || !strings.HasPrefix(name, v.cfg.RolePrefix) {
			continue
		}
		for r := RoleViewer; r <= RoleAdministrator; r++ {
			if name[len(v.cfg.RolePrefix):] == roleNames[r] && r > best {
				best = r
			}
		}
	}
	return best
}

// key returns the verification key for kid, refreshing the key set when
// kid is unknown or the set is older than maxKeyAge.
func (v *Verifier) key(ctx context.Context, kid string, alg jose.SignatureAlgorithm) (jose.JSONWebKey, error) {
	c := v.lookup(kid)
	k := c.key
	if !c.usable() {
		var err error
		if k, err = v.refresh(ctx, kid); err != nil {
			return jose.JSONWebKey{}, err
		}
	}
	if !compatible(k, alg) {
		return jose.JSONWebKey{}, ErrUnauthenticated
	}
	return k, nil
}

// refresh fetches the key set at most once per minRefresh. Concurrent
// misses wait for one fetch and then re-check, instead of each fetching.
// A known key in a stale set does not wait behind a fetch already in
// flight: it serves from the cache within maxStaleAge.
func (v *Verifier) refresh(ctx context.Context, kid string) (jose.JSONWebKey, error) {
	if c := v.lookup(kid); c.found && c.age < maxStaleAge {
		if !v.refreshMu.TryLock() {
			return c.key, nil
		}
	} else {
		v.refreshMu.Lock()
	}
	defer v.refreshMu.Unlock()
	c := v.lookup(kid)
	if c.usable() {
		return c.key, nil // another request's fetch confirmed it
	}
	now := v.cfg.Now()
	if !v.lastAttempt.IsZero() && now.Sub(v.lastAttempt) < minRefresh {
		return c.fallback(nil)
	}
	v.lastAttempt = now
	// A caller that disconnects must not abort the shared fetch and start
	// the backoff; the HTTP client timeout still bounds it.
	keys, err := v.fetch(context.WithoutCancel(ctx))
	if err != nil {
		return c.fallback(err)
	}
	v.mu.Lock()
	v.keys, v.fetchedAt = keys, now
	v.mu.Unlock()
	k, ok := keys[kid]
	if !ok {
		// Removed or never published: either way no longer trusted.
		return jose.JSONWebKey{}, ErrUnauthenticated
	}
	return k, nil
}

// compatible binds the header algorithm to the key type, and to the key's
// declared algorithm when it has one.
func compatible(k jose.JSONWebKey, alg jose.SignatureAlgorithm) bool {
	if k.Algorithm != "" && k.Algorithm != string(alg) {
		return false
	}
	switch pub := k.Key.(type) {
	case *rsa.PublicKey:
		return alg == jose.RS256 || alg == jose.PS256
	case *ecdsa.PublicKey:
		return (alg == jose.ES256 && pub.Curve == elliptic.P256()) || (alg == jose.ES384 && pub.Curve == elliptic.P384())
	}
	return false
}

// fetch downloads the key set, keeping only usable public signing keys.
func (v *Verifier) fetch(ctx context.Context) (map[string]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, errors.New("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil || len(body) > maxJWKSBytes {
		return nil, errors.New("unreadable or oversized key set")
	}
	// Decode entries one by one so a single unsupported key (Keycloak also
	// publishes encryption keys) does not invalidate the whole set.
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, errors.New("malformed key set")
	}
	keys := map[string]jose.JSONWebKey{}
	ambiguous := map[string]bool{}
	for _, raw := range set.Keys {
		var k jose.JSONWebKey
		if json.Unmarshal(raw, &k) != nil || k.KeyID == "" || !k.Valid() || !k.IsPublic() {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if pub, ok := k.Key.(*rsa.PublicKey); ok && pub.N.BitLen() < 2048 {
			continue
		}
		if _, dup := keys[k.KeyID]; dup {
			ambiguous[k.KeyID] = true
		}
		keys[k.KeyID] = k
	}
	// Ambiguous key IDs are dropped rather than guessed between.
	for kid := range ambiguous {
		delete(keys, kid)
	}
	return keys, nil
}
