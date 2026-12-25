package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	issuer   = "https://idp.test/realms/qr"
	audience = "quantumradar-api"
)

var (
	rsaKey, _   = rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _    = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	baseTime    = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
)

type idp struct {
	gate    chan struct{} // when non-nil, fetches wait for it to close
	mu      sync.Mutex
	keys    []jose.JSONWebKey
	status  int
	fetches atomic.Int32
	srv     *httptest.Server
}

func newIDP(t *testing.T, keys ...jose.JSONWebKey) *idp {
	p := &idp{keys: keys, status: http.StatusOK}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.fetches.Add(1)
		p.mu.Lock()
		gate := p.gate
		p.mu.Unlock()
		if gate != nil {
			<-gate
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.status != http.StatusOK {
			w.WriteHeader(p.status)
			return
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: p.keys})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *idp) set(status int, keys ...jose.JSONWebKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status, p.keys = status, keys
}

func pub(kid string, key any, alg jose.SignatureAlgorithm) jose.JSONWebKey {
	k := jose.JSONWebKey{KeyID: kid, Algorithm: string(alg), Use: "sig"}
	switch priv := key.(type) {
	case *rsa.PrivateKey:
		k.Key = &priv.PublicKey
	case *ecdsa.PrivateKey:
		k.Key = &priv.PublicKey
	}
	return k
}

type clock struct{ t atomic.Int64 }

func (c *clock) now() time.Time          { return time.Unix(0, c.t.Load()) }
func (c *clock) advance(d time.Duration) { c.t.Add(int64(d)) }

func newVerifier(t *testing.T, p *idp, c *clock, mutate ...func(*Config)) *Verifier {
	t.Helper()
	c.t.Store(baseTime.UnixNano())
	cfg := Config{Issuer: issuer, Audience: audience, JWKSURL: p.srv.URL + "/certs", HTTPClient: p.srv.Client(), Now: c.now}
	for _, m := range mutate {
		m(&cfg)
	}
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type claims map[string]any

func good() claims {
	return claims{
		"iss": issuer, "aud": []string{audience, "account"}, "sub": "user-1", "typ": "Bearer",
		"iat": baseTime.Unix(), "exp": baseTime.Add(5 * time.Minute).Unix(),
		"realm_access": map[string]any{"roles": []any{"offline_access", "quantumradar-viewer"}},
	}
}

func sign(t *testing.T, alg jose.SignatureAlgorithm, key any, kid string, c claims) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if kid != "" {
		opts = opts.WithHeader("kid", kid)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(map[string]any(c)).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestVerifyAcceptsKeycloakAccessTokens(t *testing.T) {
	p := newIDP(t, pub("rsa", rsaKey, jose.RS256), pub("ec", ecKey, jose.ES256))
	var c clock
	v := newVerifier(t, p, &c)
	for _, tc := range []struct {
		alg jose.SignatureAlgorithm
		key any
		kid string
	}{{jose.RS256, rsaKey, "rsa"}, {jose.ES256, ecKey, "ec"}} {
		got, err := v.Verify(context.Background(), sign(t, tc.alg, tc.key, tc.kid, good()))
		if err != nil || got != (Principal{Subject: "user-1", Role: RoleViewer}) {
			t.Fatalf("%s: %+v %v", tc.alg, got, err)
		}
	}
	if n := p.fetches.Load(); n != 1 {
		t.Fatalf("key set fetched %d times, want 1", n)
	}
}

// The name shown for a person comes from the standard profile claims the
// access token already carries: name, then email, then
// preferred_username. A missing, odd or overlong value is left out, and the
// console then shows the subject.
func TestVerifyReadsTheDisplayName(t *testing.T) {
	p := newIDP(t, pub("rsa", rsaKey, jose.RS256))
	var c clock
	v := newVerifier(t, p, &c)
	long := strings.Repeat("x", 129)
	for _, tc := range []struct {
		extra claims
		want  string
	}{
		{claims{"name": "Ada Lovelace", "email": "ada@example.test", "preferred_username": "ada"}, "Ada Lovelace"},
		{claims{"email": "ada@example.test", "preferred_username": "ada"}, "ada@example.test"},
		{claims{"preferred_username": "ada"}, "ada"},
		{claims{"name": "  ", "preferred_username": " ada "}, "ada"},
		{claims{"name": "Ada\nLovelace", "email": 42, "preferred_username": "ada"}, "ada"},
		{claims{"name": long}, ""},
		{claims{"name": "Ada\u202eLovelace"}, ""},
		{claims{}, ""},
	} {
		cl := good()
		for k, val := range tc.extra {
			cl[k] = val
		}
		got, err := v.Verify(context.Background(), sign(t, jose.RS256, rsaKey, "rsa", cl))
		if err != nil || got.Name != tc.want || got.Subject != "user-1" {
			t.Errorf("%v: %+v %v, want name %q", tc.extra, got, err, tc.want)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	p := newIDP(t, pub("rsa", rsaKey, jose.RS256), pub("ec", ecKey, jose.ES256))
	var c clock
	v := newVerifier(t, p, &c)
	with := func(k string, val any) claims {
		m := good()
		if val == nil {
			delete(m, k)
		} else {
			m[k] = val
		}
		return m
	}
	hs, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")},
		(&jose.SignerOptions{}).WithHeader("kid", "rsa"))
	if err != nil {
		t.Fatal(err)
	}
	hsTok, _ := jwt.Signed(hs).Claims(map[string]any(good())).Serialize()
	payload, _ := json.Marshal(good())
	noneTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"rsa"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "."
	valid := sign(t, jose.RS256, rsaKey, "rsa", good())
	parts := strings.Split(valid, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), "user-1", "user-2", 1))) + "." + parts[2]

	cases := map[string]string{
		"empty":            "",
		"garbage":          "not-a-token",
		"oversize":         strings.Repeat("a", MaxTokenBytes+1),
		"alg none":         noneTok,
		"HS256 confusion":  hsTok,
		"tampered payload": tampered,
		"wrong key":        sign(t, jose.RS256, otherKey, "rsa", good()),
		"no kid":           sign(t, jose.RS256, rsaKey, "", good()),
		"unknown kid":      sign(t, jose.RS256, rsaKey, "nope", good()),
		"alg/key mismatch": sign(t, jose.PS256, rsaKey, "rsa", good()), // key declares RS256
		"EC key, RSA kid":  sign(t, jose.ES256, ecKey, "rsa", good()),
		"wrong issuer":     sign(t, jose.RS256, rsaKey, "rsa", with("iss", issuer+"x")),
		"wrong audience":   sign(t, jose.RS256, rsaKey, "rsa", with("aud", "account")),
		"no audience":      sign(t, jose.RS256, rsaKey, "rsa", with("aud", nil)),
		"expired":          sign(t, jose.RS256, rsaKey, "rsa", with("exp", baseTime.Add(-time.Minute).Unix())),
		"no expiry":        sign(t, jose.RS256, rsaKey, "rsa", with("exp", nil)),
		"not yet valid":    sign(t, jose.RS256, rsaKey, "rsa", with("nbf", baseTime.Add(time.Minute).Unix())),
		"issued in future": sign(t, jose.RS256, rsaKey, "rsa", with("iat", baseTime.Add(time.Minute).Unix())),
		"ID token":         sign(t, jose.RS256, rsaKey, "rsa", with("typ", "ID")),
		"refresh token":    sign(t, jose.RS256, rsaKey, "rsa", with("typ", "Refresh")),
		"no typ":           sign(t, jose.RS256, rsaKey, "rsa", with("typ", nil)),
		"no subject":       sign(t, jose.RS256, rsaKey, "rsa", with("sub", nil)),
		"oversize subject": sign(t, jose.RS256, rsaKey, "rsa", with("sub", strings.Repeat("s", maxSubject+1))),
	}
	for name, tok := range cases {
		if got, err := v.Verify(context.Background(), tok); !errors.Is(err, ErrUnauthenticated) || got != (Principal{}) {
			t.Errorf("%s: got %+v, %v", name, got, err)
		}
	}
	// Within leeway is accepted.
	if _, err := v.Verify(context.Background(), sign(t, jose.RS256, rsaKey, "rsa", with("exp", baseTime.Add(-10*time.Second).Unix()))); err != nil {
		t.Errorf("expiry within leeway rejected: %v", err)
	}
}

func TestRoles(t *testing.T) {
	p := newIDP(t, pub("rsa", rsaKey, jose.RS256))
	var c clock
	v := newVerifier(t, p, &c)
	roles := func(r ...any) claims {
		m := good()
		m["realm_access"] = map[string]any{"roles": r}
		return m
	}
	for _, tc := range []struct {
		c    claims
		want Role
	}{
		{roles("quantumradar-viewer", "quantumradar-administrator"), RoleAdministrator},
		{roles("quantumradar-analyst"), RoleNone},
		{roles("quantumradar-operator"), RoleOperator},
		{roles("administrator", "admin", "quantumradar-root", "QUANTUMRADAR-VIEWER", 7), RoleNone},
		{roles(), RoleNone},
		{func() claims { m := good(); delete(m, "realm_access"); return m }(), RoleNone},
		{func() claims { m := good(); m["realm_access"] = "quantumradar-administrator"; return m }(), RoleNone},
		{func() claims {
			m := good()
			m["realm_access"] = map[string]any{"roles": "quantumradar-administrator"}
			return m
		}(), RoleNone},
	} {
		got, err := v.Verify(context.Background(), sign(t, jose.RS256, rsaKey, "rsa", tc.c))
		if err != nil || got.Role != tc.want {
			t.Errorf("%v: got %v %v, want %v", tc.c["realm_access"], got.Role, err, tc.want)
		}
	}

	// A configured client-role claim and prefix.
	cv := newVerifier(t, p, &c, func(cfg *Config) {
		cfg.RolesClaim = "resource_access.quantumradar-api.roles"
		cfg.RolePrefix = "qr:"
	})
	m := good()
	m["resource_access"] = map[string]any{"quantumradar-api": map[string]any{"roles": []any{"qr:viewer"}}}
	if got, err := cv.Verify(context.Background(), sign(t, jose.RS256, rsaKey, "rsa", m)); err != nil || got.Role != RoleViewer {
		t.Fatalf("client roles: %v %v", got.Role, err)
	}
}

func TestKeyRotationAndRefreshLimits(t *testing.T) {
	p := newIDP(t, pub("old", rsaKey, jose.RS256))
	var c clock
	v := newVerifier(t, p, &c)
	ctx := context.Background()
	if _, err := v.Verify(ctx, sign(t, jose.RS256, rsaKey, "old", good())); err != nil {
		t.Fatal(err)
	}
	// Forged kids do not cause a fetch per request.
	for i := 0; i < 20; i++ {
		_, _ = v.Verify(ctx, sign(t, jose.RS256, otherKey, "forged", good()))
	}
	if n := p.fetches.Load(); n != 1 {
		t.Fatalf("fetches after forged kids = %d, want 1", n)
	}

	// Rotation: the new key is picked up after the refresh interval.
	p.set(http.StatusOK, pub("old", rsaKey, jose.RS256), pub("new", ecKey, jose.ES256))
	c.advance(minRefresh)
	if _, err := v.Verify(ctx, sign(t, jose.ES256, ecKey, "new", good())); err != nil {
		t.Fatalf("rotated key: %v", err)
	}

	// An issuer outage keeps the last good keys working.
	p.set(http.StatusInternalServerError)
	c.advance(minRefresh)
	if _, err := v.Verify(ctx, sign(t, jose.RS256, otherKey, "unknown", good())); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unknown kid during outage: %v", err)
	}
	if _, err := v.Verify(ctx, sign(t, jose.RS256, rsaKey, "old", good())); err != nil {
		t.Fatalf("cached key during outage: %v", err)
	}
}

func TestUnavailableWhenNoKeysEverLoaded(t *testing.T) {
	p := newIDP(t)
	p.set(http.StatusServiceUnavailable)
	var c clock
	v := newVerifier(t, p, &c)
	tok := sign(t, jose.RS256, rsaKey, "rsa", good())
	for i := 0; i < 5; i++ {
		if _, err := v.Verify(context.Background(), tok); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if n := p.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1 within the refresh interval", n)
	}
	p.set(http.StatusOK, pub("rsa", rsaKey, jose.RS256))
	c.advance(minRefresh)
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
}

func TestKeySetFiltering(t *testing.T) {
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	enc := pub("enc", rsaKey, "")
	enc.Use = "enc"
	priv := jose.JSONWebKey{KeyID: "priv", Key: rsaKey, Algorithm: string(jose.RS256)}
	p := newIDP(t, pub("weak", weak, jose.RS256), enc, priv,
		pub("dup", rsaKey, jose.RS256), pub("dup", otherKey, jose.RS256), pub("ok", rsaKey, ""))
	var c clock
	v := newVerifier(t, p, &c)
	for kid, key := range map[string]*rsa.PrivateKey{"weak": weak, "enc": rsaKey, "priv": rsaKey, "dup": otherKey} {
		if _, err := v.Verify(context.Background(), sign(t, jose.RS256, key, kid, good())); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("kid %s accepted: %v", kid, err)
		}
	}
	// A key without a declared algorithm accepts either RSA algorithm.
	for _, alg := range []jose.SignatureAlgorithm{jose.RS256, jose.PS256} {
		if _, err := v.Verify(context.Background(), sign(t, alg, rsaKey, "ok", good())); err != nil {
			t.Errorf("%s with undeclared key algorithm: %v", alg, err)
		}
	}
}

func TestNewValidatesConfig(t *testing.T) {
	for _, cfg := range []Config{
		{},
		{Issuer: issuer, Audience: audience, JWKSURL: "http://idp.test/certs"},
		{Issuer: issuer, Audience: audience, JWKSURL: "https://user:pw@idp.test/certs"},
		{Issuer: issuer, Audience: audience, JWKSURL: "https://idp.test/certs", RolesClaim: "a..b"},
		{Issuer: issuer, JWKSURL: "https://idp.test/certs"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}

func TestSlowFetchDoesNotBlockKnownKeys(t *testing.T) {
	p := newIDP(t, pub("rsa", rsaKey, jose.RS256))
	var c clock
	v := newVerifier(t, p, &c)
	ctx := context.Background()
	known := sign(t, jose.RS256, rsaKey, "rsa", good())
	if _, err := v.Verify(ctx, known); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release) // runs before the server closes, even on failure
	p.mu.Lock()
	p.gate = gate
	p.keys = append(p.keys, pub("new", ecKey, jose.ES256))
	p.mu.Unlock()
	c.advance(minRefresh)

	// Several concurrent misses for a rotated key wait on one fetch.
	rotated := sign(t, jose.ES256, ecKey, "new", good())
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := v.Verify(ctx, rotated)
			errs <- err
		}()
	}
	for p.fetches.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	// While that fetch hangs, tokens with known keys still verify promptly.
	done := make(chan error, 1)
	go func() { _, err := v.Verify(ctx, known); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("known-key verification blocked behind a key set fetch")
	}
	release()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("rotated key: %v", err)
		}
	}
	if n := p.fetches.Load(); n != 2 {
		t.Fatalf("fetches = %d, want 2 (initial plus one shared refresh)", n)
	}
}

func TestCallerCancellationDoesNotAbortFetch(t *testing.T) {
	p := newIDP(t, pub("rsa", rsaKey, jose.RS256))
	var c clock
	v := newVerifier(t, p, &c)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Verify(ctx, sign(t, jose.RS256, rsaKey, "rsa", good())); err != nil {
		t.Fatalf("fetch with cancelled caller: %v", err)
	}
}

func TestRemovedKeysStopVerifyingAndStaleKeysAreBounded(t *testing.T) {
	p := newIDP(t, pub("old", rsaKey, jose.RS256), pub("new", ecKey, jose.ES256))
	var c clock
	v := newVerifier(t, p, &c)
	ctx := context.Background()
	long := good()
	long["exp"] = baseTime.Add(3 * time.Hour).Unix()
	old, current := sign(t, jose.RS256, rsaKey, "old", long), sign(t, jose.ES256, ecKey, "new", long)
	if _, err := v.Verify(ctx, old); err != nil {
		t.Fatal(err)
	}

	// The issuer withdraws "old" while tokens keep naming it.
	p.set(http.StatusOK, pub("new", ecKey, jose.ES256))
	c.advance(maxKeyAge - time.Second)
	if _, err := v.Verify(ctx, old); err != nil {
		t.Fatalf("within the key set's lifetime: %v", err)
	}
	if n := p.fetches.Load(); n != 1 {
		t.Fatalf("fetches within the lifetime = %d, want 1", n)
	}
	c.advance(time.Second)
	for i := 0; i < 5; i++ {
		if _, err := v.Verify(ctx, old); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("withdrawn key, attempt %d: %v", i, err)
		}
	}
	if n := p.fetches.Load(); n != 2 {
		t.Fatalf("fetches = %d, want 2: one refresh, then the refresh limit", n)
	}
	if _, err := v.Verify(ctx, current); err != nil {
		t.Fatalf("published key: %v", err)
	}

	// During an outage the last good set serves, but only for so long.
	p.set(http.StatusInternalServerError)
	c.advance(maxKeyAge)
	if _, err := v.Verify(ctx, current); err != nil {
		t.Fatalf("stale key during an outage: %v", err)
	}
	c.advance(maxStaleAge - maxKeyAge)
	if _, err := v.Verify(ctx, current); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("key set past its stale limit: %v", err)
	}
	c.advance(minRefresh)
	if _, err := v.Verify(ctx, current); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("still unconfirmed: %v", err)
	}
	p.set(http.StatusOK, pub("new", ecKey, jose.ES256))
	c.advance(minRefresh)
	if _, err := v.Verify(ctx, current); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
}

func TestStaleKeysAndFetchesInFlight(t *testing.T) {
	p := newIDP(t, pub("rsa", rsaKey, jose.RS256))
	var c clock
	v := newVerifier(t, p, &c)
	ctx := context.Background()
	long := good()
	long["exp"] = baseTime.Add(3 * time.Hour).Unix()
	known, rotated := sign(t, jose.RS256, rsaKey, "rsa", long), sign(t, jose.ES256, ecKey, "new", long)
	if _, err := v.Verify(ctx, known); err != nil {
		t.Fatal(err)
	}
	hold := func() func() {
		gate := make(chan struct{})
		var once sync.Once
		release := func() { once.Do(func() { close(gate) }) }
		t.Cleanup(release)
		p.mu.Lock()
		p.gate = gate
		p.mu.Unlock()
		return func() {
			release()
			p.mu.Lock()
			p.gate = nil
			p.mu.Unlock()
		}
	}
	prompt := func(want error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { _, err := v.Verify(ctx, known); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, want) && !(want == nil && err == nil) {
				t.Fatalf("known key: %v, want %v", err, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("known key waited behind a fetch")
		}
	}

	// A stale set: misses queue behind one fetch, a known key does not.
	c.advance(maxKeyAge)
	release := hold()
	p.set(http.StatusOK, pub("rsa", rsaKey, jose.RS256), pub("new", ecKey, jose.ES256))
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := v.Verify(ctx, rotated); errs <- err }()
	}
	for p.fetches.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	prompt(nil)
	// Time passes while the fetch hangs; the waiters still share its result.
	c.advance(minRefresh)
	release()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("rotated key: %v", err)
		}
	}
	if n := p.fetches.Load(); n != 2 {
		t.Fatalf("fetches = %d, want 2", n)
	}

	// Past the stale limit, a known key waits for the fetch in flight and
	// is refused when that fetch fails.
	p.set(http.StatusInternalServerError)
	c.advance(maxStaleAge)
	release = hold()
	first := make(chan error, 1)
	go func() { _, err := v.Verify(ctx, rotated); first <- err }()
	for p.fetches.Load() < 3 {
		time.Sleep(time.Millisecond)
	}
	waiting := make(chan error, 1)
	go func() { _, err := v.Verify(ctx, known); waiting <- err }()
	select {
	case err := <-waiting:
		t.Fatalf("a key past its stale limit was used without waiting: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	for _, ch := range []chan error{first, waiting} {
		if err := <-ch; !errors.Is(err, ErrUnavailable) {
			t.Fatalf("past the stale limit: %v", err)
		}
	}
}
