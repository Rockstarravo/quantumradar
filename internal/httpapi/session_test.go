package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

const (
	idpIssuer = "https://kc.example/realms/qr"
	uiOrigin  = "https://qr.example:10443"
)

// fakeFlow plays the identity provider: it remembers each login's PKCE
// verifier and issues codes that redeem only with that verifier.
type fakeFlow struct {
	mu        sync.Mutex
	verifiers map[string]string                    // state -> verifier
	codes     map[string]struct{ token, v string } // code -> grant
	err       error
}

func (f *fakeFlow) AuthorizationURL(state, verifier string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verifiers[state] = verifier
	return "https://kc.example/realms/qr/protocol/openid-connect/auth?state=" + state
}

func (f *fakeFlow) Exchange(_ context.Context, code, verifier string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", f.err
	}
	g, ok := f.codes[code]
	delete(f.codes, code)
	if !ok || g.v != verifier {
		return "", oidc.ErrUnauthenticated
	}
	return g.token, nil
}

func (f *fakeFlow) Issuer() string { return idpIssuer }

// authorize simulates the user signing in at the provider as token's owner.
func (f *fakeFlow) authorize(state, code, token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes[code] = struct{ token, v string }{token, f.verifiers[state]}
}

type browserEnv struct {
	pool  *pgxpool.Pool
	store *inventory.Store
	flow  *fakeFlow
	srv   *httptest.Server
}

func newBrowserEnv(t *testing.T) *browserEnv {
	t.Helper()
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	store := inventory.New(pool, issuer, nil)
	flow := &fakeFlow{verifiers: map[string]string{}, codes: map[string]struct{ token, v string }{}}
	v := fakeVerifier{
		"operator": {Subject: "op-1", Name: "Olga Operator", Role: oidc.RoleOperator},
		"viewer":   {Subject: "viewer-1", Role: oidc.RoleViewer},
		"no-role":  {Subject: "nobody", Role: oidc.RoleNone},
	}
	srv := httptest.NewTLSServer(httpapi.OperatorHandler(withHealth{store}, v, slog.New(slog.NewTextHandler(io.Discard, nil)),
		httpapi.DefaultLimits(nil), &httpapi.BrowserLogin{Flow: flow, Origin: uiOrigin}))
	t.Cleanup(srv.Close)
	return &browserEnv{pool: pool, store: store, flow: flow, srv: srv}
}

type browserReply struct {
	status  int
	header  http.Header
	cookies map[string]*http.Cookie
	body    map[string]any
}

// send makes one request without following redirects. headers are
// name/value pairs; cookies are sent as given.
func (e *browserEnv) send(t *testing.T, method, path string, cookies map[string]string, headers ...string) browserReply {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	client := e.srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := browserReply{status: resp.StatusCode, header: resp.Header, cookies: map[string]*http.Cookie{}}
	for _, c := range resp.Cookies() {
		out.cookies[c.Name] = c
	}
	raw, _ := io.ReadAll(resp.Body)
	if len(raw) > 0 && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			t.Fatalf("%s %s: bad JSON %q", method, path, raw)
		}
	}
	return out
}

func (r browserReply) code() string { s, _ := r.body["code"].(string); return s }

// beginLogin starts a login and returns its state and state cookie.
func (e *browserEnv) beginLogin(t *testing.T) (state string, cookie *http.Cookie) {
	t.Helper()
	r := e.send(t, "GET", "/auth/login", nil)
	if r.status != http.StatusSeeOther {
		t.Fatalf("login: %d %v", r.status, r.body)
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil || loc.Host != "kc.example" {
		t.Fatalf("login redirect %q", r.header.Get("Location"))
	}
	state = loc.Query().Get("state")
	cookie = r.cookies["__Host-qr_login"]
	if cookie == nil || cookie.Value != state || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode ||
		cookie.Path != "/" || cookie.Domain != "" || cookie.MaxAge != int(inventory.LoginTTL.Seconds()) {
		t.Fatalf("state cookie %+v", cookie)
	}
	return state, cookie
}

func callbackPath(code, state, iss string) string {
	q := url.Values{"code": {code}, "state": {state}, "session_state": {"kc-session"}}
	if iss != "" {
		q.Set("iss", iss)
	}
	return "/auth/callback?" + q.Encode()
}

// signIn runs the whole flow as token's owner and returns the session and
// CSRF cookie values.
func (e *browserEnv) signIn(t *testing.T, token string) (session, csrf string) {
	t.Helper()
	state, sc := e.beginLogin(t)
	e.flow.authorize(state, "code-"+token+state[:6], token)
	r := e.send(t, "GET", callbackPath("code-"+token+state[:6], state, idpIssuer), map[string]string{sc.Name: sc.Value})
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/" {
		t.Fatalf("callback: %d %v %v", r.status, r.header, r.body)
	}
	s, c := r.cookies["__Host-qr_session"], r.cookies["__Host-qr_csrf"]
	if s == nil || !s.Secure || !s.HttpOnly || s.SameSite != http.SameSiteStrictMode || s.Path != "/" || s.Domain != "" ||
		s.MaxAge != int(inventory.SessionLifetime.Seconds()) || len(s.Value) != 43 {
		t.Fatalf("session cookie %+v", s)
	}
	if c == nil || !c.Secure || c.HttpOnly || c.SameSite != http.SameSiteStrictMode || len(c.Value) != 43 || c.Value == s.Value {
		t.Fatalf("CSRF cookie %+v", c)
	}
	if cleared := r.cookies["__Host-qr_login"]; cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("state cookie not cleared: %+v", cleared)
	}
	return s.Value, c.Value
}

func (e *browserEnv) putAsset(t *testing.T, session string, headers ...string) browserReply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, e.srv.URL+"/v1/assets/"+assetID, strings.NewReader(assetBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "__Host-qr_session", Value: session})
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return browserReply{status: resp.StatusCode, header: resp.Header, body: body}
}

func TestBrowserLoginSessionAndCSRF(t *testing.T) {
	e := newBrowserEnv(t)
	session, csrf := e.signIn(t, "operator")
	cookie := map[string]string{"__Host-qr_session": session}

	// Reads need only the session.
	r := e.send(t, "GET", "/auth/session", cookie)
	// The session keeps the name the sign-in gave, to show in place of the ID.
	if r.status != http.StatusOK || r.body["subject"] != "op-1" || r.body["name"] != "Olga Operator" || r.body["role"] != "operator" {
		t.Fatalf("whoami: %d %v", r.status, r.body)
	}
	for name, want := range map[string]string{"Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", "Cache-Control": "no-store",
		"Strict-Transport-Security": "max-age=31536000"} {
		if r.header.Get(name) != want {
			t.Fatalf("%s: %q", name, r.header.Get(name))
		}
	}
	if r := e.send(t, "GET", "/v1/coverage", cookie); r.status != http.StatusOK {
		t.Fatalf("read: %d %v", r.status, r.body)
	}

	// Writes need the exact origin and the CSRF token.
	for name, headers := range map[string][]string{
		"nothing":         nil,
		"origin only":     {"Origin", uiOrigin},
		"token only":      {"X-CSRF-Token", csrf},
		"wrong origin":    {"Origin", "https://evil.example", "X-CSRF-Token", csrf},
		"origin w/ slash": {"Origin", uiOrigin + "/", "X-CSRF-Token", csrf},
		"null origin":     {"Origin", "null", "X-CSRF-Token", csrf},
		"wrong token":     {"Origin", uiOrigin, "X-CSRF-Token", session},
		"two tokens":      {"Origin", uiOrigin, "X-CSRF-Token", csrf, "X-CSRF-Token", csrf},
		"two origins":     {"Origin", uiOrigin, "Origin", uiOrigin, "X-CSRF-Token", csrf},
	} {
		if r := e.putAsset(t, session, headers...); r.status != http.StatusForbidden || r.code() != "csrf_failed" {
			t.Fatalf("%s: %d %v", name, r.status, r.body)
		}
	}
	if r := e.putAsset(t, session, "Origin", uiOrigin, "X-CSRF-Token", csrf); r.status != http.StatusOK {
		t.Fatalf("write with CSRF proof: %d %v", r.status, r.body)
	}

	// A bearer token next to a session cookie is refused outright.
	r = e.send(t, "GET", "/v1/coverage", cookie, "Authorization", "Bearer operator")
	if r.status != http.StatusUnauthorized || r.code() != "unauthenticated" {
		t.Fatalf("cookie and bearer: %d %v", r.status, r.body)
	}
	// Bearer clients are unaffected by the browser flow.
	if r := e.send(t, "GET", "/auth/session", nil, "Authorization", "Bearer viewer"); r.status != http.StatusOK || r.body["role"] != "viewer" || r.body["name"] != "" {
		t.Fatalf("bearer whoami: %d %v", r.status, r.body)
	}

	// Logout needs the CSRF proof, ends the session and clears cookies.
	if r := e.send(t, "POST", "/auth/logout", cookie); r.status != http.StatusForbidden || r.code() != "csrf_failed" {
		t.Fatalf("logout without CSRF: %d %v", r.status, r.body)
	}
	r = e.send(t, "POST", "/auth/logout", cookie, "Origin", uiOrigin, "X-CSRF-Token", csrf)
	if r.status != http.StatusNoContent || r.cookies["__Host-qr_session"] == nil || r.cookies["__Host-qr_session"].MaxAge >= 0 ||
		r.cookies["__Host-qr_csrf"] == nil || r.cookies["__Host-qr_csrf"].MaxAge >= 0 {
		t.Fatalf("logout: %d %v", r.status, r.cookies)
	}
	r = e.send(t, "GET", "/v1/coverage", cookie)
	if r.status != http.StatusUnauthorized || r.cookies["__Host-qr_session"] == nil || r.cookies["__Host-qr_session"].MaxAge >= 0 {
		t.Fatalf("after logout: %d %v", r.status, r.body)
	}
	// Logging out again, or with no session, only clears cookies.
	if r := e.send(t, "POST", "/auth/logout", cookie); r.status != http.StatusNoContent {
		t.Fatalf("repeat logout: %d", r.status)
	}
	if r := e.send(t, "POST", "/auth/logout", nil); r.status != http.StatusNoContent {
		t.Fatalf("logout without session: %d", r.status)
	}
}

func TestBackgroundReadsDoNotKeepASessionAlive(t *testing.T) {
	e := newBrowserEnv(t)
	session, csrf := e.signIn(t, "operator")
	cookie := map[string]string{"__Host-qr_session": session}
	ctx := context.Background()
	// Age the session's last use past the write throttle.
	if _, err := e.pool.Exec(ctx, `UPDATE operator_session SET created_at = created_at - interval '5 minutes', last_seen_at = last_seen_at - interval '5 minutes'`); err != nil {
		t.Fatal(err)
	}
	lastSeen := func() time.Time {
		var at time.Time
		if err := e.pool.QueryRow(ctx, `SELECT last_seen_at FROM operator_session`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	before := lastSeen()
	if r := e.send(t, "GET", "/v1/coverage", cookie, "QR-Background", "1"); r.status != http.StatusOK {
		t.Fatalf("background read: %d %v", r.status, r.body)
	}
	if !lastSeen().Equal(before) {
		t.Fatal("a background read counted as use")
	}
	// Anything but exactly one "1" on a read is ordinary use.
	for name, headers := range map[string][]string{
		"other value": {"QR-Background", "0"},
		"two values":  {"QR-Background", "1", "QR-Background", "1"},
	} {
		if _, err := e.pool.Exec(ctx, `UPDATE operator_session SET last_seen_at = $1`, before); err != nil {
			t.Fatal(err)
		}
		if r := e.send(t, "GET", "/v1/coverage", cookie, headers...); r.status != http.StatusOK {
			t.Fatalf("%s: %d %v", name, r.status, r.body)
		}
		if !lastSeen().After(before) {
			t.Fatalf("%s: the read did not count as use", name)
		}
	}
	// A write is always use, header or not.
	if _, err := e.pool.Exec(ctx, `UPDATE operator_session SET last_seen_at = $1`, before); err != nil {
		t.Fatal(err)
	}
	if r := e.putAsset(t, session, "Origin", uiOrigin, "X-CSRF-Token", csrf, "QR-Background", "1"); r.status != http.StatusOK {
		t.Fatalf("write: %d %v", r.status, r.body)
	}
	if !lastSeen().After(before) {
		t.Fatal("a write marked as background did not count as use")
	}
}

func TestBrowserCallbackRefusals(t *testing.T) {
	e := newBrowserEnv(t)
	fresh := func() (string, map[string]string) {
		state, c := e.beginLogin(t)
		e.flow.authorize(state, "code-"+state, "operator")
		return state, map[string]string{c.Name: c.Value}
	}
	expectFailed := func(name string, r browserReply) {
		t.Helper()
		if r.status != http.StatusUnauthorized || r.code() != "login_failed" || r.cookies["__Host-qr_session"] != nil {
			t.Fatalf("%s: %d %v %v", name, r.status, r.body, r.cookies)
		}
	}

	state, cookie := fresh()
	expectFailed("no state cookie", e.send(t, "GET", callbackPath("code-"+state, state, idpIssuer), nil))
	other, _ := fresh()
	expectFailed("another browser's state", e.send(t, "GET", callbackPath("code-"+other, other, idpIssuer), cookie))
	expectFailed("wrong issuer", e.send(t, "GET", callbackPath("code-"+state, state, "https://evil.example/realms/qr"), cookie))
	expectFailed("missing issuer", e.send(t, "GET", callbackPath("code-"+state, state, ""), cookie))
	expectFailed("provider error", e.send(t, "GET", "/auth/callback?error=access_denied&state="+state+"&iss="+url.QueryEscape(idpIssuer), cookie))
	expectFailed("provider error with a code", e.send(t, "GET", callbackPath("code-"+state, state, idpIssuer)+"&error=access_denied", cookie))
	expectFailed("missing code", e.send(t, "GET", "/auth/callback?state="+state+"&iss="+url.QueryEscape(idpIssuer), cookie))
	dup := e.send(t, "GET", "/auth/callback?code=a&code=b&state="+state+"&iss="+url.QueryEscape(idpIssuer), cookie)
	if dup.status != http.StatusBadRequest || dup.code() != "invalid_query" {
		t.Fatalf("duplicate code: %d %v", dup.status, dup.body)
	}
	if r := e.send(t, "GET", callbackPath("code-"+state, state, idpIssuer)+"&next=/evil", cookie); r.status != http.StatusBadRequest {
		t.Fatalf("unknown parameter: %d", r.status)
	}
	// None of the refusals above consumed the login: it still succeeds once...
	if r := e.send(t, "GET", callbackPath("code-"+state, state, idpIssuer), cookie); r.status != http.StatusSeeOther {
		t.Fatalf("valid callback: %d %v", r.status, r.body)
	}
	// ...and only once, even with a fresh code for the same state.
	e.flow.authorize(state, "code-again", "operator")
	expectFailed("replayed state", e.send(t, "GET", callbackPath("code-again", state, idpIssuer), cookie))

	// A code issued for another login's verifier is refused by the provider.
	a, ca := fresh()
	b, _ := fresh()
	e.flow.authorize(b, "code-b", "operator")
	expectFailed("code from another login", e.send(t, "GET", callbackPath("code-b", a, idpIssuer), ca))

	// Accounts without a QuantumRadar role get no session.
	s, c := fresh()
	e.flow.authorize(s, "code-none", "no-role")
	if r := e.send(t, "GET", callbackPath("code-none", s, idpIssuer), c); r.status != http.StatusForbidden || r.cookies["__Host-qr_session"] != nil {
		t.Fatalf("no role: %d %v", r.status, r.body)
	}

	// An unreachable provider is a temporary condition.
	s, c = fresh()
	e.flow.err = oidc.ErrUnavailable
	if r := e.send(t, "GET", callbackPath("code-"+s, s, idpIssuer), c); r.status != http.StatusServiceUnavailable || r.header.Get("Retry-After") == "" {
		t.Fatalf("provider down: %d %v", r.status, r.body)
	}
}

func TestBrowserSessionCookieHygiene(t *testing.T) {
	e := newBrowserEnv(t)
	session, _ := e.signIn(t, "viewer")
	for name, cookies := range map[string]map[string]string{
		"malformed": {"__Host-qr_session": "not-a-session"},
		"unknown":   {"__Host-qr_session": strings.Repeat("A", 43)},
	} {
		r := e.send(t, "GET", "/v1/coverage", cookies)
		if r.status != http.StatusUnauthorized || r.code() != "unauthenticated" {
			t.Fatalf("%s: %d %v", name, r.status, r.body)
		}
	}
	// A duplicated cookie may be a planted one shadowing the real session.
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/v1/coverage", nil)
	req.Header.Set("Cookie", "__Host-qr_session="+session+"; __Host-qr_session="+session)
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("duplicate session cookie: %d", resp.StatusCode)
	}
	// Login takes no parameters, so nothing chooses where the browser lands.
	if r := e.send(t, "GET", "/auth/login?next=https://evil.example", nil); r.status != http.StatusBadRequest {
		t.Fatalf("login with parameters: %d", r.status)
	}
	// Methods other than the defined ones fall through to authentication.
	if r := e.send(t, "POST", "/auth/login", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("POST /auth/login: %d", r.status)
	}
	if r := e.send(t, "GET", "/auth/logout", map[string]string{"__Host-qr_session": session}); r.status != http.StatusNotFound {
		t.Fatalf("GET /auth/logout: %d", r.status)
	}
}

func TestBrowserLoginDisabledIgnoresCookies(t *testing.T) {
	svc := &fakeOperatorService{}
	srv := operatorServer(t, svc)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/auth/login", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/auth/login without browser login: %d", resp.StatusCode)
	}
	r := call(t, srv, http.MethodGet, "/v1/coverage", "Bearer viewer")
	if r.status != http.StatusOK {
		t.Fatalf("bearer: %d", r.status)
	}
}

func TestBrowserLoginConfigurationIsChecked(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, b := range map[string]*httpapi.BrowserLogin{
		"no flow":       {Origin: uiOrigin},
		"http origin":   {Flow: &fakeFlow{}, Origin: "http://qr.example"},
		"origin w/path": {Flow: &fakeFlow{}, Origin: uiOrigin + "/ui"},
		"trailing /":    {Flow: &fakeFlow{}, Origin: uiOrigin + "/"},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s accepted", name)
				}
			}()
			httpapi.OperatorHandler(&fakeOperatorService{}, fakeVerifier{}, logger, httpapi.DefaultLimits(nil), b)
		}()
	}
}
