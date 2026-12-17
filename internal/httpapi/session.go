package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
)

// Browser session cookies. The __Host- prefix makes browsers insist on
// Secure, Path=/ and no Domain, so a sibling host cannot plant or read them.
const (
	loginCookie   = "__Host-qr_login"
	sessionCookie = "__Host-qr_session"
	// csrfCookie is readable by the UI's script, which echoes it in the
	// X-CSRF-Token header; the server checks the header against a hash.
	csrfCookie = "__Host-qr_csrf"
	csrfHeader = "X-CSRF-Token"
)

// LoginFlow is the authorization-code exchange with the identity provider.
type LoginFlow interface {
	AuthorizationURL(state, verifier string) string
	Exchange(ctx context.Context, code, verifier string) (accessToken string, err error)
	Issuer() string
}

// BrowserLogin enables interactive login on the operator listener.
type BrowserLogin struct {
	Flow LoginFlow
	// Origin is this listener's origin as browsers see it, for example
	// https://quantumradar.example:10443. Cookie-authenticated writes must
	// carry exactly this Origin header.
	Origin string
	// Assets, when set, holds the console: index.html and files under
	// assets/. They are served to anyone, before authentication, because
	// they hold no data; every read they make is authenticated.
	Assets fs.FS
	// Install fills in the collector install command the console shows.
	Install InstallSettings
}

// InstallSettings are what a collector host needs to reach this server.
// Each is optional; the console asks for what is missing.
type InstallSettings struct {
	// Server is the host name or address collectors use for this server.
	Server string `json:"server"`
	// CA is the PEM certificate collectors trust for the server's TLS.
	CA string `json:"ca"`
	// Release is the collector release to install, such as v1.2.3.
	Release string `json:"release"`
}

// SessionService is the session storage the browser login uses.
type SessionService interface {
	BeginLogin(ctx context.Context, stateHash []byte, codeVerifier string) error
	ConsumeLogin(ctx context.Context, stateHash []byte) (string, error)
	CreateSession(ctx context.Context, p inventory.Principal, tokenHash, csrfHash []byte, subject, role, name string) (time.Time, error)
	LookupSession(ctx context.Context, tokenHash []byte, touch bool) (inventory.Session, error)
	EndSession(ctx context.Context, p inventory.Principal, tokenHash []byte) (bool, error)
}

func hashSecret(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

// validSecret accepts only the 43-character base64url values NewSecret makes.
func validSecret(s string) bool {
	if len(s) != 43 {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration, httpOnly bool, sameSite http.SameSite) {
	age := int(maxAge / time.Second)
	if value == "" {
		age = -1
	}
	// Always Secure. Only the CSRF cookie is readable by script: the console
	// echoes it in a header (double submit).
	cookie := &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: age, //nolint:gosec // see above.
		Secure: true, HttpOnly: httpOnly, SameSite: sameSite}
	http.SetCookie(w, cookie)
}

func clearSessionCookies(w http.ResponseWriter) {
	setCookie(w, sessionCookie, "", 0, true, http.SameSiteStrictMode)
	setCookie(w, csrfCookie, "", 0, false, http.SameSiteStrictMode)
}

// cookieValue returns the single value of a cookie. A cookie sent more
// than once is refused (present but not ok), since a duplicate can be a
// planted value shadowing the real one.
func cookieValue(r *http.Request, name string) (value string, present, ok bool) {
	found := r.CookiesNamed(name)
	switch len(found) {
	case 0:
		return "", false, false
	case 1:
		return found[0].Value, true, true
	default:
		return "", true, false
	}
}

// login starts the authorization-code flow: a fresh state, bound to this
// browser by cookie, and a PKCE verifier kept server-side.
func (a *operatorAPI) login(w http.ResponseWriter, r *http.Request, id string) {
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	state, verifier := oidc.NewSecret(), oidc.NewSecret()
	if err := a.sessions.BeginLogin(r.Context(), hashSecret(state), verifier); err != nil {
		a.fail(w, r, id, err)
		return
	}
	// Lax, not Strict: the browser must send it on the redirect back
	// from the identity provider, which is a cross-site navigation.
	setCookie(w, loginCookie, state, inventory.LoginTTL, true, http.SameSiteLaxMode)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, a.browser.Flow.AuthorizationURL(state, verifier), http.StatusSeeOther)
}

var callbackParams = []string{"code", "state", "session_state", "iss", "error", "error_description", "error_uri"}

// callback finishes the flow. Every failure is a generic login_failed:
// the response never says which check refused.
func (a *operatorAPI) callback(w http.ResponseWriter, r *http.Request, id string) {
	// The state cookie is single-use whatever happens next.
	setCookie(w, loginCookie, "", 0, true, http.SameSiteLaxMode)
	q, ok := query(r, callbackParams...)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	state, code := q.Get("state"), q.Get("code")
	cookie, _, cookieOK := cookieValue(r, loginCookie)
	switch {
	case q.Has("error"), code == "", !validSecret(state), !cookieOK,
		subtle.ConstantTimeCompare([]byte(cookie), []byte(state)) != 1,
		// RFC 9207: the response names its issuer, which must be ours.
		q.Get("iss") != a.browser.Flow.Issuer():
		writeError(w, http.StatusUnauthorized, "login_failed", id)
		return
	}
	ctx := inventory.WithRequestID(r.Context(), id)
	verifier, err := a.sessions.ConsumeLogin(ctx, hashSecret(state))
	if err != nil {
		a.loginFailed(w, r, id, err)
		return
	}
	token, err := a.browser.Flow.Exchange(ctx, code, verifier)
	if err != nil {
		a.loginFailed(w, r, id, err)
		return
	}
	p, err := a.verifier.Verify(ctx, token)
	if err != nil {
		a.loginFailed(w, r, id, err)
		return
	}
	if p.Role == oidc.RoleNone {
		a.record(r.WithContext(ctx), p, "session.login", "session", inventory.OutcomeDenied)
		writeError(w, http.StatusForbidden, "forbidden", id)
		return
	}
	session, csrf := oidc.NewSecret(), oidc.NewSecret()
	if _, err := a.sessions.CreateSession(ctx, principal(p), hashSecret(session), hashSecret(csrf), p.Subject, p.Role.String(), p.Name); err != nil {
		a.fail(w, r, id, err)
		return
	}
	setCookie(w, sessionCookie, session, inventory.SessionLifetime, true, http.SameSiteStrictMode)
	setCookie(w, csrfCookie, csrf, inventory.SessionLifetime, false, http.SameSiteStrictMode)
	w.Header().Set("Cache-Control", "no-store")
	// A fixed target: nothing in the request chooses where the browser goes.
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *operatorAPI) loginFailed(w http.ResponseWriter, r *http.Request, id string, err error) {
	e, isDomain := inventory.AsError(err)
	switch {
	case errors.Is(err, oidc.ErrUnavailable):
		a.logger.ErrorContext(r.Context(), "operator login provider unavailable", "requestId", id)
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "unavailable", id)
	case errors.Is(err, oidc.ErrUnauthenticated), isDomain && e.Kind == inventory.KindUnauthenticated:
		writeError(w, http.StatusUnauthorized, "login_failed", id)
	default:
		a.fail(w, r, id, err)
	}
}

// logout ends the session. Without a live session it only clears cookies,
// so it is safe to repeat; with one, it needs the same CSRF proof as any
// other cookie-authenticated write.
func (a *operatorAPI) logout(w http.ResponseWriter, r *http.Request, id string) {
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_query", id)
		return
	}
	token, present, ok := cookieValue(r, sessionCookie)
	if present && ok && validSecret(token) {
		s, err := a.sessions.LookupSession(r.Context(), hashSecret(token), true)
		if err == nil {
			if !a.csrfOK(r, s.CSRFHash) {
				writeError(w, http.StatusForbidden, "csrf_failed", id)
				return
			}
			p := oidc.Principal{Subject: s.Subject}
			if _, err := a.sessions.EndSession(inventory.WithRequestID(r.Context(), id), principal(p), hashSecret(token)); err != nil {
				a.fail(w, r, id, err)
				return
			}
		} else if e, isDomain := inventory.AsError(err); !isDomain || e.Kind != inventory.KindUnauthenticated {
			a.fail(w, r, id, err)
			return
		}
	}
	clearSessionCookies(w)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// csrfOK requires the exact listener origin and the session's CSRF token.
func (a *operatorAPI) csrfOK(r *http.Request, csrfHash []byte) bool {
	origins := r.Header.Values("Origin")
	tokens := r.Header.Values(csrfHeader)
	if len(origins) != 1 || origins[0] != a.browser.Origin || len(tokens) != 1 || !validSecret(tokens[0]) {
		return false
	}
	return subtle.ConstantTimeCompare(hashSecret(tokens[0]), csrfHash) == 1
}

// backgroundHeader marks a console read the user did not ask for, such as
// a timed refresh. It can only shorten a session, never extend one, so
// it needs no proof.
const backgroundHeader = "QR-Background"

// background reports whether a request is a background read: a safe
// method carrying exactly one backgroundHeader of "1". Writes always
// count as use.
func background(r *http.Request) bool {
	v := r.Header.Values(backgroundHeader)
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(v) == 1 && v[0] == "1"
}

// sessionPrincipal authenticates a request by session cookie. Writes also
// need the CSRF proof; safe methods do not.
func (a *operatorAPI) sessionPrincipal(w http.ResponseWriter, r *http.Request, id string) (oidc.Principal, bool) {
	token, _, ok := cookieValue(r, sessionCookie)
	if !ok || !validSecret(token) {
		clearSessionCookies(w)
		writeError(w, http.StatusUnauthorized, "unauthenticated", id)
		return oidc.Principal{}, false
	}
	s, err := a.sessions.LookupSession(r.Context(), hashSecret(token), !background(r))
	if err != nil {
		if e, isDomain := inventory.AsError(err); isDomain && e.Kind == inventory.KindUnauthenticated {
			clearSessionCookies(w)
			writeError(w, http.StatusUnauthorized, "unauthenticated", id)
			return oidc.Principal{}, false
		}
		a.fail(w, r, id, err)
		return oidc.Principal{}, false
	}
	role, known := oidc.ParseRole(s.Role)
	if !known {
		a.fail(w, r, id, errors.New("session holds an unknown role"))
		return oidc.Principal{}, false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !a.csrfOK(r, s.CSRFHash) {
		a.logger.WarnContext(r.Context(), "operator session write without CSRF proof", "requestId", id)
		writeError(w, http.StatusForbidden, "csrf_failed", id)
		return oidc.Principal{}, false
	}
	return oidc.Principal{Subject: s.Subject, Name: s.Name, Role: role}, true
}

// validOrigin accepts an https origin: scheme and host only.
func validOrigin(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Path == "" && u.RawQuery == "" &&
		u.Fragment == "" && u.User == nil && u.String() == origin
}
