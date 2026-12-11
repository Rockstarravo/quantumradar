package oidc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestChallengeMatchesRFC7636(t *testing.T) {
	// RFC 7636, appendix B.
	if got := Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("challenge %q", got)
	}
}

func TestNewSecret(t *testing.T) {
	a, b := NewSecret(), NewSecret()
	if len(a) != 43 || a == b || strings.ContainsAny(a, "+/=") {
		t.Fatalf("secrets %q %q", a, b)
	}
}

type tokenEndpoint struct {
	srv    *httptest.Server
	calls  atomic.Int32
	status int
	body   string
	seen   url.Values
	user   string
	pass   string
}

func newTokenEndpoint(t *testing.T) *tokenEndpoint {
	e := &tokenEndpoint{status: http.StatusOK, body: `{"access_token":"at","token_type":"Bearer","expires_in":300}`}
	e.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/realms/qr/protocol/openid-connect/token" ||
			r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			http.Error(w, "unexpected request", http.StatusTeapot)
			return
		}
		body, _ := io.ReadAll(r.Body)
		e.seen, _ = url.ParseQuery(string(body))
		e.user, e.pass, _ = r.BasicAuth()
		w.WriteHeader(e.status)
		_, _ = io.WriteString(w, e.body)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *tokenEndpoint) login(t *testing.T) *Login {
	t.Helper()
	client := e.srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	l, err := NewLogin(LoginConfig{Issuer: e.srv.URL + "/realms/qr", ClientID: "quantumradar-web", ClientSecret: "s3cr%t",
		RedirectURL: "https://qr.example:10443/auth/callback", HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestAuthorizationURL(t *testing.T) {
	l := newTokenEndpoint(t).login(t)
	u, err := url.Parse(l.AuthorizationURL("the-state", "the-verifier-the-verifier-the-verifier-xyz"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(u.Path, "/realms/qr/protocol/openid-connect/auth") || u.Scheme != "https" {
		t.Fatalf("endpoint %s", u)
	}
	want := url.Values{
		"response_type": {"code"}, "client_id": {"quantumradar-web"}, "redirect_uri": {"https://qr.example:10443/auth/callback"},
		"scope": {"openid"}, "state": {"the-state"}, "code_challenge_method": {"S256"},
		"code_challenge": {Challenge("the-verifier-the-verifier-the-verifier-xyz")},
	}
	if u.Query().Encode() != want.Encode() {
		t.Fatalf("query %s\nwant  %s", u.Query().Encode(), want.Encode())
	}
	if strings.Contains(u.RawQuery, "the-verifier") {
		t.Fatal("the PKCE verifier leaked into the authorization URL")
	}
}

func TestExchange(t *testing.T) {
	e := newTokenEndpoint(t)
	l := e.login(t)
	token, err := l.Exchange(context.Background(), "the-code", "the-verifier")
	if err != nil || token != "at" {
		t.Fatalf("exchange: %q, %v", token, err)
	}
	want := url.Values{"grant_type": {"authorization_code"}, "code": {"the-code"},
		"redirect_uri": {"https://qr.example:10443/auth/callback"}, "code_verifier": {"the-verifier"}}
	if e.seen.Encode() != want.Encode() || e.user != "quantumradar-web" || e.pass != "s3cr%25t" {
		t.Fatalf("sent %s as %q:%q", e.seen.Encode(), e.user, e.pass)
	}
	if e.seen.Has("client_secret") {
		t.Fatal("client secret sent in the form body")
	}

	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{http.StatusBadRequest, `{"error":"invalid_grant"}`, ErrUnauthenticated},
		{http.StatusUnauthorized, `{"error":"invalid_client"}`, ErrUnauthenticated},
		{http.StatusInternalServerError, `oops`, ErrUnavailable},
		{http.StatusFound, ``, ErrUnavailable},
		{http.StatusOK, `{"access_token":"at","token_type":"DPoP"}`, ErrUnavailable},
		{http.StatusOK, `{"token_type":"Bearer"}`, ErrUnavailable},
		{http.StatusOK, `not json`, ErrUnavailable},
		{http.StatusOK, `{"access_token":"` + strings.Repeat("a", maxTokenResponseBytes) + `","token_type":"Bearer"}`, ErrUnavailable},
		// Still valid JSON if cut at the limit: the cap must refuse it anyway.
		{http.StatusOK, `{"access_token":"at","token_type":"Bearer"}` + strings.Repeat(" ", maxTokenResponseBytes), ErrUnavailable},
	} {
		e.status, e.body = tc.status, tc.body
		if _, err := l.Exchange(context.Background(), "code", "v"); !errors.Is(err, tc.want) {
			t.Fatalf("status %d body %.40q: %v, want %v", tc.status, tc.body, err, tc.want)
		}
	}
	before := e.calls.Load()
	for _, code := range []string{"", strings.Repeat("c", 4097)} {
		if _, err := l.Exchange(context.Background(), code, "v"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("code of %d bytes: %v", len(code), err)
		}
	}
	if e.calls.Load() != before {
		t.Fatal("an empty or oversized code reached the token endpoint")
	}
	e.srv.Close()
	if _, err := l.Exchange(context.Background(), "code", "v"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unreachable endpoint: %v", err)
	}
}

func TestNewLoginValidation(t *testing.T) {
	ok := LoginConfig{Issuer: "https://kc/realms/qr", ClientID: "c", ClientSecret: "s", RedirectURL: "https://qr/auth/callback", HTTPClient: http.DefaultClient}
	if _, err := NewLogin(ok); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*LoginConfig){
		"http issuer":       func(c *LoginConfig) { c.Issuer = "http://kc/realms/qr" },
		"issuer query":      func(c *LoginConfig) { c.Issuer = "https://kc/realms/qr?x=1" },
		"http redirect":     func(c *LoginConfig) { c.RedirectURL = "http://qr/auth/callback" },
		"redirect query":    func(c *LoginConfig) { c.RedirectURL = "https://qr/auth/callback?next=/x" },
		"redirect fragment": func(c *LoginConfig) { c.RedirectURL = "https://qr/auth/callback#x" },
		"no client":         func(c *LoginConfig) { c.ClientID = "" },
		"no secret":         func(c *LoginConfig) { c.ClientSecret = "" },
		"no HTTP client":    func(c *LoginConfig) { c.HTTPClient = nil },
	} {
		c := ok
		mutate(&c)
		if _, err := NewLogin(c); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestExchangeAtTokenURL sends the code to the configured token URL, while
// the issuer, and so the authorization endpoint, keep the public name.
func TestExchangeAtTokenURL(t *testing.T) {
	e := newTokenEndpoint(t)
	client := e.srv.Client()
	l, err := NewLogin(LoginConfig{Issuer: "https://login.example:8843/realms/qr", ClientID: "quantumradar-web", ClientSecret: "s",
		RedirectURL: "https://qr.example:10443/auth/callback", TokenURL: e.srv.URL + "/realms/qr/protocol/openid-connect/token", HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(l.AuthorizationURL("s", "v"), "https://login.example:8843/realms/qr/protocol/openid-connect/auth?") {
		t.Fatalf("authorization URL %s", l.AuthorizationURL("s", "v"))
	}
	if token, err := l.Exchange(context.Background(), "the-code", "the-verifier"); err != nil || token != "at" || e.calls.Load() != 1 {
		t.Fatalf("exchange: %q, %v, %d calls", token, err, e.calls.Load())
	}
	for _, bad := range []string{"http://kc/token", "https://u:p@kc/token", "https://kc/token?x=1", "https://kc/token#f", "https:///token"} {
		if _, err := NewLogin(LoginConfig{Issuer: "https://kc/realms/qr", ClientID: "c", ClientSecret: "s", RedirectURL: "https://qr/auth/callback",
			TokenURL: bad, HTTPClient: http.DefaultClient}); err == nil {
			t.Fatalf("token URL %q accepted", bad)
		}
	}
}
