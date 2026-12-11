package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxTokenResponseBytes bounds the token endpoint's response.
const maxTokenResponseBytes = 64 << 10

// LoginConfig configures the browser authorization-code flow against a
// Keycloak realm, as a confidential client with PKCE (S256).
type LoginConfig struct {
	// Issuer is the realm URL; the authorization and token endpoints are
	// derived from it using Keycloak's fixed paths.
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURL is this server's callback, registered on the client.
	RedirectURL string
	// TokenURL, when set, replaces the token endpoint derived from Issuer.
	// It serves deployments where the server reaches Keycloak under another
	// name than browsers do, such as a Compose service name; tokens still
	// carry Issuer.
	TokenURL   string
	HTTPClient *http.Client
}

// Login runs the authorization-code exchange.
type Login struct {
	cfg       LoginConfig
	authorize string
	token     string
}

// NewLogin validates cfg. Both the issuer and the redirect URL must be https.
func NewLogin(cfg LoginConfig) (*Login, error) {
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, errors.New("oidc: issuer must be an https URL")
	}
	redirect, err := url.Parse(cfg.RedirectURL)
	if err != nil || redirect.Scheme != "https" || redirect.Host == "" || redirect.RawQuery != "" || redirect.Fragment != "" {
		return nil, errors.New("oidc: redirect URL must be an https URL without query or fragment")
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("oidc: client ID and secret are required")
	}
	if cfg.HTTPClient == nil {
		return nil, errors.New("oidc: HTTP client is required")
	}
	base := strings.TrimSuffix(cfg.Issuer, "/") + "/protocol/openid-connect"
	token := base + "/token"
	if cfg.TokenURL != "" {
		u, err := url.Parse(cfg.TokenURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("oidc: token URL must be an https URL without credentials, query or fragment")
		}
		token = cfg.TokenURL
	}
	return &Login{cfg: cfg, authorize: base + "/auth", token: token}, nil
}

// Issuer returns the configured issuer, for the callback's iss check.
func (l *Login) Issuer() string { return l.cfg.Issuer }

// NewSecret returns 32 random bytes, base64url-encoded without padding
// (43 characters). It serves for state, PKCE verifiers and session tokens.
func NewSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("oidc: no randomness: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Challenge is the S256 PKCE challenge for verifier.
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthorizationURL is where the browser starts the login.
func (l *Login) AuthorizationURL(state, verifier string) string {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {l.cfg.ClientID},
		"redirect_uri":          {l.cfg.RedirectURL},
		"scope":                 {"openid"},
		"state":                 {state},
		"code_challenge":        {Challenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	return l.authorize + "?" + q.Encode()
}

// Exchange redeems an authorization code and returns the access token.
// A refused code is ErrUnauthenticated; an unreachable or failing token
// endpoint is ErrUnavailable. Error texts never contain token content.
func (l *Login) Exchange(ctx context.Context, code, verifier string) (string, error) {
	if code == "" || len(code) > 4096 {
		return "", ErrUnauthenticated
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {l.cfg.RedirectURL},
		"code_verifier": {verifier},
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(l.cfg.ClientID), url.QueryEscape(l.cfg.ClientSecret))
	resp, err := l.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", ErrUnavailable
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes+1))
	if err != nil || len(body) > maxTokenResponseBytes {
		return "", ErrUnavailable
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized:
		// invalid_grant (bad, used or expired code; wrong verifier) or a
		// rejected client: either way, no login.
		return "", ErrUnauthenticated
	default:
		return "", ErrUnavailable
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" || !strings.EqualFold(tok.TokenType, "Bearer") {
		return "", ErrUnavailable
	}
	return tok.AccessToken, nil
}
