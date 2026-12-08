package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

const (
	// MaxBatchBytes keeps every batch body under the server's 1 MiB cap.
	MaxBatchBytes   = 900 << 10
	maxResponse     = 256 << 10
	requestTimeout  = 30 * time.Second
	maxRetryAfter   = 5 * time.Minute
	backoffBase     = time.Second
	backoffCap      = time.Minute
	defaultAttempts = 8
)

var (
	// ErrRejected reports that the server refused the collector's identity
	// or authorization (401/403). Retrying cannot help; an operator must act.
	ErrRejected = errors.New("agent: server rejected the collector")
	// ErrGaveUp reports that retries ran out on transient failures.
	ErrGaveUp = errors.New("agent: gave up")
	// ErrAlreadyEnrolled protects an existing identity from being replaced.
	ErrAlreadyEnrolled = errors.New("agent: state directory already holds credentials")
)

// RejectedError is a 401 or 403 answer. It matches ErrRejected.
type RejectedError struct {
	Status int
	Code   string
}

func (e *RejectedError) Error() string {
	return fmt.Sprintf("%v (%d %s)", ErrRejected, e.Status, e.Code)
}

// Is makes errors.Is(err, ErrRejected) hold.
func (e *RejectedError) Is(target error) bool { return target == ErrRejected }

// StatusError is a non-retryable server answer.
type StatusError struct {
	Status int
	Code   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("agent: server answered %d %s", e.Status, e.Code)
}

// Retry bounds how requests are retried. Every request the collector sends
// is safe to repeat: scan operations are keyed by scan ID and body digest,
// and renewal reuses the pending key, so a lost answer is recovered by
// sending the same bytes again.
type Retry struct {
	Attempts int
	Sleep    func(context.Context, time.Duration) error
	Jitter   func(time.Duration) time.Duration
}

func (r Retry) attempts() int {
	if r.Attempts <= 0 {
		return defaultAttempts
	}
	return r.Attempts
}

func (r Retry) sleep(ctx context.Context, d time.Duration) error {
	if r.Sleep != nil {
		return r.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// fullJitter picks uniformly in [0, d].
func fullJitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d)+1))
	if err != nil {
		return d
	}
	return time.Duration(n.Int64())
}

func (r Retry) backoff(attempt int) time.Duration {
	d := backoffCap
	if attempt < 6 {
		d = min(backoffBase<<attempt, backoffCap)
	}
	if r.Jitter != nil {
		return r.Jitter(d)
	}
	return fullJitter(d)
}

// retryAfter parses a delay-seconds Retry-After, capped.
func retryAfter(h string) (time.Duration, bool) {
	secs, err := strconv.Atoi(strings.TrimSpace(h))
	if err != nil || secs < 0 {
		return 0, false
	}
	return min(time.Duration(secs)*time.Second, maxRetryAfter), true
}

func retryable(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func checkBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("agent: server URL must be https://host[:port]")
	}
	u.Path = ""
	return u, nil
}

// Observer receives every request attempt: its method and path, the HTTP
// status (0 when no answer arrived) and the time until the answer was read.
type Observer func(method, path string, status int, elapsed time.Duration)

// transport sends JSON requests with bounded retries.
type transport struct {
	base    *url.URL
	client  *http.Client
	retry   Retry
	observe Observer
}

func newTransport(base string, roots *x509.CertPool, getCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error), retry Retry) (*transport, error) {
	u, err := checkBaseURL(base)
	if err != nil {
		return nil, err
	}
	if roots == nil {
		return nil, errors.New("agent: server CA bundle required")
	}
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, GetClientCertificate: getCert}
	rt := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       cfg,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: requestTimeout,
		MaxIdleConns:          2,
		IdleConnTimeout:       90 * time.Second,
	}
	return &transport{
		base: u,
		client: &http.Client{Transport: rt, Timeout: requestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		retry: retry,
	}, nil
}

// send marshals in once and delivers it until an answer is final. want is
// the only success status; out receives its body.
func (t *transport) send(ctx context.Context, method, path string, in any, want int, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return t.exchange(ctx, method, path, body, want, func(data []byte) error { return json.Unmarshal(data, out) })
}

// exchange delivers body (nil for none) until an answer is final; decode
// receives the body of the one success status.
func (t *transport) exchange(ctx context.Context, method, path string, body []byte, want int, decode func([]byte) error) error {
	var last error
	for attempt := 0; attempt < t.retry.attempts(); attempt++ {
		if attempt > 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		wait, err := t.once(ctx, method, path, body, want, decode)
		if err == nil {
			return nil
		}
		var final *StatusError
		if errors.Is(err, ErrRejected) || errors.As(err, &final) || ctx.Err() != nil {
			return err
		}
		last = err
		if attempt+1 == t.retry.attempts() {
			break
		}
		if wait < 0 {
			wait = t.retry.backoff(attempt)
		}
		if err := t.retry.sleep(ctx, wait); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w after %d attempts: %w", ErrGaveUp, t.retry.attempts(), last)
}

var errRetry = errors.New("agent: retryable server answer")

// once performs one exchange. A negative wait means "use backoff".
func (t *transport) once(ctx context.Context, method, path string, body []byte, want int, decode func([]byte) error) (time.Duration, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.base.String()+path, reader)
	if err != nil {
		return -1, &StatusError{Code: "request_invalid"}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	status, started := 0, time.Now()
	if t.observe != nil {
		defer func() { t.observe(method, path, status, time.Since(started)) }()
	}
	resp, err := t.client.Do(req)
	if err != nil {
		var unknown x509.UnknownAuthorityError
		var hostname x509.HostnameError
		var invalid x509.CertificateInvalidError
		if errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) {
			// The server is not who it must be; retrying cannot fix it.
			return -1, &StatusError{Code: "server_certificate_rejected"}
		}
		return -1, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return -1, err
	}
	if len(data) > maxResponse {
		return -1, &StatusError{Status: resp.StatusCode, Code: "response_too_large"}
	}
	status = resp.StatusCode
	switch {
	case resp.StatusCode == want:
		if err := decode(data); err != nil {
			return -1, &StatusError{Status: resp.StatusCode, Code: "response_invalid"}
		}
		return 0, nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return -1, &RejectedError{Status: resp.StatusCode, Code: errorCode(data)}
	case retryable(resp.StatusCode):
		if d, ok := retryAfter(resp.Header.Get("Retry-After")); ok {
			return d, fmt.Errorf("%w: %d", errRetry, resp.StatusCode)
		}
		return -1, fmt.Errorf("%w: %d", errRetry, resp.StatusCode)
	default:
		return -1, &StatusError{Status: resp.StatusCode, Code: errorCode(data)}
	}
}

func errorCode(data []byte) string {
	var e contracts.Error
	if json.Unmarshal(data, &e) != nil || e.Code == "" || len(e.Code) > 64 {
		return "unknown"
	}
	return e.Code
}

// Enroll exchanges a one-use authorization for the collector's first
// certificate. The private key never leaves the state directory.
func Enroll(ctx context.Context, state *State, enrollURL string, roots *x509.CertPool, authorization, version string, retry Retry) (*Credentials, error) {
	if _, err := state.Credentials(); err == nil {
		return nil, ErrAlreadyEnrolled
	} else if !errors.Is(err, ErrNotEnrolled) {
		return nil, err
	}
	if err := state.ensureLocatorSecret(); err != nil {
		return nil, err
	}
	t, err := newTransport(enrollURL, roots, nil, retry)
	if err != nil {
		return nil, err
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	csr, err := csrFor(key)
	if err != nil {
		return nil, err
	}
	var cert contracts.Certificate
	req := contracts.EnrollmentRequest{Authorization: authorization, CSR: csr, Version: version}
	if err := t.send(ctx, http.MethodPost, "/v1/collectors/enroll", req, http.StatusCreated, &cert); err != nil {
		return nil, err
	}
	if !contracts.ValidUUID(cert.CollectorID) {
		return nil, &StatusError{Status: http.StatusCreated, Code: "response_invalid"}
	}
	creds, err := buildCredentials(key, cert.CertificateChain, cert.CollectorID)
	if err != nil {
		return nil, err
	}
	if err := state.saveCredentials(creds); err != nil {
		return nil, err
	}
	return creds, nil
}

// Client speaks the mTLS collector protocol with the state's identity.
type Client struct {
	state   *State
	version string
	now     func() time.Time
	t       *transport

	mu    sync.Mutex
	creds *Credentials
}

// NewClient loads the enrolled identity for the collector listener at base.
func NewClient(state *State, base string, roots *x509.CertPool, version string, retry Retry, now func() time.Time) (*Client, error) {
	creds, err := state.Credentials()
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	c := &Client{state: state, version: version, now: now, creds: creds}
	c.t, err = newTransport(base, roots, func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		cert := c.creds.TLS
		return &cert, nil
	}, retry)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Observe reports every later request attempt to o. Set it before the
// client is used.
func (c *Client) Observe(o Observer) { c.t.observe = o }

// CollectorID is the enrolled identity.
func (c *Client) CollectorID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.creds.CollectorID
}

func (c *Client) current() *Credentials {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.creds
}

// pendingKey returns the renewal key, creating it before the first request
// so that a lost answer is recovered by asking again with the same key.
func (c *Client) pendingKey(current *ecdsa.PrivateKey) (*ecdsa.PrivateKey, error) {
	data, err := c.state.readPrivate(pendingKeyFile)
	if err == nil {
		key, _, err := decodeKey(data)
		if err == nil && !key.PublicKey.Equal(&current.PublicKey) {
			return key, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	pemKey, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	if err := c.state.writePrivate(pendingKeyFile, pemKey); err != nil {
		return nil, err
	}
	return key, nil
}

// RenewIfDue replaces the certificate once half its lifetime has passed.
// It reports whether a new certificate was installed.
func (c *Client) RenewIfDue(ctx context.Context) (bool, error) {
	current := c.current()
	if !current.RenewalDue(c.now()) {
		return false, nil
	}
	key, err := c.pendingKey(current.Key)
	if err != nil {
		return false, err
	}
	csr, err := csrFor(key)
	if err != nil {
		return false, err
	}
	var cert contracts.Certificate
	if err := c.t.send(ctx, http.MethodPost, "/v1/collector/certificate", contracts.RenewalRequest{CSR: csr}, http.StatusCreated, &cert); err != nil {
		return false, err
	}
	if cert.CollectorID != current.CollectorID {
		return false, &StatusError{Status: http.StatusCreated, Code: "response_invalid"}
	}
	next, err := buildCredentials(key, cert.CertificateChain, current.CollectorID)
	if err != nil {
		return false, err
	}
	if err := c.state.saveCredentials(next); err != nil {
		return false, err
	}
	c.mu.Lock()
	c.creds = next
	c.mu.Unlock()
	// The renewed certificate must be used for new connections.
	c.t.client.CloseIdleConnections()
	return true, c.state.remove(pendingKeyFile)
}

// Heartbeat reports health; it never implies scan success.
func (c *Client) Heartbeat(ctx context.Context, capabilities []string, spoolBytes int64, lastScanID *string) error {
	var ack contracts.Ack
	hb := contracts.Heartbeat{Version: c.version, Capabilities: capabilities, SpoolBytes: spoolBytes, LastScanID: lastScanID}
	if hb.Capabilities == nil {
		hb.Capabilities = []string{}
	}
	return c.t.send(ctx, http.MethodPost, "/v1/collector/heartbeat", hb, http.StatusOK, &ack)
}

// Scan is one finished scan ready for upload.
type Scan struct {
	ID           string
	Start        contracts.ScanStart
	Observations []contracts.Observation
	Finalize     contracts.Finalize
}

// NewScanID returns a random version 4 UUID.
func NewScanID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// Batches splits observations into pages within both the count and the
// byte limit. A scan without observations has no batches.
func Batches(observations []contracts.Observation) ([]contracts.Batch, error) {
	var out []contracts.Batch
	var page []contracts.Observation
	size := 0
	const envelope = len(`{"observations":[]}`)
	for _, o := range observations {
		data, err := json.Marshal(o)
		if err != nil {
			return nil, err
		}
		if envelope+len(data) > MaxBatchBytes {
			return nil, errors.New("agent: observation exceeds the batch size limit")
		}
		if len(page) == contracts.MaxBatchObservations || envelope+size+len(data)+1 > MaxBatchBytes {
			out = append(out, contracts.Batch{Observations: page})
			page, size = nil, 0
		}
		page = append(page, o)
		size += len(data) + 1
	}
	if len(page) > 0 {
		out = append(out, contracts.Batch{Observations: page})
	}
	return out, nil
}

// Upload delivers a scan directly: start, batches 0..n-1 in order, then
// finalization. Each step is retried with the same bytes, so a resend after
// a lost answer is acknowledged as a replay rather than duplicated. Managed
// runs use a Spool instead, which also survives restarts.
func (c *Client) Upload(ctx context.Context, scan Scan) error {
	steps, err := encodeSteps(scan)
	if err != nil {
		return err
	}
	for i, body := range steps {
		var ack contracts.Ack
		err := c.t.exchange(ctx, http.MethodPut, stepPath(scan.ID, i, len(steps)), body, http.StatusOK, func(data []byte) error {
			return json.Unmarshal(data, &ack)
		})
		if err != nil {
			return fmt.Errorf("%s: %w", stepLabel(i, len(steps)), err)
		}
	}
	return nil
}

func stepLabel(i, n int) string {
	switch i {
	case 0:
		return "start"
	case n - 1:
		return "finalize"
	default:
		return "batch " + strconv.Itoa(i-1)
	}
}

// Plans fetches the collector's current plans, strictly validated.
func (c *Client) Plans(ctx context.Context) ([]contracts.Plan, error) {
	var plans []contracts.Plan
	err := c.t.exchange(ctx, http.MethodGet, "/v1/collector/plans", nil, http.StatusOK, func(data []byte) error {
		var err error
		plans, err = contracts.DecodePlans(data)
		return err
	})
	return plans, err
}
