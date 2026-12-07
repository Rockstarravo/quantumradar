package inventory_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	return k
}

func csrFor(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	must(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func renewalBody(csr string) []byte { return fmt.Appendf(nil, `{"csr":%q}`, csr) }

func (f *fixture) peerOf(t *testing.T, cert contracts.Certificate) identity.Peer {
	t.Helper()
	block, _ := pem.Decode([]byte(cert.CertificateChain[0]))
	leaf, err := x509.ParseCertificate(block.Bytes)
	must(t, err)
	return identity.Peer{IssuerID: f.issuer.ID(), Serial: identity.SerialString(leaf.SerialNumber)}
}

// enrollWithKey enrolls a collector for hostAsset using key.
func (f *fixture) enrollWithKey(t *testing.T, key *ecdsa.PrivateKey) (string, identity.Peer) {
	t.Helper()
	ctx := context.Background()
	grant, err := f.store.CreateEnrollment(ctx, admin, hostAsset)
	must(t, err)
	cert, err := f.store.Enroll(ctx, fmt.Appendf(nil, `{"authorization":%q,"csr":%q,"version":"0.1.0"}`, grant.Authorization, csrFor(t, key)))
	must(t, err)
	return cert.CollectorID, f.peerOf(t, cert)
}

func expectAuth(t *testing.T, f *fixture, step string, peer identity.Peer, want string) {
	t.Helper()
	got, err := f.store.Authenticate(context.Background(), peer)
	if want == "" {
		wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
		return
	}
	if err != nil || got != want {
		t.Fatalf("%s: authenticated %q, %v; want %q", step, got, err, want)
	}
}

func TestRenewalWindowReplayAndOverlap(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, old := f.enrollWithKey(t, newKey(t))
	next := newKey(t)

	_, err := f.store.Renew(ctx, old, renewalBody(csrFor(t, next)))
	wantCode(t, err, inventory.KindConflict, "renewal_too_early")
	f.clock.advance(identity.CertificateValidity / 2)

	cert, err := f.store.Renew(ctx, old, renewalBody(csrFor(t, next)))
	must(t, err)
	if cert.CollectorID != c || len(cert.CertificateChain) < 2 {
		t.Fatalf("renewed certificate: %+v", cert)
	}
	successor := f.peerOf(t, cert)
	if successor == old {
		t.Fatal("renewal reused the serial")
	}

	// A retry with the same key (a new CSR is fine) returns the same certificate.
	again, err := f.store.Renew(ctx, old, renewalBody(csrFor(t, next)))
	must(t, err)
	if fmt.Sprint(again) != fmt.Sprint(cert) {
		t.Fatal("retry returned a different certificate")
	}
	_, err = f.store.Renew(ctx, old, renewalBody(csrFor(t, newKey(t))))
	wantCode(t, err, inventory.KindConflict, "renewal_key_mismatch")

	// Overlap: the old certificate still works until the successor is used.
	expectAuth(t, f, "old during overlap", old, c)
	expectAuth(t, f, "successor", successor, c)
	expectAuth(t, f, "old after successor use", old, "")
	_, err = f.store.Renew(ctx, old, renewalBody(csrFor(t, next)))
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")

	// The successor renews in turn at its own half-life, with a new key.
	_, err = f.store.Renew(ctx, successor, renewalBody(csrFor(t, next)))
	wantCode(t, err, inventory.KindConflict, "renewal_too_early")
	f.clock.advance(identity.CertificateValidity / 2)
	third, err := f.store.Renew(ctx, successor, renewalBody(csrFor(t, newKey(t))))
	must(t, err)
	expectAuth(t, f, "third", f.peerOf(t, third), c)

	var renewals int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event WHERE action = 'collector.renew' AND target_id = $1`, c).Scan(&renewals))
	if renewals != 2 {
		t.Fatalf("audited %d renewals, want 2 (retries are not renewals)", renewals)
	}
}

func TestRenewalOverlapEndsWithoutSuccessorUse(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, old := f.enrollWithKey(t, newKey(t))
	f.clock.advance(identity.CertificateValidity / 2)
	cert, err := f.store.Renew(ctx, old, renewalBody(csrFor(t, newKey(t))))
	must(t, err)
	f.clock.advance(inventory.RenewalOverlap - time.Second)
	expectAuth(t, f, "old before overlap end", old, c)
	f.clock.advance(time.Second)
	expectAuth(t, f, "old at overlap end", old, "")
	expectAuth(t, f, "successor", f.peerOf(t, cert), c)
}

func TestRenewalRefusals(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	key := newKey(t)
	c, peer := f.enrollWithKey(t, key)
	f.clock.advance(identity.CertificateValidity / 2)

	_, err := f.store.Renew(ctx, peer, renewalBody(csrFor(t, key)))
	wantCode(t, err, inventory.KindUnprocessable, "renewal_key_reused")
	for _, body := range []string{`{}`, `{"csr":""}`, `{"csr":"x","extra":1}`, `not json`} {
		_, err := f.store.Renew(ctx, peer, []byte(body))
		wantCode(t, err, inventory.KindInvalid, "invalid_request")
	}
	_, err = f.store.Renew(ctx, peer, renewalBody(strings.Repeat("A", 8193)))
	wantCode(t, err, inventory.KindInvalid, "invalid_request")
	_, err = f.store.Renew(ctx, peer, renewalBody(strings.Repeat("A", 8192)))
	wantCode(t, err, inventory.KindUnprocessable, "csr_rejected")
	_, err = f.store.Renew(ctx, peer, renewalBody("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"))
	wantCode(t, err, inventory.KindUnprocessable, "csr_rejected")
	_, err = f.store.Renew(ctx, identity.Peer{IssuerID: peer.IssuerID, Serial: "ff"}, renewalBody(csrFor(t, newKey(t))))
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")

	_, err = f.store.ChangeCollectorStatus(ctx, admin, c, "suspended", "maintenance")
	must(t, err)
	_, err = f.store.Renew(ctx, peer, renewalBody(csrFor(t, newKey(t))))
	wantCode(t, err, inventory.KindForbidden, "collector_inactive")
	_, err = f.store.ChangeCollectorStatus(ctx, admin, c, "revoked", "retired")
	must(t, err)
	_, err = f.store.Renew(ctx, peer, renewalBody(csrFor(t, newKey(t))))
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")

	// An expired identity must re-enroll.
	_, expired := f.enrollWithKey(t, newKey(t))
	f.clock.advance(identity.CertificateValidity)
	_, err = f.store.Renew(ctx, expired, renewalBody(csrFor(t, newKey(t))))
	wantCode(t, err, inventory.KindUnauthenticated, "unauthenticated")
}

func TestRevokingACollectorRevokesRenewedCertificates(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, old := f.enrollWithKey(t, newKey(t))
	f.clock.advance(identity.CertificateValidity / 2)
	cert, err := f.store.Renew(ctx, old, renewalBody(csrFor(t, newKey(t))))
	must(t, err)
	_, err = f.store.ChangeCollectorStatus(ctx, admin, c, "revoked", "compromised")
	must(t, err)
	expectAuth(t, f, "old", old, "")
	expectAuth(t, f, "successor", f.peerOf(t, cert), "")
}

func TestConcurrentRenewalsIssueOneSuccessor(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	_, peer := f.enrollWithKey(t, newKey(t))
	f.clock.advance(identity.CertificateValidity / 2)
	const n = 16
	var wg sync.WaitGroup
	results := make([]error, n)
	start := make(chan struct{})
	for i := range n {
		body := renewalBody(csrFor(t, newKey(t)))
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, results[i] = f.store.Renew(ctx, peer, body)
		}()
	}
	close(start)
	wg.Wait()
	ok := 0
	for _, err := range results {
		if err == nil {
			ok++
			continue
		}
		if e, isDomain := inventory.AsError(err); !isDomain || e.Code != "renewal_key_mismatch" {
			t.Fatalf("unexpected renewal error: %v", err)
		}
	}
	var successors int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM collector_certificate WHERE predecessor_serial = $1`, peer.Serial).Scan(&successors))
	if ok != 1 || successors != 1 {
		t.Fatalf("%d renewals succeeded, %d successors stored; want 1 and 1", ok, successors)
	}
}
