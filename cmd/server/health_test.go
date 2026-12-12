package main

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/doctor"
	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/postgres/pgtest"
)

// System health shows the certificates the server runs with, then the
// database's own checks, each with what to do.
func TestHealthChecksCertificatesThenTheDatabase(t *testing.T) {
	pool := pgtest.New(t)
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s := operatorStore{Store: inventory.New(pool, issuer, nil), pool: pool, now: func() time.Time { return now },
		certs: []namedCertificate{{"collector issuer", issuer.Certificate()}, {"TLS certificate", pki.ServerCert.Leaf}}}

	checks := s.Health(context.Background())
	var areas []string
	for _, c := range checks {
		areas = append(areas, c.Area)
	}
	if want := []string{"collector issuer", "TLS certificate", "database", "worker", "collectors"}; !slices.Equal(areas, want) {
		t.Fatalf("areas %v, want %v: %+v", areas, want, checks)
	}
	// The test server certificate lasts a day, so it is due for renewal.
	if checks[0].Status != doctor.StatusOK || checks[1].Status != doctor.StatusWarn || doctor.Worst(checks) != doctor.StatusWarn {
		t.Fatalf("%+v", checks)
	}

	now = now.Add(48 * time.Hour)
	if c := s.Health(context.Background())[1]; c.Status != doctor.StatusFail {
		t.Fatalf("an expired certificate must fail: %+v", c)
	}
}
