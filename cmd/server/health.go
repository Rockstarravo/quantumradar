package main

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/doctor"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

// healthTimeout bounds the database checks behind one System health read.
const healthTimeout = 5 * time.Second

// operatorStore is the inventory store with the System health checks: the
// certificates this server loaded, then doctor's database checks.
type operatorStore struct {
	*inventory.Store
	pool  *pgxpool.Pool
	certs []namedCertificate
	now   func() time.Time
}

type namedCertificate struct {
	area string
	cert *x509.Certificate
}

func (s operatorStore) Health(ctx context.Context) []doctor.Check {
	now := s.now()
	out := make([]doctor.Check, 0, len(s.certs)+4)
	for _, c := range s.certs {
		out = append(out, doctor.Certificate(c.area, c.cert, now))
	}
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	return append(out, doctor.Database(ctx, s.pool, now)...)
}
