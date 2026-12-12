// Package loadgen drives the M3 load exit gate: many enrolled collectors
// uploading scans over the real mutual-TLS protocol at a fixed rate, with
// acknowledgement latency, projection lag and duplicate observations
// measured against the gate's thresholds. It is a lab tool; it never runs
// inside the product.
package loadgen

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

const (
	// ScopeID is the one expected scope every load asset carries.
	ScopeID = "10ad5c09-0000-4000-8000-000000000001"
	// Detector is the detector the load scans report.
	Detector = "x509-certificate"
	version  = "loadgen"
)

// AssetID is the fixed host asset of load collector i.
func AssetID(i int) string { return fmt.Sprintf("10ad0000-0000-4000-8000-%012d", i) }

func stateDir(dir string, i int) string { return filepath.Join(dir, fmt.Sprintf("collector-%04d", i)) }

// Prepare registers n host assets with one scope each and enrolls a
// collector for every one that has none yet, through the enrollment
// listener. It can be run again: registered assets and enrolled
// collectors are kept.
func Prepare(ctx context.Context, pool *pgxpool.Pool, enrollURL string, roots *x509.CertPool, dir string, n int, log io.Writer) error {
	if n < 1 {
		return errors.New("loadgen: at least one collector")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	store := inventory.New(pool, nil, nil)
	admin := inventory.Principal{Kind: "local_admin", ID: "loadgen"}
	for i := range n {
		asset := AssetID(i)
		if err := store.PutAsset(ctx, admin, asset, inventory.AssetInput{Kind: "host", Namespace: "loadgen",
			ExternalIdentity: fmt.Sprintf("load-host-%04d", i), DisplayHandle: fmt.Sprintf("load-host-%04d", i)}); err != nil {
			return fmt.Errorf("register asset %d: %w", i, err)
		}
		if err := store.PutScope(ctx, admin, asset, ScopeID, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"load"},
			Detectors: []string{Detector}, FreshnessHours: 24, Origin: "manual"}); err != nil {
			return fmt.Errorf("put scope %d: %w", i, err)
		}
		sd := stateDir(dir, i)
		if err := os.MkdirAll(sd, 0o700); err != nil {
			return err
		}
		state, err := agent.OpenState(sd)
		if err != nil {
			return err
		}
		if _, err := state.Credentials(); err == nil {
			continue
		}
		grant, err := store.CreateEnrollment(ctx, admin, asset)
		if err != nil {
			return fmt.Errorf("create enrollment %d: %w", i, err)
		}
		// The enrollment listener throttles per source address; keep
		// honouring Retry-After rather than failing the setup.
		if _, err := agent.Enroll(ctx, state, enrollURL, roots, grant.Authorization, version, agent.Retry{Attempts: 60}); err != nil {
			return fmt.Errorf("enroll collector %d: %w", i, err)
		}
		fmt.Fprintf(log, "enrolled collector %d of %d\n", i+1, n)
	}
	return nil
}

// host is one simulated machine: a set of certificates that churns
// between scans, so projection has additions, changes and removals to do.
type host struct {
	index int
	asset string
	next  int
	certs []cert
	r     *rand.Rand
}

type cert struct {
	locator string
	bits    int64
}

func newHost(index, size int, seed uint64) *host {
	h := &host{index: index, asset: AssetID(index), r: rand.New(rand.NewPCG(seed, uint64(index)))} //nolint:gosec // reproducible synthetic data, not secrets.
	for range size {
		h.certs = append(h.certs, h.newCert())
	}
	return h
}

func (h *host) newCert() cert {
	h.next++
	return cert{locator: fmt.Sprintf("h%04d-c%08d", h.index, h.next), bits: 2048}
}

// evolve replaces a churn fraction of the certificates with new ones and
// rotates the key size of half as many again.
func (h *host) evolve(churn float64) {
	for i := range h.certs {
		switch p := h.r.Float64(); {
		case p < churn:
			h.certs[i] = h.newCert()
		case p < churn*1.5:
			h.certs[i].bits = 5120 - h.certs[i].bits // 2048 <-> 3072
		}
	}
}

// scan is a complete full scan of the host as it is now.
func (h *host) scan(now time.Time) (agent.Scan, error) {
	id, err := agent.NewScanID()
	if err != nil {
		return agent.Scan{}, err
	}
	at := now.UTC().Format(time.RFC3339)
	algorithm := "RSA"
	observations := make([]contracts.Observation, len(h.certs))
	for i, c := range h.certs {
		bits := c.bits
		observations[i] = contracts.Observation{Detector: Detector, DetectorVersion: "1", ArtifactKind: "certificate", Source: "host",
			Locator: c.locator, ObservedAt: at, EvidenceType: "public_metadata", Confidence: "high", Algorithm: &algorithm, KeyBits: &bits}
	}
	eligible := int64(len(h.certs))
	return agent.Scan{
		ID:           id,
		Start:        contracts.ScanStart{AssetID: h.asset, ScopeID: ScopeID, Revision: 1, ContractVersion: 1, Mode: "full", Source: "host", StartedAt: at},
		Observations: observations,
		Finalize: contracts.Finalize{Outcome: "complete", FinishedAt: at, Omissions: []string{},
			Coverage: []contracts.CoverageUnit{{Detector: Detector, DetectorVersion: "1", Eligible: &eligible, Visited: eligible}}},
	}, nil
}
