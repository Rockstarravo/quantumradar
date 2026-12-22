package inventory

import (
	"context"

	"github.com/Rockstarravo/quantumradar/internal/jobs"
)

// ProjectLease exposes one projection attempt with a given lease so tests
// can exercise stale-lease fencing directly.
func (s *Store) ProjectLease(ctx context.Context, lease *jobs.Lease) error {
	return s.project(ctx, lease)
}
