// Deliberately insecure examples for the Semgrep rule tests (go.yml), not
// code: the constraint below keeps them out of every Go build, so CodeQL,
// which analyses Go by building it, never sees them.

//go:build ignore

package examples

// The import rule reports the import block that holds math/rand.
// ruleid: math-rand-outside-loadgen
import (
	"context"
	"crypto/tls"
	"fmt"
	"math/rand/v2"
	"os/exec"
)

var _ = rand.N(10)

// Examples holds one case per rule; semgrep --test checks each annotation.
func Examples(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (any, error)
	QueryRow(context.Context, string, ...any) any
}, id string) {
	// ruleid: tls-verification-disabled
	_ = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}
	// ok: tls-verification-disabled
	_ = &tls.Config{MinVersion: tls.VersionTLS13}

	// ruleid: sql-built-with-sprintf
	_, _ = db.Exec(ctx, fmt.Sprintf("DELETE FROM asset WHERE id = '%s'", id))
	// ok: sql-built-with-sprintf
	_, _ = db.Exec(ctx, "DELETE FROM asset WHERE id = $1", id)
	// ruleid: sql-built-with-sprintf
	_ = db.QueryRow(ctx, fmt.Sprintf("SELECT %s FROM asset", id))

	// ruleid: command-through-a-shell
	_ = exec.CommandContext(ctx, "sh", "-c", "git log "+id)
	// ok: command-through-a-shell
	_ = exec.CommandContext(ctx, "git", "log", id)
}
