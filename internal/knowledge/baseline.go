package knowledge

//go:generate go test -run ^TestRatingQuotesAreCurrent$ -args -update-sources

import (
	_ "embed"
	"errors"
	"strings"
	"sync"
)

// The baseline ruleset ships in the binaries. Its digest is pinned beside
// it: a changed ruleset needs its digest changed in the same commit.
var (
	//go:embed baseline.json
	baselineJSON []byte
	//go:embed baseline.sha256
	baselineDigest string
)

// ErrDigestMismatch reports an embedded ruleset whose digest is not the
// pinned one.
var ErrDigestMismatch = errors.New("the embedded ruleset does not match its pinned digest")

var baseline = sync.OnceValues(func() (*Ruleset, error) {
	return loadPinned(baselineJSON, baselineDigest)
})

// Baseline loads the embedded ruleset, checked against its pinned digest.
// A server or worker refuses to start when it fails.
func Baseline() (*Ruleset, error) { return baseline() }

func loadPinned(data []byte, pinned string) (*Ruleset, error) {
	r, err := Load(data)
	if err != nil {
		return nil, err
	}
	if r.Digest() != "sha256:"+strings.TrimSpace(pinned) {
		return nil, ErrDigestMismatch
	}
	return r, nil
}
