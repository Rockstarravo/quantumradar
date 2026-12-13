package main

import (
	"fmt"
	"io"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// printRules prints which assessment rules this build carries, so an
// administrator can compare them with a release's published digest.
func printRules(w io.Writer, load func() (*knowledge.Ruleset, error)) error {
	r, err := load()
	if err != nil {
		return fmt.Errorf("the built-in rules cannot be used: %w", err)
	}
	rules, aliases := r.Counts()
	_, err = fmt.Fprintf(w, "release  %s (schema %d), released %s\ndigest   %s\ncontents %d rules, %d aliases\n",
		r.ReleaseVersion(), knowledge.SchemaVersion, r.ReleasedAt().Format(time.RFC3339), r.Digest(), rules, aliases)
	return err
}
