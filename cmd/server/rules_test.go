package main

import (
	"context"
	"errors"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// A server whose built-in rules fail their check refuses to start, before
// it reads a key or opens a listener.
func TestServerRefusesToStartWithoutItsRules(t *testing.T) {
	loadRules = func() (*knowledge.Ruleset, error) { return nil, knowledge.ErrDigestMismatch }
	t.Cleanup(func() { loadRules = knowledge.Baseline })
	err := serve(context.Background(), []string{"-issuer-chain", "/nonexistent/chain", "-issuer-key", "k",
		"-tls-cert", "c", "-tls-key", "k", "-client-ca", "ca"}, nil)
	if !errors.Is(err, knowledge.ErrDigestMismatch) || err.Error() != "the built-in assessment rules cannot be used: "+knowledge.ErrDigestMismatch.Error() {
		t.Fatal(err)
	}
}
