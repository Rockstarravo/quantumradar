package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity"
)

func TestWriteNewNeverReplacesAFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "kept")
	if err := writeNew(name, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(name, []byte("second"), 0o600); err == nil {
		t.Fatal("wrote over an existing file")
	}
	if data, err := os.ReadFile(name); err != nil || string(data) != "first" {
		t.Fatalf("content %q %v", data, err)
	}
	if err := writeNew(filepath.Join(t.TempDir(), "no", "dir"), nil, 0o600); err == nil {
		t.Fatal("wrote into a missing directory")
	}
}

// A certificate signed with a key that is not its issuer's is refused
// rather than written as a configuration that no client would accept.
func TestDevelopmentCertificatesNeedTheIssuersKey(t *testing.T) {
	now := time.Now()
	root, _, err := identity.NewCA("root", nil, nil, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := identity.NewCA("other", nil, nil, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := identity.NewCA("issuer", root, otherKey, now, time.Hour); err == nil {
		t.Error("issued a CA with another root's key")
	}
	if _, _, err := devLeaf("leaf", []string{"localhost"}, root, otherKey, now); err == nil {
		t.Error("issued a leaf with another root's key")
	}
}
