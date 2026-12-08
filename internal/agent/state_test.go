package agent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/identity"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
)

func TestStateDirectoryMustBePrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenState(dir); err == nil {
		t.Fatal("group-readable state directory accepted")
	}
	if _, err := OpenState(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing state directory accepted")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenState(link); err == nil {
		t.Fatal("symlinked state directory accepted")
	}
	if _, err := OpenState(dir); err != nil {
		t.Fatal(err)
	}
}

func TestStateFilesMustBePrivateRegularFiles(t *testing.T) {
	s := newState(t)
	if err := s.writePrivate("f", []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if data, err := s.readPrivate("f"); err != nil || string(data) != "secret" {
		t.Fatalf("read back: %q %v", data, err)
	}
	if err := os.Chmod(s.path("f"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := s.readPrivate("f"); err == nil {
		t.Fatal("group-readable file accepted")
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, s.path("g")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.readPrivate("g"); err == nil {
		t.Fatal("symlinked state file accepted")
	}
	entries, _ := os.ReadDir(s.dir)
	for _, e := range entries {
		if e.Name() != "f" && e.Name() != "g" {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
	if _, err := s.Credentials(); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("empty state: %v", err)
	}
}

func TestLocatorKeysAreStablePerScopeAndSurviveReenrollment(t *testing.T) {
	s := newState(t)
	if _, err := s.LocatorKey("a", "s"); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("no secret: %v", err)
	}
	if err := s.ensureLocatorSecret(); err != nil {
		t.Fatal(err)
	}
	k1, _ := s.LocatorKey("a", "s")
	if err := s.ensureLocatorSecret(); err != nil {
		t.Fatal(err)
	}
	k2, _ := s.LocatorKey("a", "s")
	other, _ := s.LocatorKey("a", "t")
	swapped, _ := s.LocatorKey("as", "")
	if k1 != k2 || k1 == other || k1 == swapped || k1 == [32]byte{} {
		t.Fatal("locator keys must be stable per scope and distinct across scopes")
	}
	fresh := newState(t)
	_ = fresh.ensureLocatorSecret()
	if k3, _ := fresh.LocatorKey("a", "s"); k3 == k1 {
		t.Fatal("locator keys must differ between collectors")
	}
}

func TestPendingKeyIsReusedUntilInstalled(t *testing.T) {
	s := newState(t)
	current, _ := newKey()
	c := &Client{state: s}
	k1, err := c.pendingKey(current)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := c.pendingKey(current)
	if !k1.PublicKey.Equal(&k2.PublicKey) {
		t.Fatal("pending key must be reused across attempts")
	}
	// A crash after installing the key but before removing the pending
	// file must not make the next renewal reuse the current key.
	k3, _ := c.pendingKey(k1)
	if k3.PublicKey.Equal(&k1.PublicKey) {
		t.Fatal("installed key reused for renewal")
	}
}

func TestRenewalIsDueAtHalfLife(t *testing.T) {
	e := newEnv(t)
	_, c := e.enrolled(t)
	leaf := c.current().Leaf()
	half := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
	if c.current().RenewalDue(half.Add(-time.Second)) || !c.current().RenewalDue(half) {
		t.Fatal("renewal must be due exactly at half-life")
	}
}

func TestIssuedChainMustMatchKeyAndCollector(t *testing.T) {
	pki := identitytest.New(t)
	issuer, err := identity.NewIssuer(pki.IntermediatePEM, pki.IntermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, csrPEM := identitytest.CSR(t, nil)
	csr, err := identity.ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	const id = "33333333-3333-4333-8333-333333333333"
	issued, err := issuer.Issue(csr, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildCredentials(key, issued.Chain, id); err != nil {
		t.Fatalf("matching chain refused: %v", err)
	}
	otherKey, _ := newKey()
	if _, err := buildCredentials(otherKey, issued.Chain, id); err == nil {
		t.Fatal("chain for another key accepted")
	}
	if _, err := buildCredentials(key, issued.Chain, "44444444-4444-4444-8444-444444444444"); err == nil {
		t.Fatal("chain naming another collector accepted")
	}
	if _, err := buildCredentials(key, []string{issued.Chain[0] + "trailing"}, id); err == nil {
		t.Fatal("chain with trailing data accepted")
	}
	if _, err := buildCredentials(key, nil, id); err == nil {
		t.Fatal("empty chain accepted")
	}
}
