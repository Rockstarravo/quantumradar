package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSetupNamesTheFileItCannotRead checks each file question on its own:
// a missing file is refused with the flag that named it.
func TestSetupNamesTheFileItCannotRead(t *testing.T) {
	f := newFixture(t)
	missing := filepath.Join(t.TempDir(), "missing")
	for _, flagName := range []string{"tls-cert", "tls-key", "tls-ca", "issuer-key", "collector-root", "database-url-file", "oidc-ca"} {
		t.Run(flagName, func(t *testing.T) {
			code, out, errOut := runSetup(t, "", f.args(flagName, missing)...)
			if code != 1 || !strings.HasPrefix(errOut, "error: -"+flagName+": cannot read this file") {
				t.Fatalf("%d %q\n%s", code, errOut, out)
			}
		})
	}
	if code, _, errOut := runSetup(t, "", f.args("oidc-audience", "api audience")...); code != 1 || !strings.Contains(errOut, "-oidc-audience: an audience is") {
		t.Fatalf("audience: %d %q", code, errOut)
	}
}

func TestSetupNeverWritesOverAConfiguration(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runSetup(t, "", f.args()...); code != 1 || !strings.Contains(errOut, "is not empty; setup never writes over a configuration") {
		t.Fatalf("non-empty: %d %q", code, errOut)
	}
	if code, _, errOut := runSetup(t, "", append(f.args(), "extra")...); code != 2 || !strings.Contains(errOut, "invalid setup arguments") {
		t.Fatalf("extra argument: %d %q", code, errOut)
	}
}
