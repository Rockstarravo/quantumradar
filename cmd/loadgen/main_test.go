package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUsageAndArgumentErrors(t *testing.T) {
	ctx := context.Background()
	for name, args := range map[string][]string{
		"no command":        nil,
		"unknown command":   {"bench"},
		"pki without dir":   {"pki"},
		"stray argument":    {"pki", "-dir", "x", "extra"},
		"unknown flag":      {"run", "-bogus"},
		"prepare no enroll": {"prepare", "-database-url", "postgres://x", "-server-ca", "ca.pem", "-state", "s"},
		"run no collector":  {"run", "-database-url", "postgres://x", "-server-ca", "ca.pem", "-state", "s"},
		"run no state":      {"run", "-database-url", "postgres://x", "-server-ca", "ca.pem", "-collector-url", "https://h:1"},
	} {
		var out, errOut strings.Builder
		if code := run(ctx, args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage:") {
			t.Errorf("%s: exit %d, stderr %q", name, code, errOut.String())
		}
	}
}

func TestPKIAndUnreadableCA(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "pki")
	var out, errOut strings.Builder
	if code := run(ctx, []string{"pki", "-dir", dir}, &out, &errOut); code != 0 {
		t.Fatalf("pki: exit %d, %s", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "issuer.key")); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := run(ctx, []string{"pki", "-dir", dir}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "already exists") {
		t.Fatalf("second pki: exit %d, %s", code, errOut.String())
	}
	notPEM := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	for ca, want := range map[string]string{filepath.Join(dir, "missing.pem"): "cannot read", notPEM: "no certificates"} {
		errOut.Reset()
		code := run(ctx, []string{"run", "-database-url", "postgres://127.0.0.1:1/x", "-server-ca", ca, "-state", dir, "-collector-url", "https://localhost:1"}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), want) {
			t.Errorf("%s: exit %d, %s", ca, code, errOut.String())
		}
	}
	errOut.Reset()
	code := run(ctx, []string{"prepare", "-database-url", "::not a url", "-server-ca", filepath.Join(dir, "root.pem"), "-state", dir, "-enroll-url", "https://localhost:1"}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "invalid database URL") {
		t.Errorf("bad database URL: exit %d, %s", code, errOut.String())
	}
}
