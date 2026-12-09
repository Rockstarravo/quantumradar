package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/discovery/source"
)

func TestRunEmitsSanitizedPinnedEvidence(t *testing.T) {
	root := t.TempDir()
	git := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "core.hooksPath=/dev/null",
			"-c", "commit.gpgsign=false", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("fixture setup failed: %v: %s", err, out)
		}
		return bytes.TrimSpace(out)
	}
	git("init", "-q")
	file := filepath.Join(root, "synthetic-private-path.go")
	if err := os.WriteFile(file, []byte("package sample\nimport \"crypto/aes\"\nfunc f(){ aes.NewCipher([]byte(\"synthetic-private-value\")) }"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-qm", "fixture")
	commit := string(git("rev-parse", "HEAD"))
	if err := os.WriteFile(file, []byte("uncommitted and invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run(context.Background(), []string{"-repo", root, "-commit", commit}, &out, io.Discard); code != 0 {
		t.Fatalf("unexpected exit code %d: %s", code, out.Bytes())
	}
	var report source.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Commit != commit ||
		report.Outcome != "complete" || report.Eligible != 1 || report.Inspected != 1 || len(report.Observations) != 2 {
		t.Fatalf("unexpected report: %s, %v", out.Bytes(), err)
	}
	if bytes.Contains(out.Bytes(), []byte("synthetic-private")) || report.Observations[0].Kind != "import" ||
		report.Observations[1].Kind != "static_call" || len(report.Observations[1].Locator) != 64 ||
		report.Observations[0].Locator != report.Observations[1].Locator {
		t.Fatalf("unexpected evidence: %s", out.Bytes())
	}
}

func TestMutableRevisionAndUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"-repo", "synthetic-private", "-commit", "HEAD"}, 1},
		{[]string{"-synthetic-private"}, 2},
	} {
		var out, diagnostics bytes.Buffer
		if code := run(context.Background(), tc.args, &out, &diagnostics); code != tc.code ||
			bytes.Contains(out.Bytes(), []byte("synthetic-private")) ||
			bytes.Contains(diagnostics.Bytes(), []byte("synthetic-private")) {
			t.Fatalf("unexpected scan result: %d, %s, %s", code, out.Bytes(), diagnostics.Bytes())
		}
	}
}

func TestLocatorKeyFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	hexKey := strings.Repeat("ab", 32)
	good := write("good", hexKey+"\n", 0o600)
	key, err := readLocatorKey(good)
	if err != nil || key[0] != 0xab || key[31] != 0xab {
		t.Fatalf("key %x %v", key, err)
	}
	for name, path := range map[string]string{
		"shared":    write("shared", hexKey, 0o640),
		"short":     write("short", "abcd", 0o600),
		"not hex":   write("nothex", strings.Repeat("zz", 32), 0o600),
		"too long":  write("long", strings.Repeat("ab", 64)+"ab", 0o600),
		"missing":   filepath.Join(dir, "synthetic-private-missing"),
		"directory": dir,
	} {
		if _, err := readLocatorKey(path); err == nil || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), "abab") {
			t.Errorf("%s: %v", name, err)
		}
	}
	var out, diagnostics bytes.Buffer
	if code := run(context.Background(), []string{"-repo", dir, "-commit", strings.Repeat("a", 40), "-locator-key", filepath.Join(dir, "shared")}, &out, &diagnostics); code != 2 || out.Len() != 0 {
		t.Fatalf("shared key accepted: %d %q", code, diagnostics.String())
	}
}

func TestRunWithLocatorKeyNamesTheKey(t *testing.T) {
	root := t.TempDir()
	cmd := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", root, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
			"-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	cmd("init", "-q")
	if err := os.WriteFile(filepath.Join(root, "a.go"), []byte("package a\nimport \"crypto/aes\"\nvar _ = aes.NewCipher\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd("add", ".")
	cmd("commit", "-qm", "fixture")
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("01", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run(context.Background(), []string{"-repo", root, "-commit", cmd("rev-parse", "HEAD"), "-locator-key", keyFile}, &out, io.Discard); code != 0 {
		t.Fatalf("exit %d: %s", code, out.Bytes())
	}
	var report source.Report
	var key [32]byte
	for i := range key {
		key[i] = 1
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.LocatorKeyID != source.LocatorKeyID(key) ||
		len(report.Observations) == 0 || report.Observations[0].Locator != source.SourceLocator(key, "a.go") {
		t.Fatalf("report %s %v", out.Bytes(), err)
	}
}
