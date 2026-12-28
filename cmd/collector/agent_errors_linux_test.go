//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/identity/identitytest"
)

func writeFile(t *testing.T, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadCABundleRefusals(t *testing.T) {
	for name, path := range map[string]string{
		"missing":        filepath.Join(t.TempDir(), "none.pem"),
		"too large":      writeFile(t, "big.pem", bytes.Repeat([]byte("x"), maxCABundleBytes+1), 0o644),
		"no certificate": writeFile(t, "empty.pem", []byte("not a certificate\n"), 0o644),
	} {
		if _, err := readCABundle(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadAuthorizationRefusals(t *testing.T) {
	if got, err := readAuthorization(writeFile(t, "a", []byte("one-authorization\r\n"), 0o600)); err != nil || got != "one-authorization" {
		t.Fatalf("a good file: %q %v", got, err)
	}
	for name, path := range map[string]string{
		"missing":        filepath.Join(t.TempDir(), "none"),
		"a directory":    t.TempDir(),
		"too large":      writeFile(t, "big", bytes.Repeat([]byte("a"), maxAuthorizationBytes+1), 0o600),
		"empty":          writeFile(t, "empty", []byte("\n"), 0o600),
		"two words":      writeFile(t, "two", []byte("one two\n"), 0o600),
		"two lines":      writeFile(t, "lines", []byte("one\ntwo\n"), 0o600),
		"group readable": writeFile(t, "group", []byte("one\n"), 0o640),
	} {
		if name == "a directory" {
			if err := os.Chmod(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := readAuthorization(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// failure names the step and a short reason, and never more.
func TestFailureExitsAndDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		says string
	}{
		{agent.ErrRejected, exitRejected, "rejected this collector"},
		{&agent.StatusError{Status: 502, Code: "server_certificate_rejected"}, exitRejected, "not trusted"},
		{&agent.StatusError{Status: 503, Code: "unavailable"}, exitPartial, "answered 503 unavailable"},
		{agent.ErrAlreadyEnrolled, exitUsage, "already holds credentials"},
		{agent.ErrNotEnrolled, exitUsage, "not enrolled"},
		{context.DeadlineExceeded, exitPartial, "stopped before"},
		{fmt.Errorf("upload: %w", context.Canceled), exitPartial, "stopped before"},
		{agent.ErrSpoolFull, exitPartial, "spool limit"},
		{agent.ErrGaveUp, exitPartial, "stayed unavailable"},
		{errors.New("synthetic-secret /path"), exitPartial, "step: failed"},
	} {
		var diag bytes.Buffer
		if code := failure(&diag, "step", tc.err); code != tc.code || !strings.Contains(diag.String(), tc.says) || strings.Contains(diag.String(), "synthetic") {
			t.Errorf("%v: %d %q", tc.err, code, diag.String())
		}
	}
}

func TestWriteResultReportsAnUnwritableOutput(t *testing.T) {
	var diag bytes.Buffer
	if code := writeResult(failingWriter{}, &diag, map[string]string{"a": "b"}); code != exitPartial || diag.String() != "Could not write result\n" {
		t.Fatalf("%d %q", code, diag.String())
	}
}

// Each managed command refuses a state directory it cannot use, a CA file
// with no certificate, and a collector that is not enrolled, before it
// contacts anyone.
func TestManagedCommandsRefuseWhatTheyCannotUse(t *testing.T) {
	pki := identitytest.New(t)
	ca := writeFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.Root.Raw}), 0o644)
	noCA := writeFile(t, "none.pem", []byte("nothing\n"), 0o644)
	auth := writeFile(t, "auth", []byte("one\n"), 0o600)
	policy := writePolicy(t, map[string]string{"root": "/srv"})
	missing := filepath.Join(t.TempDir(), "missing")
	commands := map[string]func(state, ca string) []string{
		"enroll": func(state, ca string) []string {
			return []string{"enroll", "-state", state, "-server", "https://127.0.0.1:1", "-ca", ca, "-authorization-file", auth}
		},
		"managed-run": func(state, ca string) []string {
			return []string{"managed-run", "-state", state, "-server", "https://127.0.0.1:1", "-ca", ca, "-policy", policy}
		},
		"source-upload": func(state, ca string) []string {
			return []string{"source-upload", "-state", state, "-server", "https://127.0.0.1:1", "-ca", ca,
				"-asset", repoAsset, "-scope", repoScope, "-revision", "1", "-report", missing}
		},
	}
	for name, args := range commands {
		if code, out, diag := runCmd(args(missing, ca)...); code != exitUsage || out != "" || !strings.Contains(diag, "state directory must exist") {
			t.Errorf("%s with no state directory: %d %q", name, code, diag)
		}
		// source-upload needs the scope's key, and so an enrollment, before
		// it reads the CA file; TestSourceUploadEndToEnd checks that case.
		if name != "source-upload" {
			if code, _, diag := runCmd(args(stateDir(t), noCA)...); code != exitUsage || !strings.Contains(diag, "holds no certificate") {
				t.Errorf("%s with no CA certificate: %d %q", name, code, diag)
			}
		}
		if name == "enroll" {
			continue
		}
		if code, _, diag := runCmd(args(stateDir(t), ca)...); code != exitUsage || !strings.Contains(diag, "not enrolled") {
			t.Errorf("%s before enrollment: %d %q", name, code, diag)
		}
	}
	bad := writeFile(t, "bad-auth", []byte("one two\n"), 0o600)
	if code, _, diag := runCmd("enroll", "-state", stateDir(t), "-server", "https://127.0.0.1:1", "-ca", ca, "-authorization-file", bad); code != exitUsage || !strings.Contains(diag, "one authorization") {
		t.Errorf("enroll with a bad authorization: %d %q", code, diag)
	}
}

func TestStandaloneScanRefusesABadExclusionAndReportsAnUnwritableReport(t *testing.T) {
	root := t.TempDir()
	for _, exclude := range []string{".", "../outside", "/absolute"} {
		if code, _, diag := runCmd("-root", root, "-exclude", exclude); code != 2 || !strings.HasPrefix(diag, "Usage: ") {
			t.Errorf("exclusion %q: %d %q", exclude, code, diag)
		}
	}
	var diag bytes.Buffer
	if code := runWithParsers(context.Background(), []string{"-root", root}, failingWriter{}, &diag, workerParsers(os.Args[0])); code != 1 || diag.String() != "Could not write scan report\n" {
		t.Fatalf("an unwritable report: %d %q", code, diag.String())
	}
}
