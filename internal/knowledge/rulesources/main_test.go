package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The command writes exactly the committed document from the committed
// rules, and writes nothing from rules that do not load.
func TestRunWritesTheDocument(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "internal/knowledge"), 0o750))
	must(t, os.MkdirAll(filepath.Join(root, "docs"), 0o750))
	rules, err := os.ReadFile("../baseline.json")
	must(t, err)
	must(t, os.WriteFile(filepath.Join(root, baselinePath), rules, 0o600))
	if code := cli(root, os.Stderr); code != 0 {
		t.Fatalf("exit %d", code)
	}
	got, err := os.ReadFile(filepath.Join(root, "docs/RULE_SOURCES.md"))
	must(t, err)
	want, err := os.ReadFile("../../../docs/RULE_SOURCES.md")
	must(t, err)
	if !bytes.Equal(got, want) {
		t.Fatal("the command wrote a different document from the committed one")
	}

	must(t, os.WriteFile(filepath.Join(root, baselinePath), []byte(`{"schemaVersion": 1}`), 0o600))
	must(t, os.Remove(filepath.Join(root, "docs/RULE_SOURCES.md")))
	if run(root) == nil {
		t.Fatal("rendered rules that do not load")
	}
	if _, err := os.Stat(filepath.Join(root, "docs/RULE_SOURCES.md")); !os.IsNotExist(err) {
		t.Fatalf("wrote a document from bad rules: %v", err)
	}
	var stderr bytes.Buffer
	if code := cli(t.TempDir(), &stderr); code != 1 || !bytes.HasPrefix(stderr.Bytes(), []byte("rulesources: ")) {
		t.Fatalf("no rules: exit %d, %q", code, stderr.String())
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
