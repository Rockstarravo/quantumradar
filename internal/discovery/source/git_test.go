package source

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitSnapshotPinsCommitAndSkipsSymlink(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("Git is required for snapshot tests")
	}
	root := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git failed: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("config", "user.email", "fixture@example.invalid")
	git("config", "user.name", "Fixture")
	git("config", "core.hooksPath", "/dev/null")
	fixture := filepath.Join(root, "with\tspace.go")
	if err := os.WriteFile(fixture, []byte("first revision"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fixture, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-qm", "initial")
	commit := git("rev-parse", "HEAD")
	if err := os.WriteFile(fixture, []byte("worktree only"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	snapshot, err := OpenSnapshot(ctx, root, commit)
	if err != nil || snapshot.Commit != commit || len(snapshot.Blobs) != 1 || snapshot.Blobs[0].Path != "with\tspace.go" {
		t.Fatalf("unexpected snapshot: %+v, %v", snapshot, err)
	}
	data, err := snapshot.ReadBlob(ctx, 0, 100)
	if err != nil || string(data) != "first revision" {
		t.Fatalf("unexpected blob: %q, %v", data, err)
	}
	if data, err := snapshot.ReadBlob(ctx, 0, 2); data != nil || !errors.Is(err, ErrGitLimit) {
		t.Fatalf("unexpected oversized blob: %q, %v", data, err)
	}
	if _, err := OpenSnapshot(ctx, root, "HEAD"); !errors.Is(err, ErrRevision) {
		t.Fatalf("unexpected mutable revision result: %v", err)
	}
}
