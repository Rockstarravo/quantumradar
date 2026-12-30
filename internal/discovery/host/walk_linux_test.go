//go:build linux

package host

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func writeFixture(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWalkScope(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	writeFixture(t, filepath.Join(outside, "marker"), "outside")
	if err := os.Mkdir(filepath.Join(root, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(root, "nested", "public"), "public")
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nested/public", filepath.Join(root, "internal-link")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}

	var visited []string
	stats, err := Walk(context.Background(), root, Limits{MaxEntries: 20, MaxDepth: 3}, func(path string, file *os.File) error {
		content, err := io.ReadAll(file)
		if err != nil {
			return err
		}
		visited = append(visited, path+"="+string(content))
		return nil
	})
	if err != nil || !slices.Equal(visited, []string{"nested/public=public"}) {
		t.Fatalf("walk visited %v, err %v", visited, err)
	}
	if stats != (Stats{Visited: 1, Skipped: 3, Links: 2, Special: 1}) {
		t.Fatalf("unexpected coverage: %+v", stats)
	}
}

func TestWalkLimits(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"one", "two"} {
		writeFixture(t, filepath.Join(root, name), "")
	}
	visit := func(string, *os.File) error { return nil }
	stats, err := Walk(context.Background(), root, Limits{MaxEntries: 1, MaxDepth: 1}, visit)
	if err != nil || stats.Visited != 1 || !stats.BudgetExhausted {
		t.Fatalf("unexpected bounded result: %+v, %v", stats, err)
	}

	nested := t.TempDir()
	child := filepath.Join(nested, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(child, "file"), "")
	stats, err = Walk(context.Background(), nested, Limits{MaxEntries: 10, MaxDepth: 0}, visit)
	if err != nil || stats.Visited != 0 || !stats.BudgetExhausted {
		t.Fatalf("unexpected depth result: %+v, %v", stats, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = Walk(ctx, root, Limits{MaxEntries: 10, MaxDepth: 1}, visit)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestWalkRejectsSymlinkRootAndRedactsVisitorError(t *testing.T) {
	root := t.TempDir()
	target := t.TempDir()
	link := filepath.Join(root, "sensitive-name")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	visit := func(string, *os.File) error { return errors.New("sensitive-marker") }
	_, err := Walk(context.Background(), link, Limits{MaxEntries: 10, MaxDepth: 1}, visit)
	if !errors.Is(err, ErrRoot) || err.Error() != ErrRoot.Error() {
		t.Fatalf("unexpected unsafe root error: %v", err)
	}
	writeFixture(t, filepath.Join(root, "file"), "")
	stats, err := Walk(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 1}, visit)
	if err != nil || stats.Inaccessible != 1 {
		t.Fatalf("unexpected visitor error result: %+v, %v", stats, err)
	}
}

func TestWalkUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses filesystem permissions")
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "inaccessible"), 0000); err != nil {
		t.Fatal(err)
	}
	stats, err := Walk(context.Background(), root, Limits{MaxEntries: 10, MaxDepth: 2}, func(string, *os.File) error {
		t.Fatal("visited an entry in an inaccessible directory")
		return nil
	})
	if err != nil || stats != (Stats{Inaccessible: 1}) {
		t.Fatalf("unexpected permission outcome: %+v, %v", stats, err)
	}
}

func TestWalkInvalidLimits(t *testing.T) {
	root := t.TempDir()
	visit := func(string, *os.File) error { return nil }
	for _, limits := range []Limits{{}, {MaxEntries: 1, MaxDepth: -1}, {MaxEntries: 1, MaxDepth: 65}} {
		if _, err := Walk(context.Background(), root, limits, visit); !errors.Is(err, ErrLimits) {
			t.Fatalf("limits %+v: got %v", limits, err)
		}
	}
}

func TestWalkCancellationDuringVisit(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "one"), "")
	writeFixture(t, filepath.Join(root, "two"), "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stats, err := Walk(ctx, root, Limits{MaxEntries: 10, MaxDepth: 1}, func(string, *os.File) error {
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || stats.Visited != 1 {
		t.Fatalf("unexpected cancellation outcome: %+v, %v", stats, err)
	}
}

func TestWalkDoesNotFollowDirectoryMovedOutsideRoot(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	child := filepath.Join(root, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(child, "first"), "")
	writeFixture(t, filepath.Join(child, "second"), "")
	visits := 0
	stats, err := Walk(context.Background(), root, Limits{MaxEntries: 20, MaxDepth: 3}, func(_ string, _ *os.File) error {
		visits++
		if visits > 1 {
			t.Fatal("visited a new file from a directory moved outside the scan root")
		}
		if err := os.Rename(child, filepath.Join(outside, "moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "moved"), child); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if err != nil || stats != (Stats{Visited: 1, Skipped: 1, Links: 1}) {
		t.Fatalf("unexpected rename outcome: %+v, %v", stats, err)
	}
}

func TestWalkRejectsMountBoundary(t *testing.T) {
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	var rootInfo, procInfo unix.Stat_t
	if unix.Fstat(root, &rootInfo) != nil || unix.Stat("/proc", &procInfo) != nil || rootInfo.Dev == procInfo.Dev {
		t.Skip("environment does not expose a distinct procfs mount")
	}
	walker := traversal{root: root, maxDepth: 1}
	if err := walker.entry(context.Background(), "proc", 0); err != nil || walker.stats != (Stats{Skipped: 1, Mounts: 1}) {
		t.Fatalf("unexpected cross-mount outcome: %+v, %v", walker.stats, err)
	}
}

func TestCheckRootOpensAFolderAsTheScanDoes(t *testing.T) {
	empty, full := t.TempDir(), t.TempDir()
	writeFixture(t, filepath.Join(full, "a"), "")
	link := filepath.Join(full, "synthetic-link")
	if err := os.Symlink(empty, link); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{empty, full} {
		if err := CheckRoot(root); err != nil {
			t.Fatalf("%s: %v", root, err)
		}
	}
	for _, root := range []string{link, filepath.Join(full, "a"), filepath.Join(empty, "gone")} {
		if err := CheckRoot(root); !errors.Is(err, ErrRoot) || err.Error() != ErrRoot.Error() {
			t.Fatalf("%s: got %v", root, err)
		}
	}
}
