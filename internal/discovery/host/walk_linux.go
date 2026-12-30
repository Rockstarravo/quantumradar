//go:build linux

package host

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

var (
	ErrRoot   = errors.New("cannot open authorized scan root")
	ErrLimits = errors.New("invalid scan traversal limits")
)

// Limits bound entry enumeration and open directory descriptors.
// The scan orchestrator must separately bound detector reads and execution time.
type Limits struct {
	MaxEntries int
	MaxDepth   int
	// Exclude receives root-relative paths before an entry is opened.
	Exclude func(string) bool
}

// Stats counts terminal file outcomes and marks incomplete enumeration.
type Stats struct {
	Visited         int  `json:"visited"`
	Skipped         int  `json:"skipped"`
	Excluded        int  `json:"excluded"`
	Inaccessible    int  `json:"inaccessible"`
	BudgetExhausted bool `json:"budgetExhausted"`
}

// Walk visits regular files reachable beneath root without following symlinks
// or crossing mounts. Paths passed to visit are local inputs and must be
// sanitized before they are persisted or transmitted. The walker owns file.
func Walk(ctx context.Context, root string, limits Limits, visit func(string, *os.File) error) (Stats, error) {
	if limits.MaxEntries <= 0 || limits.MaxDepth < 0 || limits.MaxDepth > 64 || visit == nil {
		return Stats{}, ErrLimits
	}
	if err := ctx.Err(); err != nil {
		return Stats{}, err
	}
	dir, fdDirectory, err := openRoot(root)
	if err != nil {
		return Stats{}, err
	}
	defer dir.Close()
	defer unix.Close(fdDirectory)

	walker := traversal{root: int(dir.Fd()), descriptors: fdDirectory, remaining: limits.MaxEntries, maxDepth: limits.MaxDepth, visit: visit, exclude: limits.Exclude}
	err = walker.directory(ctx, dir, "", 0)
	return walker.stats, err
}

type traversal struct {
	root, descriptors, remaining, maxDepth int
	visit                                  func(string, *os.File) error
	stats                                  Stats
	exclude                                func(string) bool
}

func (w *traversal) directory(ctx context.Context, dir *os.File, parent string, depth int) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		names, err := dir.Readdirnames(1)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			w.stats.Inaccessible++
			return nil //nolint:nilerr // an unreadable directory is counted, and the walk goes on.
		}
		if w.remaining == 0 {
			w.stats.BudgetExhausted = true
			return nil
		}
		w.remaining--
		if err := w.entry(ctx, filepath.Join(parent, names[0]), depth); err != nil {
			return err
		}
	}
}

func (w *traversal) entry(ctx context.Context, path string, depth int) error {
	if w.exclude != nil && w.exclude(path) {
		w.stats.Excluded++
		return nil
	}
	fd, err := unix.Openat2(w.root, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EXDEV) {
			w.stats.Skipped++
		} else {
			w.stats.Inaccessible++
		}
		return nil
	}
	defer unix.Close(fd)

	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		w.stats.Inaccessible++
		return nil
	}
	kind := info.Mode & unix.S_IFMT
	if kind != unix.S_IFREG && kind != unix.S_IFDIR {
		w.stats.Skipped++
		return nil
	}
	if kind == unix.S_IFDIR && depth >= w.maxDepth {
		w.stats.BudgetExhausted = true
		return nil
	}
	// Open the pinned inode through procfs only after checking its type.
	// Reopening the original path could open a replacement device or FIFO.
	readFD, err := unix.Openat(w.descriptors, strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		w.stats.Inaccessible++
		return nil
	}
	file := os.NewFile(uintptr(readFD), "scan-entry")
	defer file.Close()
	if kind == unix.S_IFDIR {
		return w.directory(ctx, file, path, depth+1)
	}
	if err := w.visit(path, file); err != nil {
		w.stats.Inaccessible++
	} else {
		w.stats.Visited++
	}
	return ctx.Err()
}

// openRoot opens a scan root without following links, and the descriptor
// folder the walk reopens entries through. Every failure is ErrRoot, which
// names no path.
func openRoot(root string) (dir *os.File, descriptors int, err error) {
	rootFD, err := unix.Openat2(unix.AT_FDCWD, root, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, -1, ErrRoot
	}
	dir = os.NewFile(uintptr(rootFD), "scan-root")
	descriptors, err = unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		dir.Close()
		return nil, -1, ErrRoot
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(descriptors, &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		dir.Close()
		unix.Close(descriptors)
		return nil, -1, ErrRoot
	}
	return dir, descriptors, nil
}

// CheckRoot reports whether Walk could start at root: it opens it the same
// way, with the same rights, and reads one name.
func CheckRoot(root string) error {
	dir, descriptors, err := openRoot(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	defer unix.Close(descriptors)
	if _, err := dir.Readdirnames(1); err != nil && !errors.Is(err, io.EOF) {
		return ErrRoot
	}
	return nil
}
