// Package source provides read-only access to Git snapshots for discovery.
package source

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os/exec"
	"strings"
)

var (
	ErrRevision = errors.New("source scan requires an exact Git commit")
	ErrGitRead  = errors.New("could not read Git snapshot")
	ErrGitLimit = errors.New("source scan: Git snapshot read exceeded its limit")
)

type Blob struct {
	// Path is local input. It must be sanitized before report emission.
	Path string
	id   string
}

type Snapshot struct {
	Commit string
	Blobs  []Blob
	root   string
}

// OpenSnapshot enumerates regular Git blobs. Symlinks and submodules have
// no executable or filesystem meaning to the scanner and are skipped.
func OpenSnapshot(ctx context.Context, root, commit string) (Snapshot, error) {
	if !isObjectID(commit) {
		return Snapshot{}, ErrRevision
	}
	commit = strings.ToLower(commit)
	resolved, err := readGit(ctx, root, 128, "rev-parse", "--verify", "--end-of-options", commit+"^{commit}")
	if err != nil || strings.TrimSpace(string(resolved)) != commit {
		return Snapshot{}, ErrRevision
	}
	tree, err := readGit(ctx, root, 8<<20, "ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot := Snapshot{Commit: commit, root: root}
	for record := range bytes.SplitSeq(tree, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		header, path, ok := bytes.Cut(record, []byte{'\t'})
		fields := strings.Fields(string(header))
		if !ok || len(fields) != 3 || len(path) == 0 || !isObjectID(fields[2]) {
			return Snapshot{}, ErrGitRead
		}
		if fields[1] == "blob" && (fields[0] == "100644" || fields[0] == "100755") {
			snapshot.Blobs = append(snapshot.Blobs, Blob{Path: string(path), id: fields[2]})
		}
	}
	return snapshot, nil
}

func (s Snapshot) ReadBlob(ctx context.Context, index int, maxBytes int64) ([]byte, error) {
	if index < 0 || index >= len(s.Blobs) || !isObjectID(s.Blobs[index].id) {
		return nil, ErrGitRead
	}
	if maxBytes <= 0 || maxBytes > 8<<20 {
		return nil, ErrGitLimit
	}
	return readGit(ctx, s.root, maxBytes, "cat-file", "blob", s.Blobs[index].id)
}

func isObjectID(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func readGit(ctx context.Context, root string, maxBytes int64, args ...string) ([]byte, error) {
	//nolint:gosec // fixed binary, no shell; callers pass validated object names.
	command := exec.CommandContext(ctx, "git", append([]string{"-C", root,
		"-c", "protocol.allow=never", "-c", "core.hooksPath=/dev/null", "--no-replace-objects"}, args...)...)
	command.Env = []string{
		"LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=",
	}
	output, err := command.StdoutPipe()
	if err != nil || command.Start() != nil {
		return nil, ErrGitRead
	}
	data, readErr := io.ReadAll(io.LimitReader(output, maxBytes+1))
	if int64(len(data)) > maxBytes {
		_ = command.Process.Kill()
		_ = command.Wait()
		return nil, ErrGitLimit
	}
	if err := command.Wait(); err != nil || readErr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrGitRead
	}
	return data, nil
}
