//go:build linux

package host

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const MaxProcessMapsInput = 2 << 20
const MaxProcessTargets = 64

var (
	ErrProcessMapsRead   = errors.New("cannot read process maps")
	ErrProcessMapsSize   = errors.New("process maps exceeds byte budget")
	ErrProcessMapsFormat = errors.New("invalid process map record")
)

func openProcessMaps(pid int) (*os.File, error) {
	if pid <= 0 {
		return nil, ErrProcessMapsRead
	}
	root, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrProcessMapsRead
	}
	defer unix.Close(root)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(root, &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, ErrProcessMapsRead
	}
	fd, err := unix.Openat2(root, strconv.Itoa(pid)+"/maps", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, ErrProcessMapsRead
	}
	return os.NewFile(uintptr(fd), "process-maps"), nil
}

// InspectProcessMaps emits allowlisted file-backed library names. A mapping
// provides loaded evidence. It does not establish that a function was called.
func InspectProcessMaps(input io.Reader) ([]LibraryMetadata, error) {
	data, err := io.ReadAll(io.LimitReader(input, MaxProcessMapsInput+1))
	if err != nil {
		return nil, ErrProcessMapsRead
	}
	if len(data) > MaxProcessMapsInput {
		return nil, ErrProcessMapsSize
	}
	var observations []LibraryMetadata
	seen := make(map[string]bool)
	for raw := range bytes.SplitSeq(data, []byte("\n")) {
		line := string(raw)
		if line == "" {
			continue
		}
		metadata, name, ok := splitMapping(line)
		if !ok {
			return nil, ErrProcessMapsFormat
		}
		if metadata[4] == "0" || !strings.HasPrefix(name, "/") {
			continue
		}
		safe, ok := cryptoLibraries[path.Base(strings.TrimSuffix(name, " (deleted)"))]
		if ok && !seen[safe] {
			observations = append(observations, LibraryMetadata{Name: safe})
			seen[safe] = true
		}
	}
	return observations, nil
}

// splitMapping strips the five metadata fields before the optional pathname.
// Mapping paths can contain spaces.
func splitMapping(line string) ([5]string, string, bool) {
	var fields [5]string
	for i := range fields {
		line = strings.TrimLeft(line, " \t")
		if line == "" {
			return fields, "", false
		}
		end := strings.IndexAny(line, " \t")
		if end == -1 {
			fields[i], line = line, ""
		} else {
			fields[i], line = line[:end], line[end:]
		}
	}
	if _, err := strconv.ParseUint(fields[4], 10, 64); err != nil {
		return fields, "", false
	}
	return fields, strings.TrimLeft(line, " \t"), true
}
