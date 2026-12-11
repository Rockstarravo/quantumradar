package postgres

import (
	"errors"
	"os"
	"strings"
)

// maxURLFileBytes bounds the file named by QR_DATABASE_URL_FILE.
const maxURLFileBytes = 4096

// URLFromEnv returns the database URL from QR_DATABASE_URL or, when that is
// unset, from the file named by QR_DATABASE_URL_FILE. The file keeps the
// password off the command line and out of the environment; it must be a
// regular file that group and others cannot read. An empty result means
// neither is set.
func URLFromEnv() (string, error) {
	if u := os.Getenv("QR_DATABASE_URL"); u != "" {
		return u, nil
	}
	name := os.Getenv("QR_DATABASE_URL_FILE")
	if name == "" {
		return "", nil
	}
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxURLFileBytes {
		return "", errors.New("cannot read the database URL file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("the database URL file must not be readable by group or others")
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		return "", errors.New("cannot read the database URL file")
	}
	u := strings.TrimRight(string(raw), "\r\n")
	if u == "" || strings.ContainsAny(u, "\r\n") {
		return "", errors.New("the database URL file must hold one URL")
	}
	return u, nil
}
