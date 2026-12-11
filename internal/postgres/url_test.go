package postgres

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestURLFromEnv(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good", "postgres://u:p@db/qr\n", 0o600)

	t.Setenv("QR_DATABASE_URL", "")
	t.Setenv("QR_DATABASE_URL_FILE", "")
	if u, err := URLFromEnv(); u != "" || err != nil {
		t.Fatalf("nothing set: %q %v", u, err)
	}
	t.Setenv("QR_DATABASE_URL_FILE", good)
	if u, err := URLFromEnv(); u != "postgres://u:p@db/qr" || err != nil {
		t.Fatalf("file: %q %v", u, err)
	}
	// The variable wins over the file.
	t.Setenv("QR_DATABASE_URL", "postgres://env/qr")
	if u, err := URLFromEnv(); u != "postgres://env/qr" || err != nil {
		t.Fatalf("env: %q %v", u, err)
	}
	t.Setenv("QR_DATABASE_URL", "")
	for name, path := range map[string]string{
		"readable by group": write("open", "postgres://x/qr\n", 0o640),
		"empty":             write("empty", "\n", 0o600),
		"two lines":         write("two", "postgres://a/qr\npostgres://b/qr\n", 0o600),
		"too large":         write("large", strings.Repeat("x", maxURLFileBytes+1), 0o600),
		"missing":           filepath.Join(dir, "missing"),
		"directory":         dir,
		"named pipe":        fifo(t, dir),
	} {
		t.Setenv("QR_DATABASE_URL_FILE", path)
		if u, err := URLFromEnv(); err == nil {
			t.Fatalf("%s accepted: %q", name, u)
		}
	}
}

// fifo makes a named pipe, which a read would wait on forever.
func fifo(t *testing.T, dir string) string {
	p := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestURLFromEnvDoesNotWaitOnAPipe(t *testing.T) {
	t.Setenv("QR_DATABASE_URL", "")
	t.Setenv("QR_DATABASE_URL_FILE", fifo(t, t.TempDir()))
	done := make(chan error, 1)
	go func() { _, err := URLFromEnv(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a named pipe was accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading the URL file waited on a named pipe")
	}
}
