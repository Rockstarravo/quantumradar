//go:build linux

package sandbox

import (
	"os"
	"os/exec"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParserRestrictions(t *testing.T) {
	if os.Getenv("QR_TEST_RESTRICT_PARSER") == "1" {
		// Run restrictions in a sacrificial process so the test runner's other
		// tests and its result collector retain their normal kernel access.
		if err := RestrictParser(); err != nil {
			os.Exit(80)
		}
		if _, err := unix.Open("/dev/null", unix.O_RDONLY, 0); err != unix.EPERM {
			os.Exit(81)
		}
		if _, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0); err != unix.EPERM {
			os.Exit(82)
		}
		if err := unix.Exec("/proc/self/exe", []string{"scanner"}, []string{}); err != unix.EPERM {
			os.Exit(83)
		}
		if _, _, errno := unix.RawSyscall(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0); errno != unix.EPERM {
			os.Exit(85)
		}
		// Exercise the scheduler and allocation after synchronization. A
		// dedicated thread can still run Go code but cannot open a file.
		result := make(chan bool, 1)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			_, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
			result <- err == unix.EPERM
		}()
		if !<-result {
			os.Exit(86)
		}
		if _, err := unix.Write(1, []byte("restricted\n")); err != nil {
			os.Exit(84)
		}
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestParserRestrictions$")
	cmd.Env = append(os.Environ(), "QR_TEST_RESTRICT_PARSER=1")
	out, err := cmd.Output()
	if err != nil || string(out) != "restricted\n" {
		t.Fatalf("restriction subprocess failed: %v, %q", err, out)
	}
}
