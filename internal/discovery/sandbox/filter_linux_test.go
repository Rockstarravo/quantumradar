//go:build linux

package sandbox

import (
	"errors"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// run interprets the filter for one syscall, as the kernel would, over the
// four instruction kinds the filter uses.
func run(t *testing.T, filters []unix.SockFilter, arch, nr uint32, arg0 uint64) uint32 {
	t.Helper()
	data := map[uint32]uint32{0: nr, 4: arch, 16: uint32(arg0), 20: uint32(arg0 >> 32)}
	var acc uint32
	for pc := 0; pc < len(filters); pc++ {
		f := filters[pc]
		switch f.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			acc = data[f.K]
		case unix.BPF_ALU | unix.BPF_AND | unix.BPF_K:
			acc &= f.K
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if acc == f.K {
				pc += int(f.Jt)
			} else {
				pc += int(f.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return f.K
		default:
			t.Fatalf("instruction %d: unexpected code %#x", pc, f.Code)
		}
	}
	t.Fatal("the filter fell off its end")
	return 0
}

func TestParserFilterVerdicts(t *testing.T) {
	const (
		threadFlags = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND |
			unix.CLONE_SYSVSEM | unix.CLONE_THREAD
		glibcThread = threadFlags | unix.CLONE_SETTLS | unix.CLONE_PARENT_SETTID | unix.CLONE_CHILD_CLEARTID
	)
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	deny := uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	for _, goarch := range []string{"amd64", "arm64"} {
		filters, err := parserFilter(goarch)
		if err != nil {
			t.Fatal(err)
		}
		arch := map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}[goarch]
		other := map[string]uint32{"amd64": unix.AUDIT_ARCH_AARCH64, "arm64": unix.AUDIT_ARCH_X86_64}[goarch]
		for _, tc := range []struct {
			name string
			arch uint32
			nr   uint32
			arg0 uint64
			want uint32
		}{
			{"another architecture's calls kill the process", other, unix.SYS_READ, 0, unix.SECCOMP_RET_KILL_PROCESS},
			{"read", arch, unix.SYS_READ, 0, allow},
			{"write", arch, unix.SYS_WRITE, 0, allow},
			{"getrandom", arch, unix.SYS_GETRANDOM, 0, allow},
			{"openat", arch, unix.SYS_OPENAT, 0, deny},
			{"socket", arch, unix.SYS_SOCKET, 0, deny},
			{"execve", arch, unix.SYS_EXECVE, 0, deny},
			{"a Go thread", arch, unix.SYS_CLONE, threadFlags, allow},
			{"a glibc thread", arch, unix.SYS_CLONE, glibcThread, allow},
			{"a new process", arch, unix.SYS_CLONE, uint64(unix.SIGCHLD), deny},
			{"a thread that is really a process", arch, unix.SYS_CLONE, threadFlags | unix.CLONE_PARENT, deny},
			{"flags in the high half", arch, unix.SYS_CLONE, threadFlags | 1<<32, deny},
			{"clone3 is unimplemented", arch, unix.SYS_CLONE3, 0, uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.ENOSYS)},
		} {
			if got := run(t, filters, tc.arch, tc.nr, tc.arg0); got != tc.want {
				t.Errorf("%s: %s: verdict %#x, want %#x", goarch, tc.name, got, tc.want)
			}
		}
	}
	if _, err := parserFilter("riscv64"); !errors.Is(err, ErrIsolation) {
		t.Fatalf("an unsupported architecture: %v", err)
	}
	// On one, RestrictParser refuses before restricting anything.
	saved := goarch
	goarch = "riscv64"
	defer func() { goarch = saved }()
	if err := RestrictParser(); !errors.Is(err, ErrIsolation) {
		t.Fatalf("RestrictParser on an unsupported architecture: %v", err)
	}
}

// install refuses a program the kernel rejects, and then restricts nothing:
// this test process goes on opening files.
func TestInstallReportsARejectedProgram(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	if err := install([]unix.SockFilter{{Code: 0xffff}}, nil); !errors.Is(err, ErrIsolation) {
		t.Fatalf("install: %v", err)
	}
	if err := install(nil, nil); !errors.Is(err, ErrIsolation) {
		t.Fatalf("install of an empty program: %v", err)
	}
	built := errors.New("synthetic build failure")
	if err := install([]unix.SockFilter{{Code: 0xffff}}, built); !errors.Is(err, built) {
		t.Fatalf("install after a failed build: %v", err)
	}
	fd, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("restricted after a rejected program: %v", err)
	}
	unix.Close(fd)
}

// A program the kernel accepts is installed on every thread. An allow-all
// program is used so that this test process keeps working; that the real
// filter denies what it must is shown by the parser child tests.
func TestInstallAppliesAnAcceptedProgram(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	allowAll := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}}
	if err := install(allowAll, nil); err != nil {
		t.Fatalf("install: %v", err)
	}
	mode, err := unix.PrctlRetInt(unix.PR_GET_SECCOMP, 0, 0, 0, 0)
	if err != nil || mode != 2 { // SECCOMP_MODE_FILTER
		t.Fatalf("seccomp mode %d, %v", mode, err)
	}
}
