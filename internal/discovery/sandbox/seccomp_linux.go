//go:build linux

package sandbox

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

var ErrIsolation = errors.New("parser isolation unavailable")

// goarch is the architecture the filter is built for; tests change it.
var goarch = runtime.GOARCH

// RestrictParser irreversibly restricts all threads of a dedicated parser
// process. The caller must enter with only the intended request/response
// descriptors open and before any candidate bytes are decoded.
func RestrictParser() error {
	return install(parserFilter(goarch))
}

// parserFilter is the seccomp program for a parser process on goarch: the
// syscalls the Go runtime needs to compute and write its answer, threads
// but not processes, and nothing that opens, connects or executes.
func parserFilter(goarch string) ([]unix.SockFilter, error) {
	var arch uint32
	switch goarch {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, ErrIsolation
	}

	loadWord := uint16(unix.BPF_LD | unix.BPF_W | unix.BPF_ABS)
	equal := uint16(unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K)
	ret := uint16(unix.BPF_RET | unix.BPF_K)
	deny := uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	filters := []unix.SockFilter{
		{Code: loadWord, K: 4}, // seccomp_data.arch
		{Code: equal, K: arch, Jt: 1},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: loadWord, K: 0}, // seccomp_data.nr
	}
	// Thread creation is needed by the Go runtime; process creation is not.
	// Permit clone only with the flags of a new thread in this process. Go
	// creates threads with exactly these flags; glibc's pthread_create,
	// which a cgo build uses, adds the three bookkeeping flags masked off
	// below. None of them can create a process.
	const threadFlags = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES |
		unix.CLONE_SIGHAND | unix.CLONE_SYSVSEM | unix.CLONE_THREAD
	const threadBookkeeping = unix.CLONE_SETTLS | unix.CLONE_PARENT_SETTID | unix.CLONE_CHILD_CLEARTID
	filters = append(filters,
		unix.SockFilter{Code: equal, K: unix.SYS_CLONE, Jf: 7},
		unix.SockFilter{Code: loadWord, K: 20}, // args[0] high half
		unix.SockFilter{Code: equal, K: 0, Jf: 3},
		unix.SockFilter{Code: loadWord, K: 16}, // args[0] low half
		unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: ^uint32(threadBookkeeping)},
		unix.SockFilter{Code: equal, K: threadFlags, Jt: 1},
		unix.SockFilter{Code: ret, K: deny},
		unix.SockFilter{Code: ret, K: allow},
		// clone3 passes its flags in memory, where a filter cannot read
		// them. Report it as unimplemented: glibc then falls back to clone,
		// whose flags are checked above.
		unix.SockFilter{Code: equal, K: unix.SYS_CLONE3, Jf: 1},
		unix.SockFilter{Code: ret, K: uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.ENOSYS)},
	)
	for _, call := range []uint32{
		unix.SYS_READ, unix.SYS_WRITE, unix.SYS_CLOSE, unix.SYS_FSTAT, unix.SYS_FCNTL,
		unix.SYS_EXIT, unix.SYS_EXIT_GROUP, unix.SYS_GETPID, unix.SYS_GETTID,
		unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_MADVISE, unix.SYS_BRK,
		unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
		unix.SYS_FUTEX, unix.SYS_CLOCK_GETTIME, unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP,
		unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY,
		unix.SYS_SET_ROBUST_LIST, unix.SYS_SET_TID_ADDRESS, unix.SYS_RSEQ,
		unix.SYS_EPOLL_CREATE1, unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_PWAIT, unix.SYS_EVENTFD2,
		unix.SYS_GETRANDOM,
	} {
		filters = append(filters, unix.SockFilter{Code: equal, K: call, Jf: 1}, unix.SockFilter{Code: ret, K: allow})
	}
	return append(filters, unix.SockFilter{Code: ret, K: deny}), nil
}

// install applies filters to every thread of this process, irreversibly.
// It installs nothing when building the filter failed.
func install(filters []unix.SockFilter, buildErr error) error {
	if buildErr != nil {
		return buildErr
	}
	if len(filters) == 0 {
		return ErrIsolation
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return ErrIsolation
	}
	program := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]} //nolint:gosec // the filter is a fixed, short list.
	result, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program))) //nolint:gosec // the seccomp syscall takes a pointer; filters is kept alive below.
	runtime.KeepAlive(filters)
	if errno != 0 || result != 0 {
		return ErrIsolation
	}
	return nil
}
