//go:build linux

package rolesandbox

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

type netPort struct {
	allowed uint64
	port    uint64
}

func enter(p Policy) error {
	if unix.Geteuid() == 0 {
		return errors.New("sandbox role cannot run as root")
	}
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	// ABI 9 is needed for pathname Unix socket allowlisting.
	if errno != 0 {
		return fmt.Errorf("landlock ABI query failed: %w", errno)
	}
	if abi < 9 {
		return fmt.Errorf("landlock ABI >= 9 is required (found %d)", abi)
	}
	r := unix.LandlockRulesetAttr{
		// ABI 9 covers known filesystem rights between EXECUTE and RESOLVE_UNIX.
		Handled_access_fs:  (unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX << 1) - 1,
		Handled_access_net: unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP,
		Scoped:             unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL,
	}
	n, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&r)), unsafe.Sizeof(r), 0)
	runtime.KeepAlive(&r)
	if errno != 0 {
		return fmt.Errorf("create Landlock ruleset: %w", errno)
	}
	defer unix.Close(int(n))
	for _, rule := range []struct {
		paths []string
		right uint64
		kind  uint32
	}{
		{p.ReadFiles, unix.LANDLOCK_ACCESS_FS_READ_FILE, unix.S_IFREG},
		{p.ListenIPC, unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE, unix.S_IFDIR},
		{p.DialIPC, unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX, unix.S_IFDIR},
	} {
		for _, path := range rule.paths {
			if err := addPath(n, path, rule.right, rule.kind); err != nil {
				return fmt.Errorf("grant sandbox path %q: %w", path, err)
			}
		}
	}
	for _, rule := range []struct {
		ports []uint16
		right uint64
	}{
		{p.BindTCP, unix.LANDLOCK_ACCESS_NET_BIND_TCP}, {p.DialTCP, unix.LANDLOCK_ACCESS_NET_CONNECT_TCP},
	} {
		for _, port := range rule.ports {
			a := netPort{allowed: rule.right, port: uint64(port)}
			_, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, n, 2 /* LANDLOCK_RULE_NET_PORT */, uintptr(unsafe.Pointer(&a)), 0, 0, 0)
			runtime.KeepAlive(&a)
			if e != 0 {
				return fmt.Errorf("grant TCP port %d: %w", port, e)
			}
		}
	}
	// No privileged flag is needed. CGO builds fail closed rather than applying
	// PR_SET_NO_NEW_PRIVS on just an arbitrary Go thread.
	_, _, errno = syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("set no-new-privileges on all threads: %w", errno)
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, n, unix.LANDLOCK_RESTRICT_SELF_TSYNC, 0)
	if errno != 0 {
		return fmt.Errorf("apply Landlock to all threads: %w", errno)
	}
	network := len(p.BindTCP)+len(p.DialTCP) != 0
	return seccomp(network)
}

func addPath(ruleset uintptr, path string, access uint64, kind uint32) error {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return err
	}
	if info.Mode&unix.S_IFMT != kind {
		return errors.New("unexpected path type")
	}
	a := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(fd)}
	_, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, ruleset, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&a)), 0, 0, 0)
	runtime.KeepAlive(&a)
	if e != 0 {
		return e
	}
	return nil
}

func seccomp(network bool) error {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = 0xc000003e
	case "arm64":
		arch = 0xc00000b7
	default:
		return errors.New("sandbox requires Linux amd64 or arm64")
	}
	const ld, eq, ge, ret, and = 0x20, 0x15, 0x35, 0x06, 0x54
	const deny = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	f := []unix.SockFilter{
		{Code: ld, K: 4},
		{Code: eq, Jt: 1, K: arch},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: ld, K: 0},
		{Code: ge, Jf: 1, K: 0x40000000}, // reject x32 numbers
		{Code: ret, K: deny},
	}
	for _, n := range []uint32{
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD,
		unix.SYS_BPF, unix.SYS_EXECVE, unix.SYS_EXECVEAT,
	} {
		f = append(f, unix.SockFilter{Code: eq, Jf: 1, K: n}, unix.SockFilter{Code: ret, K: deny})
	}
	f = append(f,
		unix.SockFilter{Code: eq, Jt: 2, K: unix.SYS_SOCKET},
		unix.SockFilter{Code: eq, Jt: 1, K: unix.SYS_SOCKETPAIR},
		unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW},
		unix.SockFilter{Code: ld, K: 16}, // domain
		unix.SockFilter{Code: eq, Jf: 1, K: unix.AF_UNIX},
		unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW},
	)
	if network {
		f = append(f,
			unix.SockFilter{Code: eq, Jt: 2, K: unix.AF_INET},
			unix.SockFilter{Code: eq, Jt: 1, K: unix.AF_INET6},
			unix.SockFilter{Code: ret, K: deny},
			unix.SockFilter{Code: ld, K: 24}, // socket type with flag bits
			unix.SockFilter{Code: and, K: 0xf},
			unix.SockFilter{Code: eq, Jf: 1, K: unix.SOCK_STREAM},
			unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW},
		)
	}
	f = append(f, unix.SockFilter{Code: ret, K: deny})
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	n, _, errno := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	if errno != 0 {
		return fmt.Errorf("apply seccomp to all threads: %w", errno)
	}
	if n != 0 {
		return errors.New("seccomp did not synchronize all threads")
	}
	return nil
}
