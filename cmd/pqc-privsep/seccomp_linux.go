//go:build linux

package main

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// No TCP/UDP sockets for TLS or the signer, across all runtime threads.
// This is a narrow in-process guard, not a replacement for service sandboxing.
func restrictUnix() error {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = 0xc000003e
	case "arm64":
		arch = 0xc00000b7
	default:
		return errors.New("seccomp requires Linux amd64 or arm64")
	}
	f := []unix.SockFilter{
		{Code: 0x20, K: 4}, // seccomp_data.arch
		{Code: 0x15, Jt: 1, K: arch},
		{Code: 0x06, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: 0x20, K: 0},                 // syscall number
		{Code: 0x35, Jf: 1, K: 0x40000000}, // reject x32 syscall numbering
		{Code: 0x06, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		{Code: 0x15, Jt: 2, K: uint32(unix.SYS_SOCKET)},
		{Code: 0x15, Jt: 1, K: uint32(unix.SYS_SOCKETPAIR)},
		{Code: 0x06, K: unix.SECCOMP_RET_ALLOW},
		{Code: 0x20, K: 16}, // args[0], address family
		{Code: 0x15, Jt: 1, K: unix.AF_UNIX},
		{Code: 0x06, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		{Code: 0x06, K: unix.SECCOMP_RET_ALLOW},
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	result, _, errno := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	if errno != 0 {
		return errno
	}
	if result != 0 {
		return fmt.Errorf("seccomp did not synchronize all threads")
	}
	return nil
}
