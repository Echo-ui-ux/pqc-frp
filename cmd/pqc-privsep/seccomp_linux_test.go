//go:build linux

package main

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUnixOnlySandbox(t *testing.T) {
	if os.Getenv("PQC_SANDBOX_TEST_CHILD") == "1" {
		baseFD, baselineUnix := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if baselineUnix == nil {
			unix.Close(baseFD)
		}
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("baseline family %d: %v", family, err)
			}
			unix.Close(fd)
		}
		if err := restrictUnix(); err != nil {
			t.Fatal(err)
		}
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err == nil {
				unix.Close(fd)
			}
			if !errors.Is(err, unix.EPERM) {
				t.Fatalf("family %d: got %v; want EPERM", family, err)
			}
		}
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if baselineUnix == nil {
			if err != nil {
				t.Fatal(err)
			}
			unix.Close(fd)
		} else {
			if err == nil {
				unix.Close(fd)
				t.Fatal("unexpected change to baseline AF_UNIX availability")
			}
			t.Logf("AF_UNIX baseline blocked: %v; AF_INET and AF_INET6 denial verified", baselineUnix)
		}
		return
	}
	// Re-executes this test binary to run inside the sandbox; the arguments
	// are fixed strings, not untrusted input.
	p := exec.Command(os.Args[0], "-test.run=^TestUnixOnlySandbox$", "-test.v") //nolint:gosec // G702: fixed args
	p.Env = append(os.Environ(), "PQC_SANDBOX_TEST_CHILD=1")
	b, err := p.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	t.Log(string(b))
}
