//go:build linux

package rolesandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSeccompRoleBoundary(t *testing.T) {
	for _, role := range []string{"signer", "wire-client"} {
		if os.Getenv("PQC_TEST_SECCOMP_ROLE") == role {
			assertSockets := func(family, kind int, allowed bool) {
				t.Helper()
				fd, err := unix.Socket(family, kind|unix.SOCK_CLOEXEC, 0)
				if err == nil {
					unix.Close(fd)
				}
				if allowed && err != nil || !allowed && !errors.Is(err, unix.EPERM) {
					t.Fatalf("socket(%d,%d) allow=%v err=%v", family, kind, allowed, err)
				}
			}
			if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
				t.Fatal(err)
			}
			if err := seccomp(role == "wire-client"); err != nil {
				t.Fatal(err)
			}
			// Probe both the original thread and additional runtime threads.
			for i := 0; i < 4; i++ {
				done := make(chan struct{})
				go func() {
					defer close(done)
					runtime.LockOSThread()
					defer runtime.UnlockOSThread()
					assertSockets(unix.AF_INET, unix.SOCK_STREAM, role == "wire-client")
					assertSockets(unix.AF_INET, unix.SOCK_DGRAM, false)
					assertSockets(unix.AF_INET6, unix.SOCK_DGRAM, false)
					assertSockets(unix.AF_NETLINK, unix.SOCK_RAW, false)
				}()
				<-done
			}
			return
		}
		// Re-execs this test binary under a sandbox role; fixed args.
		cmd := exec.Command(os.Args[0], "-test.run=^TestSeccompRoleBoundary$") //nolint:gosec // G702: fixed args
		cmd.Env = append(os.Environ(), "PQC_TEST_SECCOMP_ROLE="+role)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", role, err, out)
		}
	}
}

func landlockUnavailable(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("PQC_REQUIRE_LANDLOCK") == "1" {
		t.Fatal(why)
	}
	t.Skip(why)
}

func requireLandlock(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		landlockUnavailable(t, "run as a dedicated non-root user")
	}
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		landlockUnavailable(t, fmt.Sprintf("Landlock ABI query unavailable: %v", errno))
	}
	if abi < 9 {
		landlockUnavailable(t, fmt.Sprintf("Landlock ABI 9 required (got %d)", abi))
	}
}

func testPolicyProcess(t *testing.T, policy Policy, name string, env ...string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Re-execs this test binary inside the sandbox; name is a test constant.
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+name+"$") //nolint:gosec // G702: fixed args
	cmd.Env = append(os.Environ(), Env+"="+path)
	cmd.Env = append(cmd.Env, env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", ctx.Err(), err, out)
	}
}

func TestLandlockFileBoundary(t *testing.T) {
	if root := os.Getenv("PQC_TEST_LANDLOCK_DIR"); root != "" {
		if err := EnterFromEnv("signer"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.ReadFile(filepath.Join(root, "allowed")); err != nil {
			t.Fatalf("own test file: %v", err)
		}
		if _, err := os.ReadFile(filepath.Join(root, "foreign")); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("foreign readable file was not denied by Landlock: %v", err)
		}
		if err := os.WriteFile(filepath.Join(root, "allowed"), []byte("modified"), 0o600); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("sandbox allowed writes: %v", err)
		}
		return
	}
	requireLandlock(t)
	dir := t.TempDir()
	for _, name := range []string{"allowed", "foreign"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	testPolicyProcess(t, Policy{Role: "signer", ReadFiles: []string{filepath.Join(f, "allowed")}}, "TestLandlockFileBoundary", "PQC_TEST_LANDLOCK_DIR="+f)
}

func TestLandlockIPCAndTCPDial(t *testing.T) {
	if dir := os.Getenv("PQC_TEST_LANDLOCK_LINKS"); dir != "" {
		if err := EnterFromEnv("wire-client"); err != nil {
			t.Fatal(err)
		}
		timeout := 2 * time.Second
		for _, address := range []struct {
			network, endpoint string
			allowed           bool
		}{
			{"unix", filepath.Join(dir, "allow", "link"), true},
			{"unix", filepath.Join(dir, "deny", "link"), false},
			{"tcp4", os.Getenv("PQC_TEST_ALLOWED_TCP"), true},
			{"tcp4", os.Getenv("PQC_TEST_DENIED_TCP"), false},
		} {
			c, err := net.DialTimeout(address.network, address.endpoint, timeout)
			if c != nil {
				c.Close()
			}
			if address.allowed && err != nil || !address.allowed && !errors.Is(err, os.ErrPermission) && !errors.Is(err, unix.EPERM) {
				t.Errorf("dial %s %s allow=%v: %v", address.network, address.endpoint, address.allowed, err)
			}
		}
		for _, p := range []struct {
			subdir  string
			allowed bool
		}{{"listen", true}, {"deny", false}} {
			path := filepath.Join(dir, p.subdir, "new")
			l, err := net.Listen("unix", path)
			if l != nil {
				l.Close()
			}
			if p.allowed && err != nil || !p.allowed && !errors.Is(err, os.ErrPermission) && !errors.Is(err, unix.EPERM) {
				t.Errorf("bind Unix in %s allow=%v: %v", p.subdir, p.allowed, err)
			}
			if p.allowed {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("own socket did not clean up: %v", err)
				}
			}
		}
		return
	}
	requireLandlock(t)
	// A short path stays within Linux sockaddr_un limits regardless of the
	// checkout path and the t.TempDir test name. It contains only test sockets.
	dir, err := os.MkdirTemp("/tmp", "pqc-lk-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	for _, n := range []string{"allow", "deny", "listen"} {
		if err := os.Mkdir(filepath.Join(dir, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	listen := func(network, addr string) net.Listener {
		l, err := net.Listen(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	listen("unix", filepath.Join(dir, "allow", "link"))
	listen("unix", filepath.Join(dir, "deny", "link"))
	a := listen("tcp4", "127.0.0.1:0")
	b := listen("tcp4", "127.0.0.1:0")
	testPolicyProcess(t, Policy{
		Role:      "wire-client",
		DialIPC:   []string{filepath.Join(dir, "allow")},
		ListenIPC: []string{filepath.Join(dir, "listen")},
		DialTCP:   []uint16{uint16(a.Addr().(*net.TCPAddr).Port)},
	}, "TestLandlockIPCAndTCPDial", "PQC_TEST_LANDLOCK_LINKS="+dir, "PQC_TEST_ALLOWED_TCP="+a.Addr().String(), "PQC_TEST_DENIED_TCP="+b.Addr().String())
}

func TestSandboxPolicyRejectsFallback(t *testing.T) {
	t.Setenv(Env, "")
	if err := EnterFromEnv("signer"); err == nil {
		t.Fatal("empty explicit policy silently bypassed sandbox")
	}
	path := filepath.Join(t.TempDir(), "policy")
	t.Setenv(Env, path)
	for _, fixture := range []struct{ policy, errorText string }{
		{`{"Role":"tls-server","DialTCP":[443]}`, "must not have TCP grants"},
		{`{"Role":"tls-client"}`, "does not match"},
		{`{"Role":"tls-server","ReadFiles":["/"]}`, "not the root"},
		{`{"Role":"tls-server"} {}`, "exactly one"},
	} {
		if err := os.WriteFile(path, []byte(fixture.policy), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := EnterFromEnv("tls-server"); err == nil || !strings.Contains(err.Error(), fixture.errorText) {
			t.Fatalf("unexpected policy result for %s: %v", fixture.policy, err)
		}
	}
}
