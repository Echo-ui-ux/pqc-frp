//go:build darwin

package privsep

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestDarwinKernelPeerCredentials(t *testing.T) {
	uid := os.Geteuid()
	if uid == 0 {
		t.Fatal("run the macOS IPC regression as an unprivileged user")
	}

	// Keep the regression path well below Darwin's Unix socket address limit,
	// even when the system TMPDIR path is long.
	dir, err := os.MkdirTemp("/tmp", "pqc-darwin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "peer.sock")

	self := strconv.Itoa(uid)
	t.Setenv("PQC_PRIVSEP_TEST_SAME_UID", "")
	if _, err := ParsePeer(self); err == nil {
		t.Fatal("same UID accepted without loopback-fixture switch")
	}
	if _, err := ParsePeer("0"); err == nil {
		t.Fatal("root UID accepted")
	}
	t.Setenv("PQC_PRIVSEP_TEST_SAME_UID", "1")
	ownPeer, err := ParsePeer(self)
	if err != nil {
		t.Fatal(err)
	}
	wrongPeer, err := ParsePeer(strconv.FormatUint(uint64(uid)^1<<30, 10))
	if err != nil {
		t.Fatal(err)
	}

	l, err := Listen(path, ownPeer)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, path, ownPeer)
	if err != nil {
		t.Fatal("dial could not verify listener:", err)
	}
	defer client.Close()
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := Verify(server, ownPeer); err != nil {
		t.Fatal("accepted connection could not verify dialer:", err)
	}
	if err := Verify(server, wrongPeer); err == nil {
		t.Fatal("accepted connection authenticated incorrect UID")
	}
	clientWrong, err := Dial(ctx, path, wrongPeer)
	if err == nil {
		clientWrong.Close()
		t.Fatal("dial authenticated incorrect UID")
	}
}

func TestDarwinRejectsNonUnixConnection(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := Verify(a, Peer("1")); err == nil {
		t.Fatal("non-Unix connection accepted")
	}
}
