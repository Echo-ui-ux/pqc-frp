//go:build darwin

package privsep

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"golang.org/x/sys/unix"
)

// Darwin's sys/ucred.h XUCRED_VERSION, not the FreeBSD value.
const darwinXucredVersion = 0

func ParsePeer(value string) (Peer, error) { return parseUnixPeer(value) }

func Listen(path string, peer Peer) (net.Listener, error) {
	if _, err := ParsePeer(string(peer)); err != nil {
		return nil, err
	}
	return unixListen(path)
}

func Dial(ctx context.Context, path string, peer Peer) (net.Conn, error) {
	if _, err := ParsePeer(string(peer)); err != nil {
		return nil, err
	}
	return unixDial(ctx, path, peer)
}

// Verify authenticates the effective UID saved by XNU when the local socket
// connects. Neither an environment variable sent by the peer nor a claimed
// application-level UID is used as authentication.
func Verify(conn net.Conn, peer Peer) error {
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("IPC requires a Unix connection")
	}
	id, err := ParsePeer(string(peer))
	if err != nil {
		return err
	}
	expected, err := strconv.ParseUint(string(id), 10, 32)
	if err != nil {
		return err
	}

	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Xucred
	var probeErr error
	if err = raw.Control(func(fd uintptr) {
		cred, probeErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return err
	}
	if probeErr != nil {
		return fmt.Errorf("read IPC peer credentials: %w", probeErr)
	}
	if cred == nil || cred.Version != darwinXucredVersion || uint64(cred.Uid) != expected {
		return errors.New("unexpected IPC peer UID or credential version")
	}
	return nil
}
