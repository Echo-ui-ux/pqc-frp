//go:build linux

package privsep

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"golang.org/x/sys/unix"
)

func Verify(conn net.Conn, expected Peer) error {
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("IPC requires a Unix connection")
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Ucred
	var probeErr error
	if err = raw.Control(func(fd uintptr) { peer, probeErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return err
	}
	if probeErr != nil {
		return probeErr
	}
	if peer == nil || strconv.FormatUint(uint64(peer.Uid), 10) != string(expected) {
		return fmt.Errorf("unexpected IPC peer UID")
	}
	return nil
}

func ParsePeer(value string) (Peer, error) { return parseUnixPeer(value) }
func Dial(ctx context.Context, path string, peer Peer) (net.Conn, error) {
	return unixDial(ctx, path, peer)
}

func Listen(path string, peer Peer) (net.Listener, error) {
	if _, err := parseUnixPeer(string(peer)); err != nil {
		return nil, err
	}
	return unixListen(path)
}
