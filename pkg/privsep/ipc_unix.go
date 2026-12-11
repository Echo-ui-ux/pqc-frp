//go:build linux || darwin

package privsep

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
)

func parseUnixPeer(value string) (Peer, error) {
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return "", errors.New("explicit numeric peer UID required")
	}
	if n == 0 || os.Geteuid() == 0 {
		return "", errors.New("IPC roles and peers must not run as root")
	}
	if int(n) == os.Geteuid() && os.Getenv("PQC_PRIVSEP_TEST_SAME_UID") != "1" {
		return "", errors.New("IPC peers must have distinct OS users")
	}
	return Peer(strconv.FormatUint(n, 10)), nil
}

func unixDial(ctx context.Context, path string, peer Peer) (net.Conn, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute IPC socket path required")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if err = Verify(conn, peer); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func unixListen(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute IPC socket path required")
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0o660); err != nil {
		l.Close()
		return nil, fmt.Errorf("set IPC socket mode: %w", err)
	}
	return l, nil
}
