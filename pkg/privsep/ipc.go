package privsep

import (
	"errors"
	"net"
	"os"
)

// Peer is an OS-authenticated local principal: UID on Unix, SID on Windows.
type Peer string

// ResolvePeer allows a renamed setting while keeping the Linux prototype's
// numeric fields working. Conflicting values are configuration errors.
func ResolvePeer(value, legacy string) (Peer, error) {
	if value != "" && legacy != "" && value != legacy {
		return "", errors.New("conflicting IPC peer settings")
	}
	if value == "" {
		value = legacy
	}
	return ParsePeer(value)
}

func TLSForwardPeer() (Peer, error) {
	return ResolvePeer(os.Getenv("PQC_PRIVSEP_TLS_PEER"), os.Getenv("PQC_PRIVSEP_TLS_UID"))
}

func CloseWrite(conn net.Conn) error {
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return errors.New("IPC does not support half-close")
}
