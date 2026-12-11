//go:build !linux && !darwin && !windows

package privsep

import (
	"context"
	"errors"
	"net"
)

var errIPC = errors.New("PQC privsep requires Linux, macOS or Windows")

func ParsePeer(string) (Peer, error)                       { return "", errIPC }
func Verify(net.Conn, Peer) error                          { return errIPC }
func Dial(context.Context, string, Peer) (net.Conn, error) { return nil, errIPC }
func Listen(string, Peer) (net.Listener, error)            { return nil, errIPC }
