//go:build linux || darwin || windows

package main

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/fatedier/frp/pkg/transport"
)

func TestSignerGuardBoundsBurstsAndRefills(t *testing.T) {
	start := time.Unix(5, 0)
	g := new(signerGuard)
	for i := 0; i < int(signerBurst); i++ {
		if !g.allow(start) {
			t.Fatalf("burst ended at %d", i)
		}
	}
	if g.allow(start) || g.allow(start.Add(-time.Second)) {
		t.Fatal("burst or clock rollback refilled tokens")
	}
	for i := 0; i < int(signerRate); i++ {
		if !g.allow(start.Add(time.Second)) {
			t.Fatalf("refill ended at %d", i)
		}
	}
	if g.allow(start.Add(time.Second)) {
		t.Fatal("one second refilled too many tokens")
	}
}

// memorySignerConn isolates the signer request/response framing from the cloud
// kernel's Unix socket restriction.
type memorySignerConn struct {
	net.Conn
	input  *bytes.Reader
	output bytes.Buffer
}

func (c *memorySignerConn) Read(p []byte) (int, error)  { return c.input.Read(p) }
func (c *memorySignerConn) Write(p []byte) (int, error) { return c.output.Write(p) }
func (c *memorySignerConn) SetDeadline(time.Time) error { return nil }

func TestSignerHandlerDeniesLegacyAndUnexpectedRoleWithoutResponse(t *testing.T) {
	accepted := 0
	h := signerHandler(transport.PQProofServer, func(_ context.Context, r transport.PQProofRequest) ([]byte, error) {
		accepted++
		if r.Role != transport.PQProofServer {
			t.Fatalf("unexpected role reached signer: %q", r.Role)
		}
		return bytes.Repeat([]byte{0x55}, transport.PQProofSignatureSize()), nil
	}, new(signerGuard))
	serverReq := transport.PQProofRequest{
		Role:           transport.PQProofServer,
		ChannelBinding: make([]byte, 32), ClientNonce: make([]byte, 32),
		ServerNonce: make([]byte, 32), PeerPublicKey: make([]byte, 1952),
	}
	var wire bytes.Buffer
	if err := transport.WritePQProofRequest(&wire, serverReq); err != nil {
		t.Fatal(err)
	}
	for i, frame := range [][]byte{make([]byte, 64), wire.Bytes()[:wire.Len()-1], append(bytes.Clone(wire.Bytes()), 0)} {
		conn := &memorySignerConn{input: bytes.NewReader(frame)}
		if err := h(conn); err != nil {
			t.Fatal(err)
		}
		if conn.output.Len() != 0 || accepted != 0 {
			t.Fatalf("malformed fixture %d reached signer or emitted response", i)
		}
	}
	clientReq := serverReq
	clientReq.Role = transport.PQProofClient
	clientReq.ServerSignature = make([]byte, transport.PQProofSignatureSize())
	var wrongRole bytes.Buffer
	if err := transport.WritePQProofRequest(&wrongRole, clientReq); err != nil {
		t.Fatal(err)
	}
	conn := &memorySignerConn{input: bytes.NewReader(wrongRole.Bytes())}
	if err := h(conn); err != nil {
		t.Fatal(err)
	}
	if conn.output.Len() != 0 || accepted != 0 {
		t.Fatal("wrong-role request reached signer or emitted response")
	}
	conn = &memorySignerConn{input: bytes.NewReader(wire.Bytes())}
	if err := h(conn); err != nil {
		t.Fatal(err)
	}
	if conn.output.Len() != transport.PQProofSignatureSize() || accepted != 1 {
		t.Fatal("valid request was not dispatched")
	}
}
