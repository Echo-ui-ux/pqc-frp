package transport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestPQRemoteSigner(t *testing.T) {
	for _, failure := range []bool{false, true} {
		s, c := newTestIdentity(t), newTestIdentity(t)
		cs, err := LoadPQProofSigner(c.privatePath, []string{s.publicPath}, PQProofClient)
		if err != nil {
			t.Fatal(err)
		}
		ss, err := LoadPQProofSigner(s.privatePath, []string{c.publicPath}, PQProofServer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ss(context.Background(), PQProofRequest{Role: PQProofServer, ChannelBinding: []byte{1}}); err == nil {
			t.Fatal("signer accepted a non-transcript length")
		}
		server, err := NewPQRemoteIdentity(s.publicPath, []string{c.publicPath}, ss)
		if err != nil {
			t.Fatal(err)
		}
		num := 0
		client, err := NewPQRemoteIdentity(c.publicPath, []string{s.publicPath}, func(ctx context.Context, req PQProofRequest) ([]byte, error) {
			num++
			if failure {
				return nil, errors.New("fixture signing service unavailable")
			}
			return cs(ctx, req)
		})
		if err != nil {
			t.Fatal(err)
		}
		if server.privateKey != nil || client.privateKey != nil {
			t.Fatal("long-term key entered identity code")
		}
		clientConn, serverConn, cleanup := tlsConnPair(t)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		done := make(chan error, 1)
		go func() { _, e := server.ServerHandshake(ctx, serverConn); done <- e }()
		_, e := client.ClientHandshake(ctx, clientConn)
		if failure {
			clientConn.Close()
		}
		remote := <-done
		cancel()
		cleanup()
		if num != 1 || (e != nil) != failure || (remote != nil) != failure {
			t.Fatalf("failure=%v num=%d client=%v server=%v", failure, num, e, remote)
		}
	}
}

func TestPQSignerRecalculatesAndVerifiesProof(t *testing.T) {
	ctx := context.Background()
	server, client, untrusted := newTestIdentity(t), newTestIdentity(t), newTestIdentity(t)
	skey, err := loadPQPrivateKey(server.privatePath)
	if err != nil {
		t.Fatal(err)
	}
	ckey, err := loadPQPrivateKey(client.privatePath)
	if err != nil {
		t.Fatal(err)
	}
	ukey, err := loadPQPrivateKey(untrusted.privatePath)
	if err != nil {
		t.Fatal(err)
	}
	serverSigner, err := LoadPQProofSigner(server.privatePath, []string{client.publicPath}, PQProofServer)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := LoadPQProofSigner(client.privatePath, []string{server.publicPath}, PQProofClient)
	if err != nil {
		t.Fatal(err)
	}
	s := PQProofRequest{
		Role:           PQProofServer,
		ChannelBinding: bytes.Repeat([]byte{1}, pqChannelBindingLength),
		ClientNonce:    bytes.Repeat([]byte{2}, pqNonceSize),
		ServerNonce:    bytes.Repeat([]byte{3}, pqNonceSize),
		PeerPublicKey:  ckey.PublicKey().Bytes(),
	}
	sig, err := serverSigner(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	c := s
	c.Role, c.PeerPublicKey, c.ServerSignature = PQProofClient, skey.PublicKey().Bytes(), sig
	if _, err := clientSigner(ctx, c); err != nil {
		t.Fatal(err)
	}

	rogue := s
	rogue.PeerPublicKey = ukey.PublicKey().Bytes()
	if _, err := serverSigner(ctx, rogue); err == nil {
		t.Fatal("signer trusted wrong peer")
	}
	if _, err := clientSigner(ctx, s); err == nil {
		t.Fatal("signer accepted the other role")
	}

	for _, name := range []string{"signature", "exporter", "client nonce", "server nonce"} {
		t.Run(name, func(t *testing.T) {
			tampered := c
			flip := func(v []byte) []byte { out := bytes.Clone(v); out[0] ^= 0x80; return out }
			switch name {
			case "signature":
				tampered.ServerSignature = flip(c.ServerSignature)
			case "exporter":
				tampered.ChannelBinding = flip(c.ChannelBinding)
			case "client nonce":
				tampered.ClientNonce = flip(c.ClientNonce)
			case "server nonce":
				tampered.ServerNonce = flip(c.ServerNonce)
			}
			if _, err := clientSigner(ctx, tampered); err == nil {
				t.Fatal("signer accepted changed evidence")
			}
		})
	}

	var buf bytes.Buffer
	if err = WritePQProofRequest(&buf, c); err != nil {
		t.Fatal(err)
	}
	wire := bytes.Clone(buf.Bytes())
	if _, err := ReadPQProofRequest(bytes.NewReader(wire), PQProofClient); err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{wire[:len(wire)-1], append(bytes.Clone(wire), 0), make([]byte, 64)} {
		if _, err := ReadPQProofRequest(bytes.NewReader(input), PQProofClient); err == nil {
			t.Fatal("signer IPC accepted truncated, oversized, or legacy frame")
		}
	}
	if _, err := ReadPQProofRequest(bytes.NewReader(wire), PQProofServer); err == nil {
		t.Fatal("signer IPC accepted wrong frame role")
	}
}

func TestPQDeadlineCancelsBlockedIOAndClears(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release, err := applyPQDeadline(ctx, left)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { var b [1]byte; _, e := left.Read(b[:]); done <- e }()
	cancel()
	select {
	case e := <-done:
		if n, ok := e.(net.Error); !ok || !n.Timeout() {
			t.Fatalf("read was not interrupted by deadline: %v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not wake read")
	}
	release()
	if err := right.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() { _, e := right.Write([]byte{0x5a}); writeDone <- e }()
	var b [1]byte
	if _, e := left.Read(b[:]); e != nil || b[0] != 0x5a {
		t.Fatalf("deadline not cleared: %v byte=%x", e, b[0])
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
}
