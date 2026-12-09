// Copyright 2026 The PQC-FRP Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"time"
)

// frameTapConn records the decrypted bytes of every post-handshake read and
// write so tests can replay frames from a finished session.
type frameTapConn struct {
	*tls.Conn
	readBuf  bytes.Buffer
	writeBuf bytes.Buffer
}

func (c *frameTapConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.readBuf.Write(b[:n])
	return n, err
}

func (c *frameTapConn) Write(b []byte) (int, error) {
	c.writeBuf.Write(b)
	return c.Conn.Write(b)
}

// injectConn feeds pending bytes to the reader before the real stream, which
// lets tests replace the frame a peer sends.
type injectConn struct {
	*tls.Conn
	pending []byte
}

func (c *injectConn) Read(b []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(b, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

type pqTestFrame struct {
	frameType byte
	payload   []byte
	raw       []byte
}

func parsePQFrames(data []byte) []pqTestFrame {
	var frames []pqTestFrame
	magic := []byte(pqIdentityMagic)
	for {
		i := bytes.Index(data, magic)
		if i < 0 {
			break
		}
		start := i
		i += len(magic)
		if len(data)-i < 5 {
			break
		}
		frameType := data[i]
		length := int(binary.BigEndian.Uint32(data[i+1 : i+5]))
		payloadStart := i + 5
		if len(data)-payloadStart < length {
			break
		}
		frames = append(frames, pqTestFrame{
			frameType: frameType,
			payload:   data[payloadStart : payloadStart+length],
			raw:       data[start : payloadStart+length],
		})
		data = data[payloadStart+length:]
	}
	return frames
}

// captureSessionA runs one legitimate handshake and returns the raw client
// hello, server hello and client proof frames observed on the server side.
func captureSessionA(t *testing.T, server, client *PQIdentity) (clientHello, serverHello, clientProof []byte) {
	t.Helper()
	clientConn, serverConn, cleanup := tlsConnPair(t)
	defer cleanup()
	tapS := &frameTapConn{Conn: serverConn.(*tls.Conn)}

	serverErr := make(chan error, 1)
	go func() {
		_, err := server.ServerHandshake(context.Background(), tapS)
		serverErr <- err
	}()
	if _, err := client.ClientHandshake(context.Background(), clientConn); err != nil {
		t.Fatalf("session A client handshake: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("session A server handshake: %v", err)
	}

	readFrames := parsePQFrames(tapS.readBuf.Bytes())
	writeFrames := parsePQFrames(tapS.writeBuf.Bytes())
	if len(readFrames) != 2 || readFrames[0].frameType != pqFrameClientHello || readFrames[1].frameType != pqFrameClientProof {
		t.Fatalf("unexpected client frames captured: %+v", readFrames)
	}
	if len(writeFrames) != 1 || writeFrames[0].frameType != pqFrameServerHello {
		t.Fatalf("unexpected server frames captured: %+v", writeFrames)
	}
	return readFrames[0].raw, writeFrames[0].raw, readFrames[1].raw
}

// TestServerHelloReplayRejected replays the server hello of session A to a
// fresh client. The public key is still trusted, but the signature was made
// over a different transcript (TLS binding and nonces), so the client must
// reject it.
func TestServerHelloReplayRejected(t *testing.T) {
	serverKey := newTestIdentity(t)
	clientKey := newTestIdentity(t)
	server := loadTestIdentity(t, serverKey, clientKey)
	client := loadTestIdentity(t, clientKey, serverKey)

	_, serverHelloA, _ := captureSessionA(t, server, client)

	clientConn, serverConn, cleanup := tlsConnPair(t)
	defer cleanup()

	serverErr := make(chan error, 1)
	go func() {
		_, err := server.ServerHandshake(context.Background(), serverConn)
		serverErr <- err
	}()

	injected := &injectConn{Conn: clientConn.(*tls.Conn), pending: serverHelloA}
	_, err := client.ClientHandshake(context.Background(), injected)
	if err == nil {
		t.Fatal("client accepted a replayed server hello")
	}
	if !strings.Contains(err.Error(), "verify server identity signature") {
		t.Fatalf("client rejected for the wrong reason: %v", err)
	}
	// Close immediately so the server does not wait out its 15s deadline.
	clientConn.Close()
	// The client must refuse before sending an identity proof; the server
	// therefore never completes and observes EOF instead.
	if err := <-serverErr; err == nil {
		t.Fatal("server handshake completed after the client rejected a replay")
	}
}

// TestClientHelloAndProofReplayRejected replays the client hello and proof of
// session A against a fresh server. The hello carries a trusted key, so the
// server answers, but the stale proof cannot match the fresh transcript and
// the server must reject it.
func TestClientHelloAndProofReplayRejected(t *testing.T) {
	serverKey := newTestIdentity(t)
	clientKey := newTestIdentity(t)
	server := loadTestIdentity(t, serverKey, clientKey)
	client := loadTestIdentity(t, clientKey, serverKey)

	clientHelloA, _, clientProofA := captureSessionA(t, server, client)

	clientConn, serverConn, cleanup := tlsConnPair(t)
	defer cleanup()

	serverErr := make(chan error, 1)
	go func() {
		_, err := server.ServerHandshake(context.Background(), serverConn)
		serverErr <- err
	}()

	// Bind to the real session B TLS channel, then replay session A frames.
	if _, _, err := pqTLSBinding(context.Background(), clientConn); err != nil {
		t.Fatalf("session B TLS binding: %v", err)
	}
	if _, err := clientConn.Write(clientHelloA); err != nil {
		t.Fatalf("write replayed hello: %v", err)
	}
	payload, err := pqReadFrame(clientConn, pqIdentityMagic, pqFrameServerHello)
	if err != nil {
		t.Fatalf("read fresh server hello: %v", err)
	}
	if len(payload) != pqNonceSize+pqPublicKeySize+pqSignatureSize {
		t.Fatalf("unexpected server hello length %d", len(payload))
	}
	if _, err := clientConn.Write(clientProofA); err != nil {
		t.Fatalf("write replayed proof: %v", err)
	}

	select {
	case err := <-serverErr:
		if err == nil {
			t.Fatal("server accepted replayed client hello and proof")
		}
		if !strings.Contains(err.Error(), "verify client identity signature") {
			t.Fatalf("server rejected for the wrong reason: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server handshake did not finish")
	}
}

// TestClientRevealsNothingToUntrustedServer places a rogue server behind a
// valid TLS certificate. The client rejects the identity, and the rogue
// server must end up with exactly one client hello frame: no proof, no mux
// traffic and no application data such as the FRP login message can reach it.
func TestClientRevealsNothingToUntrustedServer(t *testing.T) {
	serverKey := newTestIdentity(t)
	rogueKey := newTestIdentity(t)
	clientKey := newTestIdentity(t)
	client := loadTestIdentity(t, clientKey, serverKey)
	rogue := loadTestIdentity(t, rogueKey, rogueKey)

	clientConn, serverConn, cleanup := tlsConnPair(t)
	defer cleanup()
	tapS := &frameTapConn{Conn: serverConn.(*tls.Conn)}

	serverErr := make(chan error, 1)
	go func() {
		// The rogue server speaks enough of the protocol to offer its own
		// public key, then records everything the client sends.
		if _, _, err := pqTLSBinding(context.Background(), tapS); err != nil {
			serverErr <- err
			return
		}
		if _, err := pqReadFrame(tapS, pqIdentityMagic, pqFrameClientHello); err != nil {
			serverErr <- err
			return
		}
		hello := make([]byte, 0, pqNonceSize+pqPublicKeySize+pqSignatureSize)
		hello = append(hello, make([]byte, pqNonceSize)...)
		hello = append(hello, rogue.publicKey...)
		hello = append(hello, make([]byte, pqSignatureSize)...)
		if err := pqWriteFrame(tapS, pqIdentityMagic, pqFrameServerHello, hello); err != nil {
			serverErr <- err
			return
		}
		// Read until the client hangs up on us.
		_ = tapS.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadAll(tapS); err != nil && err != io.EOF {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	_, err := client.ClientHandshake(context.Background(), clientConn)
	if err == nil {
		t.Fatal("client accepted a rogue server identity")
	}
	if !strings.Contains(err.Error(), "is not trusted") {
		t.Fatalf("client rejected for the wrong reason: %v", err)
	}
	// Close immediately so the rogue server's read hits EOF without waiting.
	clientConn.Close()
	if err := <-serverErr; err != nil {
		t.Fatalf("rogue server script failed: %v", err)
	}

	frames := parsePQFrames(tapS.readBuf.Bytes())
	if len(frames) != 1 || frames[0].frameType != pqFrameClientHello {
		t.Fatalf("rogue server received unexpected frames: %+v", frames)
	}
	expected := len(pqIdentityMagic) + 5 + pqNonceSize + pqPublicKeySize
	if tapS.readBuf.Len() != expected {
		t.Fatalf("rogue server received %d trailing bytes beyond the client hello", tapS.readBuf.Len()-expected)
	}
}
