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
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testIdentity struct {
	privatePath string
	publicPath  string
	fingerprint string
}

func newTestIdentity(t *testing.T) testIdentity {
	t.Helper()
	privatePEM, publicPEM, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "identity.pqkey")
	publicPath := filepath.Join(dir, "identity.pub")
	if err := os.WriteFile(privatePath, privatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, publicPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := PQPublicKeyFingerprint(publicPEM)
	if err != nil {
		t.Fatal(err)
	}
	return testIdentity{privatePath: privatePath, publicPath: publicPath, fingerprint: fingerprint}
}

func loadTestIdentity(t *testing.T, own testIdentity, trusted ...testIdentity) *PQIdentity {
	t.Helper()
	trustedPaths := make([]string, 0, len(trusted))
	for _, peer := range trusted {
		trustedPaths = append(trustedPaths, peer.publicPath)
	}
	identity, err := LoadPQIdentity(own.privatePath, trustedPaths)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func tlsConnPair(t *testing.T) (net.Conn, net.Conn, func()) {
	t.Helper()
	cert, err := newRandomTLSKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverConf := &tls.Config{Certificates: []tls.Certificate{*cert}}
	setPQ(serverConf)
	clientConf := &tls.Config{InsecureSkipVerify: true}
	setPQ(clientConf)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			errCh <- err
			return
		}
		serverCh <- tls.Server(raw, serverConf)
	}()
	raw, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	client := tls.Client(raw, clientConf)
	select {
	case server := <-serverCh:
		return client, server, func() {
			client.Close()
			server.Close()
			listener.Close()
		}
	case err := <-errCh:
		client.Close()
		listener.Close()
		t.Fatal(err)
	}
	return nil, nil, nil
}

func TestPQIdentityHandshake(t *testing.T) {
	serverKey := newTestIdentity(t)
	clientKey := newTestIdentity(t)
	server := loadTestIdentity(t, serverKey, clientKey)
	client := loadTestIdentity(t, clientKey, serverKey)

	clientConn, serverConn, cleanup := tlsConnPair(t)
	defer cleanup()

	type result struct {
		peer string
		err  error
	}
	serverResult := make(chan result, 1)
	go func() {
		peer, err := server.ServerHandshake(context.Background(), serverConn)
		if err != nil {
			serverConn.Close()
		}
		serverResult <- result{peer: peer, err: err}
	}()

	peer, err := client.ClientHandshake(context.Background(), clientConn)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if peer != serverKey.fingerprint {
		t.Fatalf("client peer fingerprint = %s, want %s", peer, serverKey.fingerprint)
	}
	got := <-serverResult
	if got.err != nil {
		t.Fatalf("server handshake: %v", got.err)
	}
	if got.peer != clientKey.fingerprint {
		t.Fatalf("server peer fingerprint = %s, want %s", got.peer, clientKey.fingerprint)
	}
}

func TestPQIdentityRejectsUntrustedClient(t *testing.T) {
	serverKey := newTestIdentity(t)
	trustedKey := newTestIdentity(t)
	rogueKey := newTestIdentity(t)
	server := loadTestIdentity(t, serverKey, trustedKey)
	client := loadTestIdentity(t, rogueKey, serverKey)

	clientConn, serverConn, cleanup := tlsConnPair(t)
	defer cleanup()

	serverErr := make(chan error, 1)
	go func() {
		_, err := server.ServerHandshake(context.Background(), serverConn)
		// The server closes the connection on failure in production as well.
		serverConn.Close()
		serverErr <- err
	}()

	if _, err := client.ClientHandshake(context.Background(), clientConn); err == nil {
		t.Fatal("client handshake unexpectedly succeeded against untrusted identity")
	}
	if err := <-serverErr; err == nil {
		t.Fatal("server accepted an untrusted client key")
	}
}

func TestPQIdentityRequiresTLS(t *testing.T) {
	serverKey := newTestIdentity(t)
	server := loadTestIdentity(t, serverKey, serverKey)
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	if _, err := server.ServerHandshake(context.Background(), clientConn); err == nil {
		t.Fatal("accepted a connection that is not TLS")
	}
}

func TestLoadPQIdentityRejectsBadFiles(t *testing.T) {
	valid := newTestIdentity(t)
	dir := t.TempDir()
	wrongType := filepath.Join(dir, "wrong.pem")
	if err := os.WriteFile(wrongType, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPQIdentity(wrongType, []string{valid.publicPath}); err == nil {
		t.Fatal("accepted a private key file with the wrong PEM type")
	}
	if _, err := LoadPQIdentity(valid.privatePath, nil); err == nil {
		t.Fatal("accepted an empty trust list")
	}
	if _, err := LoadPQIdentity(valid.privatePath, []string{filepath.Join(dir, "missing.pub")}); err == nil {
		t.Fatal("accepted a missing trusted key file")
	}
}
