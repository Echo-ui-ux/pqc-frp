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
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestPQPolicy(t *testing.T) {
	for _, p := range []string{"quic", "kcp", "websocket", "wss"} {
		if ValidatePQClient(p, true) == nil {
			t.Fatalf("accepted transport %s", p)
		}
	}
	if ValidatePQClient("tcp", false) == nil {
		t.Fatal("accepted plaintext")
	}
	if ValidatePQClient("tcp", true) != nil {
		t.Fatal("rejected TCP with TLS")
	}
	if RequirePQClient(nil) == nil {
		t.Fatal("accepted a nil TLS configuration")
	}
	if RequirePQClient(&tls.Config{InsecureSkipVerify: true}) == nil {
		t.Fatal("accepted unverified server")
	}
	if RequirePQClient(&tls.Config{Certificates: []tls.Certificate{{}}}) != nil {
		t.Fatal("rejected verified server with a client certificate")
	}
	if RequirePQServer(&tls.Config{}, true) == nil {
		t.Fatal("accepted missing client verification")
	}
	if RequirePQServer(&tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: x509.NewCertPool()}, false) == nil {
		t.Fatal("accepted optional TLS")
	}

	c := &tls.Config{Certificates: []tls.Certificate{{}}}
	if err := RequirePQClient(c); err != nil {
		t.Fatal(err)
	}
	if c.MinVersion != tls.VersionTLS13 || c.MaxVersion != tls.VersionTLS13 ||
		len(c.CurvePreferences) != 1 || c.CurvePreferences[0] != tls.X25519MLKEM768 || !c.SessionTicketsDisabled {
		t.Fatal("incorrect client policy")
	}
	s := &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: x509.NewCertPool()}
	if err := RequirePQServer(s, true); err != nil {
		t.Fatal(err)
	}
	if s.MinVersion != tls.VersionTLS13 || len(s.CurvePreferences) != 1 || s.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatal("incorrect server policy")
	}
}

// TestPQTLSHandshake exercises a real TLS handshake. A configuration-only test
// would not prove that the classical-only and TLS 1.2 paths are rejected.
func TestPQTLSHandshake(t *testing.T) {
	cert, err := newRandomTLSKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		group   tls.CurveID
		version uint16
		want    bool
	}{
		{"hybrid", tls.X25519MLKEM768, tls.VersionTLS13, true},
		{"classical", tls.X25519, tls.VersionTLS13, false},
		{"tls12", tls.X25519, tls.VersionTLS12, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &tls.Config{Certificates: []tls.Certificate{*cert}}
			setPQ(server)
			// This test isolates key exchange, not certificate policy.
			client := &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tc.version,
				MaxVersion:         tc.version,
				CurvePreferences:   []tls.CurveID{tc.group},
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			result := make(chan error, 1)
			go func() {
				raw, e := listener.Accept()
				if e != nil {
					result <- e
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
				result <- tls.Server(raw, server).Handshake()
			}()
			raw, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
			conn := tls.Client(raw, client)
			err = conn.Handshake()
			serverErr := <-result
			if tc.want && (err != nil || serverErr != nil) {
				t.Fatalf("client: %v server: %v", err, serverErr)
			}
			if !tc.want && (err == nil || serverErr == nil) {
				t.Fatalf("unexpected success: client %v server %v", err, serverErr)
			}
		})
	}
}
