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
	"fmt"
)

// ValidatePQClient restricts frpc to the single transport protected by
// PQC-FRP. Non-TCP transports and plaintext connections are rejected before a
// connection is dialed.
func ValidatePQClient(protocol string, tlsEnabled bool) error {
	if protocol != "tcp" {
		return fmt.Errorf("PQC-FRP requires transport.protocol \"tcp\", got %q", protocol)
	}
	if !tlsEnabled {
		return fmt.Errorf("PQC-FRP requires transport.tls.enable to be true")
	}
	return nil
}

// setPQ installs the strict TLS policy shared by both peers: TLS 1.3 only,
// X25519MLKEM768 as the only key exchange group, and no session tickets. The
// hybrid group combines X25519 with ML-KEM-768 (FIPS 203), so the connection
// does not rely on a classical key exchange alone. Session tickets are
// disabled to rule out resumption paths with different policy.
func setPQ(c *tls.Config) {
	c.MinVersion = tls.VersionTLS13
	c.MaxVersion = tls.VersionTLS13
	c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	c.SessionTicketsDisabled = true
}

// RequirePQClient validates and hardens the frpc TLS configuration. The client
// must verify the server certificate and present its own client certificate;
// the ML-DSA identity layer in pq_identity.go is layered on top of that.
func RequirePQClient(c *tls.Config) error {
	if c == nil {
		return fmt.Errorf("PQC-FRP requires a TLS configuration")
	}
	if c.InsecureSkipVerify {
		return fmt.Errorf("PQC-FRP requires server certificate verification")
	}
	if len(c.Certificates) == 0 {
		return fmt.Errorf("PQC-FRP requires a client certificate")
	}
	setPQ(c)
	return nil
}

// RequirePQServer validates and hardens the frps TLS configuration. TLS is
// mandatory and client certificates must be verified against the configured
// CA. The ML-DSA identity layer in pq_identity.go is layered on top of that.
func RequirePQServer(c *tls.Config, force bool) error {
	if c == nil {
		return fmt.Errorf("PQC-FRP requires a TLS configuration")
	}
	if !force {
		return fmt.Errorf("PQC-FRP requires transport.tls.force to be true")
	}
	if c.ClientAuth != tls.RequireAndVerifyClientCert || c.ClientCAs == nil {
		return fmt.Errorf("PQC-FRP requires client certificate verification with transport.tls.trustedCaFile")
	}
	setPQ(c)
	return nil
}
