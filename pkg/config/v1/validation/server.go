// Copyright 2023 The frp Authors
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

package validation

import (
	"fmt"
	"os"
	"slices"

	"github.com/samber/lo"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func (v *ConfigValidator) ValidateServerConfig(c *v1.ServerConfig) (Warning, error) {
	var (
		warnings Warning
		errs     error
	)
	if !slices.Contains(SupportedAuthMethods, c.Auth.Method) {
		errs = AppendError(errs, fmt.Errorf("invalid auth method, optional values are %v", SupportedAuthMethods))
	}
	if !lo.Every(SupportedAuthAdditionalScopes, c.Auth.AdditionalScopes) {
		errs = AppendError(errs, fmt.Errorf("invalid auth additional scopes, optional values are %v", SupportedAuthAdditionalScopes))
	}

	errs = AppendError(errs, v.validateAuthTokenSource(c.Auth.Token, c.Auth.TokenSource))

	if err := validateLogConfig(&c.Log); err != nil {
		errs = AppendError(errs, err)
	}

	if err := validateWebServerConfig(&c.WebServer); err != nil {
		errs = AppendError(errs, err)
	}
	if err := validateMetricsServerConfig(&c.MetricsServer, &c.WebServer); err != nil {
		errs = AppendError(errs, err)
	}
	if c.Transport.TLS.UseSystemCa {
		errs = AppendError(errs, fmt.Errorf("transport.tls.useSystemCa is only supported in frpc transport.tls"))
	}

	// PQC-FRP removes every alternate entry point and requires mutual
	// certificate verification in addition to the ML-DSA identity layer.
	if c.KCPBindPort > 0 {
		errs = AppendError(errs, fmt.Errorf("PQC-FRP disables kcpBindPort"))
	}
	if c.QUICBindPort > 0 {
		errs = AppendError(errs, fmt.Errorf("PQC-FRP disables quicBindPort"))
	}
	if c.SSHTunnelGateway.BindPort > 0 {
		errs = AppendError(errs, fmt.Errorf("PQC-FRP disables sshTunnelGateway.bindPort"))
	}
	if !c.Transport.TLS.Force {
		errs = AppendError(errs, fmt.Errorf("PQC-FRP requires transport.tls.force to be true"))
	}
	if os.Getenv("PQC_PRIVSEP_RED") == "" {
		if c.Transport.TLS.CertFile == "" || c.Transport.TLS.KeyFile == "" {
			errs = AppendError(errs, fmt.Errorf("PQC-FRP requires transport.tls.certFile and transport.tls.keyFile"))
		}
		if c.Transport.TLS.TrustedCaFile == "" {
			errs = AppendError(errs, fmt.Errorf("PQC-FRP requires transport.tls.trustedCaFile for client certificate verification"))
		}
		if c.Transport.PQ.KeyFile == "" {
			errs = AppendError(errs, fmt.Errorf("PQC-FRP requires transport.pq.keyFile"))
		}
		if len(c.Transport.PQ.TrustedPeerKeys) == 0 {
			errs = AppendError(errs, fmt.Errorf("PQC-FRP requires transport.pq.trustedPeerKeys"))
		}
	}

	errs = AppendError(errs, ValidatePort(c.BindPort, "bindPort"))
	errs = AppendError(errs, ValidatePort(c.KCPBindPort, "kcpBindPort"))
	errs = AppendError(errs, ValidatePort(c.QUICBindPort, "quicBindPort"))
	errs = AppendError(errs, ValidatePort(c.VhostHTTPPort, "vhostHTTPPort"))
	errs = AppendError(errs, ValidatePort(c.VhostHTTPSPort, "vhostHTTPSPort"))
	errs = AppendError(errs, ValidatePort(c.TCPMuxHTTPConnectPort, "tcpMuxHTTPConnectPort"))
	if c.Transport.MaxPoolCount < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.maxPoolCount, must be non-negative"))
	}

	for _, p := range c.HTTPPlugins {
		if !lo.Every(SupportedHTTPPluginOps, p.Ops) {
			errs = AppendError(errs, fmt.Errorf("invalid http plugin ops, optional values are %v", SupportedHTTPPluginOps))
		}
	}
	return warnings, errs
}
