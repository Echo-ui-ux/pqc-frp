import unittest
from seatbelt import profile

class Seatbelt(unittest.TestCase):
    def test_tls_has_assigned_links_and_no_ip_rules(self):
        code = profile("tls-client", "/opt/bin/pqc-privsep", ["/opt/tls/key"], "/opt/run")
        self.assertIn("(deny default)", code)
        self.assertIn('network-bind (local unix-socket (literal "/opt/run/red/link.sock"))', code)
        self.assertIn('network-outbound (remote unix-socket (literal "/opt/run/black/link.sock"))', code)
        self.assertIn('network-outbound (remote unix-socket (literal "/opt/run/sig/link.sock"))', code)
        self.assertNotIn("remote ip", code)
        self.assertNotIn("local ip", code)

    def test_reject_endpoint_for_signer_and_broad_network_addresses(self):
        for role, value in [("signer", "127.0.0.1:1"), ("wire-server", "0.0.0.0:7"), ("wire-client", None)]:
            with self.subTest(role=role, value=value), self.assertRaises(ValueError):
                profile(role, "/opt/bin/pqc-privsep", [], "/opt/run", value)

    def test_forward_client_limits_dial(self):
        code = profile("forward-client", "/opt/bin/frpc", [], "/opt/run", "127.0.0.1:17000")
        self.assertIn('(remote ip "127.0.0.1:17000")', code)
        self.assertNotIn("network-bind", code)
        self.assertNotIn("file-write", code)

    def test_reject_profile_path_injection(self):
        with self.assertRaises(ValueError):
            profile("signer", "/opt/bin/pqc-privsep", ['/opt/conf") (allow default)'], "/opt/run")
