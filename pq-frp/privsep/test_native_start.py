import argparse
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import native_start as launcher

TLS = '''[transport.tls]
enable = true
force = true
serverName = "localhost"
certFile = "node.crt"
keyFile = "node.key"
trustedCaFile = "ca.crt"

[transport.pq]
keyFile = "node.pqkey"
trustedPeerKeys = ["peer.pub"]
'''

class NativeStart(unittest.TestCase):
    def args(self, strict=False):
        return argparse.Namespace(mode="client", require_sandbox=strict, frp_bin=Path("/node/frpc"),
                                  frp_config=Path("/node/frpc.toml"), mac_root=Path("/opt/pqc-frp"))

    def test_linux_detects_supported_and_unsupported_abi(self):
        for version in [1, 8, 9, 10]:
            with self.subTest(version=version):
                why = launcher.capability("linux", "x86_64", abi_query=lambda _: (version, ""))
                self.assertEqual(why is None, version >= 9)

    def test_mac_missing_is_distinct_from_wrong_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = Path(tmp) / "sandbox-exec"
            self.assertIn("not installed", launcher.capability("darwin", "arm64", seatbelt=engine))
            engine.write_text("test fixture")
            with self.assertRaisesRegex(ValueError, "permissions"):
                launcher.capability("darwin", "arm64", seatbelt=engine)

    def test_known_unavailable_on_each_platform_falls_back(self):
        for platform in ["linux", "darwin", "win32"]:
            with self.subTest(platform=platform), patch.object(launcher, "capability", return_value="known unavailable"),                     patch.object(launcher, "run_fallback", return_value=0) as fallback:
                self.assertEqual(launcher.start(self.args(), platform, "amd64"), 0)
                fallback.assert_called_once()

    def test_unsupported_windows_rejected_in_strict_mode(self):
        with patch.object(launcher, "run_fallback") as fallback:
            with self.assertRaisesRegex(ValueError, "sandbox required"):
                launcher.start(self.args(strict=True), "win32", "amd64")
            fallback.assert_not_called()

    def test_start_failure_does_not_fall_back(self):
        for platform, start_method in [("linux", "run_linux"), ("darwin", "run_mac")]:
            with self.subTest(platform=platform), patch.object(launcher, "capability", return_value=None),                     patch.object(launcher, start_method, side_effect=PermissionError("role denied")),                     patch.object(launcher, "run_fallback") as fallback:
                args = self.args()
                with tempfile.TemporaryDirectory() as tmp:
                    args.mac_root = Path(tmp)
                    with self.assertRaises(PermissionError):
                        launcher.start(args, platform, "amd64")
                fallback.assert_not_called()

    def test_fallback_rejects_tls_or_pin_downgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "frpc.toml"
            file.write_text(TLS)
            launcher.validate_fallback("client", file)
            launcher.validate_fallback("server", file)
            for text in [TLS.replace("enable = true", "enable = false"),
                         TLS.replace('trustedPeerKeys = ["peer.pub"]', 'trustedPeerKeys = []'),
                         TLS.replace('trustedCaFile = "ca.crt"', 'trustedCaFile = ""'),
                         TLS.replace('node.key', '{{ .Envs.FRP_KEY }}')]:
                file.write_text(text)
                with self.assertRaises(ValueError):
                    launcher.validate_fallback("client", file)

    def test_unsupported_configuration_refuses_implicit_fallback(self):
        args = self.args()
        args.frp_config = None
        with self.assertRaisesRegex(ValueError, "explicit ordinary"):
            launcher.start(args, "win32", "amd64")

if __name__ == "__main__":
    unittest.main()
