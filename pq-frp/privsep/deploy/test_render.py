#!/usr/bin/env python3
"""Offline contract tests; cannot attest live systemd isolation."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from render import LINKS, SERVICES, gen_files, read_settings, sock

HERE = Path(__file__).resolve().parent

class Render(unittest.TestCase):
    def rendered(self, mode):
        return gen_files(read_settings(HERE / (mode + ".example.json")))

    def test_ipc_directions_and_identity(self):
        for mode in ("client", "server"):
            with self.subTest(mode=mode):
                out = self.rendered(mode)
                wire, tls, sign = (json.loads(out[x+".json"]) for x in ("wire", "tls", "sign"))
                ids = json.loads(out["install-manifest.json"])["ids"]
                self.assertEqual(sign["SignerRole"], mode)
                self.assertEqual(tls["TrustedKeys"], sign["TrustedKeys"])
                self.assertEqual(sign["Input"], tls["Signer"])
                self.assertEqual(int(sign["InputUID"]), ids["tls"])
                self.assertEqual(int(tls["SignerUID"]), ids["sign"])
                if mode == "client":
                    self.assertEqual(wire["Input"], tls["Output"])
                    self.assertEqual(int(wire["InputUID"]), ids["tls"])
                    self.assertEqual(int(tls["OutputUID"]), ids["wire"])
                    self.assertEqual(int(tls["InputUID"]), ids["forward"])
                    self.assertIn("PQC_PRIVSEP_RED=" + tls["Input"], out[SERVICES["forward"]])
                else:
                    self.assertEqual(wire["Output"], tls["Input"])
                    self.assertEqual(int(wire["OutputUID"]), ids["tls"])
                    self.assertEqual(int(tls["InputUID"]), ids["wire"])
                    self.assertEqual(int(tls["OutputUID"]), ids["forward"])
                    self.assertIn("PQC_PRIVSEP_RED=" + tls["Output"], out[SERVICES["forward"]])
                self.assertEqual(len(set(ids.values())), 4)

    def test_unit_access_contracts(self):
        for mode in ("client", "server"):
            with self.subTest(mode=mode):
                out = self.rendered(mode)
                for role, name in SERVICES.items():
                    unit = out[name]
                    self.assertIn("NoNewPrivileges=yes", unit)
                    self.assertIn("CapabilityBoundingSet=\n", unit)
                    self.assertIn("ProtectSystem=strict", unit)
                    self.assertIn("PartOf=pqc-frp.target", unit)
                    self.assertNotIn("\nEnvironment=PQC_PRIVSEP_TEST_SAME_UID", unit)
                    self.assertIn("UnsetEnvironment=PQC_PRIVSEP_TEST_SAME_UID", unit)
                    if role in ("wire", "forward"):
                        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_INET", unit)
                        self.assertIn("IPAddressDeny=any", unit)
                        self.assertIn("SocketBindDeny=any", unit)
                        self.assertEqual("SocketBindAllow=" in unit, mode == "server")
                    else:
                        self.assertIn("RestrictAddressFamilies=AF_UNIX\n", unit)
                        self.assertNotIn("IPAddressAllow", unit)
                    for link, allowed in LINKS.items():
                        self.assertEqual(f"pqc-ipc-{link}" in unit, role in allowed)
                for link in LINKS:
                    matching = [unit for unit in SERVICES.values() if f"RuntimeDirectory=pqc-frp-{link}" in out[unit]]
                    self.assertEqual(len(matching), 1)
                    self.assertIn("pqc-wait-socket " + sock(link), out[matching[0]])
                self.assertIn("BindsTo=" + " ".join(SERVICES.values()), out["pqc-frp.target"])
                for data in out.values():
                    self.assertNotIn("-----BEGIN", data)
                self.assertNotIn("tls.keyFile", out["forward.toml"])
                self.assertNotIn("SigningKey", out["tls.json"])

    def test_builtin_policy_is_per_role(self):
        for mode in ("client", "server"):
            settings = read_settings(HERE / (mode + ".example.json"))
            out = gen_files(settings, builtin_sandbox=True)
            self.assertTrue(json.loads(out["install-manifest.json"])["builtin_sandbox"])
            for role, name in SERVICES.items():
                p = json.loads(out[f"{role}.sandbox.json"])
                self.assertIn(f"Environment=PQC_PRIVSEP_SANDBOX_POLICY=/etc/pqc-frp/{role}/sandbox.json", out[name])
                self.assertEqual(bool(p["DialTCP"]), mode == "client" and role in ("wire", "forward"))
                self.assertEqual(bool(p["BindTCP"]), mode == "server" and role in ("wire", "forward"))
                self.assertEqual(any(f.endswith("/identity.key") for f in p["ReadFiles"]), role == "tls")
                self.assertEqual(any(f.endswith("/identity.pqkey") for f in p["ReadFiles"]), role == "sign")
                self.assertEqual(any(f.endswith("/auth.token") for f in p["ReadFiles"]), role == "forward")
                self.assertFalse(set(p["ListenIPC"]) & set(p["DialIPC"]))
                owned = {f"/run/pqc-frp-{k}" for k in LINKS if f"RuntimeDirectory=pqc-frp-{k}\n" in out[name]}
                self.assertEqual(set(p["ListenIPC"]), owned)
                self.assertEqual(len(p["ListenIPC"]) + len(p["DialIPC"]), sum(role in pair for pair in LINKS.values()))

    def test_refuse_unsafe_settings(self):
        good = json.loads((HERE/"server.example.json").read_text())
        cases = [
            {"wire_address": "0.0.0.0"},
            {"wire_port": 0},
            {"wire_port": 22},
            {"wire_port": good["proxy_port"]},
            {"wire_peer_cidrs": ["0.0.0.0/0"]},
            {"wire_peer_cidrs": []},
            {"wire_peer_cidrs": ["127.0.0.1/32\nExecStart=bad"]},
            {"tcp_mux": "true"},
            {"uid_base": True},
            {"secret": "never embed"},
        ]
        with tempfile.TemporaryDirectory() as root:
            f = Path(root)/"settings.json"
            for bad in cases:
                f.write_text(json.dumps(good | bad))
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    read_settings(f)

    def test_render_cli_refuses_existing_directory(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root)/"staging"
            argv = [sys.executable, str(HERE/"render.py"), str(HERE/"server.example.json"), str(target)]
            subprocess.run(argv, check=True)
            previous = (target/"tls.json").read_bytes()
            failed = subprocess.run(argv, check=False, capture_output=True)
            self.assertEqual(failed.returncode, 2)
            self.assertEqual((target/"tls.json").read_bytes(), previous)

if __name__ == "__main__":
    unittest.main()
