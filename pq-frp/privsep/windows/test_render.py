import json
from pathlib import Path
import tomllib
import unittest

from render import render

class WindowsRender(unittest.TestCase):
    def fixture(self, mode):
        return json.loads((Path(__file__).parent / (mode+'.example.json')).read_text())

    def test_named_pipes_and_sids(self):
        for mode in ("client","server"):
            s=self.fixture(mode); out=render(s)
            wire,tls,sign=(json.loads(out[k+".json"]) for k in ("wire","tls","sign"))
            expected=r"\\.\pipe\pqc-frp-"+s["instance"]+"-"
            self.assertEqual(json.loads(out["forward-env.json"])["PQC_PRIVSEP_RED"],expected+"red")
            self.assertEqual(sign["InputPeer"],s["roles"]["tls"])
            self.assertEqual(tls["SignerPeer"],s["roles"]["sign"])
            self.assertEqual(tls["Signer"],expected+"sign")
            self.assertEqual(wire["Input" if mode=="client" else "Output"],expected+"black")
            self.assertTrue(tomllib.loads(out["forward.toml"])["transport"]["tcpMux"])
            self.assertNotIn("SigningKey",tls)

    def test_reject_same_identity_and_nonlocal_path(self):
        s=self.fixture("client")
        s["roles"]["tls"]=s["roles"]["wire"]
        with self.assertRaises(ValueError): render(s)
        for path in (r"\\server\share", r"C:\pqc-frp\..\data"):
            s=self.fixture("client");s["root"]=path
            with self.assertRaises(ValueError): render(s)

if __name__=="__main__":
    unittest.main()
