import errno
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

from probe import Backend, Handler, exchange, payload, TEST_BYTES
from run import (Failed, FORWARD, TARGET, TLS, assert_port_closed,
                 assert_stream_closed, builtin_profiles, installed_conf, run_checks, server_endpoint)

class LiveFixture(unittest.TestCase):
    def test_bidirectional_512_kib_payload(self):
        with Backend(("127.0.0.1", 0), Handler) as backend:
            worker=threading.Thread(target=backend.serve_forever, kwargs={"poll_interval":.02})
            worker.start()
            try:
                with socket.create_connection(backend.server_address, timeout=1) as s:
                    buf=payload()
                    self.assertEqual(len(buf),TEST_BYTES)
                    exchange(s,buf)
            finally:
                backend.shutdown()
                worker.join(timeout=1)
            self.assertFalse(worker.is_alive())

    def test_timeout_is_not_a_close(self):
        class Stalled:
            def settimeout(self, _):
                pass
            def recv(self, _):
                raise socket.timeout("fixture timeout")
        with self.assertRaisesRegex(Failed,"stayed open"):
            assert_stream_closed(Stalled(), .1)

    def test_timeout_is_not_port_refusal(self):
        def stalled(*_):
            raise TimeoutError(errno.ETIMEDOUT, "fixture timeout")
        with self.assertRaisesRegex(Failed,"could not prove"):
            assert_port_closed(("127.0.0.1",12345),stalled)

class ConfigTests(unittest.TestCase):
    def test_verify_declared_test_role_and_mux(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"forward").mkdir()
            (root/"install-manifest.json").write_text(json.dumps({"mode":"server"}))
            (root/"forward/frp.toml").write_text('proxyBindAddr="10.10.0.1"\nallowPorts=[{single=18080}]\ntransport.tcpMux=true\n')
            self.assertEqual(server_endpoint(installed_conf(root,"server",True)),("10.10.0.1",18080))
            with self.assertRaisesRegex(Failed,"mode"):
                installed_conf(root,"client",True)
            with self.assertRaisesRegex(Failed,"tcpMux"):
                installed_conf(root,"server",False)

    def test_reject_non_private_or_ambiguous_endpoints(self):
        for value in ("0.0.0.0","8.8.8.8","100.65.0.2","169.254.5.8"):
            with self.subTest(value=value),self.assertRaises(Failed):
                server_endpoint({"proxyBindAddr":value,"allowPorts":[{"single":18080}]})
        with self.assertRaises(Failed):
            server_endpoint({"proxyBindAddr":"10.0.0.1","allowPorts":[{"single":18080},{"single":18081}]})

class StubHost:
    def __init__(self, fail=None):
        self.calls=[]
        self.phase="active"
        self.fail=fail
        self.current="1"*32
    def assert_boundaries(self):
        self.calls.append("boundaries")
        if self.fail=="preflight":
            raise Failed("missing ACL")
    def tls_identity(self):
        return self.current
    def kill_tls(self):
        self.calls.append("kill")
        self.phase="inactive"
    def state(self, unit):
        assert unit in (TARGET,TLS,FORWARD)
        return self.phase
    def start_checked(self):
        self.calls.append("start")
        self.phase="active"
        if self.fail!="stale":
            self.current="2"*32
    def stop_target(self):
        self.calls.append("stop")
        self.phase="inactive"

class FakeStream:
    def __enter__(self):
        return self
    def __exit__(self,*_):
        pass
    def settimeout(self,value):
        pass
    def recv(self,size):
        return b""

class FlowTests(unittest.TestCase):
    def run_flow(self,host,events,transport_error=None):
        def conn(*_):
            if host.phase=="inactive":
                raise ConnectionRefusedError(errno.ECONNREFUSED,"fixture offline")
            if host.current=="2"*32 and transport_error:
                raise transport_error
            return FakeStream()
        with patch("run.exchange",return_value=None):
            run_checks(host,("127.0.0.1",18080),open_conn=conn,
                event=lambda k,**kw: events.append(k),timeout=1.0)
    def test_order_and_restart(self):
        host=StubHost()
        events=[]
        self.run_flow(host,events)
        self.assertEqual(host.calls,["boundaries","kill","start"])
        self.assertEqual(events,["distinct_uid_keys_ipc_and_cgroup","bidirectional_transfer_before",
            "in_flight_connection_closed","target_and_listener_stop","checked_restart_and_reconnect"])
    def test_preflight_does_not_kill(self):
        host=StubHost("preflight")
        with self.assertRaisesRegex(Failed,"missing ACL"):
            self.run_flow(host,[])
        self.assertEqual(host.calls,["boundaries"])
    def test_stale_invocation_fails_and_stops(self):
        host=StubHost("stale")
        with self.assertRaisesRegex(Failed,"did not change"):
            self.run_flow(host,[])
        self.assertEqual(host.calls,["boundaries","kill","start","stop"])
    def test_bad_recovery_is_not_retried_as_readiness(self):
        host=StubHost()
        with self.assertRaisesRegex(ValueError,"bad response"):
            self.run_flow(host,[],ValueError("bad response"))
        self.assertEqual(host.calls,["boundaries","kill","start","stop"])


class StrictBuiltinPolicy(unittest.TestCase):
    def test_compatibility_manifest_is_not_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "install-manifest.json").write_text(json.dumps({"mode": "client", "builtin_sandbox": False}))
            with self.assertRaisesRegex(Failed, "builtin-sandbox"):
                builtin_profiles(root)

    def test_missing_or_swapped_roles_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "install-manifest.json").write_text(json.dumps({"mode": "client", "builtin_sandbox": True}))
            with self.assertRaisesRegex(Failed, "missing regular sandbox policy"):
                builtin_profiles(root)
            for role, name in [("wire", "wire-client"), ("tls", "tls-client"), ("sign", "signer"), ("forward", "forward-client")]:
                (root / role).mkdir()
                (root / role / "sandbox.json").write_text(json.dumps({"Role": name}))
            self.assertEqual(set(builtin_profiles(root)), {"wire", "tls", "sign", "forward"})
            (root / "sign" / "sandbox.json").write_text(json.dumps({"Role": "tls-client"}))
            with self.assertRaisesRegex(Failed, "invalid role"):
                builtin_profiles(root)

if __name__ == "__main__":
    unittest.main()
