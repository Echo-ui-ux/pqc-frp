#!/usr/bin/env python3
"""Repeatable qualification of the installed PQC-FRP prototype on disposable Linux."""
import argparse
import errno
import fcntl
import hashlib
import re
import ipaddress
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time
import tomllib

from probe import IO_TIMEOUT, TEST_BYTES, exchange, payload

TARGET = "pqc-frp.target"
TLS = "pqc-frp-tls.service"
FORWARD = "pqc-frp-forward.service"
SANDBOX_ROLES = ("wire", "tls", "sign", "forward")
LIB = Path("/usr/local/libexec/pqc-frp")
ETC = Path("/etc/pqc-frp")
LOCK = Path("/run/pqc-frp-acceptance.lock")
PRIVATE_RANGES = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
TERMINAL = {"inactive", "failed"}

class Failed(RuntimeError):
    pass

def require(check, message):
    if not check:
        raise Failed(message)

def installed_conf(etc, expected_mode, expected_mux):
    manifest = json.loads((etc / "install-manifest.json").read_text())
    require(manifest.get("mode") == expected_mode, "installed mode does not match this test role")
    with (etc / "forward/frp.toml").open("rb") as f:
        conf = tomllib.load(f)
    require(conf.get("transport", {}).get("tcpMux") is expected_mux, "installed tcpMux does not match --mux")
    return conf

def builtin_profiles(etc):
    manifest = json.loads((etc / "install-manifest.json").read_text())
    require(manifest.get("builtin_sandbox") is True, "strict acceptance requires a --builtin-sandbox deployment")
    mode = manifest.get("mode")
    require(mode in ("client", "server"), "invalid built-in sandbox deployment mode")
    profiles = {}
    for role in SANDBOX_ROLES:
        name = "signer" if role == "sign" else f"{role}-{mode}"
        path = etc / role / "sandbox.json"
        require(path.is_file() and not path.is_symlink(), f"missing regular sandbox policy: {role}")
        data = path.read_bytes()
        require(len(data) <= 64*1024 and json.loads(data).get("Role") == name,
                f"invalid role in sandbox policy: {role}")
        profiles[role] = (path, hashlib.sha256(data).hexdigest())
    return profiles

def server_endpoint(conf):
    ip = ipaddress.IPv4Address(conf.get("proxyBindAddr", "0.0.0.0"))
    require(ip.is_loopback or any(ip in network for network in PRIVATE_RANGES),
            "acceptance only supports loopback or explicit private IPv4 listener addresses")
    ports = conf.get("allowPorts")
    require(isinstance(ports, list) and len(ports) == 1 and isinstance(ports[0], dict),
            "expected exactly one configured proxy port")
    port = ports[0].get("single")
    require(type(port) is int and 1024 <= port <= 65535, "invalid isolated prototype TCP proxy port")
    return str(ip), port

class LinuxHost:
    def call(self, *args):
        out = subprocess.run(args, capture_output=True, text=True, check=False, timeout=30)
        if out.returncode:
            # Installation commands and configs are never dumped to the report.
            raise Failed(f"{Path(args[0]).name} {args[1] if len(args)>1 else ''} exited {out.returncode}")
        return out.stdout.strip()

    def assert_boundaries(self):
        self.call(str(LIB / "accept.py"))

    def assert_builtin_profiles(self, profiles):
        # Check the live process environment rather than trusting the staged file
        # or a service unit that might have been edited without a restart.
        for role, (path, _) in profiles.items():
            unit = f"pqc-frp-{role}.service"
            require(self.state(unit) == "active", f"{role} is not active")
            pid = int(self.call("systemctl", "show", "--property=MainPID", "--value", unit))
            require(pid > 1, f"{role} main PID unavailable")
            with (Path("/proc") / str(pid) / "environ").open("rb") as env:
                fields = env.read(1 << 20).split(b"\0")
            expected = os.fsencode(f"PQC_PRIVSEP_SANDBOX_POLICY={path}")
            grants = [f for f in fields if f.startswith(b"PQC_PRIVSEP_SANDBOX_POLICY=")]
            require(grants == [expected], f"{role} is not running with its built-in policy")
            verified = self.call("systemctl", "show", "--property=MainPID", "--value", unit)
            require(verified == str(pid), f"{role} restarted while checking built-in policy")

    def state(self, unit):
        return self.call("systemctl", "show", "--property=ActiveState", "--value", unit)

    def tls_identity(self):
        return self.call("systemctl", "show", "--property=InvocationID", "--value", TLS)

    def kill_tls(self):
        self.call("systemctl", "kill", "--kill-whom=main", "--signal=KILL", TLS)

    def start_checked(self):
        self.call(str(LIB / "start-checked.sh"))

    def stop_target(self):
        self.call("systemctl", "stop", TARGET)

def connect(addr, timeout):
    # Use the tested server's own proxy IP as the client source. The lab
    # application allowlist must explicitly permit this endpoint.
    sock = socket.create_connection(addr, timeout=timeout, source_address=(addr[0], 0))
    sock.settimeout(timeout)
    return sock

def wait_for(pred, timeout, why, now=time.monotonic, sleep=time.sleep):
    end = now() + timeout
    while True:
        if pred():
            return
        if now() >= end:
            raise Failed(why)
        sleep(min(.2, max(0, end - now())))

def assert_stream_closed(sock, timeout):
    sock.settimeout(timeout)
    try:
        data = sock.recv(1)
    except ConnectionResetError:
        return
    except socket.timeout as e:
        raise Failed("in-flight TCP stream stayed open after TLS died") from e
    require(not data, "in-flight stream delivered bytes after TLS died")

def assert_port_closed(addr, open_conn=connect):
    try:
        with open_conn(addr, 1.0):
            raise Failed("business TCP port still accepted a connection while the target was down")
    except OSError as e:
        if e.errno != errno.ECONNREFUSED:
            raise Failed("could not prove business port refusal (timeout or unrelated network error)") from e

def run_checks(host, addr, *, event, timeout=30.0, open_conn=connect, now=time.monotonic, sleep=time.sleep):
    host.assert_boundaries()
    event("distinct_uid_keys_ipc_and_cgroup", status="pass", host="server")
    before = host.tls_identity()
    require(bool(re.fullmatch(r"[0-9a-f]{32}", before)) and before != "0" * 32, "pre-test TLS invocation ID unavailable")
    disturbed = False
    try:
        live = open_conn(addr, IO_TIMEOUT)
        with live:
            exchange(live, payload())
            event("bidirectional_transfer_before", status="pass", bytes_each_direction=TEST_BYTES)
            start = now()
            # Mark before the destructive request; a failed tool result may be ambiguous.
            disturbed = True
            host.kill_tls()
            assert_stream_closed(live, min(timeout, 10))
            event("in_flight_connection_closed", status="pass", milliseconds=round((now()-start)*1000))
        wait_for(lambda: all(host.state(u) in TERMINAL for u in (TARGET,TLS,FORWARD)),
                 timeout, "target, TLS or FRP forward service stayed active", now, sleep)
        assert_port_closed(addr, open_conn)
        event("target_and_listener_stop", status="pass")
        host.start_checked()
        after = host.tls_identity()
        require(bool(re.fullmatch(r"[0-9a-f]{32}", after)) and after != "0" * 32 and before != after, "TLS invocation ID did not change after restart")
        def transfer_recovered():
            try:
                with open_conn(addr, 1.0) as stream:
                    stream.settimeout(IO_TIMEOUT)
                    exchange(stream, payload())
                return True
            except (OSError, EOFError):
                # Retry only readiness/transport failures, not corrupt or wrong payloads.
                return False
        wait_for(transfer_recovered, timeout, "client did not reconnect and transfer after server restart", now, sleep)
        event("checked_restart_and_reconnect", status="pass", bytes_each_direction=TEST_BYTES)
    except BaseException:
        if disturbed:
            try:
                host.stop_target()
            except (Failed, OSError, subprocess.SubprocessError):
                event("cleanup", status="error", detail="stop failed; inspect disposable host")
        raise

def acquire_lock(path=LOCK):
    fd = os.open(path, os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_mode & 0o077 == 0,
                "acceptance lock is not a private regular file owned by this user")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="role",required=True)
    for role in ("client-check","server-e2e"):
        cmd=sub.add_parser(role)
        cmd.add_argument("--mux", choices=("on","off"),required=True)
        cmd.add_argument("--require-builtin-sandbox", action="store_true",
                         help="verify the active roles are started with the exact built-in policy paths")
        if role=="server-e2e":
            cmd.add_argument("--disposable", action="store_true",help="authorize stopping and restarting the lab server TLS service")
            cmd.add_argument("--timeout", type=float, default=30)
    args=p.parse_args()
    events=[]
    node={"mux":args.mux,"test":args.role}
    def event(name,**fields):
        events.append({"name":name,**fields})
    fd=None
    try:
        require(os.geteuid()==0 and Path("/run/systemd/system").is_dir(), "run via sudo on a disposable Linux systemd host")
        if args.role=="server-e2e":
            require(args.disposable and 1 <= args.timeout <= 120,
                    "server-e2e requires explicit --disposable and a 1–120 second timeout")
        role="server" if args.role=="server-e2e" else "client"
        conf=installed_conf(ETC,role,args.mux=="on")
        fd=acquire_lock()
        filenames=["pqc-privsep", "frps" if role=="server" else "frpc"]
        node["binary_sha256"]={}
        for filename in filenames:
            with (LIB / filename).open("rb") as binary:
                node["binary_sha256"][filename]=hashlib.file_digest(binary, "sha256").hexdigest()
        host=LinuxHost()
        if args.require_builtin_sandbox:
            profiles = builtin_profiles(ETC)
            host.assert_builtin_profiles(profiles)
            node["builtin_policy_sha256"] = {role: digest for role, (_, digest) in profiles.items()}
            event("builtin_policy_selected_in_live_process", status="pass")
        if role=="client":
            host.assert_boundaries()
            event("distinct_uid_keys_ipc_and_cgroup",status="pass",host="client")
        else:
            run_checks(host,server_endpoint(conf),event=event,timeout=args.timeout)
        if args.require_builtin_sandbox:
            host.assert_builtin_profiles(profiles)
            require(builtin_profiles(ETC) == profiles, "built-in policy changed during acceptance")
        node["status"]="pass"
    except (Failed, OSError, EOFError, ValueError, AttributeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        node.update(status="fail", error=str(error) or type(error).__name__)
    finally:
        if fd is not None:
            os.close(fd)
    print(json.dumps(node|{"checks":events},ensure_ascii=False,indent=2))
    return 0 if node["status"]=="pass" else 1

if __name__=="__main__":
    sys.exit(main())
