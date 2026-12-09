#!/usr/bin/env python3
"""End-to-end PQC-FRP smoke test.

Runs real frps/frpc processes with mutual TLS certificates and ML-DSA-65
identity keys. Verifies TCP proxy data transfer with TCPMux on and off, and
verifies that a client whose ML-DSA key is not pinned is rejected.
"""
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

BIN = pathlib.Path("bin").resolve()
EXE = ".exe" if os.name == "nt" else ""


def binary(name: str) -> pathlib.Path:
    path = BIN / (name + EXE)
    if not path.exists():
        raise SystemExit(f"missing binary: {path}")
    return path


def run(*args: str, cwd: pathlib.Path) -> None:
    subprocess.run(args, cwd=cwd, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("unexpected EOF")
        data += chunk
    return data


def wait_port(port: int, proc: subprocess.Popen) -> None:
    for _ in range(200):
        if proc.poll() is not None:
            raise RuntimeError(f"process exited with {proc.returncode} before port {port} was ready")
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} not ready")


def terminate(procs: list[subprocess.Popen]) -> None:
    for proc in reversed(procs):
        proc.terminate()
    for proc in reversed(procs):
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def generate_material(directory: pathlib.Path) -> None:
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=PQC-FRP test CA", "-keyout", "ca.key", "-out", "ca.crt",
        "-addext", "basicConstraints=critical,CA:TRUE", cwd=directory)
    for who, eku in (("server", "serverAuth"), ("client", "clientAuth")):
        run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=" + who, "-keyout", who + ".key", "-out", who + ".csr", cwd=directory)
        (directory / (who + ".ext")).write_text(
            "basicConstraints=CA:FALSE\n"
            f"extendedKeyUsage={eku}\n"
            "subjectAltName=DNS:localhost\n"
        )
        run("openssl", "x509", "-req", "-in", who + ".csr", "-CA", "ca.crt",
            "-CAkey", "ca.key", "-CAcreateserial", "-days", "1",
            "-extfile", who + ".ext", "-out", who + ".crt", cwd=directory)
    keygen = binary("pqc-keygen")
    for name in ("server", "client", "rogue"):
        run(str(keygen), "-dir", ".", "-name", name, cwd=directory)


def server_config(control: int, mux: str) -> str:
    return f"""bindAddr = "127.0.0.1"
bindPort = {control}
proxyBindAddr = "127.0.0.1"
transport.tcpMux = {mux}
transport.tls.force = true
transport.tls.certFile = "server.crt"
transport.tls.keyFile = "server.key"
transport.tls.trustedCaFile = "ca.crt"
transport.pq.keyFile = "server.pqkey"
transport.pq.trustedPeerKeys = ["client.pub"]
auth.token = "pqc-frp-ci-token"
"""


def client_config(control: int, mux: str, local: int, remote: int, name: str = "client") -> str:
    return f"""serverAddr = "127.0.0.1"
serverPort = {control}
transport.protocol = "tcp"
transport.tcpMux = {mux}
transport.tls.enable = true
transport.tls.serverName = "localhost"
transport.tls.certFile = "client.crt"
transport.tls.keyFile = "client.key"
transport.tls.trustedCaFile = "ca.crt"
transport.pq.keyFile = "{name}.pqkey"
transport.pq.trustedPeerKeys = ["server.pub"]
auth.token = "pqc-frp-ci-token"
[[proxies]]
name = "smoke"
type = "tcp"
localIP = "127.0.0.1"
localPort = {local}
remotePort = {remote}
"""


def proxy_roundtrip(directory: pathlib.Path, mux: str) -> None:
    ports = set()
    while len(ports) < 3:
        ports.add(free_port())
    control, remote, local = sorted(ports)
    (directory / "s.toml").write_text(server_config(control, mux))
    (directory / "c.toml").write_text(client_config(control, mux, local, remote))
    procs = []
    try:
        frps = subprocess.Popen([str(binary("frps")), "-c", "s.toml"], cwd=directory)
        procs.append(frps)
        wait_port(control, frps)
        frpc = subprocess.Popen([str(binary("frpc")), "-c", "c.toml"], cwd=directory)
        procs.append(frpc)

        with socket.socket() as backend:
            backend.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            backend.bind(("127.0.0.1", local))
            backend.listen()
            backend.settimeout(20)
            deadline = time.monotonic() + 20
            while True:
                try:
                    peer = socket.create_connection(("127.0.0.1", remote), 0.5)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.2)
            with peer, backend.accept()[0] as target:
                peer.settimeout(10)
                target.settimeout(10)
                peer.sendall(b"hello")
                assert recv_exact(target, 5) == b"hello"
                target.sendall(b"world")
                assert recv_exact(peer, 5) == b"world"
        print(f"PASS proxy roundtrip (tcpMux={mux})")
    finally:
        terminate(procs)


def untrusted_client_rejected(directory: pathlib.Path) -> None:
    control = free_port()
    local, remote = free_port(), free_port()
    (directory / "s.toml").write_text(server_config(control, "true"))
    (directory / "rogue.toml").write_text(client_config(control, "true", local, remote, "rogue"))
    procs = []
    try:
        frps = subprocess.Popen([str(binary("frps")), "-c", "s.toml"], cwd=directory)
        procs.append(frps)
        wait_port(control, frps)
        rogue = subprocess.run(
            [str(binary("frpc")), "-c", "rogue.toml"],
            cwd=directory, timeout=30,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if rogue.returncode == 0:
            raise RuntimeError("rogue frpc unexpectedly succeeded")
        print("PASS untrusted ML-DSA identity rejected")
    finally:
        terminate(procs)


def main() -> int:
    for name in ("frps", "frpc", "pqc-keygen"):
        binary(name)
    with tempfile.TemporaryDirectory() as tmp:
        directory = pathlib.Path(tmp)
        generate_material(directory)
        for mux in ("true", "false"):
            proxy_roundtrip(directory, mux)
        untrusted_client_rejected(directory)
    print("PQC-FRP smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
