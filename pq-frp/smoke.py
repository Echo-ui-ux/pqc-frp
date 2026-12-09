#!/usr/bin/env python3
"""End-to-end PQC-FRP smoke test.

Runs real frps/frpc processes with mutual TLS certificates and ML-DSA-65
identity keys. Covers:
- TCP proxy data transfer with TCPMux on and off
- multiple trusted clients on one server
- frps restart with automatic frpc reconnect
- rejection of a client whose ML-DSA key is not pinned, asserting the exact
  server-side rejection log
- boot validation of the shipped example configs
"""
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import tomllib

BIN = pathlib.Path("bin").resolve()
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOKEN = "pqc-frp-ci-token"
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
    for name in ("server", "client", "client2", "rogue"):
        run(str(keygen), "-dir", ".", "-name", name, cwd=directory)


def server_config(control: int, mux: str, trusted: tuple[str, ...] = ("client.pub",)) -> str:
    keys = ", ".join(f'"{k}"' for k in trusted)
    return f"""bindAddr = "127.0.0.1"
bindPort = {control}
proxyBindAddr = "127.0.0.1"
transport.tcpMux = {mux}
transport.tls.force = true
transport.tls.certFile = "server.crt"
transport.tls.keyFile = "server.key"
transport.tls.trustedCaFile = "ca.crt"
transport.pq.keyFile = "server.pqkey"
transport.pq.trustedPeerKeys = [{keys}]
auth.token = "{TOKEN}"
"""


def client_config(control: int, mux: str, local: int, remote: int,
                  name: str = "client", proxy_name: str = "smoke") -> str:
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
auth.token = "{TOKEN}"
[[proxies]]
name = "{proxy_name}"
type = "tcp"
localIP = "127.0.0.1"
localPort = {local}
remotePort = {remote}
"""


def roundtrip(local: int, remote: int, connect_deadline: float = 20) -> None:
    with socket.socket() as backend:
        backend.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        backend.bind(("127.0.0.1", local))
        backend.listen()
        backend.settimeout(connect_deadline + 10)
        deadline = time.monotonic() + connect_deadline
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
        roundtrip(local, remote)
        print(f"PASS proxy roundtrip (tcpMux={mux})")
    finally:
        terminate(procs)


def multi_client_test(directory: pathlib.Path) -> None:
    ports = set()
    while len(ports) < 4:
        ports.add(free_port())
    control, remote1, remote2, local = sorted(ports)
    (directory / "s2.toml").write_text(
        server_config(control, "true", trusted=("client.pub", "client2.pub")))
    (directory / "c1.toml").write_text(client_config(control, "true", local, remote1,
                                                     name="client", proxy_name="smoke1"))
    (directory / "c2.toml").write_text(client_config(control, "true", local, remote2,
                                                     name="client2", proxy_name="smoke2"))
    procs = []
    try:
        frps = subprocess.Popen([str(binary("frps")), "-c", "s2.toml"], cwd=directory)
        procs.append(frps)
        wait_port(control, frps)
        for cfg in ("c1.toml", "c2.toml"):
            procs.append(subprocess.Popen([str(binary("frpc")), "-c", cfg], cwd=directory))
        roundtrip(local, remote1)
        roundtrip(local, remote2)
        print("PASS multiple trusted clients")
    finally:
        terminate(procs)


def reconnect_test(directory: pathlib.Path) -> None:
    ports = set()
    while len(ports) < 3:
        ports.add(free_port())
    control, remote, local = sorted(ports)
    (directory / "s3.toml").write_text(server_config(control, "true"))
    (directory / "c3.toml").write_text(client_config(control, "true", local, remote))
    cmd = [str(binary("frps")), "-c", "s3.toml"]
    procs = []
    try:
        frps = subprocess.Popen(cmd, cwd=directory)
        procs.append(frps)
        wait_port(control, frps)
        frpc = subprocess.Popen([str(binary("frpc")), "-c", "c3.toml"], cwd=directory)
        procs.append(frpc)
        roundtrip(local, remote)

        # Restart the server; the client must reconnect on its own.
        frps.terminate()
        frps.wait(timeout=5)
        time.sleep(1)
        frps = subprocess.Popen(cmd, cwd=directory)
        procs.append(frps)
        wait_port(control, frps)
        if frpc.poll() is not None:
            raise RuntimeError("frpc exited after the server restart instead of reconnecting")
        roundtrip(local, remote, connect_deadline=60)
        if frpc.poll() is not None:
            raise RuntimeError("frpc exited after reconnecting")
        print("PASS frpc reconnect after frps restart")
    finally:
        terminate(procs)


def untrusted_client_rejected(directory: pathlib.Path) -> None:
    control = free_port()
    local, remote = free_port(), free_port()
    (directory / "s4.toml").write_text(server_config(control, "true"))
    (directory / "rogue.toml").write_text(client_config(control, "true", local, remote, name="rogue"))
    procs = []
    try:
        with open(directory / "s4.log", "wb") as frps_log:
            frps = subprocess.Popen([str(binary("frps")), "-c", "s4.toml"], cwd=directory,
                                    stdout=frps_log, stderr=subprocess.STDOUT)
            procs.append(frps)
            wait_port(control, frps)
            rogue = subprocess.run(
                [str(binary("frpc")), "-c", "rogue.toml"],
                cwd=directory, timeout=30,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
        if rogue.returncode == 0:
            raise RuntimeError("rogue frpc unexpectedly succeeded")
        frps_log_text = (directory / "s4.log").read_text(errors="replace")
        if "PQC-FRP rejected client connection" not in frps_log_text:
            raise RuntimeError("frps did not log the identity rejection:\n" + frps_log_text)
        if "is not trusted" not in frps_log_text:
            raise RuntimeError("frps rejection log is missing the trust reason:\n" + frps_log_text)
        print("PASS untrusted ML-DSA identity rejected with explicit log")
    finally:
        terminate(procs)


def example_config_boots(directory: pathlib.Path) -> None:
    """Validate the shipped example configs: parse structure and boot both
    binaries against each other with only the placeholders replaced."""
    s_text = (REPO_ROOT / "pq-frp" / "frps.example.toml").read_text()
    c_text = (REPO_ROOT / "pq-frp" / "frpc.example.toml").read_text()

    s_doc = tomllib.loads(s_text)
    c_doc = tomllib.loads(c_text)
    if set(s_doc["transport"].keys()) != {"tcpMux", "tls", "pq"}:
        raise RuntimeError(f"example server transport keys drifted: {sorted(s_doc['transport'])}")
    if s_doc.get("sshTunnelGateway") != {"bindPort": 0}:
        raise RuntimeError("example sshTunnelGateway is not a top-level table")
    if s_doc["auth"].get("token") != "REPLACE_WITH_RANDOM_SECRET":
        raise RuntimeError("example auth token placeholder missing")
    if c_doc["transport"]["pq"]["trustedPeerKeys"] != ["server.pub"]:
        raise RuntimeError("example client does not pin the server key")

    (directory / "example-frps.toml").write_text(s_text.replace("REPLACE_WITH_RANDOM_SECRET", TOKEN))
    c_boot = c_text.replace("REPLACE_WITH_RANDOM_SECRET", TOKEN).replace("frps.example.com", "localhost")
    (directory / "example-frpc.toml").write_text(c_boot)

    procs = []
    try:
        frps = subprocess.Popen([str(binary("frps")), "-c", "example-frps.toml"], cwd=directory)
        procs.append(frps)
        wait_port(7000, frps)
        frpc = subprocess.Popen([str(binary("frpc")), "-c", "example-frpc.toml"], cwd=directory)
        procs.append(frpc)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if frpc.poll() is not None:
                raise RuntimeError("example frpc exited before registering its proxy")
            try:
                with socket.create_connection(("127.0.0.1", 18080), 0.5):
                    break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("example frpc never opened remote port 18080")
        print("PASS example configs boot")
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
        multi_client_test(directory)
        reconnect_test(directory)
        untrusted_client_rejected(directory)
        example_config_boots(directory)
    print("PQC-FRP smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
