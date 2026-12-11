#!/usr/bin/env python3
"""Experimental native macOS launcher. Never falls back to an unsandboxed role."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tomllib

ENGINE = "/usr/bin/sandbox-exec"
ROLES = {"wire-client", "wire-server", "tls-client", "tls-server", "signer",
         "forward-client", "forward-server"}
LINKS = {"wire-client": (("black",), ()), "wire-server": ((), ("black",)),
         "tls-client": (("red",), ("black", "sig")),
         "tls-server": (("black",), ("red", "sig")),
         "signer": (("sig",), ()),
         "forward-client": ((), ("red",)), "forward-server": (("red",), ())}
PATH = re.compile(r"/[a-zA-Z0-9_./ -]+\Z")

def literal(s):
    return "(literal " + json.dumps(s) + ")"

def safe_path(p):
    s = str(p)
    if not PATH.fullmatch(s) or os.path.normpath(s) != s or s.startswith("//"):
        raise ValueError(f"use a normalized absolute path without special characters: {s!r}")
    return s

def endpoint(host, port):
    addr = ipaddress.IPv4Address(host)
    if addr.is_unspecified or addr.is_multicast or addr == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError("sandbox requires a concrete unicast IPv4 address")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid TCP port")
    return f"{addr}:{port}"

def profile(role, binary, files, root, address=None):
    if role not in ROLES:
        raise ValueError("unsupported sandbox role")
    expected = ("frpc" if role == "forward-client" else "frps") if role.startswith("forward-") else "pqc-privsep"
    if Path(binary).name != expected:
        raise ValueError(f"expected the {expected} binary")
    inbound = role in {"wire-server", "forward-server"}
    network = inbound or role in {"wire-client", "forward-client"}
    if network != (address is not None):
        raise ValueError("exactly one IPv4 TCP endpoint is required for Wire/Forward only")
    root = safe_path(root)
    lines = ["(version 1)", "(deny default)", "(allow file-read-metadata)",
             '(allow file-read* (subpath "/usr/lib") (subpath "/System/Library"))',
             f"(allow file-read* {literal(safe_path(binary))})",
             f"(allow process-exec {literal(safe_path(binary))})",
             "(allow system-socket (socket-domain AF_UNIX))",
             '(allow sysctl-read (sysctl-name "hw.ncpu") (sysctl-name "hw.logicalcpu") (sysctl-name "kern.osrelease"))']
    for file in sorted(set(files)):
        lines.append(f"(allow file-read* {literal(safe_path(file))})")
    owns, dials = LINKS[role]
    for link in owns:
        item = literal(root + "/" + link + "/link.sock")
        lines.extend((f"(allow network-bind (local unix-socket {item}))",
                      f"(allow file-write* {item})"))
    for link in dials:
        item = literal(root + "/" + link + "/link.sock")
        lines.append(f"(allow network-outbound (remote unix-socket {item}))")
    if network:
        host, port = address.rsplit(":", 1)
        bound = json.dumps(endpoint(host, int(port)))
        lines.append("(allow system-socket (socket-domain AF_INET) (socket-domain AF_INET6))")
        if inbound:
            lines.extend((f"(allow network-bind (local ip {bound}))",
                          f"(allow network-inbound (local ip {bound}))"))
        else:
            lines.append(f"(allow network-outbound (remote ip {bound}))")
    return "\n".join(lines) + "\n"

def trusted_path(path, kind):
    source = Path(safe_path(path))
    if source.resolve(strict=True) != source:
        raise ValueError(f"use canonical paths, not symlinks: {path}")
    for part in [source, *source.parents]:
        info = part.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(f"sandbox input or ancestor must be root-owned and not group/world-writable: {part}")
    if kind == "file" and not source.is_file() or kind == "dir" and not source.is_dir():
        raise ValueError(f"invalid sandbox input: {source}")
    return str(source)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("role", choices=sorted(ROLES))
    ap.add_argument("binary")
    ap.add_argument("config")
    ap.add_argument("ipc_root", help="dedicated canonical root containing black/, red/, sig/")
    ap.add_argument("--tls-uid", type=int, help="required for Forward")
    args = ap.parse_args()
    try:
        if sys.platform != "darwin" or not os.access(ENGINE, os.X_OK):
            raise ValueError("macOS sandbox-exec unavailable; not launching a role")
        if os.geteuid() == 0:
            raise ValueError("launch under the dedicated non-root role account")
        binary = trusted_path(args.binary, "file")
        conf = trusted_path(args.config, "file")
        root = trusted_path(args.ipc_root, "dir")
        if Path(conf).stat().st_size > 64 * 1024:
            raise ValueError("config is larger than 64 KiB")
        files = [conf]
        env = {"PATH": "/usr/bin:/bin", "LANG": "C"}
        forward = args.role.startswith("forward-")
        client = args.role.endswith("-client")
        addr = None
        if forward:
            role_uid = args.tls_uid
            if role_uid is None or role_uid <= 0 or role_uid == os.geteuid():
                raise ValueError("Forward requires a distinct non-root --tls-uid")
            env.update(PQC_PRIVSEP_RED=f"{root}/red/link.sock", PQC_PRIVSEP_TLS_PEER=str(role_uid))
            cfg = tomllib.loads(Path(conf).read_text(encoding="utf-8"))
            if cfg.get("auth", {}).get("tokenSource", {}).get("type") != "file":
                raise ValueError("Forward requires a token file")
            files.append(cfg["auth"]["tokenSource"]["file"]["path"])
            if client:
                proxies = cfg.get("proxies", ())
                if len(proxies) != 1 or proxies[0].get("type") != "tcp":
                    raise ValueError("native pilot supports exactly one TCP proxy")
                addr = endpoint(proxies[0]["localIP"], proxies[0]["localPort"])
            else:
                ports = cfg.get("allowPorts", ())
                if len(ports) != 1 or set(ports[0]) != {"single"}:
                    raise ValueError("native pilot supports exactly one allowed TCP proxy port")
                addr = endpoint(cfg["proxyBindAddr"], ports[0]["single"])
        else:
            cfg = json.loads(Path(conf).read_text(encoding="utf-8"))
            if cfg["Role"] != args.role:
                raise ValueError("role/config mismatch")
            owns, dials = LINKS[args.role]
            expected = sorted(f"{root}/{link}/link.sock" for link in (*owns, *dials))
            actual = sorted(cfg[k] for k in ("Input", "Output", "Signer") if cfg.get(k))
            if actual != expected:
                raise ValueError("config IPC sockets must be the exact links assigned to this role")
            files.extend(cfg[k] for k in ("CertFile", "TLSKeyFile", "CAFile", "PublicKey", "SigningKey") if cfg.get(k))
            files.extend(cfg.get("TrustedKeys", ()))
            if args.role.startswith("wire-"):
                host, port = cfg["NetworkAddress"].rsplit(":", 1)
                addr = endpoint(host, int(port))
        for f in files:
            trusted_path(f, "file")
        code = profile(args.role, binary, files, root, addr)
        cmd = [ENGINE, "-p", code, binary, *(["-c", conf] if forward else [conf])]
        # Only stdin/stdout/stderr are preserved; no pass-through admin environment.
        os.closerange(3, os.sysconf("SC_OPEN_MAX"))
        os.execve(ENGINE, cmd, env)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        ap.exit(2, f"native sandbox refused startup: {exc}\n")

if __name__ == "__main__":
    main()
