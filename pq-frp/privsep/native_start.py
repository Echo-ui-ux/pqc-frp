#!/usr/bin/env python3
"""Sandbox-first launcher for a single node (Python 3.11+; no Docker)."""
import argparse
import ctypes
import errno
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import time
import tomllib

MANIFEST = Path("/etc/pqc-frp/install-manifest.json")
CHECKED = Path("/usr/local/libexec/pqc-frp/start-checked.sh")
SEATBELT = Path("/usr/bin/sandbox-exec")

def kernel_abi(machine):
    if machine.lower() not in {"x86_64", "amd64", "aarch64", "arm64"}:
        return None, "no built-in Linux sandbox for this CPU architecture"
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    abi = libc.syscall(444, 0, 0, 1)  # Landlock_CREATE_RULESET_VERSION on Linux amd64/arm64
    if abi < 0:
        code = ctypes.get_errno()
        if code in {errno.ENOSYS, errno.EOPNOTSUPP}:
            return None, f"Landlock unavailable: {errno.errorcode[code]}"
        raise OSError(code, "Landlock capability probe failed; refusing downgrade")
    return abi, ""

def capability(os_name, machine, seatbelt=SEATBELT, abi_query=kernel_abi):
    if os_name == "linux":
        abi, why = abi_query(machine)
        if abi is None:
            return why
        return None if abi >= 9 else f"Landlock ABI {abi}; sandbox requires ABI 9 or newer"
    if os_name == "darwin":
        try:
            info = seatbelt.stat()
        except FileNotFoundError:
            return "macOS sandbox-exec is not installed"
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or not os.access(seatbelt, os.X_OK):
            raise ValueError("macOS sandbox executable has unexpected permissions; refusing downgrade")
        return None
    if os_name == "win32":
        return "Windows AppContainer is not connected to the four FRP roles yet"
    raise ValueError(f"unsupported operating system: {os_name}")

def frp_env():
    # Verify and run under the same environment. Never inherit test bypasses,
    # IPC mode or policy flags into the single-process variant.
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("PQC_PRIVSEP_")}

def validate_fallback(mode, config):
    if config.suffix.lower() != ".toml" or not config.is_file():
        raise ValueError("fallback requires an explicit regular TOML file for ordinary PQC-FRP")
    if config.stat().st_size > 256 * 1024:
        raise ValueError("ordinary PQC-FRP TOML exceeds 256 KiB")
    s = config.read_text(encoding="utf-8")
    if "{{" in s:
        raise ValueError("templated fallback configuration is not supported")
    cfg = tomllib.loads(s)
    transport = cfg.get("transport", {})
    tls = transport.get("tls", {})
    pq = transport.get("pq", {})
    flag = "enable" if mode == "client" else "force"
    paths = (tls.get("certFile"), tls.get("keyFile"), tls.get("trustedCaFile"), pq.get("keyFile"))
    peers = pq.get("trustedPeerKeys")
    if tls.get(flag) is not True or not all(isinstance(p, str) and p.strip() for p in paths):
        raise ValueError("fallback must keep explicit mutual TLS cert, key and CA, plus ML-DSA key")
    if not isinstance(peers, list) or not peers or not all(isinstance(p, str) and p.strip() for p in peers):
        raise ValueError("fallback requires at least one pinned ML-DSA peer key")
    if mode == "client":
        if not tls.get("serverName") or transport.get("protocol", "tcp") != "tcp":
            raise ValueError("fallback client requires certificate serverName and TCP")
    if mode == "server":
        if any(cfg.get(k, 0) != 0 for k in ("kcpBindPort", "quicBindPort")) or cfg.get("sshTunnelGateway", {}).get("bindPort", 0) != 0:
            raise ValueError("fallback server must not enable other tunnel entry points")
    return cfg

def run_fallback(mode, binary, config, why):
    expected = "frpc" if mode == "client" else "frps"
    if binary.name.lower() not in {expected, expected + ".exe"} or not binary.is_file():
        raise ValueError(f"fallback requires the built PQC-FRP {expected} executable")
    validate_fallback(mode, config)
    env = frp_env()
    launch = [str(binary), "-c", str(config)]
    if os.name != "nt" and os.geteuid() == 0:
        raise ValueError("run ordinary PQC-FRP as a dedicated non-root user")
    subprocess.run([str(binary), "verify", "-c", str(config)], cwd=config.parent, env=env, check=True, timeout=15)
    print(f"MODE=ordinary-pqc-frp; sandbox unavailable: {why}; process isolation is disabled", file=sys.stderr, flush=True)
    if os.name != "nt":
        os.chdir(config.parent)
        os.execve(binary, launch, env)  # Preserve PID so a service manager stops the right process.
    return subprocess.run(launch, cwd=config.parent, env=env, check=False).returncode

def run_linux(mode):
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if data.get("mode") != mode or data.get("builtin_sandbox") is not True:
        raise ValueError("install the matching built-in Linux sandbox deployment before starting")
    # No fallback on failure from an installed sandbox, including permission,
    # policy, key or listener errors. The installed wrapper retains cleanup.
    command = [str(CHECKED)] if os.geteuid() == 0 else ["/usr/bin/sudo", "-n", str(CHECKED)]
    subprocess.run(command, check=True)
    print("MODE=linux-native-sandbox; systemd target started", flush=True)
    return 0

def run_mac(mode, root):
    sequence = ("sign", "wire", "tls", "forward") if mode == "client" else ("sign", "forward", "tls", "wire")
    owns = ({"sign": "sig", "wire": "black", "tls": "red"} if mode == "client"
            else {"sign": "sig", "forward": "red", "tls": "black"})
    import pwd
    launcher = root / "lib/seatbelt.py"
    if launcher.resolve(strict=True) != launcher:
        raise ValueError("the macOS launcher must be installed on a canonical path")
    for part in (launcher, *launcher.parents):
        info = part.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(f"macOS sandbox launcher path not controlled by root: {part}")
    if not launcher.is_file():
        raise ValueError("missing installed macOS sandbox launcher")
    python = Path(sys.executable).resolve(strict=True)
    tls_uid = str(pwd.getpwnam("pqc-tls").pw_uid)
    ready = {role: root / "run" / link / "link.sock" for role, link in owns.items()}
    if any(p.exists() or p.is_symlink() for p in ready.values()):
        raise ValueError("an IPC socket already exists; stop the previous group and inspect before restarting")
    workers = []
    try:
        for role in sequence:
            r = "signer" if role == "sign" else f"{role}-{mode}"
            binary, cfg = "pqc-privsep", "config.json"
            extra = []
            if role == "forward":
                binary, cfg = ("frpc" if mode == "client" else "frps"), "frp.toml"
                extra = ["--tls-uid", tls_uid]
            command = ["/usr/bin/sudo", "-n", "-H", "-u", "pqc-"+role, str(python), str(launcher),
                       r, str(root/"bin"/binary), str(root/"etc"/role/cfg), str(root/"run"), *extra]
            p = subprocess.Popen(command, cwd="/", env=frp_env(), stdin=subprocess.DEVNULL)
            workers.append((role,p))
            deadline = time.monotonic() + 8
            while True:
                require_running(workers)
                path = ready.get(role)
                if path and path.is_socket():
                    break
                if time.monotonic() >= deadline:
                    if path:
                        raise ValueError(f"sandbox role did not become ready: {role}")
                    break
                time.sleep(.1)
        print("MODE=macos-seatbelt-experimental", flush=True)
        while True:
            require_running(workers)
            time.sleep(.25)
    finally:
        for _, p in reversed(workers):
            if p.poll() is None:
                p.terminate()
        for _, p in reversed(workers):
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)

def require_running(workers):
    for role, p in workers:
        if p.poll() is not None:
            raise ValueError(f"sandbox role {role} exited ({p.returncode}); not starting ordinary PQC-FRP")

def start(args, os_name, machine):
    why = capability(os_name, machine)
    if why is not None:
        if args.require_sandbox:
            raise ValueError(f"sandbox required: {why}")
        if args.frp_bin is None or args.frp_config is None:
            raise ValueError(f"sandbox unavailable ({why}); supply an explicit ordinary PQC-FRP binary and configuration")
        if os_name == "linux" and MANIFEST.exists():
            units = ["pqc-frp.target", *(f"pqc-frp-{r}.service" for r in ("wire", "tls", "sign", "forward"))]
            for unit in units:
                result = subprocess.run(
                    ["/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit],
                    check=True, capture_output=True, text=True, timeout=5)
                if result.stdout.strip() not in {"inactive", "failed"}:
                    raise ValueError(f"{unit} might still be running; refusing to start a second instance")
        if os_name == "darwin":
            for link in ("black", "red", "sig"):
                p = args.mac_root / "run" / link / "link.sock"
                if p.exists() or p.is_symlink():
                    raise ValueError("a macOS sandbox might still be running; refusing to start a second instance")
        return run_fallback(args.mode, args.frp_bin.resolve(), args.frp_config.resolve(), why)
    if os_name == "linux":
        return run_linux(args.mode)
    return run_mac(args.mode, args.mac_root.resolve(strict=True))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("client", "server"))
    parser.add_argument("--frp-bin", type=Path, help="ordinary PQC-FRP binary (used only for capability fallback)")
    parser.add_argument("--frp-config", type=Path, help="ordinary PQC-FRP TOML (used only for capability fallback)")
    parser.add_argument("--mac-root", type=Path, default=Path("/opt/pqc-frp"))
    parser.add_argument("--require-sandbox", action="store_true", help="stop rather than launch ordinary PQC-FRP")
    args = parser.parse_args()
    try:
        return start(args, sys.platform, platform.machine())
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, KeyError, AttributeError, subprocess.SubprocessError) as e:
        print(f"start refused: {e}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
