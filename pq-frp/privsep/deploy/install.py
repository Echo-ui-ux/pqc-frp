#!/usr/bin/env python3
"""Install a rendered PQC-FRP test profile; never enable or start a service."""
import argparse
import grp
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess

from render import LINKS, ROLES, SERVICES, account, linkgroup, require_int

ETC = Path("/etc/pqc-frp")
LIB = Path("/usr/local/libexec/pqc-frp")
SYSTEM = Path("/etc/systemd/system")
SYSUSERS = Path("/etc/sysusers.d/pqc-frp.conf")
UNITS = ["pqc-frp.target", *SERVICES.values()]

def absent(getter, k):
    try:
        getter(k)
    except KeyError:
        return
    raise ValueError(f"account/group collision: {k}; use a fresh test host or another uid_base")

def required_file(p):
    if not p.is_file() or p.is_symlink() or p.stat().st_size == 0:
        raise ValueError(f"missing nonempty regular file: {p}")

def fingerprint_provisioning(args):
    stage, binaries, keys = (x.resolve(strict=True) for x in (args.stage, args.binaries, args.keys))
    manifest = stage / "install-manifest.json"
    required_file(manifest)
    state = json.loads(manifest.read_text())
    if state["mode"] not in ("client", "server") or set(state["ids"]) != set(ROLES) or set(state["link_ids"]) != set(LINKS):
        raise ValueError("invalid rendered manifest")
    builtin = state.get("builtin_sandbox", False)
    if type(builtin) is not bool:
        raise ValueError("invalid sandbox manifest flag")
    if builtin:
        for role in ROLES:
            required_file(stage / (role + ".sandbox.json"))
    numbers = [*state["ids"].values(), *state["link_ids"].values()]
    if len(set(numbers)) != 7:
        raise ValueError("deployment requires seven distinct role/link IDs")
    for x in numbers:
        require_int(x, 1000, 65533, "manifest ID")
        absent(grp.getgrgid, x)
    for r, uid in state["ids"].items():
        absent(pwd.getpwnam, account(r))
        absent(pwd.getpwuid, uid)
        absent(grp.getgrnam, account(r))
    for k in LINKS:
        absent(grp.getgrnam, linkgroup(k))
    for p in (ETC, LIB, SYSUSERS, *(SYSTEM / unit for unit in UNITS)):
        if p.exists() or p.is_symlink():
            raise ValueError(f"refusing to modify existing destination: {p}")
    for p in (Path("/run") / f"pqc-frp-{link}" for link in LINKS):
        if p.exists() or p.is_symlink():
            raise ValueError(f"refusing to reuse existing runtime path: {p}")
    binary = "frpc" if state["mode"] == "client" else "frps"
    for p in [*(stage / name for name in UNITS + ["wire.json", "tls.json", "sign.json", "forward.toml", "pqc-frp.conf"]),
              *(keys / name for name in ("tls.crt", "tls.key", "ca.crt", "identity.pub", "peer.pub", "identity.pqkey", "auth.token")),
              *(binaries / name for name in ("pqc-privsep", binary))]:
        required_file(p)
    return stage, binaries, keys, state, binary

def install(args):
    if os.geteuid() != 0:
        raise ValueError("run the explicit installation step as root")
    if not Path("/run/systemd/system").is_dir():
        raise ValueError("requires a running systemd system manager")
    if not Path("/sys/fs/cgroup/cgroup.controllers").exists():
        raise ValueError("requires cgroup v2")
    for command in ("systemctl", "systemd-sysusers", "systemd-analyze", "bpftool", "setpriv"):
        if not shutil.which(command):
            raise ValueError(f"required command not found: {command}")
    stage, binaries, keys, state, binary = fingerprint_provisioning(args)
    ver = subprocess.check_output(["systemctl", "--version"], text=True).split()[1]
    if int(ver) < 249:
        raise ValueError("requires systemd >=249 for bind policy")
    # Never copy credentials into staging. Directly install into per-role directories.
    os.umask(0o077)
    LIB.parent.mkdir(parents=True, exist_ok=True)
    SYSUSERS.parent.mkdir(parents=True, exist_ok=True)
    SYSTEM.mkdir(parents=True, exist_ok=True)
    LIB.mkdir(mode=0o755)
    ETC.mkdir(mode=0o755)
    os.chmod(LIB, 0o755)
    os.chmod(ETC, 0o755)

    def put(source, target, mode, gid=0):
        with target.open("xb") as f, source.open("rb") as orig:
            shutil.copyfileobj(orig, f)
            os.fchown(f.fileno(), 0, gid)
            os.fchmod(f.fileno(), mode)

    put(stage / "pqc-frp.conf", SYSUSERS, 0o644)
    subprocess.run(["systemd-sysusers", SYSUSERS.name], check=True)
    for role, uid in state["ids"].items():
        user = pwd.getpwnam(account(role))
        if user.pw_uid != uid or user.pw_gid != uid or grp.getgrnam(account(role)).gr_gid != uid:
            raise ValueError(f"provisioned account mismatch: {role}")
    for link, gid in state["link_ids"].items():
        if grp.getgrnam(linkgroup(link)).gr_gid != gid:
            raise ValueError(f"provisioned group mismatch: {link}")
    for role, gid in state["ids"].items():
        target = ETC / role
        target.mkdir(mode=0o750)
        os.chown(target, 0, gid)
        target.chmod(0o750)
        if state.get("builtin_sandbox", False):
            put(stage / (role + ".sandbox.json"), target / "sandbox.json", 0o640, gid)
        if role == "forward":
            put(stage / "forward.toml", target / "frp.toml", 0o640, gid)
            put(keys / "auth.token", target / "auth.token", 0o640, gid)
        else:
            put(stage / (role + ".json"), target / "config.json", 0o640, gid)
        if role == "tls":
            put(keys / "tls.crt", target / "identity.crt", 0o640, gid)
            put(keys / "tls.key", target / "identity.key", 0o640, gid)
        if role == "sign":
            put(keys / "identity.pqkey", target / "identity.pqkey", 0o640, gid)
    pub = ETC / "public"
    pub.mkdir(mode=0o755)
    pub.chmod(0o755)
    for k in ("ca.crt", "identity.pub", "peer.pub"):
        put(keys / k, pub / k, 0o644)
    source = Path(__file__).resolve().parent
    for name in ("pqc-wait-socket", "start-checked.sh", "accept.py"):
        put(source / name, LIB / name, 0o755)
    for name in ("render.py",):
        put(source / name, LIB / name, 0o644)
    for name in ("pqc-privsep", binary):
        put(binaries / name, LIB / name, 0o755)
    for unit in UNITS:
        put(stage / unit, SYSTEM / unit, 0o644)
    put(stage / "install-manifest.json", ETC / "install-manifest.json", 0o644)
    subprocess.run(["systemd-analyze", "verify", *(str(SYSTEM / x) for x in UNITS)], check=True)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    print("Installed only; no unit started. On the isolated host run:", LIB / "start-checked.sh")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("keys", type=Path)
    args = parser.parse_args()
    try:
        install(args)
    except (OSError, ValueError, KeyError, IndexError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"install stopped: {exc}\nNo service was started. If installation had begun, inspect existing files before retrying.\n")

if __name__ == "__main__":
    main()
