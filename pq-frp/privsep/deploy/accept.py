#!/usr/bin/env python3
"""Check live UID, filesystem, socket and cgroup boundaries; uses synthetic denials."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from render import LINKS, ROLES, SERVICES, sock

ETC = Path("/etc/pqc-frp")
FILES = {
    "tls": ETC / "tls/identity.key",
    "sign": ETC / "sign/identity.pqkey",
    "forward": ETC / "forward/auth.token",
}
PROBE = """
import errno, socket, sys
op, path = sys.argv[1:]
try:
    if op == 'read':
        open(path, 'rb').close()  # never read or print key bytes
    else:
        with socket.socket(socket.AF_UNIX) as c:
            c.settimeout(2)
            c.connect(path)
except OSError as e:
    sys.exit(12 if e.errno in (errno.EACCES, errno.EPERM) else 13)
sys.exit(0)
"""

def output(*args):
    return subprocess.check_output(args, text=True).strip()

def must(ok, message):
    if not ok:
        raise RuntimeError(message)

def properties(unit, names):
    raw = output("systemctl", "show", "--property=" + ",".join(names), unit)
    return dict(line.split("=", 1) for line in raw.splitlines())

def proc_state(pid):
    lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    return dict((a, b.split()) for a, b in (x.split(":", 1) for x in lines))

def check_cgroup(cgroup, expected):
    root = Path("/sys/fs/cgroup").resolve()
    path = (root / cgroup.lstrip("/")).resolve(strict=True)
    must(path.is_relative_to(root), "unexpected cgroup path")
    progs = json.loads(output("bpftool", "-j", "cgroup", "show", str(path)))
    hooks = {p.get("attach_type", "") for p in progs}
    aliases = {
        "ingress": {"ingress", "inet_ingress", "cgroup_inet_ingress"},
        "egress": {"egress", "inet_egress", "cgroup_inet_egress"},
        "bind4": {"bind4", "inet4_bind", "cgroup_inet4_bind"},
        "bind6": {"bind6", "inet6_bind", "cgroup_inet6_bind"},
    }
    must(all(hooks & aliases[hook] for hook in expected), f"missing direct network policy hooks on {cgroup}: {sorted(hooks)}")

def probe(status, verb, file, expected):
    uid, gid = status["Uid"][1], status["Gid"][1]
    groups = status.get("Groups", [])
    group_args = ["--groups", ",".join(groups)] if groups else ["--clear-groups"]
    cmd = ["setpriv", "--no-new-privs", "--reuid", uid, "--regid", gid, *group_args,
           sys.executable, "-c", PROBE, verb, str(file)]
    code = subprocess.run(cmd, check=False, timeout=5).returncode
    must(code == expected, f"role {uid}: {verb} {file} returned {code}; expected {expected}")

def check():
    must(os.geteuid() == 0, "acceptance must run as root on a disposable systemd host")
    manifest = json.loads((ETC / "install-manifest.json").read_text())
    roles = manifest["ids"]
    client = manifest["mode"] == "client"
    must(len({roles[k] for k in ROLES}) == 4, "role UIDs not unique")
    states = {}
    for role, unit in SERVICES.items():
        props = properties(unit, ["ActiveState", "MainPID", "ControlGroup", "FragmentPath"])
        must(props.get("ActiveState") == "active" and int(props.get("MainPID", "0")) > 0, f"{unit} is not active")
        must(props.get("FragmentPath") == f"/etc/systemd/system/{unit}", f"{unit} not using installed fragment")
        status = proc_state(int(props["MainPID"]))
        must(set(status["Uid"]) == {str(roles[role])}, f"{unit} UID changed")
        must(status["NoNewPrivs"] == ["1"] and int(status["CapEff"][0], 16) == 0, f"{unit} privilege guard inactive")
        if role in ("tls", "sign"):
            must(status["Seccomp"] == ["2"], f"{unit} seccomp not active")
        else:
            # These features may silently have no effect without cgroup BPF. Don't
            # treat a parsed unit file as evidence that Linux enforced the policy.
            check_cgroup(props["ControlGroup"], ("ingress", "egress", "bind4", "bind6"))
        states[role] = status
    for owner, path in FILES.items():
        k = path.stat()
        must(stat.S_IMODE(k.st_mode) == 0o640 and k.st_uid == 0 and k.st_gid == roles[owner], f"bad credential ownership: {path}")
        for role, state in states.items():
            probe(state, "read", path, 0 if role == owner else 12)
    for link, allowed in LINKS.items():
        path = Path(sock(link))
        k = path.stat()
        owner = {"black": "wire" if client else "tls", "red": "tls" if client else "forward", "sig": "sign"}[link]
        must(stat.S_ISSOCK(k.st_mode) and stat.S_IMODE(k.st_mode) == 0o660
             and k.st_uid == roles[owner] and k.st_gid == manifest["link_ids"][link], f"bad socket ownership or mode: {path}")
        for unrelated in set(ROLES) - set(allowed):
            probe(states[unrelated], "connect", path, 12)
    print("PASS: distinct UIDs, no effective capabilities, filters active, foreign secret reads and unauthorized IPC denied.")
    print("This does not replace a two-host transfer, peer-identity or fail-closed/restart test.")

if __name__ == "__main__":
    try:
        check()
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"acceptance failed: {exc}")
