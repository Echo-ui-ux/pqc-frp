#!/usr/bin/env python3
"""Render one Linux PQC-FRP test node. Only writes to a new staging directory."""
import argparse
import ipaddress
import json
import re
from pathlib import Path

ROLES = ("wire", "tls", "sign", "forward")
SERVICES = {role: "pqc-frp-" + role + ".service" for role in ROLES}
LINKS = {"black": ("wire", "tls"), "red": ("tls", "forward"), "sig": ("sign", "tls")}
CERT = "/etc/pqc-frp/tls"
SIGN = "/etc/pqc-frp/sign"
FRP = "/etc/pqc-frp/forward"
PUB = "/etc/pqc-frp/public"
LIB = "/usr/local/libexec/pqc-frp"
TUN = LIB
def sock(link):
    return f"/run/pqc-frp-{link}/link.sock"

def account(role):
    return "pqc-" + role

def linkgroup(link):
    return "pqc-ipc-" + link

def require_int(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{label}: expected integer {low}–{high}")
    return value

def address(value):
    if not isinstance(value, str):
        raise ValueError("IPv4 address required")
    a = ipaddress.IPv4Address(value)
    if a.is_unspecified or a.is_multicast or str(a) == "255.255.255.255":
        raise ValueError("use a concrete unicast IPv4 address")
    return str(a)

def cidrs(values):
    if not isinstance(values, list) or not values or len(values) > 32:
        raise ValueError("provide 1–32 explicit allowed IPv4 networks")
    items = list(dict.fromkeys(ipaddress.IPv4Network(x) for x in values))
    if any(x.prefixlen == 0 for x in items):
        raise ValueError("0.0.0.0/0 would disable the allowlist")
    return " ".join(map(str, items))

def read_settings(source):
    settings = json.loads(source.read_text(encoding="utf-8"))
    mode = settings.get("mode") if isinstance(settings, dict) else None
    if mode not in ("server", "client"):
        raise ValueError('mode must be "server" or "client"')
    needed = {"mode", "wire_address", "wire_port", "proxy_port", "tcp_mux"}
    conditional = {"wire_peer_cidrs", "proxy_bind", "application_peer_cidrs"} if mode == "server" else {"server_name", "backend_address", "backend_port"}
    unknown = set(settings) - (needed | conditional | {"uid_base"})
    missing = (needed | conditional) - set(settings)
    if unknown or missing:
        raise ValueError(f"unknown fields {sorted(unknown)}; missing fields {sorted(missing)}")
    require_int(settings.get("uid_base", 61160), 1000, 65527, "uid_base")
    if type(settings["tcp_mux"]) is not bool:
        raise ValueError("tcp_mux must be boolean")
    address(settings["wire_address"])
    require_int(settings["wire_port"], 1024, 65535, "wire_port")
    require_int(settings["proxy_port"], 1024, 65535, "proxy_port")
    if mode == "server":
        address(settings["proxy_bind"])
        if settings["wire_port"] == settings["proxy_port"]:
            raise ValueError("wire and proxy ports must differ")
        cidrs(settings["wire_peer_cidrs"])
        cidrs(settings["application_peer_cidrs"])
    else:
        address(settings["backend_address"])
        require_int(settings["backend_port"], 1, 65535, "backend_port")
        if not isinstance(settings["server_name"], str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}[a-zA-Z0-9]|[a-zA-Z0-9]", settings["server_name"]):
            raise ValueError("server_name must be a certificate hostname or IPv4 literal")
    return settings

def gen_files(s, *, builtin_sandbox=False):
    client = s["mode"] == "client"
    ids = {role: s.get("uid_base", 61160)+i for i, role in enumerate(ROLES)}
    link_ids = {link: s.get("uid_base", 61160)+4+i for i, link in enumerate(LINKS)}
    uid = {k: str(v) for k, v in ids.items()}
    owners = {"black": "wire" if client else "tls", "red": "tls" if client else "forward", "sig": "sign"}
    dot = {role: [link for link, owner in owners.items() if owner == role] for role in ROLES}
    wire = {"Role": "wire-client" if client else "wire-server", "NetworkAddress": f"{s['wire_address']}:{s['wire_port']}"}
    wire.update({"Input": sock("black"), "InputUID": uid["tls"]} if client else {"Output": sock("black"), "OutputUID": uid["tls"]})
    tls = {
        "Role": "tls-client" if client else "tls-server",
        "Input": sock("red" if client else "black"),
        "InputUID": uid["forward" if client else "wire"],
        "Output": sock("black" if client else "red"),
        "OutputUID": uid["wire" if client else "forward"],
        "CertFile": CERT + "/identity.crt", "TLSKeyFile": CERT + "/identity.key",
        "CAFile": PUB + "/ca.crt", "PublicKey": PUB + "/identity.pub",
        "TrustedKeys": [PUB + "/peer.pub"], "Signer": sock("sig"), "SignerUID": uid["sign"],
    }
    if client:
        tls["ServerName"] = s["server_name"]
    sign = {
        "Role": "signer", "Input": sock("sig"), "InputUID": uid["tls"],
        "SigningKey": SIGN + "/identity.pqkey", "SignerRole": s["mode"],
        "TrustedKeys": [PUB + "/peer.pub"],
    }
    frp_common = 'auth.tokenSource.type = "file"\nauth.tokenSource.file.path = "/etc/pqc-frp/forward/auth.token"\n'
    frp_common += f"transport.tcpMux = {str(s['tcp_mux']).lower()}\n"
    if client:
        frp = frp_common + f'''serverAddr = "{s["wire_address"]}"
serverPort = {s["wire_port"]}
transport.protocol = "tcp"
transport.tls.enable = true

[[proxies]]
name = "pqc-tcp"
type = "tcp"
localIP = "{s["backend_address"]}"
localPort = {s["backend_port"]}
remotePort = {s["proxy_port"]}
'''
    else:
        frp = frp_common + f'''bindAddr = "{s["wire_address"]}"
bindPort = {s["wire_port"]}
proxyBindAddr = "{s["proxy_bind"]}"
transport.tls.force = true
allowPorts = [{{single = {s["proxy_port"]}}}]
'''
    conf = {role: json.dumps(cfg, indent=2) + "\n" for role, cfg in (("wire", wire), ("tls", tls), ("sign", sign))}
    conf["forward"] = frp
    sysusers = "".join(f"g {account(role)} {ids[role]}\n" for role in ROLES)
    sysusers += "".join(f"g {linkgroup(k)} {v}\n" for k, v in link_ids.items())
    for role in ROLES:
        sysusers += f'u {account(role)} {ids[role]}:{account(role)} "PQC-FRP {role}" /nonexistent /usr/sbin/nologin\n'
    out = {
        "pqc-frp.conf": sysusers,
        "forward.toml": frp,
        "pqc-frp.target": "[Unit]\nDescription=PQC-FRP test isolation\nBindsTo=" + " ".join(SERVICES.values()) + "\nAfter=" + " ".join(SERVICES.values()) + "\n",
        "install-manifest.json": json.dumps({"mode": s["mode"], "ids": ids, "link_ids": link_ids, "builtin_sandbox": builtin_sandbox}, indent=2) + "\n",
    }
    for role in ROLES:
        if role != "forward":
            out[role + ".json"] = conf[role]
        deps = {"tls": ("sign", "wire" if client else "forward"), "forward" if client else "wire": ("tls",)}.get(role, ())
        group = linkgroup(dot[role][0]) if dot[role] else account(role)
        inherit = [account(role)] + [linkgroup(k) for k, roles in LINKS.items() if role in roles]
        groups = " ".join(g for g in inherit if g != group)
        command = f"{LIB}/pqc-privsep /etc/pqc-frp/{role}/config.json"
        if role == "forward":
            command = f"{TUN}/{'frpc' if client else 'frps'} -c /etc/pqc-frp/forward/frp.toml"
        unit = [
            "[Unit]", f"Description=PQC-FRP separated {role} process", "PartOf=pqc-frp.target",
            "Wants=network-online.target", "After=network-online.target",
        ]
        if deps:
            units = " ".join(SERVICES[r] for r in deps)
            unit.extend([f"Requires={units}", f"After={units}"])
        unit += [
            "", "[Service]", "Type=exec", f"User={account(role)}", f"Group={group}",
            f"SupplementaryGroups={groups}", f"ExecStart={command}", "UMask=0077",
            "NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=",
            "PrivateTmp=yes", "PrivateDevices=yes", "ProtectSystem=strict", "ProtectHome=yes",
            "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes",
            "ProtectControlGroups=yes", "ProtectProc=invisible", "RestrictNamespaces=yes",
            "RestrictSUIDSGID=yes", "LockPersonality=yes", "SystemCallArchitectures=native",
            "LimitCORE=0", "LimitNOFILE=4096", "TasksMax=128", "TimeoutStartSec=12",
            "TimeoutStopSec=10", "KillMode=control-group",
            # No auto-recovery for this acceptance profile: an operator sees failed units.
            "Restart=no", "StandardInput=null", "WorkingDirectory=/",
            "UnsetEnvironment=PQC_PRIVSEP_TEST_SAME_UID HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy",
        ]
        allowed_files = {role, "public"} if role in ("tls", "sign") else {role}
        denied = " ".join(f"/etc/pqc-frp/{p}" for p in (*ROLES, "public") if p not in allowed_files)
        unit += [f"InaccessiblePaths={denied}", "RestrictAddressFamilies=AF_UNIX" + (" AF_INET" if role in ("forward", "wire") else "")]
        for link in dot[role]:
            unit += [f"RuntimeDirectory=pqc-frp-{link}", "RuntimeDirectoryMode=0750", "RuntimeDirectoryPreserve=no", f"ExecStartPost={LIB}/pqc-wait-socket {sock(link)}"]
        if role == "forward":
            unit += [f"Environment=PQC_PRIVSEP_RED={sock('red')}", f"Environment=PQC_PRIVSEP_TLS_UID={uid['tls']}"]
        if builtin_sandbox:
            cfg = json.loads(conf[role]) if role != "forward" else {}
            role_name = cfg.get("Role", "forward-" + s["mode"])
            files = [f"/etc/pqc-frp/{role}/" + ("frp.toml" if role == "forward" else "config.json")]
            if role == "forward":
                files.append(FRP + "/auth.token")
            else:
                files.extend(cfg[k] for k in ("CertFile", "TLSKeyFile", "CAFile", "PublicKey", "SigningKey") if k in cfg)
                files.extend(cfg.get("TrustedKeys", ()))
            owned = [str(Path(sock(link)).parent) for link in dot[role]]
            dial = [str(Path(sock(link)).parent) for link, pair in LINKS.items() if role in pair and link not in dot[role]]
            bind = [] if client or role not in ("wire", "forward") else [s["wire_port" if role == "wire" else "proxy_port"]]
            connect = [] if not client or role not in ("wire", "forward") else [s["wire_port" if role == "wire" else "backend_port"]]
            policy = dict(Role=role_name, ReadFiles=files, ListenIPC=owned, DialIPC=dial, BindTCP=bind, DialTCP=connect)
            out[role + ".sandbox.json"] = json.dumps(policy, indent=2) + "\n"
            unit += [f"Environment=PQC_PRIVSEP_SANDBOX_POLICY=/etc/pqc-frp/{role}/sandbox.json"]
        if role in ("wire", "forward"):
            key = "wire_peer_cidrs" if role == "wire" else "application_peer_cidrs"
            peer = (s["wire_address"] if role == "wire" else s["backend_address"]) + "/32" if client else cidrs(s[key])
            unit += ["IPAddressDeny=any", f"IPAddressAllow={peer}", "SocketBindDeny=any"]
            if not client:
                unit += ["SocketBindAllow=ipv4:tcp:" + str(s["wire_port" if role == "wire" else "proxy_port"])]
        out[SERVICES[role]] = "\n".join(unit) + "\n"
    return out

def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("settings", type=Path)
    cli.add_argument("output", type=Path)
    group = cli.add_mutually_exclusive_group()
    group.add_argument("--builtin-sandbox", action="store_true", dest="builtin_sandbox",
                       help="render Landlock/seccomp policies (default)")
    group.add_argument("--legacy-privsep", action="store_false", dest="builtin_sandbox",
                       help="render the old systemd four-role deployment without Landlock")
    cli.set_defaults(builtin_sandbox=True)
    args = cli.parse_args()
    # Render first so invalid input never creates output.
    try:
        out = gen_files(read_settings(args.settings), builtin_sandbox=args.builtin_sandbox)
        args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
        for name, content in out.items():
            dest = args.output / name
            with dest.open("x", encoding="utf-8") as f:
                f.write(content)
            dest.chmod(0o600)
    except (ValueError, OSError) as exc:
        cli.exit(2, f"render refused: {exc}\n")

if __name__ == "__main__":
    main()
