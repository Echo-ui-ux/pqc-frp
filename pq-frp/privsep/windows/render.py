"""Render the four role configs for one Windows test node; never loads credentials."""
import argparse
import ipaddress
import json
from pathlib import Path, PureWindowsPath
import re

ROLES = {"forward", "tls", "sign", "wire"}
SID = re.compile(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+")

def ipv4(i):
    a = ipaddress.IPv4Address(i)
    if a.is_unspecified or a.is_multicast or str(a) == "255.255.255.255":
        raise ValueError("expected specific IPv4 address")
    return str(a)

def port(i):
    if type(i) is not int or not 1024 <= i <= 65535:
        raise ValueError("expected integer port 1024..65535")
    return i

def render(settings):
    mode = settings.get("mode")
    if mode not in ("client","server"):
        raise ValueError("mode must be client or server")
    rolekeys = {"backend_address","backend_port","server_name"} if mode=="client" else {"proxy_bind"}
    keys = {"mode","instance","root","roles","wire_address","wire_port","proxy_port","tcp_mux"}|rolekeys
    if set(settings)!=keys:
        raise ValueError(f"unknown fields {sorted(set(settings)-keys)}, missing {sorted(keys-set(settings))}")
    rr=settings["roles"]
    if not isinstance(rr,dict) or set(rr)!=ROLES or len(set(rr.values()))!=4 or any(not SID.fullmatch(v) for v in rr.values()):
        raise ValueError("four distinct local account SID values required")
    instance=settings["instance"]
    if not re.fullmatch(r"[a-z0-9-]{1,25}",instance) or type(settings["tcp_mux"]) is not bool:
        raise ValueError("invalid instance or tcp_mux")
    root=PureWindowsPath(settings["root"])
    if not re.fullmatch(r"[A-Za-z]:[\\/]",root.anchor) or ".." in root.parts or any(c in str(root) for c in '\r\n"'):
        raise ValueError("root must be a local absolute path, without .. or quotes")
    host,wire_port,proxy_port=ipv4(settings["wire_address"]),port(settings["wire_port"]),port(settings["proxy_port"])
    if wire_port==proxy_port:
        raise ValueError("wire and proxy ports must differ")
    mux=str(settings["tcp_mux"]).lower()
    pipe=lambda link: "\\\\.\\pipe\\pqc-frp-"+instance+"-"+link
    path=lambda role,name: str(root/role/name)
    is_client=mode=="client"
    wire={"Role":"wire-"+mode,"NetworkAddress":f"{host}:{wire_port}"}
    wire.update({"Input":pipe("black"),"InputPeer":rr["tls"]} if is_client else {"Output":pipe("black"),"OutputPeer":rr["tls"]})
    tls={"Role":"tls-"+mode,"Input":pipe("red" if is_client else "black"),
         "InputPeer":rr["forward" if is_client else "wire"],
         "Output":pipe("black" if is_client else "red"),
         "OutputPeer":rr["wire" if is_client else "forward"],
         "Signer":pipe("sign"),"SignerPeer":rr["sign"],"CertFile":path("tls","identity.crt"),
         "TLSKeyFile":path("tls","identity.key"),"CAFile":path("public","ca.crt"),
         "PublicKey":path("public","identity.pub"),"TrustedKeys":[path("public","peer.pub")]}
    sign={"Role":"signer","Input":pipe("sign"),"InputPeer":rr["tls"],"SignerRole":mode,
          "SigningKey":path("sign","identity.pqkey"),"TrustedKeys":[path("public","peer.pub")]}
    # JSON-string escaping is a subset for these safe ASCII TOML paths.
    quote=lambda s: json.dumps(s,ensure_ascii=False)
    common=f'auth.tokenSource.type = "file"\nauth.tokenSource.file.path = {quote(path("forward","auth.token"))}\ntransport.tcpMux = {mux}\n'
    if is_client:
        name=settings["server_name"]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,251}",name):
            raise ValueError("invalid TLS server name")
        tls["ServerName"]=name
        backend,local_port=ipv4(settings["backend_address"]),port(settings["backend_port"])
        frp=common+f'''serverAddr = "{host}"
serverPort = {wire_port}
transport.protocol = "tcp"
transport.tls.enable = true
[[proxies]]
name = "pqc-tcp"
type = "tcp"
localIP = "{backend}"
localPort = {local_port}
remotePort = {proxy_port}
'''
    else:
        bind=ipv4(settings["proxy_bind"])
        frp=common+f'''bindAddr = "{host}"
bindPort = {wire_port}
proxyBindAddr = "{bind}"
transport.tls.force = true
allowPorts = [{{ single = {proxy_port} }}]
'''
    result={r+".json":json.dumps(c,indent=2)+"\n" for r,c in (("wire",wire),("tls",tls),("sign",sign))}
    result["forward.toml"]=frp
    result["forward-env.json"]=json.dumps({"PQC_PRIVSEP_RED":pipe("red"),"PQC_PRIVSEP_TLS_PEER":rr["tls"]},indent=2)+"\n"
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("settings",type=Path)
    p.add_argument("output",type=Path)
    a=p.parse_args()
    try:
        files=render(json.loads(a.settings.read_text(encoding="utf-8-sig")))
        a.output.mkdir(exist_ok=False)
        for name,value in files.items():
            with (a.output/name).open("x",encoding="utf-8",newline="\n") as f:
                f.write(value)
    except (OSError,TypeError,ValueError) as exc:
        p.exit(2,f"render refused: {exc}\n")

if __name__=="__main__":
    main()
