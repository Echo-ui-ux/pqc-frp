#!/usr/bin/env python3
"""Linux loopback and IPC tests. Same-UID fixture; never deploy these configs."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from smoke import binary, client_config, free_port, generate_material, recv_exact, server_config, terminate, wait_port

def wait_socket(path, proc):
    for _ in range(150):
        if proc.poll() is not None:
            raise RuntimeError(f"service failed before opening {path.name}")
        if path.is_socket():
            return
        time.sleep(.05)
    raise RuntimeError(f"socket not ready: {path.name}")

def test(root, mux, fail=None):
    d=root / f"{mux}-{fail or 'good'}"
    d.mkdir()
    for p in root.glob("*.*"):
        if p.is_file():
            (d / p.name).symlink_to(p)
    sockets={k: str(d / (k+".sock")) for k in ("ss","cs","sb","cb","sr","cr")}
    env={k:v for k,v in os.environ.items() if not k.lower().endswith("_proxy")}
    env["PQC_PRIVSEP_TEST_SAME_UID"]="1"
    uid=str(os.geteuid())
    ports=set()
    while len(ports)<4: ports.add(free_port())
    control, remote, local, unused=sorted(ports)
    def toml_without_keys(s):
        return "\n".join(line for line in s.splitlines() if not line.startswith(
            ("transport.pq.","transport.tls.certFile","transport.tls.keyFile","transport.tls.trustedCaFile"))) + "\n"
    (d/"s.toml").write_text(toml_without_keys(server_config(unused,mux))+f"allowPorts = [{{ single = {remote} }}]\n")
    (d/"c.toml").write_text(toml_without_keys(client_config(unused,mux,local,remote)))
    procs=[]
    def start(label,cmd,extra=None):
        with (d/(label+".log")).open("wb") as log:
            p=subprocess.Popen(cmd,cwd=d,env=env | (extra or {}),stdout=log,stderr=log)
        procs.append(p)
        return p
    def stage(label, role, **cfg):
        (d/(label+".json")).write_text(json.dumps({"Role":role,"InputUID":uid,"OutputUID":uid,"SignerUID":uid}|cfg))
        return start(label,[str(binary("pqc-privsep")),label+".json"])
    def tls(role,name,peer,inlink,outlink,signlink, **extra):
        return stage(role,role,**{"Input":sockets[inlink],"Output":sockets[outlink],"Signer":sockets[signlink],
               "CertFile":name+".crt","TLSKeyFile":name+".key","CAFile":"ca.crt","PublicKey":name+".pub",
               "TrustedKeys":[peer+".pub"],"ServerName":"localhost"}|extra)
    try:
        for role,link in (("server","ss"),("client","cs")):
            p=stage(link,"signer",Input=sockets[link],SigningKey=role+".pqkey", SignerRole=role, TrustedKeys=[("client" if role=="server" else "server")+".pub", "rogue.pub"])
            wait_socket(Path(sockets[link]),p)
        frps=start("frps",[str(binary("frps")),"-c","s.toml"],{"PQC_PRIVSEP_RED":sockets["sr"],"PQC_PRIVSEP_TLS_UID":uid})
        wait_socket(Path(sockets["sr"]),frps)
        try:
            with socket.create_connection(("127.0.0.1",unused),.2):
                raise AssertionError("FRP control TCP listener still exists")
        except ConnectionRefusedError:
            pass
        s=tls("tls-server","server","rogue" if fail=="pin" else "client","sb","sr","ss",
              **({"InputUID":"12345" if uid!="12345" else "12346"} if fail=="uid" else {}))
        wait_socket(Path(sockets["sb"]),s)
        w=stage("wire-s","wire-server",NetworkAddress=f"127.0.0.1:{control}",Output=sockets["sb"])
        wait_port(control,w)
        w=stage("wire-c","wire-client",NetworkAddress=f"127.0.0.1:{control}",Input=sockets["cb"])
        wait_socket(Path(sockets["cb"]),w)
        c=tls("tls-client","client","server","cr","cb","cs")
        wait_socket(Path(sockets["cr"]),c)
        if fail=="signer":
            signer_client=procs[1]
            signer_client.terminate()
            signer_client.wait(timeout=5)
        frpc=start("frpc",[str(binary("frpc")),"-c","c.toml"],{"PQC_PRIVSEP_RED":sockets["cr"],"PQC_PRIVSEP_TLS_UID":uid})
        if fail:
            assert frpc.wait(timeout=25)!=0
            expected="unexpected IPC peer UID" if fail=="uid" else "peer identity rejected"
            log="tls-client.log" if fail=="signer" else "tls-server.log"
            assert expected in (d/log).read_text()
            assert "client login info" not in (d/"frps.log").read_text()
            print(f"PASS denied before FRP login ({fail}, tcpMux={mux})")
            return
        for _ in range(150):
            if "start proxy success" in (d/"frpc.log").read_text(): break
            if frpc.poll() is not None: raise RuntimeError("frpc exited before proxy opened")
            time.sleep(.05)
        else: raise RuntimeError("proxy not ready")
        with socket.socket() as backend:
            backend.bind(("127.0.0.1",local))
            backend.listen()
            backend.settimeout(8)
            with socket.create_connection(("127.0.0.1",remote),5) as peer:
                target,_=backend.accept()
                with target:
                    peer.settimeout(5)
                    target.settimeout(5)
                    peer.sendall(b"red-to-black")
                    assert recv_exact(target,12)==b"red-to-black"
                    target.sendall(b"black-to-red")
                    assert recv_exact(peer,12)==b"black-to-red"
                    print(f"PASS isolated proxy roundtrip and no FRP control TCP port (tcpMux={mux})")
                    s.kill()
                    s.wait(timeout=5)
                    try:
                        assert peer.recv(1)==b"", "traffic continued after TLS process died"
                    except ConnectionResetError:
                        pass
                    print(f"PASS active stream closed after TLS worker died (tcpMux={mux})")
            # This is the test-owned socket, and the previous listener has exited.
            Path(sockets["sb"]).unlink(missing_ok=True)
            replacement=tls("tls-server","server","client","sb","sr","ss")
            wait_socket(Path(sockets["sb"]),replacement)
            deadline=time.monotonic()+25
            while (d/"frpc.log").read_text().count("start proxy success") < 2:
                if frpc.poll() is not None or time.monotonic()>deadline:
                    raise RuntimeError("frpc did not reconnect after TLS restart")
                time.sleep(.1)
            with socket.create_connection(("127.0.0.1",remote),5) as peer:
                target,_=backend.accept()
                with target:
                    peer.settimeout(5)
                    target.settimeout(5)
                    peer.sendall(b"reconnected")
                    assert recv_exact(target,11)==b"reconnected"
            print(f"PASS proxy transfer after TLS restart (tcpMux={mux})")
    except BaseException:
        for f in sorted(d.glob("*.log")):
            print(f"=== {f.name} ===\n{f.read_text()}")
        raise
    finally:
        terminate(procs)

def main():
    if os.geteuid()==0:
        raise SystemExit("run the smoke test as an unprivileged account")
    with tempfile.TemporaryDirectory(prefix="pqsi-",dir="/tmp") as tmp:
        p=Path(tmp)
        generate_material(p)
        for mux in ("true","false"):
            test(p,mux)
        test(p,"true","pin")
        test(p,"true","uid")
        test(p,"true","signer")

if __name__=="__main__":
    main()
