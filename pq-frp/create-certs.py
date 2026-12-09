#!/usr/bin/env python3
"""Generate a local private CA and mutually authenticated TLS certificates."""
import argparse
import ipaddress
import pathlib
import re
import subprocess


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-name", required=True)
    parser.add_argument("--output", default="certs")
    args = parser.parse_args()

    try:
        san = "IP:" + str(ipaddress.ip_address(args.server_name))
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", args.server_name):
            parser.error("Invalid DNS name or IP")
        san = "DNS:" + args.server_name

    directory = pathlib.Path(args.output).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)

    def run(*cmd: str) -> None:
        subprocess.run(["openssl", *cmd], cwd=directory, check=True)

    run("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "3650",
        "-subj", "/CN=PQ-FRP private CA", "-keyout", "ca.key", "-out", "ca.crt",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for who, eku in (("server", "serverAuth"), ("client", "clientAuth")):
        run("req", "-new", "-newkey", "rsa:3072", "-nodes", "-subj", "/CN=" + who,
            "-keyout", who + ".key", "-out", who + ".csr")
        ext = ("basicConstraints=critical,CA:FALSE\n"
               "keyUsage=critical,digitalSignature\n"
               "extendedKeyUsage=" + eku + "\n")
        if who == "server":
            ext += "subjectAltName=" + san + "\n"
        (directory / (who + ".ext")).write_text(ext)
        run("x509", "-req", "-in", who + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "365", "-extfile", who + ".ext", "-out", who + ".crt")
        run("verify", "-CAfile", "ca.crt", who + ".crt")
    print("Certificates:", directory, "; keep ca.key offline; never commit private keys.")


if __name__ == "__main__":
    main()
